package assistant

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

// conversation is what the window sends: every message so far.
type conversation struct {
	messages []json.RawMessage
	turns    []spoken
	zone     *time.Location
	id       any
	locale   string
	settings map[string]any
}

// spoken is a message as far as it is a plain one.
type spoken struct{ role, words string }

// said joins what some speakers wrote, in lower case.
func (c conversation) said(roles ...string) string {
	var out []string
	for _, t := range c.turns {
		if slices.Contains(roles, t.role) {
			out = append(out, t.words)
		}
	}
	return strings.ToLower(strings.Join(out, "\n"))
}

// open checks who may chat, and reads the request and the settings.
func open(c *api.Call) (conversation, error) {
	if err := c.NotIaaS(); err != nil {
		return conversation{}, err
	}
	if _, err := c.Scope("connection.view"); err != nil {
		return conversation{}, err
	}
	var body *struct {
		Messages               json.RawMessage
		Locale                 any
		TimeZone, Conversation any
		ConversationID         any `json:"conversationId"`
	}
	d := json.NewDecoder(c.R.Body)
	if err := d.Decode(&body); err != nil || body == nil || d.More() {
		return conversation{}, told("The request body is not valid JSON")
	}
	out := conversation{zone: zone(body.TimeZone), id: body.ConversationID, locale: "en"}
	if loose.Truthy(body.Locale) {
		if name, _ := body.Locale.(string); languages[name] != "" {
			out.locale = name
		}
	} else {
		out.locale = languageOf(c.R)
	}
	saved, _, err := settings.Get(c.Context(), c.DB, "ai", c.Caller.Tenant)
	if err != nil {
		c.Log.Error("cannot read the settings of the assistant, so it is off", "error", err)
	}
	out.settings, _ = saved.(map[string]any)
	if json.Unmarshal(body.Messages, &out.messages) == nil && out.messages != nil {
		for _, raw := range out.messages {
			var m struct{ Role, Content any }
			_ = json.Unmarshal(raw, &m)
			role, _ := m.Role.(string)
			if words, ok := m.Content.(string); ok {
				out.turns = append(out.turns, spoken{role, words})
			}
		}
	}
	return out, nil
}

func (c conversation) on() bool { return loose.Truthy(c.settings["enabled"]) }

func (c conversation) in(french, english string) string {
	if c.locale == "fr" {
		return french
	}
	return english
}

var errNoMessages = told("The request has no list of messages")

var conversationID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)

// prepare looks at the infrastructure for a question. It returns the first
// message to the model, and the tools it gets.
func (a *assistant) prepare(c *api.Call, talk conversation, terse bool) (q *question, first string, tools []tool, err error) {
	q = &question{Call: c, a: a, locale: talk.locale, zone: talk.zone, said: talk.said("user")}
	tools = readers
	if id, _ := talk.id.(string); conversationID.MatchString(id) {
		allowed, err := actionsOf(c)
		if err != nil {
			c.Log.Error("cannot read what the assistant may propose, so that is nothing", "error", err)
		} else if more := proposers(allowed.Kinds()); len(more) > 0 {
			tools = slices.Concat(readers, more)
			q.can = &permitted{kinds: allowed.Kinds(), most: int(allowed.MaxPerConversation), bind: binding{c.Caller.UserID, c.Caller.Tenant, id}, seen: talk.said("user", "assistant"), typed: q.said}
		}
	}
	// Tools run at the same time, and share these.
	if _, err := c.Grants(); err != nil {
		return nil, "", nil, err
	}
	if _, err := c.Infra(); err != nil {
		return nil, "", nil, err
	}
	if q.seen, err = look(c, false); err != nil {
		return nil, "", nil, err
	}
	alerts := cut(loadAlerts(c, q.seen, "active"), 10)
	return q, prompt(q.seen, alerts, talk.locale, promptOptions{terse: terse, actions: q.can != nil}), tools, nil
}

// chat answers a message at once.
func (a *assistant) chat(c *api.Call) error {
	talk, err := open(c)
	if err != nil {
		return words(c, err, plainError)
	}
	if !talk.on() {
		return api.Refuse(http.StatusBadRequest, talk.in("L'assistant IA n'est pas activé. Allez dans Paramètres → Intelligence Artificielle pour le configurer.",
			"The AI assistant is not enabled. Go to Settings → Artificial Intelligence to configure it."))
	}
	provider := talk.settings["provider"]
	if provider != "ollama" && provider != "openai" && provider != "anthropic" {
		return words(c, unknownProvider(provider), plainError)
	}
	if talk.messages == nil {
		return words(c, errNoMessages, plainError)
	}
	q, first, tools, err := a.prepare(c, talk, false)
	if err != nil {
		return err
	}
	w, messages, err := a.wire(talk, first, tools)
	if err != nil {
		return words(c, err, plainError)
	}
	out, err := q.converse(w, messages, tools)
	if err != nil {
		c.Log.Error("the assistant cannot answer", "error", err)
		return words(c, err, plainError)
	}
	cards, plans := proposals(out.trace)
	choices := openChoices(out.trace)
	return c.JSON(http.StatusOK, o("response", out.text, "provider", provider, "model", given(talk.settings[provider.(string)+"Model"]),
		"toolCalls", list(out.trace, func(s step) object {
			return o("name", s.name, "ok", s.answered(), "error", unless(s.err), "durationMs", s.took.Milliseconds(), "truncated", s.truncated)
		}),
		"charts", chartsOf(out.trace), "actions", when(len(cards)+len(plans) > 0, o("cards", cards, "plans", plans)), "choices", when(len(choices) > 0, choices),
		"toolsDisabled", out.noTools, "budgetExhausted", out.outOfCalls))
}

// wire returns the way to the model, and the messages to start with.
func (a *assistant) wire(talk conversation, first string, tools []tool) (wire, []any, error) {
	set := talk.settings
	spoken := list(talk.messages, func(m json.RawMessage) any { return m })
	// Two services take only the words and who said them.
	bare := func() []any {
		return list(talk.messages, func(raw json.RawMessage) any {
			var m struct {
				Role    any
				Content json.RawMessage
			}
			_ = json.Unmarshal(raw, &m)
			role := "user"
			if m.Role == "assistant" {
				role = "assistant"
			}
			return o("role", role, "content", when(len(m.Content) > 0, m.Content))
		})
	}
	switch set["provider"] {
	case "openai":
		base, err := a.openAIBase(set)
		if err != nil {
			return nil, nil, err
		}
		key, model := settings.AssistantKey(a.Kit, set["openaiKey"]), setting(set, "openaiModel")
		if a.isOpenAI(base) {
			return responses{base, key, model, first, flatFunctions(tools)}, bare(), nil
		}
		return completions{base, key, model, functions(tools)}, append([]any{o("role", "system", "content", first)}, spoken...), nil
	case "anthropic":
		return anthropic{a.anthropic, settings.AssistantKey(a.Kit, set["anthropicKey"]), setting(set, "anthropicModel"), first, inputs(tools)}, bare(), nil
	}
	base, err := address(set["ollamaUrl"])
	if err != nil {
		return nil, nil, err
	}
	return ollama{a, base, setting(set, "ollamaModel"), functions(tools)}, append([]any{o("role", "system", "content", first+"\n\n"+answerIn(talk.locale))}, spoken...), nil
}
