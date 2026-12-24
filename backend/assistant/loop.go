package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const (
	mostRounds    = 4    // how often the model may ask for more
	longestResult = 8000 // of a tool, or it pushes the question out of a small model
	atOnceTools   = 4
)

// question is one message of the user being answered.
type question struct {
	*api.Call
	a      *assistant
	seen   snapshot
	locale string
	zone   *time.Location // of the reader, nil when unknown
	said   string         // what the user wrote, in lower case
	can    *permitted     // nil when the model may only read

	mu    sync.Mutex
	spent map[string]int // what this question used of the tools that cost much
	steps sync.Mutex     // held while a check of an action reads from Proxmox
}

// spend counts a use of something a question may do only so often. It reports
// whether this one is still allowed.
func (q *question) spend(what string, most int) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.spent[what] >= most {
		return false
	}
	if q.spent == nil {
		q.spent = map[string]int{}
	}
	q.spent[what]++
	return true
}

// result is what a tool found: a value for the model, and what the window shows
// beside the answer, which the model never sees.
type result struct {
	value any
	chart *chart
	cards []card
	plans []plan
}

func answer(value any) *result { return &result{value: value} }

// step is one call of a tool.
type step struct {
	name      string
	args      args
	ok        bool
	err       string // out-of-scope, bad-argument, failed or unknown-tool
	detail    string // what the model was told
	took      time.Duration
	truncated bool
	*result
	choices []choice
}

// answered reports whether a call reads as one that worked. A question back to
// the user is no failure.
func (s step) answered() bool { return s.ok || len(s.choices) > 0 }

// toolCall is what the model asks for.
type toolCall struct {
	id   any
	name string
	args args
}

// reply is what a tool call gives back to the model.
type reply struct {
	call    toolCall
	content string
}

// shorten cuts a result that is too long, and says so.
func shorten(v any) (string, bool) {
	raw, err := encode(v)
	if err != nil {
		return "null", false
	}
	s := string(raw)
	over := units(s) - longestResult
	if over <= 0 {
		return s, false
	}
	return fmt.Sprintf("%s\n... [truncated, %d characters omitted. Call the tool again with a smaller limit or a cluster filter to see the rest.]", head(s, longestResult), over), true
}

func problem(message string) string {
	raw, _ := encode(o("error", message))
	return string(raw)
}

// inTurn are the tools a question may use only so often. They run one after
// another, so that the last ones are those refused.
var inTurn = []string{"get_metrics_history", "forecast_capacity", "get_cve_exposure", "propose_action", "propose_remediation_plan"}

// run answers the calls of one round, a few at a time.
func (q *question) run(calls []toolCall, tools []tool) ([]reply, []step) {
	replies, steps := make([]reply, len(calls)), make([]step, len(calls))
	var lanes [][]int
	turns := -1
	for i, call := range calls {
		switch {
		case !slices.Contains(inTurn, call.name):
			lanes = append(lanes, []int{i})
		case turns < 0:
			turns, lanes = len(lanes), append(lanes, []int{i})
		default:
			lanes[turns] = append(lanes[turns], i)
		}
	}
	_, _ = apart(atOnceTools, lanes, func(lane []int) (any, error) {
		for _, i := range lane {
			started := time.Now()
			replies[i].call = calls[i]
			replies[i].content, steps[i] = q.runOne(calls[i], tools)
			steps[i].took = time.Since(started)
		}
		return nil, nil
	})
	return replies, steps
}

func (q *question) runOne(call toolCall, tools []tool) (content string, s step) {
	s = step{name: call.name, args: call.args, result: &result{}}
	at := find(tools, call.name)
	if at == nil {
		s.err = "unknown-tool"
		return problem(fmt.Sprintf(`Unknown tool "%s". Available tools: %s.`, call.name, names(tools, func(t tool) string { return t.name }, ""))), s
	}
	found, err := q.invoke(*at, call.args.grounded(q.said))
	if err == nil {
		s.ok, s.result = true, found
		content, s.truncated = shorten(found.value)
		return content, s
	}
	var no *refusal
	if errors.As(err, &no) {
		s.err, s.detail, s.choices = no.kind, no.message, no.choices
	} else {
		q.Log.Error("a tool of the assistant failed", "tool", call.name, "error", err)
		s.err, s.detail = "failed", fmt.Sprintf(`The "%s" lookup failed: %s`, call.name, head(reason(err), 200))
	}
	return problem(s.detail), s
}

// reason is what may be said about a failure: the words of Proxmox, as on every
// page, but not those of our own database.
func reason(err error) string {
	var status *proxmox.StatusError
	var connect *proxmox.ConnError
	switch {
	case errors.As(err, &status):
		return status.Error()
	case errors.As(err, &connect):
		return connect.Error()
	case errors.Is(err, proxmox.ErrNotFound):
		return err.Error()
	}
	return "Server error"
}

// invoke runs a tool. An argument it does not have is an error: a model whose
// argument is ignored takes the answer for the one it asked for.
func (q *question) invoke(t tool, a args) (*result, error) {
	unknown := keep(a.names, func(name string) bool {
		v := a.values[name]
		return !t.takes(name) && v != nil && v != ""
	})
	if len(unknown) > 0 {
		s := ""
		if len(unknown) > 1 {
			s = "s"
		}
		return nil, badArgument("Unknown argument%s %s for %s. Accepted arguments: %s.", s, names(unknown, func(n string) string { return `"` + n + `"` }, ""), t.name, strings.Join(t.arguments, ", "))
	}
	return t.run(q, a)
}

// grounded drops a cluster the user never named. Models make one up, and the
// answer is then about a part of what was asked.
func (a args) grounded(said string) args {
	name, _ := a.values["cluster"].(string)
	if name = lower(name); name == "" || strings.Contains(said, name) {
		return a
	}
	out := args{values: map[string]any{}}
	for _, n := range a.names {
		if n != "cluster" {
			out.names, out.values[n] = append(out.names, n), a.values[n]
		}
	}
	return out
}

// mode says what a turn does with the tools.
type mode int

const (
	auto mode = iota
	// closing keeps the tools declared but allows no new call. Some servers
	// refuse a conversation with calls in it when the tools are gone.
	closing
	off
)

// turn is one answer of the model.
type turn struct {
	text  string
	calls []toolCall
	echo  []any // the answer as the next request must repeat it
}

// wire is a way to talk to a model.
type wire interface {
	// ask sends the conversation. again marks the second try after an empty
	// answer.
	ask(ctx context.Context, messages []any, m mode, again bool) (turn, error)
	// replies are the messages that carry what the tools found.
	replies([]reply) []any
}

type outcome struct {
	text                string
	trace               []step
	noTools, outOfCalls bool
}

// converse asks the model until it answers, and runs the tools it asks for.
func (q *question) converse(w wire, messages []any, tools []tool) (out outcome, err error) {
	m, again, retried := auto, false, false
	for round := 0; ; {
		t, err := w.ask(q.Context(), messages, m, again)
		again = false
		if err != nil {
			// Not every model takes tools. Later in the conversation that is a
			// real failure.
			if m == auto && round == 0 && refusesTools(err.Error()) {
				m, out.noTools = off, true
				continue
			}
			return out, err
		}
		calls := t.calls
		if m != auto {
			calls = nil
		} else if len(calls) == 0 {
			calls = callInText(t.text, tools)
		}
		if len(calls) == 0 {
			if strings.TrimSpace(t.text) == "" {
				if !retried {
					retried, again = true, true
					continue
				}
				t.text = q.nothingSaid(out.trace)
			}
			out.text = t.text
			return out, nil
		}
		if round == mostRounds {
			last, err := w.ask(q.Context(), messages, closing, false)
			if err != nil {
				return out, err
			}
			out.text, out.outOfCalls = last.text, true
			if callInText(last.text, tools) != nil {
				out.text = q.gaveUp(out.trace)
			}
			return out, nil
		}
		messages = append(messages, t.echo...)
		replies, steps := q.run(calls, tools)
		out.trace = append(out.trace, steps...)
		messages = append(messages, w.replies(replies)...)
		round++
	}
}

// refusesTools reports whether an error means that a model cannot call tools.
func refusesTools(message string) bool {
	m := strings.ToLower(message)
	has := func(s string) bool { return strings.Contains(m, s) }
	return has("not support tools") || has("does not support function") || has("tools is not supported") || has("tool use is not supported") ||
		has("tool") && (has("unsupported parameter") || has("unknown field"))
}

// callInText finds a call the model wrote into its text: one JSON object that
// names a tool there is.
func callInText(s string, tools []tool) []toolCall {
	for from := strings.IndexByte(s, '{'); from >= 0; {
		if to := closingBrace(s, from); to > 0 {
			var call map[string]json.RawMessage
			if json.Unmarshal([]byte(s[from:to+1]), &call) == nil {
				if name := word(call["name"]); find(tools, name) != nil {
					var raw json.RawMessage
					for _, key := range []string{"input", "arguments", "parameters"} { // the last one there counts
						if v := call[key]; len(v) > 0 && string(v) != "null" {
							raw = v
						}
					}
					return []toolCall{{name: name, args: readArgs(raw)}}
				}
			}
		}
		next := strings.IndexByte(s[from+1:], '{')
		if next < 0 {
			break
		}
		from += 1 + next
	}
	return nil
}

// closingBrace finds the brace that closes the one at from, or -1.
func closingBrace(s string, from int) int {
	depth, quoted := 0, false
	for i := from; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '{':
			depth++
		case c == '}':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

func (q *question) in(french, english string) string {
	if q.locale == "fr" {
		return french
	}
	return english
}

// gaveUp is what the user reads when the model still asks for tools at the end.
func (q *question) gaveUp(trace []step) string {
	if n := len(trace); n > 0 && !trace[n-1].ok && trace[n-1].detail != "" {
		return q.in("Je n'ai pas pu obtenir cette donnée. Dernière erreur : ", "I could not retrieve that data. Last error: ") + trace[n-1].detail
	}
	return q.in("Je n'ai pas pu conclure dans le nombre de consultations autorisé. Reformule la question ou précise le cluster.",
		"I could not conclude within the allowed number of lookups. Rephrase the question or name the cluster.")
}

// nothingSaid is what the user reads instead of an empty answer.
func (q *question) nothingSaid(trace []step) string {
	cards, plans := proposals(trace)
	switch {
	case len(cards)+len(plans) > 0:
		return q.in("J'ai proposé l'action ci-dessous. Vérifie-la, puis approuve-la sur la carte.", "I proposed the action below. Check it, then approve it on the card.")
	case len(openChoices(trace)) > 0:
		return q.in("Plusieurs cibles correspondent : choisis celle que tu veux.", "Several targets match: pick the one you want.")
	}
	return q.in("Le modèle n'a renvoyé aucune réponse. Repose la question.", "The model returned no answer. Ask the question again.")
}
