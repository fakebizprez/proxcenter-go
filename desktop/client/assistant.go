package client

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	assistantPath = "/api/v1/ai"
	// thinks is how long an answer or an action may take. The server gives up
	// earlier.
	thinks = 12 * time.Minute
)

// Assistant is whether the user can ask a language model, and which one.
type Assistant struct {
	On       bool     `json:"enabled"`
	Provider string   `json:"provider"`
	Model    string   `json:"model"`
	Actions  []string `json:"actionKinds"` // what it may propose
}

// Assistant reads whether there is one.
func (c *Client) Assistant(ctx context.Context) (Assistant, error) {
	return read[Assistant](ctx, c, assistantPath+"/status")
}

// Spoken is a message of a conversation.
type Spoken struct {
	Role string `json:"role"` // user or assistant
	Text string `json:"content"`
}

// Lookup is a tool the assistant used for an answer.
type Lookup struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
}

// Figures is a chart under an answer. The server made it, not the model.
type Figures struct {
	Kind   string   `json:"kind"` // history, or a ranking
	Metric string   `json:"metric"`
	Unit   string   `json:"unit"`
	Series []string `json:"series"`
	Rows   []struct {
		Label  string    `json:"label"`
		Detail string    `json:"detail"`
		Values []float64 `json:"values"`
		Time   *float64  `json:"time"` // in seconds
	} `json:"rows"`
	Target string `json:"target"`
	Span   string `json:"timeframe"`
}

// Proposal is an action the assistant proposes. The server signed it for this user
// and conversation, so it goes back exactly as it came.
type Proposal struct {
	ID     string `json:"actionId"`
	Kind   string `json:"kind"`
	Tier   string `json:"tier"` // disruptive when it interrupts something
	Target struct {
		Cluster   string `json:"connId"`
		Named     string `json:"cluster"`
		Node      string `json:"node"`
		VMID      int    `json:"vmid"`
		GuestKind string `json:"guestKind"`
		Name      string `json:"name"`
	} `json:"target"`
	Params    map[string]any `json:"params"`
	Preflight struct {
		OK     bool       `json:"ok"`
		Checks []Precheck `json:"checks"`
	} `json:"preflight"`
	After   int   `json:"after"` // the step that must have succeeded
	Expires int64 `json:"expiresAt"`

	raw json.RawMessage
}

// Precheck is one thing that was looked at before an action.
type Precheck struct {
	Level string `json:"level"` // ok, warn or block
	Text  string `json:"text"`
}

// UnmarshalJSON keeps the card as it came, too.
func (v *Proposal) UnmarshalJSON(raw []byte) error {
	type plain Proposal
	if err := json.Unmarshal(raw, (*plain)(v)); err != nil {
		return err
	}
	v.raw = bytes.Clone(raw)
	return nil
}

// Param is a detail of the action.
func (v Proposal) Param(name string) string {
	text, _ := v.Params[name].(string)
	return text
}

// Repair is a fix in several steps, each of which the user approves.
type Repair struct {
	ID    string `json:"planId"`
	Title string `json:"title"`
	Steps []struct {
		Step   int       `json:"step"`
		Do     *Proposal `json:"card"`
		Manual *struct {
			Text string `json:"text"`
		} `json:"manual"`
	} `json:"steps"`
}

// Meant is one thing an ambiguous name may mean.
type Meant struct {
	Label string `json:"label"`
	Reply string `json:"reply"` // what the user says to choose it
}

// Answer is what the assistant says.
type Answer struct {
	Text    string
	Looked  []Lookup
	Figures []Figures
	Cards   []Proposal
	Plans   []Repair
	Meant   []Meant
}

// Ask sends a conversation, which ends with a question, and waits for the
// answer. A model on a server of one's own tells which tools it uses meanwhile,
// and looking gets their names. The answer may break off with an error.
func (c *Client) Ask(ctx context.Context, by Assistant, conversation string, said []Spoken, looking func([]string)) (out Answer, err error) {
	ctx, stop := context.WithTimeout(ctx, thinks)
	defer stop()
	zone := time.Local.String()
	if zone == "Local" {
		zone = ""
	}
	raw, err := json.Marshal(map[string]any{"messages": said, "locale": "en", "timeZone": zone, "conversationId": conversation})
	if err != nil {
		return out, err
	}
	q := request{method: http.MethodPost, path: assistantPath + "/chat", kind: "application/json", accept: "application/json", body: bytes.NewReader(raw)}
	type proposed struct {
		Cards []Proposal `json:"cards"`
		Plans []Repair   `json:"plans"`
	}
	if by.Provider != "ollama" {
		v, err := answer[struct {
			Text    string    `json:"response"`
			Looked  []Lookup  `json:"toolCalls"`
			Figures []Figures `json:"charts"`
			Actions proposed  `json:"actions"`
			Meant   []Meant   `json:"choices"`
		}](ctx, c, q)
		return Answer{v.Text, v.Looked, v.Figures, v.Actions.Cards, v.Actions.Plans, v.Meant}, err
	}
	q.path, q.accept = assistantPath+"/chat/stream", "text/plain"
	res, err := c.do(ctx, q)
	if err != nil {
		return out, err
	}
	defer func() { _ = res.Body.Close() }()
	var text strings.Builder
	in := bufio.NewReader(io.LimitReader(res.Body, maxAnswer))
	for {
		// The words, and then a mark with a line of JSON.
		words, err := in.ReadString(frameMark)
		text.WriteString(strings.TrimSuffix(words, string(rune(frameMark))))
		if err != nil {
			out.Text = text.String()
			if err != io.EOF {
				return out, err
			}
			if strings.TrimSpace(out.Text) == "" && len(out.Cards)+len(out.Plans) == 0 {
				return out, errors.New("the answer broke off")
			}
			return out, nil
		}
		line, _ := in.ReadBytes('\n')
		var f struct {
			Type    string    `json:"type"`
			Names   []string  `json:"names"`
			Calls   []Lookup  `json:"calls"`
			Charts  []Figures `json:"charts"`
			Choices []Meant   `json:"choices"`
			proposed
		}
		if json.Unmarshal(line, &f) != nil {
			return out, errors.New("the answer broke off")
		}
		switch f.Type {
		case "tool":
			looking(f.Names)
		case "trace":
			out.Looked = f.Calls
		case "charts":
			out.Figures = f.Charts
		case "actions":
			out.Cards, out.Plans = f.Cards, f.Plans
		case "choices":
			out.Meant = f.Choices
		}
	}
}

const frameMark = '\x1e'

// Started is an action that was carried out, or a task that does it.
type Started struct {
	Task    string `json:"upid"`
	Node    string `json:"node"`
	Cluster string `json:"connId"`
	Message string `json:"message"`
}

// Approve carries out an action the assistant proposed, with the rights of the
// user. confirmed says that the user was asked about an interruption.
func (c *Client) Approve(ctx context.Context, v Proposal, conversation string, confirmed bool) (Started, error) {
	ctx, stop := context.WithTimeout(ctx, thinks)
	defer stop()
	raw, err := json.Marshal(map[string]any{"card": v.raw, "conversationId": conversation, "confirmed": confirmed})
	if err != nil {
		return Started{}, err
	}
	a, err := answer[struct {
		Result Started `json:"result"`
	}](ctx, c, request{method: http.MethodPost, path: assistantPath + "/actions/execute", kind: "application/json", accept: "application/json", body: bytes.NewReader(raw)})
	var refused *Error
	if errors.As(err, &refused) {
		var more struct {
			Checks []Precheck `json:"checks"`
		}
		_ = json.Unmarshal(refused.Body, &more)
		for _, k := range more.Checks {
			if k.Level == "block" && !strings.Contains(refused.Message, k.Text) {
				refused.Message += " " + k.Text
			}
		}
	}
	return a.Result, err
}

// Model is the settings of the assistant. A key goes only to the server, which
// tells no more than that it has one.
type Model struct {
	On           bool   `json:"enabled"`
	Provider     string `json:"provider"` // ollama, openai or anthropic
	Ollama       string `json:"ollamaUrl"`
	OllamaModel  string `json:"ollamaModel"`
	OpenAI       string `json:"openaiBaseUrl"` // of a server that speaks as OpenAI does, or ""
	OpenAIKey    string `json:"openaiKey"`
	OpenAIModel  string `json:"openaiModel"`
	Anthropic    string `json:"anthropicKey"`
	Claude       string `json:"anthropicModel"`
	HasOpenAI    bool   `json:"openaiKeySet,omitempty"`
	HasAnthropic bool   `json:"anthropicKeySet,omitempty"`
}

// SameKey stands for the key the server has.
const SameKey = "••••••••"

// Model reads the settings of the assistant.
func (c *Client) Model(ctx context.Context) (Model, error) {
	return read[Model](ctx, c, "/api/v1/settings/ai")
}

// SetModel saves them.
func (c *Client) SetModel(ctx context.Context, m Model) error {
	return c.tell(ctx, http.MethodPut, "/api/v1/settings/ai", m)
}

// Models lists the models of a service, with settings that need not be saved.
func (c *Client) Models(ctx context.Context, m Model) ([]string, error) {
	v, err := Send[struct {
		Models []string `json:"models"`
	}](ctx, c, http.MethodPost, assistantPath+"/models", m)
	return v.Models, err
}

// TryModel asks a model whether it works, and returns what it says.
func (c *Client) TryModel(ctx context.Context, m Model) (string, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	ctx, stop := context.WithTimeout(ctx, thinks)
	defer stop()
	v, err := answer[struct {
		Response any `json:"response"`
	}](ctx, c, request{method: http.MethodPost, path: assistantPath + "/test", kind: "application/json", accept: "application/json", body: bytes.NewReader(raw)})
	said, _ := v.Response.(string)
	return cmp.Or(strings.TrimSpace(said), "It answered with nothing."), err
}

// Proposals says what the assistant may propose. Nothing runs before the user
// approves it.
type Proposals struct {
	On   bool            `json:"enabled"`
	Kind map[string]bool `json:"actions"`
	Most int             `json:"maxPerConversation"`
}

// Proposals reads what the assistant may propose.
func (c *Client) Proposals(ctx context.Context) (Proposals, error) {
	return read[Proposals](ctx, c, "/api/v1/settings/ai-actions")
}

// SetProposals saves it.
func (c *Client) SetProposals(ctx context.Context, p Proposals) error {
	return c.tell(ctx, http.MethodPut, "/api/v1/settings/ai-actions", p)
}
