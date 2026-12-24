package resources

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	modelPatience = 45 * time.Second // the proxy in front gives up after 60
	mostWords     = 1500             // tokens in a reply
	// Models that think first count that as part of the reply.
	mostThought = 4096
	openAI      = "https://api.openai.com/v1"
	anthropic   = "https://api.anthropic.com/v1"
)

// model is a language model and where to reach it.
type model struct {
	provider, model, address, key string
}

// name tells the writers of a kept reading apart.
func (m *model) name() string {
	if m == nil {
		return "basic"
	}
	return m.provider + ":" + m.model
}

// chooseModel returns the model of the tenant, or nil when the rules must do:
// it is switched off, not complete, or the tenant is an IaaS one. Without any
// settings it is a local Ollama, when one answers.
func chooseModel(c *api.Call) (*model, error) {
	infra, err := c.Infra()
	if err != nil || infra.Kind == tenant.IaaS {
		return nil, err
	}
	saved, _, err := settings.Get(c.Context(), c.DB, "ai", c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	if !loose.Truthy(saved) {
		m := &model{provider: "ollama", model: orElse(c.Getenv("OLLAMA_MODEL"), "llama3.1:8b"), address: strings.TrimRight(orElse(c.Getenv("OLLAMA_URL"), "http://localhost:11434"), "/")}
		if !m.answers(c.Context()) {
			return nil, nil
		}
		return m, nil
	}
	stored, _ := saved.(Row)
	if !loose.Truthy(stored["enabled"]) {
		return nil, nil
	}
	set := func(name string) string { return fleet.Text(stored[name]) }
	m := &model{provider: set("provider")}
	switch m.provider {
	case "openai":
		m.model, m.address, m.key = set("openaiModel"), openAI, settings.AssistantKey(c.Kit, stored["openaiKey"])
		if own := set("openaiBaseUrl"); own != "" {
			if m.address, err = modelAddress(own); err != nil {
				return nil, err
			}
		}
		if m.key == "" {
			return nil, nil
		}
	case "anthropic":
		m.model, m.address, m.key = set("anthropicModel"), anthropic, settings.AssistantKey(c.Kit, stored["anthropicKey"])
		if m.key == "" {
			return nil, nil
		}
	default:
		m.provider, m.model = "ollama", set("ollamaModel")
		if m.model == "" || set("ollamaUrl") == "" {
			return nil, nil
		}
		if m.address, err = modelAddress(set("ollamaUrl")); err != nil {
			return nil, err
		}
	}
	if m.model == "" {
		return nil, nil
	}
	return m, nil
}

func orElse(s, otherwise string) string {
	if s == "" {
		return otherwise
	}
	return s
}

// forbidden are the addresses where clouds hand out the keys of a machine.
var forbidden = []string{"169.254.169.254", "100.100.100.200", "fd00:ec2::254", "192.0.0.192"}

// modelAddress checks the address of a server a user gave. Local ones are
// allowed: that is where Ollama runs.
func modelAddress(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("the address of the model is not an http or https address")
	}
	if isForbidden(u.Hostname()) {
		return "", errors.New("the address of the model is one of the cloud's own")
	}
	return u.Scheme + "://" + strings.ToLower(u.Host) + strings.TrimRight(u.EscapedPath(), "/"), nil
}

func isForbidden(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && slices.ContainsFunc(forbidden, func(f string) bool { return net.ParseIP(f).Equal(ip) })
}

// outbound calls the servers of an installation, never through a proxy. It
// refuses a forbidden address also when a name or a redirect leads there.
var outbound = &http.Client{Transport: &http.Transport{
	DialContext: (&net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		if host, _, err := net.SplitHostPort(address); err != nil || isForbidden(host) {
			return errors.New("this address is one of the cloud's own")
		}
		return nil
	}}).DialContext,
	MaxIdleConns: 10, IdleConnTimeout: time.Minute, TLSHandshakeTimeout: 10 * time.Second,
}}

func (m *model) answers(ctx context.Context) bool {
	ctx, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.address+"/api/tags", nil)
	if err != nil {
		return false
	}
	res, err := outbound.Do(req)
	if err != nil {
		return false
	}
	_ = res.Body.Close()
	return res.StatusCode < 300
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ask sends one question and returns the JSON object in the answer.
func (m *model) ask(ctx context.Context, role, question string) (any, error) {
	user := message{"user", question}
	messages := []message{{"system", role}, user}
	path, header, body := "", http.Header{}, map[string]any{"model": m.model}
	var words func(Row) string
	switch {
	case m.provider == "ollama":
		path = "/api/chat"
		// Without its size Ollama cuts off the start of a long question.
		body["messages"], body["stream"], body["format"], body["think"] = messages, false, "json", false
		body["options"] = map[string]any{"num_predict": mostWords, "temperature": 0.3, "num_ctx": 16384}
		words = func(r Row) string { answer, _ := r["message"].(Row); return fleet.Text(answer["content"]) }
	case m.provider == "anthropic":
		path = "/messages"
		header.Set("X-Api-Key", m.key)
		header.Set("Anthropic-Version", "2023-06-01")
		body["system"], body["messages"], body["max_tokens"] = role, []message{user}, mostThought
		words = func(r Row) string { return join(r["content"], "text") }
	case m.isOpenAI():
		path = "/responses"
		header.Set("Authorization", "Bearer "+m.key)
		body["instructions"], body["input"], body["store"], body["max_output_tokens"] = role, question, false, mostThought
		words = func(r Row) (all string) {
			output, _ := r["output"].([]any)
			for _, item := range output {
				if item, _ := item.(Row); item["type"] == "message" {
					all += join(item["content"], "output_text")
				}
			}
			return all
		}
	default: // a server that speaks as OpenAI did
		path = "/chat/completions"
		header.Set("Authorization", "Bearer "+m.key)
		body["messages"], body["max_tokens"] = messages, mostWords
		words = func(r Row) string {
			choices, _ := r["choices"].([]any)
			if len(choices) == 0 {
				return ""
			}
			first, _ := choices[0].(Row)
			answer, _ := first["message"].(Row)
			return fleet.Text(answer["content"])
		}
	}
	answer, err := m.post(ctx, path, header, body)
	if err != nil {
		return nil, err
	}
	return objectIn(words(answer)), nil
}

func (m *model) isOpenAI() bool {
	u, err := url.Parse(m.address)
	return err == nil && u.Hostname() == "api.openai.com"
}

func (m *model) post(ctx context.Context, path string, header http.Header, body any) (Row, error) {
	ctx, stop := context.WithTimeout(ctx, modelPatience)
	defer stop()
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.address+path, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header = header
	req.Header.Set("Content-Type", "application/json")
	res, err := outbound.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		return nil, fmt.Errorf("the model answered with status %d", res.StatusCode)
	}
	var answer Row
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&answer); err != nil {
		return nil, fmt.Errorf("read the answer of the model: %w", err)
	}
	return answer, nil
}

// join puts the parts of one type together.
func join(parts any, kind string) (all string) {
	list, _ := parts.([]any)
	for _, part := range list {
		if p, _ := part.(Row); p["type"] == kind {
			all += fleet.Text(p["text"])
		}
	}
	return all
}

// objectIn returns the JSON object in a text, whatever is around it, or nil.
func objectIn(s string) any {
	from, to := strings.IndexByte(s, '{'), strings.LastIndexByte(s, '}')
	if from < 0 || to < from {
		return nil
	}
	var v Row
	if json.Unmarshal([]byte(s[from:to+1]), &v) != nil {
		return nil
	}
	return v
}
