package servertest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Model stands in for the server of a language model, and speaks as Ollama and
// Anthropic do.
type Model struct {
	URL string

	mu    sync.Mutex
	turns []Turn
	asked []map[string]any
	keys  []string
	hold  chan struct{}
}

// Turn is one thing the model says: words, or a tool it wants to use.
type Turn struct {
	Text string
	Tool string
	Args map[string]any
}

// NewModel starts one.
func NewModel(t testing.TB) *Model {
	t.Helper()
	m := &Model{}
	s := httptest.NewServer(m)
	t.Cleanup(s.Close)
	m.URL = s.URL
	return m
}

// Says sets what it says next. After that it says “Done.”
func (m *Model) Says(turns ...Turn) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.turns = turns
}

// Hold makes it wait with its next answer until the result is called.
func (m *Model) Hold() (goOn func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	hold := make(chan struct{})
	m.hold = hold
	return func() { close(hold) }
}

// Asked returns the requests for an answer so far, and the keys they came with.
func (m *Model) Asked() (requests []map[string]any, keys []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.asked, m.keys
}

func (m *Model) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	switch r.URL.Path {
	case "/api/tags":
		reply(map[string]any{"models": []any{map[string]any{"name": "qwen3.5:9b"}, map[string]any{"name": "gemma2:2b"}}})
	case "/api/show":
		reply(map[string]any{"capabilities": []string{"completion", "tools"}})
	case "/api/ps":
		reply(map[string]any{"models": []any{}})
	case "/v1/models":
		m.mu.Lock()
		m.keys = append(m.keys, r.Header.Get("Authorization"))
		m.mu.Unlock()
		reply(map[string]any{"data": []any{map[string]any{"id": "alpha-chat"}}})
	case "/api/chat":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		m.mu.Lock()
		turn, hold := Turn{Text: "Done."}, m.hold
		m.hold = nil
		if len(m.turns) > 0 {
			turn, m.turns = m.turns[0], m.turns[1:]
		}
		m.asked = append(m.asked, body)
		m.mu.Unlock()
		if hold != nil {
			select {
			case <-hold:
			case <-r.Context().Done():
				return
			}
		}
		said := map[string]any{"role": "assistant", "content": turn.Text}
		if turn.Tool != "" {
			said["tool_calls"] = []any{map[string]any{"function": map[string]any{"name": turn.Tool, "arguments": turn.Args}}}
		}
		reply(map[string]any{"message": said, "done": true})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}
