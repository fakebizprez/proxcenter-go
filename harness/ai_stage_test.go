package harness

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The scenarios of the assistant share a stand-in for the server of a language
// model. It speaks as Ollama does, and under /v1 as OpenAI did. What it says is
// set turn by turn with aiSays.
const (
	aiPath   = "/api/v1/ai"
	aiHidden = "Node shows the text of its own library or runtime. Go words the same failure itself."
)

// aiCall is a tool the model asks for.
type aiCall struct {
	Name string
	Args any
}

// aiTurn is one answer of the model.
type aiTurn struct {
	Text, Thinking string
	Calls          []aiCall
	Status         int    // refuses when set
	Error          string // the reason
	Wait           time.Duration
}

type aiModel struct {
	URL string

	mu       sync.Mutex
	turns    []aiTurn
	can      map[string]any // the capabilities of a model
	answers  map[string]any // by path, instead of the usual ones
	calls    []string
	tools    string // the tools of the last call
	messages []any  // and its messages
}

var aiModels sync.Map

// aiStart gives a side its model server, as {{model}}.
func aiStart(t testing.TB, s *Side) {
	m := &aiModel{can: map[string]any{
		"qwen3.5:9b": list{"completion", "tools", "thinking"}, "llama3.1:8b": list{"completion", "tools"}, "gemma2:2b": list{"completion"},
	}, answers: map[string]any{}}
	server := httptest.NewServer(m)
	t.Cleanup(server.Close)
	m.URL = server.URL
	aiModels.Store(s, m)
	s.AddStandIn("model", m.URL, m.take)
	s.mask.measured = map[string]bool{"durationMs": true, "expiresAt": true}
	s.mask.signatures = map[string]bool{"token": true}
}

func (s *Side) ai(t testing.TB) *aiModel {
	m, ok := aiModels.Load(s)
	if !ok {
		t.Fatal("this side has no model server")
	}
	return m.(*aiModel)
}

// aiSays sets what the model answers, in turns. Later it says "Done.".
func aiSays(turns ...aiTurn) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		m := s.ai(t)
		m.mu.Lock()
		defer m.mu.Unlock()
		m.turns = nil
		for _, turn := range turns {
			turn.Calls = slices.Clone(turn.Calls)
			for i, call := range turn.Calls {
				args, err := decode([]byte(s.fill(encode(call.Args))))
				if err != nil {
					t.Fatal(err)
				}
				turn.Calls[i].Args = args
			}
			m.turns = append(m.turns, turn)
		}
	}
}

// aiAnswers replaces what the model server says on a path. A PVERefusal gives
// a status.
func aiAnswers(pairs ...any) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		m := s.ai(t)
		m.mu.Lock()
		defer m.mu.Unlock()
		for i := 0; i < len(pairs); i += 2 {
			if path := pairs[i].(string); pairs[i+1] == nil {
				delete(m.answers, path)
			} else {
				m.answers[path] = pairs[i+1]
			}
		}
	}
}

// take returns the calls since the last time. Reads that a server may send at
// once are put in order.
func (m *aiModel) take() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.calls
	m.calls = nil
	for from := 0; from < len(out); from++ {
		to := from
		for to < len(out) && !strings.Contains(out[to], `/chat`) {
			to++
		}
		slices.Sort(out[from:to])
		from = to
	}
	return out
}

func (m *aiModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	call := obj{"method": r.Method, "path": r.URL.RequestURI()}
	if key := r.Header.Get("Authorization"); key != "" {
		call["authorization"] = key
	}
	var body obj
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			call["body"] = string(raw)
		} else {
			call["type"], call["body"] = r.Header.Get("Content-Type"), m.shorten(body)
		}
	}
	m.mu.Lock()
	m.calls = append(m.calls, encode(call))
	answer, set := m.answers[r.URL.Path]
	name, _ := body["model"].(string)
	can, known := m.can[name]
	turn := aiTurn{Text: "Done."}
	chat := strings.Contains(r.URL.Path, "/chat")
	if chat && !set && len(m.turns) > 0 {
		turn, m.turns = m.turns[0], m.turns[1:]
	}
	m.mu.Unlock()

	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if chat {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(turn.Wait):
		}
	}
	switch {
	case set:
		if refusal, ok := answer.(PVERefusal); ok {
			reply(refusal.Status, obj{"error": obj{"message": refusal.Message}})
			return
		}
		if text, ok := answer.(string); ok {
			_, _ = io.WriteString(w, text)
			return
		}
		reply(200, answer)
	case r.URL.Path == "/api/tags":
		reply(200, obj{"models": list{obj{"name": "qwen3.5:9b"}, obj{"name": "gemma2:2b"}, obj{"name": "unlisted:1b"}}})
	case r.URL.Path == "/api/show" && known:
		reply(200, obj{"capabilities": can})
	case r.URL.Path == "/api/show":
		reply(200, obj{"details": obj{}})
	case r.URL.Path == "/api/ps":
		reply(200, obj{"models": list{obj{"name": "other"}, obj{"name": "qwen3.5:9b", "size": 6150000000, "size_vram": 6150000000}, obj{"model": "gemma2:2b", "size": 20000000000, "size_vram": 5000000000}}})
	case r.URL.Path == "/v1/models":
		reply(200, obj{"data": list{obj{"id": "zeta-chat"}, obj{"id": "alpha-chat"}, obj{"id": "text-Embedding-3"}, obj{"id": "gpt-live-1"}, obj{"id": "my-gpt-live"}, obj{"id": "whisper-1"}}})
	case r.URL.Path == "/api/chat" && turn.Status != 0:
		reply(turn.Status, obj{"error": turn.Error})
	case r.URL.Path == "/api/chat":
		m.ollama(w, turn, body["stream"] == true)
	case r.URL.Path == "/v1/chat/completions" && turn.Status != 0:
		reply(turn.Status, obj{"error": obj{"message": turn.Error}})
	case r.URL.Path == "/v1/chat/completions":
		message := obj{"role": "assistant", "content": turn.Text}
		if len(turn.Calls) > 0 {
			calls := list{}
			for i, call := range turn.Calls {
				args, isText := call.Args.(string)
				if !isText {
					args = encode(call.Args)
				}
				calls = append(calls, obj{"id": "call-" + string(rune('a'+i)), "type": "function", "function": obj{"name": call.Name, "arguments": args}})
			}
			message["tool_calls"] = calls
		}
		reply(200, obj{"choices": list{obj{"index": 0, "message": message}}})
	default:
		reply(404, obj{"error": "not here"})
	}
}

func (m *aiModel) ollama(w http.ResponseWriter, turn aiTurn, stream bool) {
	message := obj{"role": "assistant", "content": turn.Text}
	if turn.Thinking != "" {
		message["thinking"] = turn.Thinking
	}
	if len(turn.Calls) > 0 {
		calls := list{}
		for _, call := range turn.Calls {
			calls = append(calls, obj{"function": obj{"name": call.Name, "arguments": call.Args}})
		}
		message["tool_calls"] = calls
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	e := json.NewEncoder(w)
	if !stream {
		_ = e.Encode(obj{"message": message, "done": true, "eval_count": 42, "eval_duration": 3000000000})
		return
	}
	// The text comes in pieces, some of them inside a word.
	for text := turn.Text; text != ""; {
		n := min(7, len(text))
		for n < len(text) && text[n]&0xC0 == 0x80 {
			n++
		}
		_ = e.Encode(obj{"message": obj{"role": "assistant", "content": text[:n]}, "done": false})
		_ = http.NewResponseController(w).Flush()
		text = text[n:]
	}
	message["content"] = ""
	_ = e.Encode(obj{"message": message, "done": false})
	_ = e.Encode(obj{"message": obj{"role": "assistant", "content": ""}, "done": true, "eval_count": 42})
}

// shorten names what a call repeats from the one before it, or a recording
// would hold the description of every tool hundreds of times.
func (m *aiModel) shorten(body obj) obj {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := maps.Clone(body)
	if tools, ok := body["tools"]; ok {
		if text := encode(tools); text == m.tools {
			out["tools"] = "<the tools of the last call with tools>"
		} else {
			m.tools = text
		}
	}
	if messages, ok := body["messages"].([]any); ok {
		same := 0
		for same < len(messages) && same < len(m.messages) && encode(messages[same]) == encode(m.messages[same]) {
			same++
		}
		m.messages = messages
		if same > 0 {
			out["messages"] = append(list{obj{"<messages of the last call>": same}}, messages[same:]...)
		}
	}
	return out
}

// aiStore stores the settings of the assistant.
func aiStore(tenant string, settings obj) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		if _, err := s.DB.Exec(t.Context(), `INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ('ai', $1, $2, now())
			ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`, tenant, s.fill(encode(settings))); err != nil {
			t.Error(err)
		}
	}
}

// aiActions allows kinds of actions, and one user at most so many in one
// conversation.
func aiActions(tenant string, most int, kinds ...string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		allowed := obj{}
		for _, kind := range kinds {
			allowed[kind] = true
		}
		if _, err := s.DB.Exec(t.Context(), `INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ('ai_actions', $1, $2, now())
			ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`, tenant, encode(obj{"enabled": true, "actions": allowed, "maxPerConversation": most})); err != nil {
			t.Error(err)
		}
	}
}

var aiOllama = obj{"enabled": true, "provider": "ollama", "ollamaUrl": "{{model}}/", "ollamaModel": "qwen3.5:9b"}

func aiPost(name, as, route string, body any, status int) Step {
	return tnSend(name, as, "POST", aiPath+route, body, status)
}
