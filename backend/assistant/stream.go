package assistant

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// frameMark starts a value between the words of the answer, which ends with the
// line. No text of the model may hold one, or the model could forge a card.
const frameMark = "\x1e"

// speaker writes an answer as it grows.
type speaker struct {
	w   http.ResponseWriter
	err error
}

func (s *speaker) send(text string) {
	if s.err == nil {
		if _, s.err = io.WriteString(s.w, text); s.err == nil {
			s.err = http.NewResponseController(s.w).Flush()
		}
	}
}

func (s *speaker) say(text string) { s.send(strings.ReplaceAll(text, frameMark, "")) }

func (s *speaker) frame(kind string, pairs ...any) {
	raw, err := encode(append(o("type", kind), o(pairs...)...))
	if err != nil {
		s.err = cmp.Or(s.err, err)
		return
	}
	s.send(frameMark + string(raw) + "\n")
}

const lastWarning = "No lookups are left for this question. Answer me now from the tool results above, in my language; do not call a tool."

// stream answers a message bit by bit. Only Ollama does.
func (a *assistant) stream(c *api.Call) error {
	talk, err := open(c)
	if err != nil {
		return words(c, err, plainError)
	}
	if !talk.on() {
		return api.Refuse(http.StatusBadRequest, talk.in("L'assistant IA n'est pas activé.", "The AI assistant is not enabled."))
	}
	if talk.settings["provider"] != "ollama" {
		return api.Refuse(http.StatusBadRequest, talk.in("Le streaming n'est supporté que pour Ollama.", "Streaming is only supported for Ollama."))
	}
	if talk.messages == nil {
		return words(c, errNoMessages, plainError)
	}
	q, first, tools, err := a.prepare(c, talk, true)
	if err != nil {
		return err
	}
	w, messages, err := a.wire(talk, first, tools)
	if err != nil {
		return words(c, err, plainError)
	}
	c.W.Header().Set("Content-Type", "text/plain; charset=utf-8")
	c.W.WriteHeader(http.StatusOK)
	out := &speaker{w: c.W}
	if err := q.talk(w.(ollama), messages, tools, out); err != nil {
		c.Log.Error("the assistant stopped in the middle of an answer", "error", err)
	}
	return nil
}

// talk is converse for an answer that streams. It tells which tools run while
// the user waits. The words of a turn go out only when it has ended: until then
// it may turn out to be a call the model wrote as text.
func (q *question) talk(w ollama, messages []any, tools []tool, out *speaker) error {
	var trace []step
	retried, again, warned := false, false, false
	for round := 0; ; {
		last := round == mostRounds
		t, err := w.listen(q.Context(), messages, !last, again)
		again = false
		if err != nil {
			return err
		}
		if len(t.calls) == 0 {
			if t.calls = callInText(t.text, tools); t.calls != nil {
				t.text = ""
			}
		}
		if len(t.calls) == 0 {
			if strings.TrimSpace(t.text) == "" && !retried {
				out.say(t.text)
				retried, again = true, true
				continue
			}
			out.say(t.text)
			if strings.TrimSpace(t.text) == "" {
				out.say(q.nothingSaid(trace))
			}
			break
		}
		if last {
			if !warned {
				warned = true
				messages = append(messages, o("role", "user", "content", lastWarning))
				continue
			}
			out.say(q.gaveUp(trace))
			break
		}
		messages = append(messages, t.echo...)
		out.frame("tool", "names", list(t.calls, func(c toolCall) string { return c.name }))
		replies, steps := q.run(t.calls, tools)
		trace = append(trace, steps...)
		messages = append(messages, w.replies(replies)...)
		round++
	}
	if len(trace) > 0 {
		out.frame("trace", "calls", list(trace, func(s step) object { return o("name", s.name, "ok", s.answered()) }))
	}
	if charts := chartsOf(trace); len(charts) > 0 {
		out.frame("charts", "charts", charts)
	}
	if cards, plans := proposals(trace); len(cards)+len(plans) > 0 {
		out.frame("actions", "cards", cards, "plans", plans)
	}
	if choices := openChoices(trace); len(choices) > 0 {
		out.frame("choices", "choices", choices)
	}
	return out.err
}

// listen asks for one turn that arrives in pieces, one JSON object a line.
func (w ollama) listen(ctx context.Context, messages []any, withTools, again bool) (turn, error) {
	ctx, stop := context.WithTimeout(ctx, turnPatience)
	defer stop()
	res, err := send(ctx, http.MethodPost, w.base+"/api/chat", nil, w.request(messages, true, withTools, again && w.a.thinks(ctx, w.base, w.model)))
	if err != nil {
		return turn{}, err
	}
	defer res.Body.Close()
	body := io.LimitReader(res.Body, mostAnswer)
	if res.StatusCode < 200 || res.StatusCode > 299 {
		raw, _ := io.ReadAll(body)
		return turn{}, ollamaRefusal(res.StatusCode, raw)
	}
	var text strings.Builder
	var calls []json.RawMessage
	for lines := bufio.NewReader(body); ; {
		line, err := lines.ReadBytes('\n')
		var piece struct{ Message ollamaMessage }
		if json.Unmarshal(line, &piece) == nil {
			text.WriteString(word(piece.Message.Content))
			var more []json.RawMessage
			_ = json.Unmarshal(piece.Message.ToolCalls, &more)
			calls = append(calls, more...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return turn{}, failure(err)
		}
	}
	raw, err := encode(calls)
	if err != nil {
		return turn{}, err
	}
	return turn{text: text.String(), calls: functionCalls(raw), echo: []any{o("role", "assistant", "content", text.String(), "tool_calls", when(len(calls) > 0, calls))}}, nil
}
