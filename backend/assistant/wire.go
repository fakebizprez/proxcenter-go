package assistant

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/modelhost"
)

const (
	turnPatience = 5 * time.Minute
	mostAnswer   = 16 << 20 // bytes of an answer
	// Models that think first count that as a part of the answer.
	mostThought = 4096
)

// told is an error whose text the caller may read.
type told string

func (t told) Error() string { return string(t) }

// failure words what went wrong with the server of a model.
func failure(err error) error {
	var said told
	var syntax *json.SyntaxError
	var shape *json.UnmarshalTypeError
	switch {
	case errors.As(err, &said):
		return said
	case errors.Is(err, modelhost.ErrForbidden):
		return told("This address belongs to the services of a cloud")
	case errors.Is(err, context.DeadlineExceeded):
		return told("The server of the model did not answer in time")
	case errors.As(err, &syntax), errors.As(err, &shape), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return told("The server of the model sent something else than JSON")
	}
	return told("The server of the model cannot be reached")
}

// send makes one request to the server of a model. It returns the answer also
// when it is a refusal.
func send(ctx context.Context, method, address string, header http.Header, body any) (*http.Response, error) {
	var content io.Reader
	if body != nil {
		raw, err := encode(body)
		if err != nil {
			return nil, err
		}
		content = bytes.NewReader(raw)
	}
	r, err := http.NewRequestWithContext(ctx, method, address, content)
	if err != nil {
		return nil, told("Invalid URL")
	}
	if header != nil {
		r.Header = header.Clone()
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	res, err := modelhost.Client.Do(r)
	if err != nil {
		return nil, failure(err)
	}
	return res, nil
}

// call sends a request and reads the JSON answer. A refusal becomes the error
// that refused makes of it.
func call(ctx context.Context, method, address string, header http.Header, body, into any, refused func(status int, answer []byte) error) error {
	res, err := send(ctx, method, address, header, body)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, mostAnswer))
	if err != nil {
		return failure(err)
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return refused(res.StatusCode, raw)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return failure(err)
	}
	return nil
}

func ollamaRefusal(_ int, answer []byte) error { return told("Ollama error: " + string(answer)) }

// refusalOf reads the reason OpenAI and Anthropic give.
func refusalOf(name string) func(int, []byte) error {
	return func(status int, answer []byte) error {
		var body struct {
			Error struct{ Message json.RawMessage }
		}
		_ = json.Unmarshal(answer, &body)
		return told(cmp.Or(word(body.Error.Message), fmt.Sprintf("%s error: %d", name, status)))
	}
}

// word is a JSON text, or "" for anything else.
func word(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

func bearer(key string) http.Header { return http.Header{"Authorization": {"Bearer " + key}} }

func anthropicHeader(key string) http.Header {
	return http.Header{"X-Api-Key": {key}, "Anthropic-Version": {"2023-06-01"}}
}

// functions declares tools as Ollama and Chat Completions take them.
func functions(tools []tool) []object {
	return list(tools, func(t tool) object {
		return o("type", "function", "function", o("name", t.name, "description", t.description, "parameters", t.parameters))
	})
}

// ollama talks to the /api/chat of Ollama.
type ollama struct {
	a           *assistant
	base, model string
	tools       []object
}

// ollamaOptions asks for a longer memory than Ollama has by itself: it would
// silently drop the start of the conversation, which is what explains the tools.
func ollamaOptions(longest int) object {
	return o("num_predict", longest, "temperature", 0.3, "num_ctx", 16384)
}

func (w ollama) request(messages []any, stream, withTools, quiet bool) object {
	return o("model", w.model, "messages", messages, "stream", stream, "tools", when(withTools, w.tools), "think", when(quiet, false), "options", ollamaOptions(4096))
}

type ollamaMessage struct {
	Content   json.RawMessage `json:"content"`
	Thinking  json.RawMessage `json:"thinking"`
	ToolCalls json.RawMessage `json:"tool_calls"`
}

type functionCall struct {
	ID       any `json:"id"`
	Function struct {
		Name      any             `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	} `json:"function"`
}

// functionCalls reads the calls of a message. What is no call is left out.
func functionCalls(raw json.RawMessage) []toolCall {
	var each []json.RawMessage
	_ = json.Unmarshal(raw, &each)
	var out []toolCall
	for _, r := range each {
		var c functionCall
		if json.Unmarshal(r, &c) == nil && c.Function.Name != nil && c.Function.Name != "" {
			out = append(out, toolCall{id: c.ID, name: text(c.Function.Name), args: readArgs(c.Function.Arguments)})
		}
	}
	return out
}

func (w ollama) ask(ctx context.Context, messages []any, m mode, again bool) (turn, error) {
	ctx, stop := context.WithTimeout(ctx, turnPatience)
	defer stop()
	var answer struct {
		Message  json.RawMessage `json:"message"`
		Response json.RawMessage `json:"response"`
	}
	// Models that think sometimes put the whole answer there. Without thinking
	// they have to say it.
	quiet := again && w.a.thinks(ctx, w.base, w.model)
	if err := call(ctx, http.MethodPost, w.base+"/api/chat", nil, w.request(messages, false, m == auto, quiet), &answer, ollamaRefusal); err != nil {
		return turn{}, err
	}
	var message ollamaMessage
	_ = json.Unmarshal(answer.Message, &message)
	t := turn{text: cmp.Or(word(message.Content), word(answer.Response)), calls: functionCalls(message.ToolCalls), echo: []any{answer.Message}}
	if len(answer.Message) == 0 || string(answer.Message) == "null" {
		t.echo = []any{o("role", "assistant", "content", "")}
	}
	return t, nil
}

func (w ollama) replies(found []reply) []any {
	return list(found, func(r reply) any { return o("role", "tool", "tool_name", r.call.name, "content", r.content) })
}

// completions talks to a server that speaks as OpenAI did.
type completions struct {
	base, key, model string
	tools            []object
}

type completion struct {
	Choices []struct {
		Message json.RawMessage `json:"message"`
	} `json:"choices"`
}

func (c completion) message() json.RawMessage {
	if len(c.Choices) == 0 {
		return nil
	}
	return c.Choices[0].Message
}

func (w completions) ask(ctx context.Context, messages []any, m mode, _ bool) (turn, error) {
	ctx, stop := context.WithTimeout(ctx, turnPatience)
	defer stop()
	var answer completion
	err := call(ctx, http.MethodPost, w.base+"/chat/completions", bearer(w.key), o("model", w.model, "messages", messages, "max_tokens", 1000,
		"tools", when(m != off, w.tools), "tool_choice", when(m == closing, "none")), &answer, refusalOf("OpenAI"))
	if err != nil {
		return turn{}, err
	}
	var message ollamaMessage
	raw := answer.message()
	_ = json.Unmarshal(raw, &message)
	t := turn{text: word(message.Content), calls: functionCalls(message.ToolCalls), echo: []any{raw}}
	if len(raw) == 0 || string(raw) == "null" {
		t.echo = []any{o("role", "assistant", "content", "")}
	}
	return t, nil
}

func (w completions) replies(found []reply) []any {
	return list(found, func(r reply) any {
		return o("role", "tool", "tool_call_id", when(r.call.id != nil, r.call.id), "content", r.content)
	})
}

// responses talks to the Responses API of OpenAI itself, which its present
// models need. It keeps nothing there: each request has the whole conversation.
type responses struct {
	base, key, model, system string
	tools                    []object
}

func flatFunctions(tools []tool) []object {
	return list(tools, func(t tool) object {
		return o("type", "function", "name", t.name, "description", t.description, "parameters", t.parameters, "strict", false)
	})
}

type output struct {
	Output []json.RawMessage `json:"output"`
}

type part struct {
	Type      string          `json:"type"`
	ID        any             `json:"id"`
	CallID    any             `json:"call_id"`
	Name      any             `json:"name"`
	Text      json.RawMessage `json:"text"`
	Arguments json.RawMessage `json:"arguments"`
	Input     json.RawMessage `json:"input"`
	Content   json.RawMessage `json:"content"`
}

func parts(raw json.RawMessage) []part {
	var each []json.RawMessage
	_ = json.Unmarshal(raw, &each)
	var out []part
	for _, r := range each {
		var p part
		if json.Unmarshal(r, &p) == nil {
			out = append(out, p)
		}
	}
	return out
}

// textOf joins the parts of one type.
func textOf(raw json.RawMessage, kind string) string {
	var b strings.Builder
	for _, p := range parts(raw) {
		if p.Type == kind {
			b.WriteString(word(p.Text))
		}
	}
	return b.String()
}

func (o output) text() string {
	var b strings.Builder
	for _, raw := range o.Output {
		var p part
		if json.Unmarshal(raw, &p) == nil && p.Type == "message" {
			b.WriteString(textOf(p.Content, "output_text"))
		}
	}
	return b.String()
}

func (w responses) ask(ctx context.Context, messages []any, m mode, _ bool) (turn, error) {
	ctx, stop := context.WithTimeout(ctx, turnPatience)
	defer stop()
	var answer output
	err := call(ctx, http.MethodPost, w.base+"/responses", bearer(w.key), o("model", w.model, "instructions", w.system, "input", messages, "store", false, "max_output_tokens", mostThought,
		"tools", when(m != off, w.tools), "tool_choice", when(m == closing, "none")), &answer, refusalOf("OpenAI"))
	if err != nil {
		return turn{}, err
	}
	t := turn{text: answer.text()}
	for _, raw := range answer.Output {
		t.echo = append(t.echo, raw)
		var p part
		if json.Unmarshal(raw, &p) == nil && p.Type == "function_call" && p.Name != nil && p.Name != "" {
			t.calls = append(t.calls, toolCall{id: p.CallID, name: text(p.Name), args: readArgs(p.Arguments)})
		}
	}
	return t, nil
}

func (w responses) replies(found []reply) []any {
	return list(found, func(r reply) any {
		return o("type", "function_call_output", "call_id", when(r.call.id != nil, r.call.id), "output", r.content)
	})
}

// anthropic talks to the Messages API.
type anthropic struct {
	base, key, model, system string
	tools                    []object
}

func inputs(tools []tool) []object {
	return list(tools, func(t tool) object {
		return o("name", t.name, "description", t.description, "input_schema", t.parameters)
	})
}

func (w anthropic) ask(ctx context.Context, messages []any, m mode, _ bool) (turn, error) {
	ctx, stop := context.WithTimeout(ctx, turnPatience)
	defer stop()
	var answer struct{ Content json.RawMessage }
	err := call(ctx, http.MethodPost, w.base+"/messages", anthropicHeader(w.key), o("model", w.model, "system", w.system, "messages", messages, "max_tokens", mostThought,
		"tools", when(m != off, w.tools), "tool_choice", when(m == closing, o("type", "none"))), &answer, refusalOf("Anthropic"))
	if err != nil {
		return turn{}, err
	}
	if len(answer.Content) == 0 {
		answer.Content = json.RawMessage("[]")
	}
	t := turn{text: textOf(answer.Content, "text"), echo: []any{o("role", "assistant", "content", answer.Content)}}
	for _, p := range parts(answer.Content) {
		if p.Type == "tool_use" && p.Name != nil && p.Name != "" {
			t.calls = append(t.calls, toolCall{id: p.ID, name: text(p.Name), args: readArgs(p.Input)})
		}
	}
	return t, nil
}

func (w anthropic) replies(found []reply) []any {
	return []any{o("role", "user", "content", list(found, func(r reply) object {
		return o("type", "tool_result", "tool_use_id", when(r.call.id != nil, r.call.id), "content", r.content)
	}))}
}
