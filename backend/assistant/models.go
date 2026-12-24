package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/modelhost"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

const (
	listPatience  = 10 * time.Second
	probePatience = 45 * time.Second // the proxy in front gives up after 60
)

// form reads a request about a server of a language model, which only an
// administrator may name.
func form(c *api.Call) (map[string]any, error) {
	if err := c.NotIaaS(); err != nil {
		return nil, err
	}
	if err := c.CanGlobally(settings.Permission); err != nil {
		return nil, err
	}
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return nil, told("The request body is not valid JSON")
	}
	return body, nil
}

func address(raw any) (string, error) {
	s, _ := raw.(string)
	base, err := modelhost.Address(s)
	if err != nil {
		return "", told(err.Error())
	}
	return base, nil
}

func (a *assistant) openAIBase(form map[string]any) (string, error) {
	if !loose.Truthy(form["openaiBaseUrl"]) {
		return a.openAI, nil
	}
	return address(form["openaiBaseUrl"])
}

func unknownProvider(v any) error {
	name := "undefined"
	if v != nil {
		name = text(v)
	}
	return told("Unknown provider: " + name)
}

// words answers with what went wrong, when that may be told.
func words(c *api.Call, err error, body func(message string) any) error {
	var said told
	if errors.As(err, &said) {
		return c.JSON(http.StatusInternalServerError, body(string(said)))
	}
	return err
}

func plainError(message string) any { return o("error", message) }

// models lists the models of a server.
func (a *assistant) models(c *api.Call) error {
	form, err := form(c)
	if err == nil {
		var body object
		if body, err = a.list(c, form); err == nil {
			return c.JSON(http.StatusOK, body)
		}
	}
	return words(c, err, func(message string) any { return o("models", []string{}, "error", message) })
}

// notForChat are models of OpenAI that do something else.
var notForChat = regexp.MustCompile(`(?i)embed|tts|whisper|dall-e|moderation|audio|realtime|image|transcribe|^gpt-live`)

func (a *assistant) list(c *api.Call, form map[string]any) (object, error) {
	ctx, stop := context.WithTimeout(c.Context(), listPatience)
	defer stop()
	refused := func(name string) func(int, []byte) error {
		return func(status int, _ []byte) error { return told(fmt.Sprintf("%s error: %d", name, status)) }
	}
	var answer struct {
		Models []struct{ Name string }
		Data   []struct{ ID string }
	}
	ids := func(wanted func(string) bool) object {
		models := []string{}
		for _, m := range answer.Data {
			if wanted(m.ID) {
				models = append(models, m.ID)
			}
		}
		sort.Strings(models)
		return o("models", models)
	}
	switch form["provider"] {
	case "ollama":
		base, err := address(form["ollamaUrl"])
		if err != nil {
			return nil, err
		}
		if err := call(ctx, http.MethodGet, base+"/api/tags", nil, nil, &answer, refused("Ollama")); err != nil {
			return nil, err
		}
		names, tools := make([]string, len(answer.Models)), make(object, len(answer.Models))
		fleet.Each(names, func(i int, _ string) {
			names[i] = answer.Models[i].Name
			tools[i] = field{names[i], capabilities(c.Context(), base, names[i]).tools()}
		})
		return o("models", names, "toolCalling", tools), nil
	case "openai":
		key, err := settings.KeyFor(c, form, "openaiKey")
		if err != nil {
			return nil, err
		}
		base, err := a.openAIBase(form)
		if err != nil {
			return nil, err
		}
		if err := call(ctx, http.MethodGet, base+"/models", bearer(key), nil, &answer, refused("OpenAI")); err != nil {
			return nil, err
		}
		return ids(func(id string) bool { return !notForChat.MatchString(id) }), nil
	case "anthropic":
		key, err := settings.KeyFor(c, form, "anthropicKey")
		if err != nil {
			return nil, err
		}
		if err := call(ctx, http.MethodGet, a.anthropic+"/models?limit=100", anthropicHeader(key), nil, &answer, refused("Anthropic")); err != nil {
			return nil, err
		}
		return ids(func(string) bool { return true }), nil
	}
	return nil, unknownProvider(form["provider"])
}

// abilities is what a model says it can do, nil when its server does not tell.
type abilities []any

// tools reports whether the model can call tools, or null when nobody knows.
func (a abilities) tools() any {
	if a == nil {
		return nil
	}
	return slices.Contains(a, any("tools"))
}

func capabilities(ctx context.Context, base string, model any) abilities {
	ctx, stop := context.WithTimeout(ctx, listPatience)
	defer stop()
	var answer struct{ Capabilities any }
	if err := call(ctx, http.MethodPost, base+"/api/show", nil, o("model", given(model)), &answer, ollamaRefusal); err != nil {
		return nil
	}
	list, _ := answer.Capabilities.([]any)
	return list
}

func given(v any) any { return when(v != nil, v) }

// thinks reports whether a model has a separate channel for its thoughts.
func (a *assistant) thinks(ctx context.Context, base, model string) bool {
	key := base + "|" + model
	a.mu.Lock()
	known, ok := a.thinker[key]
	a.mu.Unlock()
	if ok && time.Since(known.at) < 5*time.Minute {
		return known.yes
	}
	known = thinker{time.Now(), slices.Contains(capabilities(ctx, base, model), any("thinking"))}
	a.mu.Lock()
	a.thinker[key] = known
	a.mu.Unlock()
	return known.yes
}

// test asks a model one question, as the form has it, saved or not.
func (a *assistant) test(c *api.Call) error {
	form, err := form(c)
	if err == nil {
		var body object
		if body, err = a.probe(c, form); err == nil {
			return c.JSON(http.StatusOK, body)
		}
	}
	return words(c, err, plainError)
}

func (a *assistant) probe(c *api.Call, form map[string]any) (object, error) {
	question := "Reply in one sentence: are you functional?\n" + answerIn(languageOf(c.R))
	asked := []object{o("role", "user", "content", question)}
	ctx, stop := context.WithTimeout(c.Context(), turnPatience)
	defer stop()
	switch form["provider"] {
	case "ollama":
		return probeOllama(c, form["ollamaModel"], form["ollamaUrl"], asked)
	case "openai":
		key, err := settings.KeyFor(c, form, "openaiKey")
		if err != nil {
			return nil, err
		}
		base, err := a.openAIBase(form)
		if err != nil {
			return nil, err
		}
		model := given(form["openaiModel"])
		var said any
		if a.isOpenAI(base) {
			var answer output
			err = call(ctx, http.MethodPost, base+"/responses", bearer(key), o("model", model, "input", question, "store", false, "max_output_tokens", mostThought), &answer, refusalOf("OpenAI"))
			said = answer.text()
		} else {
			var answer completion
			err = call(ctx, http.MethodPost, base+"/chat/completions", bearer(key), o("model", model, "messages", asked, "max_tokens", 150), &answer, refusalOf("OpenAI"))
			var message ollamaMessage
			said = missing{}
			if raw := answer.message(); raw != nil {
				_ = json.Unmarshal(raw, &message)
				said = word(message.Content)
			}
		}
		if err != nil {
			return nil, err
		}
		return o("success", true, "response", said, "provider", "openai", "model", model), nil
	case "anthropic":
		key, err := settings.KeyFor(c, form, "anthropicKey")
		if err != nil {
			return nil, err
		}
		model := given(form["anthropicModel"])
		var answer struct{ Content json.RawMessage }
		if err := call(ctx, http.MethodPost, a.anthropic+"/messages", anthropicHeader(key), o("model", model, "messages", asked, "max_tokens", mostThought), &answer, refusalOf("Anthropic")); err != nil {
			return nil, err
		}
		return o("success", true, "response", textOf(answer.Content, "text"), "provider", "anthropic", "model", model), nil
	}
	return nil, unknownProvider(form["provider"])
}

// isOpenAI reports whether an address is OpenAI itself, which serves its
// present models only through another API than the servers that copied it.
func (a *assistant) isOpenAI(base string) bool {
	return base == a.openAI || strings.HasPrefix(base+"/", "https://api.openai.com/") || strings.HasPrefix(base+"/", "http://api.openai.com/")
}

// probeOllama loads a model the way the chat does, and reports how well the
// machine runs it.
func probeOllama(c *api.Call, model, at any, asked []object) (object, error) {
	base, err := address(at)
	if err != nil {
		return nil, err
	}
	can := capabilities(c.Context(), base, model)
	ctx, stop := context.WithTimeout(c.Context(), probePatience)
	defer stop()
	var answer struct {
		Message  ollamaMessage
		Count    float64 `json:"eval_count"`
		Duration float64 `json:"eval_duration"` // nanoseconds
	}
	// A model that thinks would spend the short answer on that.
	quiet := when(slices.Contains(can, any("thinking")), false)
	err = call(ctx, http.MethodPost, base+"/api/chat", nil, o("model", given(model), "messages", asked, "stream", false, "think", quiet, "options", ollamaOptions(150)), &answer, ollamaRefusal)
	if ctx.Err() != nil && c.Context().Err() == nil {
		return nil, &api.Refusal{Status: http.StatusGatewayTimeout, Body: o("error", "The model did not answer within 45 s", "code", "probe-timeout")}
	}
	if err != nil {
		return nil, err
	}
	speed := 0.0
	if answer.Count > 0 && answer.Duration > 0 {
		speed = answer.Count / (answer.Duration / 1e9)
	}
	name := text(model)
	size, onGPU, loaded := loadedModel(c.Context(), base, name)
	return o("success", true, "response", word(answer.Message.Content), "provider", "ollama", "model", given(model), "toolCalling", can.tools(),
		"preflight", verdict(given(model), name, size, onGPU, loaded, speed)), nil
}

// loadedModel returns the bytes of a loaded model, and how many are on the GPU.
func loadedModel(ctx context.Context, base, model string) (size, onGPU float64, ok bool) {
	ctx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	var answer struct {
		Models []struct {
			Name, Model string
			Size        *float64
			VRAM        *float64 `json:"size_vram"`
		}
	}
	if err := call(ctx, http.MethodGet, base+"/api/ps", nil, nil, &answer, ollamaRefusal); err != nil {
		return 0, 0, false
	}
	for _, m := range answer.Models {
		if m.Name == model || m.Model == model {
			if m.Size == nil || m.VRAM == nil {
				return 0, 0, false
			}
			return *m.Size, *m.VRAM, true
		}
	}
	return 0, 0, false
}

// qualified are the models that answered well when ProxCenter was made, with
// the GB they need, the largest first.
var qualified = []struct {
	name string
	gb   float64
}{{"qwen3.6:35b-a3b", 22.2}, {"mistral-small3.2:24b", 17.2}, {"qwen3.5:9b", 6.2}}

const wholeOnGPU = 0.99 // its own sums leave Ollama a little below one

// verdict says how well a machine runs a model, and which of the good ones it
// has room for.
func verdict(model any, name string, size, onGPU float64, loaded bool, speed float64) object {
	issues, fits := []string{}, []string{}
	good := slices.ContainsFunc(qualified, func(q struct {
		name string
		gb   float64
	}) bool {
		return q.name == name
	})
	if !good {
		issues = append(issues, "not-qualified")
	}
	var share, pace any
	whole := false
	if loaded && size > 0 {
		s := min(1, onGPU/size)
		share, whole = s, s >= wholeOnGPU
		if !whole {
			issues = append(issues, "cpu-offload")
		}
	}
	if speed > 0 {
		pace = loose.Round(speed, 1)
		if speed < 10 {
			issues = append(issues, "slow")
		}
	}
	if loaded {
		for _, q := range qualified {
			if q.gb <= onGPU/1e9*1.05 || q.name == name && whole {
				fits = append(fits, q.name)
			}
		}
	}
	return o("model", model, "qualified", good, "gpuShare", share, "tokensPerSecond", pace, "issues", issues, "fits", fits)
}
