// Package assistant has the chat with a language model. The model looks things
// up with tools that see only what the user sees. It may propose a change, but
// only the user makes it, by confirming a card the server signed.
package assistant

import (
	"cmp"
	"net/http"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

type assistant struct {
	*api.Kit
	openAI, anthropic string // where the services are

	mu      sync.Mutex
	thinker map[string]thinker

	kept readings
}

// Register adds the routes of the assistant.
func Register(k *api.Kit) { register(k) }

func register(k *api.Kit) *assistant {
	a := &assistant{Kit: k, openAI: "https://api.openai.com/v1", anthropic: "https://api.anthropic.com/v1", thinker: map[string]thinker{}}
	const talks = "a conversation that changes nothing: the assistant cannot execute actions"
	const path = "/api/v1/ai"
	k.Path(path+"/status", map[string]api.Route{"GET": {Do: status}})
	k.Path(path+"/models", map[string]api.Route{"POST": {Do: a.models, NoAudit: "lists the models of an AI provider"}})
	k.Path(path+"/test", map[string]api.Route{"POST": {Do: a.test, NoAudit: "tests the connection to an AI provider"}})
	k.Path(path+"/chat", map[string]api.Route{"POST": {Do: a.chat, NoAudit: talks}})
	k.Path(path+"/chat/stream", map[string]api.Route{"POST": {Do: a.stream, NoAudit: talks}})
	k.Path(path+"/actions/execute", map[string]api.Route{"POST": {Do: a.execute, Audit: &audit.Route{Category: "automation", ResourceType: "ai_action", Action: "execute"}}})
	return a
}

type data struct {
	Data any `json:"data"`
}

// status says whether the assistant is on, to everyone who may chat with it.
func status(c *api.Call) error {
	if _, err := c.Scope("connection.view"); err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	if infra.Kind == tenant.IaaS {
		return c.JSON(http.StatusOK, data{o("enabled", false, "provider", "ollama", "model", nil, "actionsEnabled", false, "actionKinds", []string{})})
	}
	saved, _, err := settings.Get(c.Context(), c.DB, "ai", c.Caller.Tenant)
	if err != nil {
		c.Log.Error("cannot read the settings of the assistant", "error", err)
		return api.Refuse(http.StatusInternalServerError, "Failed to read the AI status")
	}
	stored, _ := saved.(map[string]any)
	provider, ok := stored["provider"].(string)
	if !ok {
		provider = "ollama"
	}
	field := cmp.Or(map[string]string{"openai": "openaiModel", "anthropic": "anthropicModel"}[provider], "ollamaModel")
	model, _ := stored[field].(string)
	kinds := []string{}
	if allowed, err := actionsOf(c); err == nil {
		kinds = allowed.Kinds()
	} else {
		c.Log.Error("cannot read what the assistant may propose, so that is nothing", "error", err)
	}
	return c.JSON(http.StatusOK, data{o("enabled", stored["enabled"] == true, "provider", provider, "model", textOrNull(model), "actionsEnabled", len(kinds) > 0, "actionKinds", kinds)})
}

func actionsOf(c *api.Call) (settings.Actions, error) {
	saved, _, err := settings.Get(c.Context(), c.DB, "ai_actions", c.Caller.Tenant)
	return settings.ReadActions(saved), err
}

// thinker remembers whether a model has a separate channel for its thoughts.
type thinker struct {
	at  time.Time
	yes bool
}

func setting(from map[string]any, name string) string { return fleet.Text(from[name]) }
