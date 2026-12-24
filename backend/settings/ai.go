package settings

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

const (
	keyMask    = "••••••••" // stands for a stored key, in both directions
	sealPrefix = "enc:"     // starts a sealed key. One without it is from before they were sealed
)

// keyFields hold a key of a provider. They leave the server only as keyMask.
var keyFields = []string{"openaiKey", "anthropicKey"}

const assistantDefaults = `{"enabled": false, "provider": "ollama", "ollamaUrl": "http://localhost:11434", "ollamaModel": "qwen3.5:9b",
	"openaiKey": "", "openaiModel": "gpt-6-luna", "anthropicKey": "", "anthropicModel": "claude-haiku-5-5"}`

// AssistantKey returns the usable key behind a stored value, and "" when there
// is none or it cannot be opened.
func AssistantKey(k *api.Kit, stored any) string {
	s, _ := stored.(string)
	sealed, ok := strings.CutPrefix(s, sealPrefix)
	if !ok {
		return s
	}
	key, err := k.Keys.Decrypt(sealed)
	if err != nil {
		k.Log.Error("a stored key of the assistant cannot be opened, it counts as missing", "error", err)
		return ""
	}
	return key
}

func seal(k *api.Kit, key string) (string, error) {
	if key == "" {
		return "", nil
	}
	sealed, err := k.Keys.Encrypt(key)
	if err != nil {
		return "", fmt.Errorf("seal a key of the assistant: %w", err)
	}
	return sealPrefix + sealed, nil
}

// assistant returns the settings the tenant works with, and those of its own.
// Only the own ones may be used for keys: a tenant that inherits the
// provider's settings must not learn that there is a key.
func assistant(ctx context.Context, db Querier, tenant string) (effective any, own map[string]any, err error) {
	effective, owner, err := Get(ctx, db, "ai", tenant)
	if owner == tenant {
		own, _ = effective.(map[string]any)
	}
	return effective, own, err
}

// tenantAdmin guards the settings of the assistant, which a tenant with only
// virtual datacenters does not have.
func tenantAdmin(c *api.Call) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	return c.CanGlobally(Permission)
}

func getAssistant(c *api.Call) error {
	if err := tenantAdmin(c); err != nil {
		return err
	}
	effective, own, err := assistant(c.Context(), c.DB, c.Caller.Tenant)
	if err != nil {
		return err
	}
	shown := map[string]any{}
	if effective == nil {
		shown = defaults(assistantDefaults)
	}
	Spread(shown, effective)
	for _, field := range keyFields {
		key, _ := own[field].(string)
		shown[field], shown[field+"Set"] = "", key != ""
		if key != "" {
			shown[field] = keyMask
		}
	}
	return c.JSON(http.StatusOK, data{shown})
}

func putAssistant(c *api.Call) error {
	if err := tenantAdmin(c); err != nil {
		return err
	}
	body, err := Body(c)
	if err != nil {
		return err
	}
	fields, ok := body.(map[string]any)
	if !ok {
		return api.Refuse(http.StatusBadRequest, "Invalid settings payload")
	}
	if err := saveAssistant(c, fields); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, success{true})
}

func saveAssistant(c *api.Call, fields map[string]any) error {
	return c.Tx(func(tx pgx.Tx) error {
		// Without the lock, a save that keeps the key could bring back one that
		// was replaced a moment ago.
		if err := Lock(c.Context(), tx, "ai", c.Caller.Tenant); err != nil {
			return err
		}
		_, own, err := assistant(c.Context(), tx, c.Caller.Tenant)
		if err != nil {
			return err
		}
		if err := mergeKeys(c.Kit, fields, own); err != nil {
			return err
		}
		return Set(c.Context(), tx, "ai", c.Caller.Tenant, fields)
	})
}

// mergeKeys seals the keys that were sent. One that was left out or sent as
// the mask stays as it is stored, but not for another address: whoever may save
// these settings could have the key sent to a server of their own.
func mergeKeys(k *api.Kit, sent, own map[string]any) error {
	for _, field := range keyFields {
		delete(sent, field+"Set")
		value, there := sent[field]
		key, _ := value.(string)
		if !there || value == keyMask {
			if address := sent["openaiBaseUrl"]; field == "openaiKey" && own[field] != nil && own[field] != "" &&
				address != nil && address != "" && fmt.Sprint(address) != fmt.Sprint(own["openaiBaseUrl"]) {
				return api.Refuse(http.StatusBadRequest, "The address of the assistant changed: enter its key again")
			}
			if kept, _ := own[field].(string); strings.HasPrefix(kept, sealPrefix) {
				sent[field] = kept
				continue
			}
			key = AssistantKey(k, own[field])
		}
		sealed, err := seal(k, key)
		if err != nil {
			return err
		}
		sent[field] = sealed
	}
	return nil
}

// actionKinds is everything the assistant can propose to do.
var actionKinds = []string{"snapshot", "start", "migrate", "drs_apply", "backup_add", "shutdown", "reboot", "maintenance"}

// Actions says what the assistant of a tenant may propose.
type Actions struct {
	Enabled            bool            `json:"enabled"`
	Actions            map[string]bool `json:"actions"`
	MaxPerConversation float64         `json:"maxPerConversation"`
}

// ReadActions reads stored or sent settings. Everything that is not plainly
// allowed is off.
func ReadActions(raw any) Actions {
	in, _ := raw.(map[string]any)
	allowed, _ := in["actions"].(map[string]any)
	a := Actions{Enabled: in["enabled"] == true, Actions: map[string]bool{}, MaxPerConversation: 5}
	for _, kind := range actionKinds {
		a.Actions[kind] = allowed[kind] == true
	}
	if n, ok := in["maxPerConversation"].(float64); ok {
		a.MaxPerConversation = min(20, max(1, math.Trunc(n)))
	}
	return a
}

func getActions(c *api.Call) error {
	if err := tenantAdmin(c); err != nil {
		return err
	}
	saved, _, err := Get(c.Context(), c.DB, "ai_actions", c.Caller.Tenant)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{ReadActions(saved)})
}

func putActions(c *api.Call) error {
	if err := tenantAdmin(c); err != nil {
		return err
	}
	body, err := Body(c)
	if err != nil {
		return err
	}
	if _, ok := body.(map[string]any); !ok {
		return api.Refuse(http.StatusBadRequest, "Invalid settings payload")
	}
	a := ReadActions(body)
	if err := Set(c.Context(), c.DB, "ai_actions", c.Caller.Tenant, a); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, struct {
		success
		data
	}{success{true}, data{a}})
}

// KeyFor returns the key a form means that asks a server of a language model
// something. A key the form shows as the mask is the one the tenant stored
// itself: never one it inherits, and not for another address than it was stored
// with, or whoever may fill in the form could have it sent to a server of their
// own.
func KeyFor(c *api.Call, form map[string]any, field string) (string, error) {
	if key, _ := form[field].(string); key != keyMask {
		return key, nil
	}
	_, own, err := assistant(c.Context(), c.DB, c.Caller.Tenant)
	if err != nil {
		return "", err
	}
	address := func(from map[string]any) string {
		s, _ := from["openaiBaseUrl"].(string)
		return strings.TrimRight(strings.TrimSpace(s), "/")
	}
	if own[field] != nil && own[field] != "" && field == "openaiKey" && address(form) != address(own) {
		return "", api.Refuse(http.StatusBadRequest, "The address of the assistant changed: enter its key again")
	}
	return AssistantKey(c.Kit, own[field]), nil
}

// Kinds returns what the assistant may propose, in the usual order. It is
// nothing while actions are off.
func (a Actions) Kinds() []string {
	kinds := []string{}
	for _, kind := range actionKinds {
		if a.Enabled && a.Actions[kind] {
			kinds = append(kinds, kind)
		}
	}
	return kinds
}
