package settings

import (
	"log/slog"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/keyring"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// A save that keeps the key, sent while another replaces it, must keep the new
// one.
func TestKeepingAKeyWaitsForItsChange(t *testing.T) {
	db, log := pgtest.New(t), slog.New(slog.DiscardHandler)
	keys, err := keyring.New(db, log, func(name string) string { return map[string]string{"APP_SECRET": "unit-secret"}[name] })
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	k := &api.Kit{DB: db, Log: log, Keys: keys}
	call := func() *api.Call {
		return &api.Call{Kit: k, R: httptest.NewRequestWithContext(t.Context(), "PUT", "/", nil), Caller: principal.Principal{Kind: principal.Session, Tenant: "default"}}
	}
	if err := saveAssistant(call(), map[string]any{"openaiKey": "old"}); err != nil {
		t.Fatal(err)
	}

	tx, err := db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if err := Lock(t.Context(), tx, "ai", "default"); err != nil {
		t.Fatal(err)
	}
	if err := Set(t.Context(), tx, "ai", "default", map[string]any{"openaiKey": "new"}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- saveAssistant(call(), map[string]any{"openaiKey": keyMask}) }()
	time.Sleep(300 * time.Millisecond) // long enough to read the old key
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_, own, err := assistant(t.Context(), db, "default")
	if err != nil {
		t.Fatal(err)
	}
	if got := AssistantKey(k, own["openaiKey"]); got != "new" {
		t.Errorf("the key is %q", got)
	}
}

func TestTheKeyAFormMeans(t *testing.T) {
	db, log := pgtest.New(t), slog.New(slog.DiscardHandler)
	keys, err := keyring.New(db, log, func(name string) string { return map[string]string{"APP_SECRET": "unit-secret"}[name] })
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	k := &api.Kit{DB: db, Log: log, Keys: keys}
	call := func(tenant string) *api.Call {
		return &api.Call{Kit: k, R: httptest.NewRequestWithContext(t.Context(), "POST", "/", nil), Caller: principal.Principal{Kind: principal.Session, Tenant: tenant}}
	}
	if err := saveAssistant(call("default"), map[string]any{"openaiKey": "sk-1", "openaiBaseUrl": "https://ai.example.test/v1/", "anthropicKey": "sk-2"}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, tenant, field string
		form                map[string]any
		want                string
		refused             bool
	}{
		{"typed", "default", "openaiKey", map[string]any{"openaiKey": "mine", "openaiBaseUrl": "https://elsewhere.test"}, "mine", false},
		{"none", "default", "openaiKey", map[string]any{}, "", false},
		{"stored, for the same address", "default", "openaiKey", map[string]any{"openaiKey": keyMask, "openaiBaseUrl": " https://ai.example.test/v1"}, "sk-1", false},
		{"stored, for another address", "default", "openaiKey", map[string]any{"openaiKey": keyMask, "openaiBaseUrl": "https://elsewhere.test"}, "", true},
		{"stored, for no address", "default", "openaiKey", map[string]any{"openaiKey": keyMask}, "", true},
		{"stored, for the fixed address", "default", "anthropicKey", map[string]any{"anthropicKey": keyMask, "openaiBaseUrl": "https://elsewhere.test"}, "sk-2", false},
		{"of the provider", "acme", "openaiKey", map[string]any{"openaiKey": keyMask, "openaiBaseUrl": "https://ai.example.test/v1"}, "", false},
	} {
		got, err := KeyFor(call(tt.tenant), tt.form, tt.field)
		if got != tt.want || (err != nil) != tt.refused {
			t.Errorf("%s: got %q, %v", tt.name, got, err)
		}
	}
}

func TestTheKindsThatAreOn(t *testing.T) {
	for _, tt := range []struct {
		name string
		from Actions
		want []string
	}{
		{"off", Actions{Actions: map[string]bool{"start": true}}, []string{}},
		{"on", Actions{Enabled: true, Actions: map[string]bool{"migrate": true, "start": true, "reboot": false, "explode": true}}, []string{"start", "migrate"}},
	} {
		if got := tt.from.Kinds(); !slices.Equal(got, tt.want) || got == nil {
			t.Errorf("%s: got %v", tt.name, got)
		}
	}
}
