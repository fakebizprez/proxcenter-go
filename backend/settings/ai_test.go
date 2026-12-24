package settings

import (
	"log/slog"
	"net/http/httptest"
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
