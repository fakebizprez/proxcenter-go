package sdn

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// A name from the address must not choose another path in Proxmox.
func TestNamesInPaths(t *testing.T) {
	k := apitest.New(t)
	var asked atomic.Int32
	pve := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	t.Cleanup(pve.Close)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	sealed, err := k.Keys.Encrypt("root@pam!t=x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt")
		VALUES ('c1', 'c1', 'pve', $1, $2, now()) RETURNING id) INSERT INTO provider_connections (connection_id) SELECT id FROM c`, pve.URL, sealed); err != nil {
		t.Fatal(err)
	}
	for param, do := range map[string]func(*request) error{"ipam": allocations, "vnet": rules} {
		for name, want := range map[string]int{"pve": 200, "a/b": 400, "../zones": 400, "a?b": 400, "a%2fb": 400, "": 400, "a\n": 400} {
			asked.Store(0)
			call := apitest.Call(t, k, "", "id", "c1", param, name)
			status := http.StatusOK
			var refusal *api.Refusal
			if err := reader(do)(call); errors.As(err, &refusal) {
				status = refusal.Status
			} else if err != nil {
				t.Fatal(err)
			}
			if status != want || want == 400 && asked.Load() > 0 {
				t.Errorf("%s %q: %d after %d calls", param, name, status, asked.Load())
			}
		}
	}
}
