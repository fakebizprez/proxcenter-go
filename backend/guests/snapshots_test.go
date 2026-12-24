package guests

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// "DELETE .../100/snapshot/.." is a request to delete the guest.
func TestASnapshotNameCannotNameTheGuest(t *testing.T) {
	k := apitest.New(t)
	n, conn := standIn(t, map[string]any{"/nodes/pve1/qemu/100/snapshot/a": nil})
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	sealed, err := k.Keys.Encrypt("root@pam!t=s")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", tenant_id, "updatedAt") VALUES ('c1', 'c1', 'pve', $1, $2, 'default', now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, conn.BaseURL, sealed); err != nil {
		t.Fatal(err)
	}
	remove := func(name string) error {
		c := apitest.Call(t, k, "", "vmid", "c1:qemu:pve1:100")
		c.R.Method, c.R.URL.RawQuery = http.MethodDelete, "name="+name
		c.W = httptest.NewRecorder()
		return deleteSnapshot(c)
	}
	for _, name := range []string{".", "..", "%2e%2E"} {
		before := len(n.calls)
		var refused *api.Refusal
		if err := remove(name); !errors.As(err, &refused) || refused.Status != http.StatusBadRequest {
			t.Errorf("%s: %v, want a refusal with 400", name, err)
		}
		if got := n.calls[before:]; len(got) > 0 {
			t.Errorf("%s: asked Proxmox for %q", name, got)
		}
	}
	if err := remove("a"); err != nil {
		t.Errorf("a real name: %v", err)
	}
}
