package moves

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held/heldtest"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
)

// A public address belongs to one cluster, so its guest stays until the address was taken
// off, also when the provider moves it.
func TestMoveWithAddress(t *testing.T) {
	s := newClusters(t)
	if err := seed.Run(t.Context(), s.kit.DB); err != nil {
		t.Fatal(err)
	}
	Register(s.kit)
	apitest.Exec(t, s.kit, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 't', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('ann', 'ann', 'role_super_admin', 'global', 't', now())`)
	s.set("GET /two/nodes", `[{"node":"b"}]`)
	const (
		guest  = "/api/v1/connections/one/guests/qemu/a/100"
		move   = `{"targetVdcId":"v2","storageMap":{"fast":"slow"},"bridgeMap":{},"online":false,"deleteSource":true}`
		across = `{"targetConnectionId":"two","targetNode":"b","targetStorage":"slow","targetBridge":"vmbr0"}`
	)
	blocked := func(user string) bool {
		t.Helper()
		w := apitest.Ask(t, s.kit, user, "GET", guest+"/move-vdc", "")
		var a struct {
			Data struct {
				Blockers []blocker
			}
		}
		if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil || w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", user, w.Code, w.Body)
		}
		for _, b := range a.Data.Blockers {
			if b.Code == "PUBLIC_ADDRESS" {
				return b.Context["address"] == heldtest.Address
			}
		}
		return false
	}
	heldtest.Pool(t, s.kit, "one")
	if blocked("root") {
		t.Error("a machine without an address is held back")
	}
	heldtest.Give(t, s.kit, "one", "v1", "qemu", 100, "aa-1", `{}`)
	s.changes()
	for _, user := range []string{"ann", "root"} {
		if !blocked(user) {
			t.Errorf("%s is not told of the address", user)
		}
		if w := apitest.Ask(t, s.kit, user, "POST", guest+"/move-vdc", move); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "PUBLIC_ADDRESS") {
			t.Errorf("%s moves it: %d %s", user, w.Code, w.Body)
		}
	}
	if w := apitest.Ask(t, s.kit, "root", "POST", guest+"/remote-migrate", across); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"PUBLIC_ADDRESS"`) || !strings.Contains(w.Body.String(), heldtest.Address) {
		t.Errorf("the provider copies it: %d %s", w.Code, w.Body)
	}
	if did := s.changes(); did != "" {
		t.Errorf("this was changed: %s", did)
	}
}
