package showback

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
)

// today is when these tests happen: in the middle of a month, at a full quarter of
// an hour.
var today = time.Date(2026, 12, 18, 9, 45, 0, 0, time.UTC)

// at sets the clock of the package for the rest of the test.
func at(t *testing.T, now time.Time) {
	t.Helper()
	was := clock
	t.Cleanup(func() { clock = was })
	clock = func() time.Time { return now }
}

// stage has the vDCs v1 and v2 of acme and v3 of beta, on two clusters, and the
// members ann of acme and bob of beta, who are Tenant Admins.
func stage(t *testing.T) *api.Kit {
	t.Helper()
	k := apitest.New(t)
	at(t, today)
	if err := seed.Run(t.Context(), k.DB); err != nil {
		t.Fatal(err)
	}
	apitest.Connect(t, k, "c1", "https://192.0.2.1:8006", "root@pam!t=x")
	apitest.Connect(t, k, "c2", "https://192.0.2.2:8006", "root@pam!t=x")
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('beta', 'beta', 'Beta', 'iaas', now(), now()), ('whole', 'whole', 'Whole', 'msp', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, primary_storage) VALUES ('v1', 'acme', 'c1', 'Shop', 'shop', 'vdc-acme-shop', 'ceph'), ('v2', 'acme', 'c2', 'Lab', 'lab', 'vdc-acme-lab', 'ceph'), ('v3', 'beta', 'c1', 'Two', 'two', 'vdc-beta-two', 'ceph')`)
	member(t, k, "ann", "acme", "role_tenant_admin", "global", "")
	member(t, k, "bob", "beta", "role_tenant_admin", "global", "")
	Register(k)
	return k
}

// member adds a user to a tenant with a role, or with one permission or more, on
// one kind of place.
func member(t *testing.T, k *api.Kit, user, tenant, role, scope, target string) {
	t.Helper()
	apitest.Exec(t, k,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('`+user+`', '`+user+`@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('`+user+`', '`+tenant+`', true, now())`)
	if !strings.HasPrefix(role, "role_") {
		id := "with-" + user
		apitest.Exec(t, k, `INSERT INTO rbac_roles (id, name, tenant_id, created_at, updated_at) VALUES ('`+id+`', '`+id+`', '`+tenant+`', now(), now())`)
		for _, p := range strings.Fields(role) {
			apitest.Exec(t, k, `INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('`+id+`', '`+p+`')`)
		}
		role = id
	}
	apitest.Exec(t, k, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('`+user+`', '`+user+`', '`+role+`', '`+scope+`', nullif('`+target+`', ''), '`+tenant+`', now())`)
}

// ask sends a request and wants a status. It returns the answer.
func ask(t *testing.T, k *api.Kit, user, method, path, body string, want int) string {
	t.Helper()
	w := apitest.Ask(t, k, user, method, "/api/v1/"+path, body)
	if w.Code != want {
		t.Errorf("%s %s by %q: %d %s, want %d", method, path, user, w.Code, w.Body, want)
	}
	return w.Body.String()
}

// read takes the data of an answer.
func read[T any](t *testing.T, answer string) (out T) {
	t.Helper()
	var a struct{ Data T }
	if err := json.Unmarshal([]byte(answer), &a); err != nil {
		t.Errorf("%s: %v", answer, err)
	}
	return a.Data
}

func one[T any](t *testing.T, k *api.Kit, sql string, args ...any) (v T) {
	t.Helper()
	if err := k.DB.QueryRow(t.Context(), sql, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}

const tenants = "admin/showback/tenants"

// show lets a tenant see its costs from a month on.
func show(t *testing.T, k *api.Kit, tenant, since string) {
	t.Helper()
	ask(t, k, "root", "PUT", tenants+"/"+tenant, fmt.Sprintf(`{"shown": true, "since": %q}`, since), http.StatusOK)
}
