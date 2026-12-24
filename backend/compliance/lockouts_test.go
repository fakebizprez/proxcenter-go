package compliance

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// A tenant has the lockouts of its own users, but not that of a super admin who
// is one of them, nor those of addresses and unknown accounts.
func TestLockoutsOfATenant(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('mia', 'mia', 'Mia', 'msp', now(), now())`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ann', 'Ann@mia.test', 'user', now(), now()), ('boss', 'boss@mia.test', 'user', now(), now()), ('bob', 'bob@other.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 'mia', true, now()), ('boss', 'mia', true, now()), ('bob', 'default', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('boss', 'boss', 'role_super_admin', 'global', 'default', now())`,
		`INSERT INTO login_throttles (kind, key, failed_count, first_failed_at, last_failed_at, locked_until) SELECT kind, key, 5, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC' + interval '1 hour'
			FROM (VALUES ('account', 'ann@mia.test'), ('totp', 'ann'), ('account', 'boss@mia.test'), ('totp', 'boss'), ('account', 'bob@other.test'), ('totp', 'bob'), ('account', 'nobody@x.test'), ('ip', '192.0.2.1')) v (kind, key)`)
	list := func(tenant string) (keys []string) {
		c := apitest.Call(t, k, "")
		c.Caller.Tenant = tenant
		if err := listLocks(c); err != nil {
			t.Fatal(err)
		}
		var answer struct{ Data []lock }
		if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &answer); err != nil {
			t.Fatal(err)
		}
		for _, l := range answer.Data {
			keys = append(keys, l.Kind+" "+l.Key)
		}
		slices.Sort(keys)
		return keys
	}
	if got := list("mia"); !slices.Equal(got, []string{"account ann@mia.test", "totp ann"}) {
		t.Errorf("the tenant sees %v", got)
	}
	if got := list("default"); len(got) != 8 {
		t.Errorf("the provider sees %v", got)
	}
	lift := func(query string) error {
		c := apitest.Call(t, k, "")
		c.Caller.Tenant, c.R.URL.RawQuery = "mia", query
		return liftLock(c)
	}
	for _, query := range []string{"kind=account&key=boss@mia.test", "kind=totp&key=boss", "kind=totp&key=bob", "kind=ip&key=192.0.2.1", "kind=account&key=nobody@x.test"} {
		if err := lift(query); err == nil || err.Error() != "Not found" {
			t.Errorf("%s: %v", query, err)
		}
	}
	if err := lift("kind=totp&key=ann"); err != nil || len(list("default")) != 7 {
		t.Errorf("its own: %v", err)
	}
}
