package invites

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
)

// stage has the tenants acme, with a virtual datacenter, and beta. boss runs
// acme and bea runs beta. prov works for the provider.
func stage(t *testing.T, env ...string) (*office, *api.Kit) {
	t.Helper()
	k := apitest.New(t)
	if err := seed.Run(t.Context(), k.DB); err != nil {
		t.Fatal(err)
	}
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	set(k, append([]string{"NEXTAUTH_URL", "https://px.example"}, env...)...)
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('beta', 'beta', 'Beta', 'iaas', now(), now()), ('gone', 'gone', 'Gone', 'iaas', now(), now())`,
		`UPDATE tenants SET enabled = false WHERE id = 'gone'`,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c', 'c', 'pve', 'https://c', '', now()), ('d', 'd', 'pve', 'https://d', '', now()) RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, enabled) VALUES ('v1', 'acme', 'c', 'One', 'one', 'acme-one', true), ('v2', 'acme', 'd', 'Two', 'two', 'acme-two', true)`,
		`INSERT INTO rbac_roles (id, name, tenant_id, created_at, updated_at) VALUES ('clerk', 'Clerk', 'acme', now(), now()), ('starter', 'Starter', 'acme', now(), now()), ('mover', 'Mover', 'acme', now(), now()), ('sales', 'Sales', 'default', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('clerk', 'admin.users'), ('starter', 'vm.start'), ('mover', 'node.manage')`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'sales', id FROM rbac_permissions WHERE id IN ('admin.users', 'admin.rbac', 'admin.tenants', 'admin.users.view') UNION SELECT 'sales', permission_id FROM rbac_role_permissions WHERE role_id = 'role_tenant_viewer'`)
	person(t, k, "boss", "acme", "role_tenant_admin", "")
	person(t, k, "op", "acme", "role_tenant_operator", "")
	person(t, k, "clerk", "acme", "clerk", "")
	person(t, k, "part", "acme", "role_tenant_admin", "c")
	person(t, k, "bea", "beta", "role_tenant_admin", "")
	person(t, k, "carl", "beta", "role_tenant_viewer", "")
	person(t, k, "prov", "default", "sales", "")
	// A super admin belongs to every tenant.
	apitest.Exec(t, k, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT 'root', id, false, now() FROM tenants WHERE id <> 'default'`)
	o := newOffice(k)
	o.clock = func() time.Time { return time.Date(2027, 1, 1, 10, 1, 0, 0, time.UTC) } // no count starts again during a test
	return o, k
}

// set changes settings of the environment.
func set(k *api.Kit, pairs ...string) {
	was := k.Getenv
	k.Getenv = func(name string) string {
		for i := len(pairs) - 2; i >= 0; i -= 2 {
			if pairs[i] == name {
				return pairs[i+1]
			}
		}
		return was(name)
	}
}

// person adds a member of a tenant with a role there, on a connection if one is
// named.
func person(t *testing.T, k *api.Kit, id, tenant, role, connection string) {
	t.Helper()
	at, scope := time.Now().UTC(), "inherit"
	if connection != "" {
		scope = "connection"
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users (id, email, name, role, created_at, updated_at) VALUES ($1, $1 || '@example.test', upper($1), 'user', $2, $2)`, []any{id, at}},
		{`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, $2, true, $3)`, []any{id, tenant, at}},
		{`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ($1, $1, $2, $3, nullif($4, ''), $5, $6)`, []any{id, role, scope, connection, tenant, at}},
	} {
		if _, err := k.DB.Exec(t.Context(), q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
}

// told is an answer.
type told struct {
	status int
	raw    string
	header http.Header

	Data    json.RawMessage
	Mail    string
	Link    string
	Warning string
	Error   string
	Code    string
	ID      string
}

func (a told) invite(t *testing.T) (i invite) {
	t.Helper()
	if err := json.Unmarshal(a.Data, &i); err != nil {
		t.Fatalf("%v in %s", err, a.raw)
	}
	return i
}

// as makes a call by a user in a tenant.
func as(t *testing.T, k *api.Kit, user, tenant string, do func(*api.Call) error, body string, params ...string) told {
	t.Helper()
	c := apitest.Call(t, k, body, params...)
	c.R = audit.Attach(c.R)
	c.Caller.UserID, c.Caller.Email, c.Caller.Tenant = user, user+"@example.test", tenant
	audit.SetActor(c.Context(), audit.Actor{UserID: user, Email: c.Caller.Email, Tenant: tenant})
	return answer(t, c, do(c))
}

func answer(t *testing.T, c *api.Call, err error) (a told) {
	t.Helper()
	w := c.W.(*httptest.ResponseRecorder)
	a.status, a.raw, a.header = w.Code, w.Body.String(), w.Header()
	var no *api.Refusal
	if errors.As(err, &no) {
		text, err := json.Marshal(no.Body)
		if err != nil {
			t.Fatal(err)
		}
		a.status, a.raw = no.Status, string(text)
	} else if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(a.raw), &a); err != nil {
		t.Fatalf("%v in %q", err, a.raw)
	}
	return a
}

// one reads one value from the database.
func one[T any](t *testing.T, k *api.Kit, sql string, args ...any) (v T) {
	t.Helper()
	if err := k.DB.QueryRow(t.Context(), sql, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}

func TestInvite(t *testing.T) {
	o, k := stage(t)
	got := as(t, k, "boss", "acme", o.create, `{"email":" New@Example.TEST ","role":"role_tenant_viewer","vdc":"v1","days":3}`)
	i := got.invite(t)
	if got.status != 201 || i.Email != "new@example.test" || i.Tenant.Name != "Acme" || i.Role.ID != "role_tenant_viewer" || i.Role.Name == "" || i.Scope.Type != "pool" || i.Scope.Target != "acme-one" ||
		i.VDC == nil || i.VDC.Name != "One" || i.State != "open" || i.Inviter != "boss@example.test" || i.Expires.Sub(i.Created.Time) != 3*24*time.Hour || i.Ended != nil {
		t.Errorf("%d %s", got.status, got.raw)
	}
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE tenant_id = 'acme' AND action = 'invite.create' AND status = 'success' AND user_id = 'boss' AND resource_id = $1 AND resource_name = 'new@example.test'`, i.ID); n != 1 {
		t.Errorf("%d rows in the audit log", n)
	}
	again := as(t, k, "boss", "acme", o.create, `{"email":"new@example.test","role":"role_tenant_operator"}`)
	if again.status != 409 || again.Code != "ALREADY_INVITED" || again.ID != i.ID {
		t.Errorf("a second one: %d %s", again.status, again.raw)
	}

	const viewer = `{"email":"x@example.test","role":"role_tenant_viewer"}`
	for name, tc := range map[string]struct {
		user, tenant, body string
		status             int
		code               string
	}{
		"an operator":                 {"op", "acme", viewer, 403, ""},
		"only admin.users":            {"clerk", "acme", viewer, 403, ""},
		"a grant on one connection":   {"part", "acme", viewer, 403, ""},
		"nobody of this tenant":       {"bea", "acme", viewer, 403, ""},
		"another tenant":              {"boss", "acme", `{"email":"x@example.test","role":"role_tenant_viewer","tenant":"beta"}`, 403, ""},
		"its own by name":             {"boss", "acme", `{"email":"x@example.test","role":"role_tenant_viewer","tenant":"acme"}`, 403, ""},
		"the provider, elsewhere":     {"prov", "default", `{"email":"x1@example.test","role":"role_tenant_viewer","tenant":"beta"}`, 201, ""},
		"a disabled tenant":           {"prov", "default", `{"email":"x@example.test","role":"role_tenant_viewer","tenant":"gone"}`, 404, ""},
		"no tenant":                   {"prov", "default", `{"email":"x@example.test","role":"role_tenant_viewer","tenant":"none"}`, 404, ""},
		"super admin":                 {"boss", "acme", `{"email":"x@example.test","role":"role_super_admin"}`, 400, "PROTECTED_ROLE"},
		"super admin, by one":         {"root", "default", `{"email":"x@example.test","role":"role_super_admin"}`, 400, "PROTECTED_ROLE"},
		"provider admin, by a super":  {"root", "default", `{"email":"x@example.test","role":"role_provider_admin"}`, 400, "PROTECTED_ROLE"},
		"a role of the provider":      {"boss", "acme", `{"email":"x@example.test","role":"role_viewer"}`, 400, ""},
		"no role":                     {"boss", "acme", `{"email":"x@example.test","role":"none"}`, 404, ""},
		"a role of another tenant":    {"bea", "beta", `{"email":"x@example.test","role":"starter"}`, 404, ""},
		"what they do not hold":       {"boss", "acme", `{"email":"x@example.test","role":"mover"}`, 403, "PERMISSION_NOT_HELD"},
		"what they do not hold there": {"boss", "acme", `{"email":"x@example.test","role":"role_k8s_viewer"}`, 403, "PERMISSION_NOT_HELD"},
		"a custom role":               {"boss", "acme", `{"email":"x2@example.test","role":"starter","scope":{"type":"node","target":"c:n1"}}`, 201, ""},
		"a scope of another":          {"bea", "beta", `{"email":"x@example.test","role":"role_tenant_viewer","scope":{"type":"node","target":"c:n1"}}`, 400, ""},
		"a target without a type":     {"boss", "acme", `{"email":"x@example.test","role":"role_tenant_operator","scope":{"target":"acme-one"}}`, 400, ""},
		"a datacenter of another":     {"bea", "beta", `{"email":"x@example.test","role":"role_tenant_viewer","vdc":"v1"}`, 400, ""},
		"oneself":                     {"boss", "acme", `{"email":"BOSS@example.test","role":"role_tenant_viewer"}`, 400, ""},
		"a member":                    {"boss", "acme", `{"email":"op@example.test","role":"role_tenant_viewer"}`, 409, "ALREADY_MEMBER"},
		"a member, by the provider":   {"prov", "default", `{"email":"op@example.test","role":"role_tenant_viewer","tenant":"acme"}`, 409, "ALREADY_MEMBER"},
		"a super admin, by one":       {"root", "acme", `{"email":"root2@example.test","role":"role_tenant_viewer"}`, 409, "ALREADY_MEMBER"},
		"no address":                  {"boss", "acme", `{"role":"role_tenant_viewer"}`, 400, ""},
		"another alphabet":            {"boss", "acme", `{"email":"аnn@example.test","role":"role_tenant_viewer"}`, 400, ""},
		"two addresses":               {"boss", "acme", `{"email":"a@x.test,b@x.test","role":"role_tenant_viewer"}`, 400, ""},
		"a line break":                {"boss", "acme", `{"email":"a@x.test\r\nBcc: b@x.test","role":"role_tenant_viewer"}`, 400, ""},
		"a service account":           {"boss", "acme", `{"email":"a@service-account.invalid","role":"role_tenant_viewer"}`, 400, ""},
		"too long":                    {"boss", "acme", `{"email":"x@example.test","role":"role_tenant_viewer","days":31}`, 400, ""},
		"no time":                     {"boss", "acme", `{"email":"x@example.test","role":"role_tenant_viewer","days":0}`, 400, ""},
		"a field nobody knows":        {"boss", "acme", `{"email":"x@example.test","role":"role_tenant_viewer","scopes":{}}`, 400, ""},
		"no JSON":                     {"boss", "acme", `nothing`, 400, ""},
	} {
		if name == "a super admin, by one" {
			apitest.Exec(t, k, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('root2', 'root2@example.test', 'user', now(), now())`,
				`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('root2', 'acme', true, now())`,
				`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('root2', 'root2', 'role_super_admin', 'global', 'default', now())`)
		}
		before := one[int](t, k, `SELECT count(*) FROM invites`)
		got := as(t, k, tc.user, tc.tenant, o.create, tc.body)
		if got.status != tc.status || got.Code != tc.code {
			t.Errorf("%s: %d %s", name, got.status, got.raw)
		}
		if made := one[int](t, k, `SELECT count(*) FROM invites`) - before; made != map[bool]int{true: 1}[tc.status == 201] {
			t.Errorf("%s: made %d", name, made)
		}
	}
	// The log is that of the tenant, also when the provider invites.
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE tenant_id = 'beta' AND action = 'invite.create' AND user_id = 'prov'`); n != 1 {
		t.Errorf("%d rows of the provider in the log of beta", n)
	}
	// An IaaS tenant whose provider has no admin.tenants.
	apitest.Exec(t, k, `DELETE FROM rbac_role_permissions WHERE role_id = 'sales' AND permission_id = 'admin.tenants'`)
	if got := as(t, k, "prov", "default", o.create, `{"email":"y@example.test","role":"role_tenant_viewer","tenant":"beta"}`); got.status != 403 {
		t.Errorf("without admin.tenants: %d %s", got.status, got.raw)
	}
	if got := as(t, k, "prov", "default", o.create, `{"email":"y@example.test","role":"role_tenant_viewer","tenant":"default"}`); got.status != 201 {
		t.Errorf("its own tenant without admin.tenants: %d %s", got.status, got.raw)
	}
}

// Without its own identity, each answer is the same: nobody learns who has an
// account elsewhere.
func TestInviteTellsNothing(t *testing.T) {
	o, k := stage(t)
	own := regexp.MustCompile(`"(id|email|created|expires|link)":"[^"]*"`)
	var answers []string
	for _, email := range []string{"free@example.test", "carl@example.test", "prov@example.test", "root@example.test"} {
		got := as(t, k, "boss", "acme", o.create, `{"email":"`+email+`","role":"role_tenant_viewer"}`)
		if got.status != 201 {
			t.Errorf("%s: %d %s", email, got.status, got.raw)
		}
		answers = append(answers, own.ReplaceAllString(got.raw, `"$1":"…"`))
	}
	if all := slices.Compact(answers); len(all) != 1 {
		t.Errorf("the answers differ:\n%s", strings.Join(all, "\n"))
	}
	list := as(t, k, "boss", "acme", o.list, "")
	if strings.Contains(list.raw, "carl\"") || strings.Contains(list.raw, `"user":"root"`) {
		t.Errorf("the list tells about accounts: %s", list.raw)
	}
}

// The open ones come first, so that none of them is cut off.
func TestLongList(t *testing.T) {
	o, k := stage(t)
	list := func() (all []invite, truncated bool) {
		t.Helper()
		got := as(t, k, "boss", "acme", o.list, "")
		if err := json.Unmarshal(got.Data, &all); err != nil {
			t.Fatal(err)
		}
		return all, strings.HasSuffix(strings.TrimSpace(got.raw), `"truncated":true}`)
	}
	add := `INSERT INTO invites (id, tenant_id, email, role_id, role_name, role_print, scope_type, inviter_id, inviter_email, inviter_tenant, created_at, expires_at, ended_at, outcome)
		SELECT 'i' || n, 'acme', n || '@example.test', 'starter', 'Starter', '', 'inherit', 'boss', 'boss@example.test', 'acme', `
	apitest.Exec(t, k, add+`'2026-01-01', '2100-01-01', '2026-01-02', 'revoked' FROM generate_series(1, 999) n`, add+`'2025-01-01', '2100-01-01', NULL, NULL FROM generate_series(1000, 1000) n`)
	if all, truncated := list(); len(all) != 1000 || truncated || all[0].State != "open" {
		t.Errorf("%d of 1000, truncated %v, the first is %s", len(all), truncated, all[0].State)
	}
	apitest.Exec(t, k, add+`'2026-01-01', '2100-01-01', '2026-01-02', 'revoked' FROM generate_series(1001, 1201) n`)
	if all, truncated := list(); len(all) != 1000 || !truncated || all[0].State != "open" || all[1].State != "revoked" {
		t.Errorf("%d of 1201, truncated %v, the first is %s", len(all), truncated, all[0].State)
	}
}

func TestListAndRevoke(t *testing.T) {
	o, k := stage(t)
	make := func(user, tenant, body string) string {
		t.Helper()
		return as(t, k, user, tenant, o.create, body).invite(t).ID
	}
	a := make("boss", "acme", `{"email":"a@example.test","role":"role_tenant_viewer"}`)
	b := make("bea", "beta", `{"email":"b@example.test","role":"role_tenant_viewer"}`)
	old := make("boss", "acme", `{"email":"old@example.test","role":"role_tenant_viewer"}`)
	apitest.Exec(t, k, `UPDATE invites SET expires_at = '2020-01-01' WHERE id = '`+old+`'`)

	list := func(user, tenant string) (status int, out string) {
		t.Helper()
		got := as(t, k, user, tenant, o.list, "")
		if got.status != 200 {
			return got.status, ""
		}
		var all []invite
		if err := json.Unmarshal(got.Data, &all); err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, i := range all {
			names = append(names, i.Email+" "+i.State)
		}
		slices.Sort(names)
		return 200, strings.Join(names, ", ")
	}
	for _, tc := range []struct {
		user, tenant string
		status       int
		want         string
	}{
		{"boss", "acme", 200, "a@example.test open, old@example.test expired"},
		{"bea", "beta", 200, "b@example.test open"},
		{"prov", "default", 200, "a@example.test open, b@example.test open, old@example.test expired"},
		{"op", "acme", 403, ""},
		{"part", "acme", 403, ""},
		{"bea", "acme", 403, ""},
	} {
		if status, got := list(tc.user, tc.tenant); status != tc.status || got != tc.want {
			t.Errorf("%s in %s: %d %s", tc.user, tc.tenant, status, got)
		}
	}

	for _, tc := range []struct {
		user, tenant, id string
		status           int
	}{
		{"op", "acme", a, 403}, {"part", "acme", a, 403}, {"bea", "beta", a, 404}, {"boss", "acme", b, 404}, {"boss", "acme", "none", 404}, {"boss", "acme", old, 409},
		{"clerk", "acme", a, 200}, {"boss", "acme", a, 409}, {"prov", "default", b, 200},
	} {
		if got := as(t, k, tc.user, tc.tenant, o.revoke, "", "id", tc.id); got.status != tc.status {
			t.Errorf("%s revokes %s: %d %s", tc.user, tc.id, got.status, got.raw)
		}
	}
	if left := one[int](t, k, `SELECT count(*) FROM invites WHERE token_hash IS NOT NULL AND ended_at IS NOT NULL`); left != 0 {
		t.Errorf("%d revoked ones still have a token", left)
	}
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE action = 'invite.revoke' AND (tenant_id, user_id, resource_id) IN (('acme', 'clerk', $1), ('beta', 'prov', $2))`, a, b); n != 2 {
		t.Errorf("%d rows in the audit log", n)
	}
	// Once it ended or ran out, there may be another one.
	for _, email := range []string{"a@example.test", "old@example.test"} {
		make("boss", "acme", `{"email":"`+email+`","role":"role_tenant_viewer"}`)
	}
	if _, got := list("boss", "acme"); got != "a@example.test open, a@example.test revoked, old@example.test expired, old@example.test open" {
		t.Error(got)
	}
	// It goes with its tenant.
	apitest.Exec(t, k, `DELETE FROM vdcs`, `DELETE FROM rbac_user_roles WHERE tenant_id = 'acme'`, `DELETE FROM user_tenants WHERE tenant_id = 'acme'`, `DELETE FROM tenants WHERE id = 'acme'`)
	if n := one[int](t, k, `SELECT count(*) FROM invites WHERE tenant_id = 'acme'`); n != 0 {
		t.Errorf("%d left", n)
	}
}

func TestMostInvites(t *testing.T) {
	o, k := stage(t)
	apitest.Exec(t, k, `INSERT INTO invites (id, tenant_id, email, role_id, role_name, role_print, scope_type, inviter_id, inviter_email, inviter_tenant, created_at, expires_at)
		SELECT n, 'acme', n || '@x.test', 'r', 'r', '', 'inherit', 'boss', '', 'acme', now(), now() AT TIME ZONE 'UTC' + (CASE WHEN n = 1 THEN -1 ELSE 1 END) * interval '1 day' FROM generate_series(1, 100) n`)
	if got := as(t, k, "boss", "acme", o.create, `{"email":"a@example.test","role":"role_tenant_viewer"}`); got.status != 201 {
		t.Errorf("the hundredth: %d %s", got.status, got.raw)
	}
	if got := as(t, k, "boss", "acme", o.create, `{"email":"b@example.test","role":"role_tenant_viewer"}`); got.status != 409 || got.Code != "TOO_MANY_INVITES" {
		t.Errorf("one more: %d %s", got.status, got.raw)
	}
	if got := as(t, k, "bea", "beta", o.create, `{"email":"b@example.test","role":"role_tenant_viewer"}`); got.status != 201 {
		t.Errorf("another tenant: %d %s", got.status, got.raw)
	}
}

// Two requests for one address take turns.
func TestInviteAtOnce(t *testing.T) {
	o, k := stage(t)
	done := make(chan told, 5)
	for range cap(done) {
		go func() {
			done <- as(t, k, "boss", "acme", o.create, `{"email":"a@example.test","role":"role_tenant_viewer"}`)
		}()
	}
	made := 0
	for range cap(done) {
		switch a := <-done; {
		case a.status == 201:
			made++
		case a.status != 409 || a.ID == "":
			t.Errorf("%d %s", a.status, a.raw)
		}
	}
	if made != 1 {
		t.Errorf("made %d", made)
	}
}
