package invites

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/signin"
)

const goodPassword = "a long password"

// invited sends an invitation by hand and returns its token.
func invited(t *testing.T, o *office, k *api.Kit, by, tenant, body string) (token, id string) {
	t.Helper()
	got := as(t, k, by, tenant, o.create, body)
	_, token, ok := strings.Cut(got.Link, "#")
	if !ok {
		t.Fatalf("no link: %d %s", got.status, got.raw)
	}
	return token, got.invite(t).ID
}

// stranger makes a call by somebody nobody knows. cookie is that of a session,
// or nil.
func stranger(t *testing.T, k *api.Kit, do func(*api.Call) error, body string, cookie *http.Cookie, header ...string) told {
	t.Helper()
	c := apitest.Call(t, k, body)
	c.Caller = principal.Principal{}
	if cookie != nil {
		c.R.AddCookie(cookie)
	}
	for i := 0; i < len(header); i += 2 {
		c.R.Header.Set(header[i], header[i+1])
	}
	c.R = audit.Attach(c.R)
	return answer(t, c, do(c))
}

func look(t *testing.T, o *office, k *api.Kit, token string) told {
	t.Helper()
	return stranger(t, k, o.look, "", nil, "X-Invite-Token", token)
}

// accept sends the form of somebody new.
func accept(t *testing.T, o *office, k *api.Kit, token, name, password string) told {
	t.Helper()
	body, err := json.Marshal(map[string]string{"token": token, "name": name, "password": password})
	if err != nil {
		t.Fatal(err)
	}
	return stranger(t, k, o.accept, string(body), nil)
}

func grants(t *testing.T, k *api.Kit, email, tenant string) authz.Grants {
	t.Helper()
	g, err := authz.Load(t.Context(), k.DB, one[string](t, k, `SELECT id FROM users WHERE email = $1`, email), tenant, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestAcceptNew(t *testing.T) {
	o, k := stage(t)
	token, id := invited(t, o, k, "boss", "acme", `{"email":"new@example.test","role":"role_tenant_operator","vdc":"v1"}`)

	// Opening the link changes nothing, because mail scanners do it too.
	for range 2 {
		got := look(t, o, k, token)
		var what struct {
			Tenant, Role, Inviter, Email string
			Expires                      time.Time
			Password                     bool
			Provider                     *signin.SignOn
		}
		if err := json.Unmarshal(got.Data, &what); err != nil {
			t.Fatal(err)
		}
		if got.status != 200 || what.Tenant != "Acme" || what.Role != one[string](t, k, `SELECT name FROM rbac_roles WHERE id = 'role_tenant_operator'`) || what.Inviter != "boss@example.test" ||
			what.Email != "new@example.test" || time.Until(what.Expires) < 6*24*time.Hour || !what.Password || what.Provider != nil {
			t.Errorf("%d %s", got.status, got.raw)
		}
	}

	// What the form gets wrong leaves the invitation open.
	for name, tc := range map[string][2]string{"short": {"Ann", "short"}, "no name": {" ", goodPassword}, "a name of two lines": {"Ann\nBob", goodPassword}, "a long name": {strings.Repeat("a", 201), goodPassword}} {
		if got := accept(t, o, k, token, tc[0], tc[1]); got.status != 400 || !strings.Contains(got.raw, "fieldErrors") {
			t.Errorf("%s: %d %s", name, got.status, got.raw)
		}
	}
	got := accept(t, o, k, token, " Ann ", goodPassword)
	if got.status != 200 || !strings.Contains(got.raw, `"Acme"`) {
		t.Fatalf("%d %s", got.status, got.raw)
	}
	if len(got.header.Values("Set-Cookie")) != 0 {
		t.Error("the link signs somebody in")
	}
	var user, name, hash, via, tenants string
	var enabled bool
	if err := k.DB.QueryRow(t.Context(), `SELECT id, name, password, auth_provider, enabled, (SELECT string_agg(tenant_id || ' ' || is_default, ',') FROM user_tenants WHERE user_id = u.id) FROM users u WHERE email = 'new@example.test'`).
		Scan(&user, &name, &hash, &via, &enabled, &tenants); err != nil {
		t.Fatal(err)
	}
	if name != "Ann" || !signin.CheckPassword(goodPassword, hash) || via != "credentials" || !enabled || tenants != "acme true" {
		t.Errorf("%s %s %v %s", name, via, enabled, tenants)
	}
	if own, err := signin.IsOwnPassword(t.Context(), k.DB, user, hash, false); err != nil || !own {
		t.Errorf("the password is not theirs: %v", err)
	}
	// The role holds in the one virtual datacenter and nowhere else, for its
	// machines and for the datacenter itself, which is a connection with a pool.
	g := grants(t, k, "new@example.test", "acme")
	of := func(connection, pool string) authz.Resource {
		r := authz.Connection(connection)
		r.Pool = pool
		return r
	}
	if !g.Can("connection.view", of("c", "acme-one")) || g.Can("connection.view", of("d", "acme-two")) || g.Can("connection.view", of("c", "")) {
		t.Errorf("the role holds for another datacenter: %+v", g)
	}
	in := func(pool string) authz.Resource {
		r := authz.VM("c", "n", "qemu", "100")
		r.Pool = pool
		return r
	}
	if !g.Can("vm.start", in("acme-one")) || g.Can("vm.start", in("acme-two")) || g.Can("vm.start", in("")) || g.CanGlobally("vm.view") {
		t.Errorf("the role holds elsewhere: %+v", g)
	}
	if n := one[int](t, k, `SELECT count(*) FROM rbac_user_roles WHERE user_id = $1 AND granted_by = 'boss'`, user); n != 1 {
		t.Errorf("%d roles", n)
	}

	i := one[string](t, k, `SELECT outcome || ' ' || user_id || ' ' || (token_hash IS NULL) || ' ' || (ended_at IS NOT NULL) FROM invites WHERE id = $1`, id)
	if i != "accepted "+user+" true true" {
		t.Error(i)
	}
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE tenant_id = 'acme' AND action = 'invite.accept' AND status = 'success' AND user_id = $1 AND user_email = 'new@example.test' AND resource_id = $2 AND details->>'inviter' = 'boss@example.test'`, user, id); n != 1 {
		t.Errorf("%d rows in the audit log", n)
	}
	// It works once.
	if got := accept(t, o, k, token, "Eve", goodPassword); got.status != 404 {
		t.Errorf("a second time: %d %s", got.status, got.raw)
	}
	if got := look(t, o, k, token); got.status != 404 {
		t.Errorf("a look after it: %d %s", got.status, got.raw)
	}
}

// With an identity provider that knows the address, nobody makes a local
// account: it would lock the person out of that provider for good.
func TestAcceptOnlyThere(t *testing.T) {
	o, k := stage(t)
	token, _ := invited(t, o, k, "boss", "acme", `{"email":"new@acme.test","role":"role_tenant_viewer"}`)
	apitest.Exec(t, k, `INSERT INTO oidc_config (id, tenant_id, provider_name, client_id, enabled, issuer_url, allowed_domains, created_at, updated_at) VALUES ('acme', 'acme', 'Their SSO', 'cid', true, 'https://idp', '["acme.test"]', now(), now())`)
	got := look(t, o, k, token)
	if got.status != 200 || !strings.Contains(got.raw, `"password":false`) || !strings.Contains(got.raw, `"address":"https://px.example/portal/sign-in/with/oidc-acme"`) {
		t.Errorf("%d %s", got.status, got.raw)
	}
	if got := accept(t, o, k, token, "Ann", goodPassword); got.status != 409 || got.Code != "SIGN_IN_THERE" {
		t.Errorf("%d %s", got.status, got.raw)
	}
	if n := one[int](t, k, `SELECT count(*) FROM users WHERE email = 'new@acme.test'`); n != 0 {
		t.Error("there is an account")
	}
}

func TestAcceptOnce(t *testing.T) {
	o, k := stage(t)
	n := 0
	fresh := func() (token, id, email string) {
		n++
		email = fmt.Sprintf("new%d@example.test", n)
		token, id = invited(t, o, k, "boss", "acme", `{"email":"`+email+`","role":"role_tenant_viewer"}`)
		return token, id, email
	}
	for name, outcome := range map[string]string{"somebody accepts": "accepted", "somebody revokes": "revoked"} {
		token, id, email := fresh()
		var got told
		_ = apitest.Behind(t, k, []string{`UPDATE invites SET ended_at = now(), token_hash = NULL, outcome = '` + outcome + `' WHERE id = '` + id + `'`}, func() error {
			got = accept(t, o, k, token, "Ann", goodPassword)
			return nil
		})
		if got.status != 404 || one[int](t, k, `SELECT count(*) FROM users WHERE email = $1`, email) != 0 {
			t.Errorf("%s at that moment: %d %s", name, got.status, got.raw)
		}
	}
	// A new link ends the old one, also at that moment.
	token, id, email := fresh()
	var got told
	_ = apitest.Behind(t, k, []string{`UPDATE invites SET token_hash = 'another' WHERE id = '` + id + `'`}, func() error {
		got = accept(t, o, k, token, "Ann", goodPassword)
		return nil
	})
	if got.status != 404 || one[int](t, k, `SELECT count(*) FROM users WHERE email = $1`, email) != 0 {
		t.Errorf("sent again at that moment: %d %s", got.status, got.raw)
	}

	token, _, email = fresh()
	done := make(chan told, 4)
	for range cap(done) {
		go func() { done <- accept(t, o, k, token, "Ann", goodPassword) }()
	}
	worked := 0
	for range cap(done) {
		if a := <-done; a.status == 200 {
			worked++
		} else if a.status != 404 {
			t.Errorf("%d %s", a.status, a.raw)
		}
	}
	if users := one[int](t, k, `SELECT count(*) FROM users WHERE email = $1`, email); worked != 1 || users != 1 {
		t.Errorf("%d of them worked, %d accounts", worked, users)
	}

	// If anything after it fails, the invitation is open again.
	token, id, email = fresh()
	apitest.Exec(t, k, `ALTER TABLE own_passwords ADD CONSTRAINT broken CHECK (set_at < '2000-01-01') NOT VALID`)
	c := apitest.Call(t, k, `{"token":"`+token+`","name":"Ann","password":"`+goodPassword+`"}`)
	c.Caller = principal.Principal{}
	if err := o.accept(c); err == nil {
		t.Error("it worked")
	}
	if state := one[string](t, k, `SELECT coalesce(outcome, 'open') FROM invites WHERE id = $1`, id); state != "open" || one[int](t, k, `SELECT count(*) FROM users WHERE email = $1`, email) != 0 {
		t.Errorf("it is %s", state)
	}
	apitest.Exec(t, k, `ALTER TABLE own_passwords DROP CONSTRAINT broken`)
	if got := accept(t, o, k, token, "Ann", goodPassword); got.status != 200 {
		t.Errorf("after the trouble: %d %s", got.status, got.raw)
	}
}
