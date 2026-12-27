package invites

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/signin"
)

// The answer tells nothing. The reason is where whoever may know it finds it.
func TestAcceptRefuses(t *testing.T) {
	o, k := stage(t)
	person(t, k, "amy", "acme", "role_tenant_admin", "")
	unknown := accept(t, o, k, "nobody has this", "Ann", goodPassword)
	if unknown.status != 404 || unknown.Code != "LINK_UNUSABLE" {
		t.Fatalf("%d %s", unknown.status, unknown.raw)
	}
	for name, tc := range map[string]struct {
		sql    string
		log    string // whose log has the reason
		reason string // a part of it, and of the problem that the inviter sees if it is theirs
	}{
		"expired":                   {`UPDATE invites SET expires_at = '2020-01-01'`, "default", "Nothing has this token"},
		"used or revoked":           {`UPDATE invites SET token_hash = NULL, ended_at = now(), outcome = 'revoked'`, "default", "Nothing has this token"},
		"sent again":                {`UPDATE invites SET token_hash = 'another'`, "default", "Nothing has this token"},
		"the inviter left":          {`DELETE FROM user_tenants WHERE user_id = 'amy'`, "acme", "no account"},
		"the inviter is disabled":   {`UPDATE users SET enabled = false WHERE id = 'amy'`, "acme", "no account"},
		"the inviter is gone":       {`DELETE FROM users WHERE id = 'amy'`, "acme", "no account"},
		"the inviter lost a right":  {`UPDATE rbac_user_roles SET role_id = 'role_tenant_operator' WHERE user_id = 'amy'`, "acme", "admin.users"},
		"the inviter lost it here":  {`UPDATE rbac_user_roles SET scope_type = 'connection', scope_target = 'c' WHERE user_id = 'amy'`, "acme", "admin.users"},
		"the right ended":           {`UPDATE rbac_user_roles SET expires_at = '2020-01-01' WHERE user_id = 'amy'`, "acme", "admin.users"},
		"the inviter holds less":    {`UPDATE rbac_user_roles SET role_id = 'less' WHERE user_id = 'amy'`, "acme", "only grant permissions you hold"},
		"the role gives more":       {`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('starter', 'vm.stop')`, "acme", "something else"},
		"the role gives less":       {`DELETE FROM rbac_role_permissions WHERE role_id = 'starter'`, "acme", "something else"},
		"the role holds elsewhere":  {`UPDATE rbac_roles SET default_scopes = '[{"scopeType": "connection", "scopeTarget": "c"}]' WHERE id = 'starter'`, "acme", "something else"},
		"the role is gone":          {`DELETE FROM rbac_roles WHERE id = 'starter'`, "acme", "Role not found"},
		"the datacenter is gone":    {`UPDATE vdcs SET enabled = false WHERE id = 'v1'`, "acme", "Pool not found"},
		"the tenant is disabled":    {`UPDATE tenants SET enabled = false WHERE id = 'acme'`, "acme", "disabled"},
		"the tenant shut its doors": {`INSERT INTO oidc_config (id, tenant_id, client_id, enabled, issuer_url, show_local_login, allowed_domains, created_at, updated_at) VALUES ('acme', 'acme', 'cid', true, 'https://idp', false, '["acme.test"]', now(), now())`, "acme", "identity provider"},
		"there is an account":       {`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('new', 'new@example.test', 'user', now(), now())`, "default", "has an account"},
	} {
		t.Run(name, func(t *testing.T) {
			o, k := stage(t)
			person(t, k, "amy", "acme", "role_tenant_admin", "")
			apitest.Exec(t, k, `INSERT INTO rbac_roles (id, name, tenant_id, created_at, updated_at) VALUES ('less', 'Less', 'acme', now(), now())`, `INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('less', 'admin.users'), ('less', 'admin.rbac')`)
			token, _ := invited(t, o, k, "amy", "acme", `{"email":"new@example.test","role":"starter","vdc":"v1"}`)
			apitest.Exec(t, k, tc.sql, `DELETE FROM audit_logs`)

			got := accept(t, o, k, token, "Ann", goodPassword)
			if got.status != unknown.status || got.raw != unknown.raw {
				t.Errorf("another answer: %d %s", got.status, got.raw)
			}
			row := one[string](t, k, `SELECT coalesce(string_agg(tenant_id || ' ' || action || ' ' || status || ': ' || error_message, '; '), '') FROM audit_logs`)
			if strings.Count(row, "invite.accept") != 1 || !strings.HasPrefix(row, tc.log+" invite.accept failure: ") || !strings.Contains(row, tc.reason) {
				t.Errorf("the log has %q", row)
			}
			problem := one[string](t, k, `SELECT problem FROM invites`)
			if tc.log == "acme" && !strings.Contains(problem, tc.reason) || tc.log != "acme" && problem != "" {
				t.Errorf("the inviter reads %q", problem)
			}
			if one[int](t, k, `SELECT count(*) FROM user_tenants WHERE tenant_id = 'acme' AND user_id NOT IN ('boss', 'op', 'clerk', 'part', 'amy', 'root')`) != 0 {
				t.Error("somebody joined")
			}
			if name == "there is an account" {
				return // a look does not tell that
			}
			if got := look(t, o, k, token); got.status != unknown.status || got.raw != unknown.raw {
				t.Errorf("a look has another answer: %d %s", got.status, got.raw)
			}
			// The same reason again is not written down again: anybody with the link
			// could fill the log of the tenant.
			if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE tenant_id = 'acme'`); tc.log == "acme" && n != 1 {
				t.Errorf("%d rows in the log of the tenant", n)
			}
		})
	}
	// A look does not tell who has an account, and says so to nobody.
	token, _ := invited(t, o, k, "boss", "acme", `{"email":"carl@example.test","role":"role_tenant_viewer"}`)
	free, _ := invited(t, o, k, "boss", "acme", `{"email":"free@example.test","role":"role_tenant_viewer"}`)
	a, b := look(t, o, k, token), look(t, o, k, free)
	cut := func(s string) string { return s[:strings.Index(s, `"expires"`)] }
	if a.status != 200 || cut(strings.ReplaceAll(a.raw, "carl", "free")) != cut(b.raw) {
		t.Errorf("the looks differ:\n%s\n%s", a.raw, b.raw)
	}
	// The rows about one invitation have an end too.
	apitest.Exec(t, k, `DELETE FROM audit_logs`)
	for range 25 {
		if got := accept(t, o, k, token, "Eve", goodPassword); got.status != 404 || got.raw != unknown.raw {
			t.Fatalf("%d %s", got.status, got.raw)
		}
	}
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs`); n != mostRefusals {
		t.Errorf("%d rows about one invitation", n)
	}
}

// The password is hashed before anybody looks for an account. Otherwise a quick
// refusal would tell that there is one: it takes a tenth of the time. Other work
// on the computer makes both slower, so they take turns and the quickest of each
// count.
func TestAcceptTakesItsTime(t *testing.T) {
	o, k := stage(t)
	token, _ := invited(t, o, k, "boss", "acme", `{"email":"carl@example.test","role":"role_tenant_viewer"}`)
	hash, answer := time.Hour, time.Hour
	for range 10 {
		start := time.Now()
		signin.HashPassword(goodPassword)
		hash = min(hash, time.Since(start))
		start = time.Now()
		if got := accept(t, o, k, token, "Eve", goodPassword); got.status != 404 {
			t.Fatalf("%d %s", got.status, got.raw)
		}
		answer = min(answer, time.Since(start))
	}
	if answer < hash/2 {
		t.Errorf("the answer about an address that has an account takes %v, and a hash alone %v", answer, hash)
	}
}

func TestLinkGuessing(t *testing.T) {
	o, k := stage(t)
	rows := func() int { return one[int](t, k, `SELECT count(*) FROM audit_logs WHERE action = 'invite.accept'`) }
	try := func(token, from string) told {
		t.Helper()
		return stranger(t, k, o.look, "", nil, "X-Invite-Token", token, "X-Forwarded-For", from)
	}
	apitest.Exec(t, k, `UPDATE security_policies SET login_trusted_proxies = 2`) // the peer, and one before it
	k.Audit.ForgetProxies()
	for n := range mostGuesses {
		if got := try(fmt.Sprint("wrong", n), "192.0.2.1"); got.status != 404 {
			t.Fatalf("guess %d: %d %s", n, got.status, got.raw)
		}
	}
	if rows() != mostGuesses {
		t.Errorf("%d rows", rows())
	}
	got := try("one more", "192.0.2.1")
	if got.status != http.StatusTooManyRequests || got.header.Get("Retry-After") == "" || rows() != mostGuesses {
		t.Errorf("%d %s, %d rows", got.status, got.raw, rows())
	}
	if got := try("wrong", "192.0.2.2"); got.status != 404 {
		t.Errorf("another client: %d %s", got.status, got.raw)
	}
	// A right token works all the same.
	token, _ := invited(t, o, k, "boss", "acme", `{"email":"new@example.test","role":"role_tenant_viewer"}`)
	if got := try(token, "192.0.2.1"); got.status != 200 {
		t.Errorf("a right one over the limit: %d %s", got.status, got.raw)
	}

	// Without the addresses of the clients, all of them count as one.
	apitest.Exec(t, k, `UPDATE security_policies SET login_trusted_proxies = 0`)
	k.Audit.ForgetProxies()
	for n := range mostTogether {
		if got := try(fmt.Sprint("wrong", n), fmt.Sprint("192.0.2.", n)); got.status != 404 {
			t.Fatalf("guess %d together: %d %s", n, got.status, got.raw)
		}
	}
	if got := try("one more", "192.0.2.9"); got.status != http.StatusTooManyRequests {
		t.Errorf("together: %d %s", got.status, got.raw)
	}
	if got := try(token, "192.0.2.9"); got.status != 200 {
		t.Errorf("a right one: %d %s", got.status, got.raw)
	}
	if got := accept(t, o, k, token, "Ann", goodPassword); got.status != 200 {
		t.Errorf("a right one accepts: %d %s", got.status, got.raw)
	}

	// Nonsense leaves no row either.
	before := rows()
	c := apitest.Call(t, k, `{"token":`)
	c.R = audit.Attach(c.R)
	if got := answer(t, c, o.accept(c)); got.status != 400 || rows() != before {
		t.Errorf("%d %s", got.status, got.raw)
	}
}

// The rights of the inviter count at the moment the role is given, not when the link was
// looked up.
func TestAcceptLooksAgain(t *testing.T) {
	for name, tc := range map[string]struct{ email, sql, reason string }{
		"somebody new, and the inviter lost a right": {"new@example.test", `UPDATE rbac_user_roles SET role_id = 'role_tenant_operator' WHERE user_id = 'amy'`, "admin.users"},
		"somebody new, and the role gives more":      {"new@example.test", `INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('starter', 'vm.stop')`, "something else"},
		"an account, and the inviter lost a right":   {"carl@example.test", `UPDATE rbac_user_roles SET role_id = 'role_tenant_operator' WHERE user_id = 'amy'`, "admin.users"},
	} {
		t.Run(name, func(t *testing.T) {
			o, k := stage(t)
			person(t, k, "amy", "acme", "role_tenant_admin", "")
			chose(t, k, "carl")
			token, _ := invited(t, o, k, "amy", "acme", `{"email":"`+tc.email+`","role":"starter"}`)
			carl := apitest.SignIn(t, k, "carl")
			apitest.Exec(t, k, `DELETE FROM audit_logs`)

			// This keeps the row, so whoever accepts waits after the first look.
			tx, err := k.DB.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(t.Context(), `SELECT FROM invites FOR UPDATE`); err != nil {
				t.Fatal(err)
			}
			changed := make(chan error, 1)
			go func() {
				changed <- func() error {
					defer func() { _ = tx.Rollback(t.Context()) }()
					for waits := false; !waits; time.Sleep(5 * time.Millisecond) {
						if err := k.DB.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE 'UPDATE invites SET ended_at%')`).Scan(&waits); err != nil {
							return err
						}
					}
					_, err := k.DB.Exec(t.Context(), tc.sql)
					return err
				}()
			}()
			var got told
			if tc.email == "carl@example.test" {
				got = join(t, o, k, token, carl)
			} else {
				got = accept(t, o, k, token, "Ann", goodPassword)
			}
			if err := <-changed; err != nil {
				t.Fatal(err)
			}
			if got.status != 404 || got.Code != "LINK_UNUSABLE" {
				t.Errorf("%d %s", got.status, got.raw)
			}
			if n := one[int](t, k, `SELECT count(*) FROM rbac_user_roles WHERE role_id = 'starter'`) + one[int](t, k, `SELECT count(*) FROM users WHERE email = 'new@example.test'`); n != 0 {
				t.Error("somebody joined")
			}
			if state := one[string](t, k, `SELECT coalesce(outcome, 'open') || ' ' || problem FROM invites`); !strings.HasPrefix(state, "open ") || !strings.Contains(state, tc.reason) {
				t.Errorf("the invitation: %q", state)
			}
			if row := one[string](t, k, `SELECT string_agg(tenant_id || ' ' || status || ' ' || coalesce(user_id, 'nobody'), '; ') FROM audit_logs WHERE action = 'invite.accept'`); row != "acme failure nobody" {
				t.Errorf("the log has %q", row)
			}
		})
	}
}
