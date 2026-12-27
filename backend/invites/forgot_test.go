package invites

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/signin"
)

const passwordPage = "https://px.example/portal/password"

// forgets asks for a new password and waits until the work after the answer is
// done.
func forgets(t *testing.T, o *office, k *api.Kit, email string, header ...string) told {
	t.Helper()
	got := stranger(t, k, o.forgot, `{"email":"`+email+`"}`, nil, header...)
	o.after.Wait()
	return got
}

func TestForgotTellsNothing(t *testing.T) {
	o, k := stage(t)
	people := []string{"nobody@example.test", "carl@example.test", "off@example.test", "sso@example.test", "root@example.test"}
	person(t, k, "off", "beta", "role_tenant_viewer", "")
	person(t, k, "sso", "beta", "role_tenant_viewer", "")
	apitest.Exec(t, k, `UPDATE users SET enabled = false WHERE id = 'off'`, `UPDATE users SET auth_provider = 'oidc', oidc_connection_id = 'beta' WHERE id = 'sso'`)

	for _, email := range people {
		if got := forgets(t, o, k, email); got.status != 409 || got.Code != "NO_MAIL" {
			t.Errorf("%s without a mail server: %d %s", email, got.status, got.raw)
		}
	}
	letters := post(t, k)
	set(k, "NEXTAUTH_URL", "http://px.example")
	if got := forgets(t, o, k, "carl@example.test"); got.status != 409 || got.Code != "NO_MAIL" {
		t.Errorf("without https: %d %s", got.status, got.raw)
	}
	noMore(t, letters)
	set(k, "NEXTAUTH_URL", "https://px.example")

	first := forgets(t, o, k, people[0])
	if first.status != 202 || !strings.Contains(first.raw, "If this address has an account") {
		t.Errorf("%d %s", first.status, first.raw)
	}
	for _, email := range append(people, "CARL@example.test ") {
		if got := forgets(t, o, k, email); got.status != first.status || got.raw != first.raw || fmt.Sprint(got.header) != fmt.Sprint(first.header) {
			t.Errorf("%s: %d %s %v", email, got.status, got.raw, got.header)
		}
	}
	for _, email := range []string{"", "carl", "carl@example.test\\r\\nBcc: x@example.test"} {
		if got := forgets(t, o, k, email); got.status != 400 {
			t.Errorf("%q: %d %s", email, got.status, got.raw)
		}
	}

	// The answer does not wait for the look at the account.
	err := pgx.BeginFunc(t.Context(), k.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `LOCK TABLE users IN ACCESS EXCLUSIVE MODE`); err != nil {
			return err
		}
		done := make(chan told, 1)
		go func() { done <- stranger(t, k, o.forgot, `{"email":"boss@example.test"}`, nil) }()
		select {
		case got := <-done:
			if got.status != 202 {
				t.Errorf("%d %s", got.status, got.raw)
			}
		case <-time.After(5 * time.Second):
			t.Error("the answer waits for the account")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	o.after.Wait()
}

func TestForgotLetters(t *testing.T) {
	o, k := stage(t)
	letters := post(t, k)
	const (
		silent    = "none"
		linked    = "a link"
		elsewhere = "signs in elsewhere"
		high      = "not by mail"
	)
	apitest.Exec(t, k,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('looks', 'Looks', false, now(), now()), ('acts', 'Acts', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('looks', 'vm.view'), ('looks', 'storage.content'), ('looks', 'admin.audit'), ('looks', 'admin.users.view'), ('acts', 'vm.console')`)
	for name, tc := range map[string]struct {
		tenant, role, scope, sql string
		want                     string
	}{
		"of a tenant":                         {"beta", "role_tenant_viewer", "", "", linked},
		"an administrator of a tenant":        {"beta", "role_tenant_admin", "", "", linked},
		"disabled":                            {"beta", "role_tenant_viewer", "", `UPDATE users SET enabled = false WHERE id = 'x'`, silent},
		"a service account":                   {"beta", "role_tenant_viewer", "", `UPDATE users SET service_account = true WHERE id = 'x'`, silent},
		"of an identity provider":             {"default", "role_viewer", "", `UPDATE users SET auth_provider = 'oidc' WHERE id = 'x'`, elsewhere},
		"of that of a tenant":                 {"beta", "role_tenant_viewer", "", `UPDATE users SET auth_provider = 'oidc', oidc_connection_id = 'beta' WHERE id = 'x'`, elsewhere},
		"of a directory":                      {"default", "role_viewer", "", `UPDATE users SET auth_provider = 'ldap', password = 'x', local_login_allowed = true WHERE id = 'x'`, elsewhere},
		"a super admin":                       {"default", "role_super_admin", "", "", high},
		"a super admin elsewhere":             {"beta", "role_super_admin", "", "", high},
		"a provider admin":                    {"default", "role_provider_admin", "", "", high},
		"of the service desk":                 {"default", "looks", "", `INSERT INTO rbac_service_desk_assignments (id, user_id, role_id, granted_at) VALUES ('x', 'x', 'looks', now())`, high},
		"of the provider, who may look":       {"default", "looks", "", "", linked},
		"of the provider, who may do a thing": {"default", "acts", "", "", high},
		"of the provider, on one connection":  {"default", "acts", "c", "", high},
		"of the provider, not any more":       {"default", "acts", "", `UPDATE rbac_user_roles SET expires_at = '2020-01-01' WHERE user_id = 'x'`, linked},
		"of the provider, with a right alone": {"default", "looks", "", `INSERT INTO rbac_user_permissions (id, user_id, permission_id, scope_type, tenant_id, granted_at) VALUES ('x', 'x', 'vm.start', 'global', 'default', now())`, high},
	} {
		apitest.Exec(t, k, `DELETE FROM users WHERE id = 'x'`, `DELETE FROM audit_logs`)
		o.asked.by, o.forgotten.by = nil, nil
		person(t, k, "x", tc.tenant, tc.role, tc.scope)
		apitest.Exec(t, k, `UPDATE users SET password = 'known' WHERE id = 'x'`)
		if tc.sql != "" {
			apitest.Exec(t, k, tc.sql)
		}
		if got := forgets(t, o, k, "x@example.test"); got.status != 202 {
			t.Errorf("%s: %d %s", name, got.status, got.raw)
		}
		rows := one[string](t, k, `SELECT string_agg(tenant_id || ' ' || action || ' ' || status || ' ' || coalesce(details->>'answer', ''), ', ' ORDER BY action DESC) FROM audit_logs`)
		if tc.want == silent {
			noMore(t, letters)
			if rows != "default password_reset.request success none" {
				t.Errorf("%s: the log has %s", name, rows)
			}
			continue
		}
		l := next(t, letters)
		if l.to != "x@example.test" {
			t.Errorf("%s: to %s", name, l.to)
		}
		links := one[int](t, k, `SELECT count(*) FROM password_resets`)
		got := ""
		switch {
		case strings.Contains(l.text, passwordPage+"#"):
			got = linked
			token := tokenIn(t, l.text, passwordPage)
			if one[string](t, k, `SELECT token_hash || ' ' || password_print FROM password_resets WHERE user_id = 'x' AND abs(extract(epoch FROM expires_at - now() AT TIME ZONE 'UTC') - 3600) < 60`) != hashOf(token)+" "+signin.PasswordPrint("known") {
				t.Errorf("%s: another link is stored", name)
			}
		case strings.Contains(l.text, "no password can be set here"):
			got = elsewhere
		case strings.Contains(l.text, "a super admin"):
			got = high
		}
		if got != tc.want || links != map[bool]int{true: 1}[got == linked] {
			t.Errorf("%s: %q and %d links, want %q: %s", name, got, links, tc.want, l.text)
		}
		if want := fmt.Sprintf("default password_reset.request success %s, default password_reset.mail success ", map[string]string{linked: "link", elsewhere: "elsewhere", high: "administrator"}[got]); rows != want {
			t.Errorf("%s: the log has %s", name, rows)
		}
	}
	noMore(t, letters)

	// A letter that does not go out is in the log, and nowhere else.
	_, port := apitest.MailServer(t)
	mailTo(t, k, port, "starttls")
	apitest.Exec(t, k, `DELETE FROM audit_logs`)
	if got := forgets(t, o, k, "carl@example.test"); got.status != 202 || strings.Contains(got.raw, "STARTTLS") {
		t.Errorf("%d %s", got.status, got.raw)
	}
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE tenant_id = 'default' AND action = 'password_reset.mail' AND status = 'failure' AND resource_id = 'carl'`); n != 1 {
		t.Errorf("%d rows about the letter", n)
	}
}

func TestForgotLimits(t *testing.T) {
	o, k := stage(t)
	letters := post(t, k)
	rows := func() int {
		return one[int](t, k, `SELECT count(*) FROM audit_logs WHERE action = 'password_reset.request'`)
	}
	apitest.Exec(t, k, `UPDATE security_policies SET login_trusted_proxies = 2`)
	k.Audit.ForgetProxies()

	// Three letters to one address, from wherever they are asked for.
	stored := ""
	for n := range 5 {
		if got := forgets(t, o, k, "carl@example.test", "X-Forwarded-For", fmt.Sprint("192.0.2.", n)); got.status != 202 {
			t.Fatalf("%d %s", got.status, got.raw)
		}
		if n < 3 {
			stored = hashOf(tokenIn(t, next(t, letters).text, passwordPage))
		}
	}
	noMore(t, letters)
	if now := one[string](t, k, `SELECT token_hash FROM password_resets WHERE user_id = 'carl'`); now != stored {
		t.Error("the last link does not work any more")
	}
	if rows() != 3 {
		t.Errorf("%d rows", rows())
	}

	// Ten requests of one client.
	for n := range 10 {
		forgets(t, o, k, fmt.Sprintf("nobody%d@example.test", n), "X-Forwarded-For", "198.51.100.1")
	}
	if got := forgets(t, o, k, "bea@example.test", "X-Forwarded-For", "198.51.100.1"); got.status != 202 || rows() != 13 {
		t.Errorf("the eleventh: %d %s, %d rows", got.status, got.raw, rows())
	}
	noMore(t, letters)
	if forgets(t, o, k, "bea@example.test", "X-Forwarded-For", "198.51.100.2"); next(t, letters).to != "bea@example.test" {
		t.Error("another client gets no letter")
	}

	// When nobody knows the addresses of the clients, a stranger who asks for many
	// addresses stops the letter of nobody else, and does not fill the log.
	apitest.Exec(t, k, `UPDATE security_policies SET login_trusted_proxies = 0`, `DELETE FROM audit_logs`)
	k.Audit.ForgetProxies()
	for n := range 300 {
		if got := forgets(t, o, k, fmt.Sprintf("nobody%d@example.test", n)); got.status != 202 {
			t.Fatalf("%d %s", got.status, got.raw)
		}
	}
	if rows() != mostStrangers {
		t.Errorf("%d rows about nobody", rows())
	}
	if forgets(t, o, k, "boss@example.test"); next(t, letters).to != "boss@example.test" {
		t.Error("the letter of somebody else is stopped")
	}
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE resource_id = 'boss' AND action LIKE 'password_reset.%'`); n != 2 {
		t.Errorf("%d rows about it", n)
	}
	if len(o.forgotten.by) != 3 {
		t.Errorf("%d addresses are counted", len(o.forgotten.by))
	}
	// Nonsense leaves no row.
	before := rows()
	c := apitest.Call(t, k, `{"mail":"x"}`)
	c.R = audit.Attach(c.R)
	if got := answer(t, c, o.forgot(c)); got.status != 400 || rows() != before {
		t.Errorf("%d %s", got.status, got.raw)
	}
}
