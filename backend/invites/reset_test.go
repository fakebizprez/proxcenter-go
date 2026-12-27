package invites

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/signin"
)

const newPassword = "quite another one"

// linkFor asks for a link and takes it out of the letter.
func linkFor(t *testing.T, o *office, k *api.Kit, letters <-chan string, user string) string {
	t.Helper()
	o.asked.by, o.forgotten.by = nil, nil
	forgets(t, o, k, user+"@example.test")
	return tokenIn(t, next(t, letters).text, passwordPage)
}

func resets(t *testing.T, o *office, k *api.Kit, token, password string) told {
	t.Helper()
	got := stranger(t, k, o.reset, `{"token":"`+token+`","password":"`+password+`"}`, nil)
	o.after.Wait()
	return got
}

// whose asks for which account a link is.
func whose(t *testing.T, o *office, k *api.Kit, token string) told {
	t.Helper()
	return stranger(t, k, o.whose, "", nil, "X-Reset-Token", token)
}

func passwordIs(t *testing.T, k *api.Kit, user, password string) bool {
	t.Helper()
	return signin.CheckPassword(password, one[string](t, k, `SELECT coalesce(password, '') FROM users WHERE id = $1`, user))
}

func TestReset(t *testing.T) {
	o, k := stage(t)
	letters := post(t, k)
	apitest.Exec(t, k, `UPDATE users SET password = '`+signin.HashPassword(goodPassword)+`', totp_enabled = true, totp_secret_enc = 'x' WHERE id = 'carl'`)
	o.register(k)
	carl, bea := apitest.SignIn(t, k, "carl"), apitest.SignIn(t, k, "bea")
	if got := send(t, k, "GET", "/api/v1/invites", "", carl); got.status != 403 {
		t.Fatalf("carl is not signed in: %d %s", got.status, got.raw)
	}
	apitest.Exec(t, k,
		`INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at) VALUES ('k1', 'beta', 'k1', 'https://k', '', 'token', now())`,
		`INSERT INTO k8s_user_accesses (id, tenant_id, cluster_id, user_id, user_email, service_account, grants, issued_at, expires_at, updated_at) VALUES ('a', 'beta', 'k1', 'carl', '', '', '{}', now(), now() + interval '1 day', now())`,
		`INSERT INTO k8s_relay_tokens (id, tenant_id, cluster_id, user_id, user_email, token_hash, prefix, expires_at) VALUES ('r', 'beta', 'k1', 'carl', '', 'x', 'x', now() + interval '1 day')`,
		`INSERT INTO login_throttles (kind, key, failed_count, first_failed_at, last_failed_at, locked_until) VALUES ('account', 'carl@example.test', 9, now(), now(), now() + interval '1 day'), ('totp', 'carl', 9, now(), now(), now() + interval '1 day')`)

	token := linkFor(t, o, k, letters, "carl")
	// Whoever has a link hears whose password it sets, and nothing happens by that.
	for range 2 {
		if got := send(t, k, "GET", "/api/v1/auth/password/reset", "", nil, "X-Reset-Token", token); got.status != 200 || got.raw != `{"data":{"email":"carl@example.test"}}` || got.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("whose link it is: %d %s", got.status, got.raw)
		}
	}
	for name, tc := range map[string]struct{ password, code string }{"short": {"short", "PASSWORD_RULE"}, "the one they have": {goodPassword, "SAME_PASSWORD"}} {
		if got := resets(t, o, k, token, tc.password); got.status != 400 || got.Code != tc.code || !strings.Contains(got.raw, "fieldErrors") {
			t.Errorf("%s: %d %s", name, got.status, got.raw)
		}
	}
	got := resets(t, o, k, token, newPassword)
	if got.status != 200 || !strings.Contains(got.raw, `"email":"carl@example.test"`) || len(got.header.Values("Set-Cookie")) != 0 || !passwordIs(t, k, "carl", newPassword) {
		t.Fatalf("%d %s", got.status, got.raw)
	}
	if own, err := signin.IsOwnPassword(t.Context(), k.DB, "carl", one[string](t, k, `SELECT password FROM users WHERE id = 'carl'`), true); err != nil || !own {
		t.Errorf("the password is not theirs: %v", err)
	}
	if l := next(t, letters); l.to != "carl@example.test" || !strings.Contains(l.text, "was changed") || !strings.Contains(l.text, "API tokens") || strings.Contains(l.text, "#") {
		t.Errorf("%+v", l)
	}
	// Whoever was signed in is out, with their access to clusters. Nobody else is.
	if a, b := send(t, k, "GET", "/api/v1/invites", "", carl), send(t, k, "GET", "/api/v1/invites", "", bea); a.status != 401 || b.status != 200 {
		t.Errorf("carl gets %d and bea %d", a.status, b.status)
	}
	if n := one[int](t, k, `SELECT (SELECT count(*) FROM k8s_relay_tokens WHERE revoked_at IS NULL) + (SELECT count(*) FROM k8s_user_accesses WHERE state <> 'revoke_pending')`); n != 0 {
		t.Errorf("%d ways into the cluster are left", n)
	}
	// The second factor stays, and so does its lock. That of the password ends.
	if !one[bool](t, k, `SELECT totp_enabled AND totp_secret_enc = 'x' FROM users WHERE id = 'carl'`) || one[string](t, k, `SELECT string_agg(kind, ',') FROM login_throttles`) != "totp" {
		t.Error("the second factor changed, or the wrong lock is left")
	}
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE tenant_id = 'default' AND action = 'password_reset.done' AND status = 'success' AND resource_id = 'carl'`); n != 1 {
		t.Errorf("%d rows in the audit log", n)
	}
	if got := resets(t, o, k, token, "and one more of them"); got.status != 404 || got.Code != "LINK_UNUSABLE" || !passwordIs(t, k, "carl", newPassword) {
		t.Errorf("a second time: %d %s", got.status, got.raw)
	}
	if got := whose(t, o, k, token); got.status != 404 || got.Code != "LINK_UNUSABLE" {
		t.Errorf("a link that was used: %d %s", got.status, got.raw)
	}
}

// A link is dead as soon as anything about the account says so.
func TestResetRefuses(t *testing.T) {
	o, k := stage(t)
	letters := post(t, k)
	apitest.Exec(t, k, `INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('acts', 'Acts', false, now(), now())`, `INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('acts', 'vm.start')`)
	unknown := resets(t, o, k, "nobody has this", newPassword)
	if unknown.status != 404 || unknown.Code != "LINK_UNUSABLE" {
		t.Fatalf("%d %s", unknown.status, unknown.raw)
	}
	for name, sql := range map[string]string{
		"after an hour":                          `UPDATE password_resets SET expires_at = now() AT TIME ZONE 'UTC' - interval '1 second'`,
		"after a newer one":                      `UPDATE password_resets SET token_hash = 'another'`,
		"after another change":                   `UPDATE users SET password = 'another' WHERE id = 'x'`,
		"after the password went":                `UPDATE users SET password = NULL WHERE id = 'x'`,
		"of a disabled account":                  `UPDATE users SET enabled = false WHERE id = 'x'`,
		"of one that an identity provider has":   `UPDATE users SET auth_provider = 'oidc' WHERE id = 'x'`,
		"of one that a directory has":            `UPDATE users SET auth_provider = 'ldap' WHERE id = 'x'`,
		"of a super admin by now":                `UPDATE rbac_user_roles SET role_id = 'role_super_admin' WHERE user_id = 'x'`,
		"of a provider admin by now":             `UPDATE rbac_user_roles SET role_id = 'role_provider_admin' WHERE user_id = 'x'`,
		"of the service desk by now":             `INSERT INTO rbac_service_desk_assignments (id, user_id, role_id, granted_at) VALUES ('x', 'x', 'acts', now())`,
		"of one that does things for the others": `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('x', 'default', false, now()); INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('x2', 'x', 'acts', 'global', 'default', now())`,
	} {
		apitest.Exec(t, k, `DELETE FROM users WHERE id = 'x'`)
		person(t, k, "x", "beta", "role_tenant_viewer", "")
		apitest.Exec(t, k, `UPDATE users SET password = '`+signin.HashPassword(goodPassword)+`' WHERE id = 'x'`)
		token := linkFor(t, o, k, letters, "x")
		apitest.Exec(t, k, sql)
		o.guesses.by = nil
		if got := whose(t, o, k, token); got.status != unknown.status || got.raw != unknown.raw {
			t.Errorf("%s: whose link it is: %d %s", name, got.status, got.raw)
		}
		apitest.Exec(t, k, `DELETE FROM audit_logs`)
		before := one[string](t, k, `SELECT coalesce(password, '') FROM users WHERE id = 'x'`)
		if got := resets(t, o, k, token, newPassword); got.status != unknown.status || got.raw != unknown.raw {
			t.Errorf("%s: %d %s", name, got.status, got.raw)
		}
		if one[string](t, k, `SELECT coalesce(password, '') FROM users WHERE id = 'x'`) != before {
			t.Errorf("%s: it changed the password", name)
		}
		if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE tenant_id = 'default' AND action = 'password_reset.done' AND status = 'failure' AND error_message <> ''`); n != 1 {
			t.Errorf("%s: %d rows in the audit log", name, n)
		}
	}
	noMore(t, letters)

	// The rows about one link have an end.
	apitest.Exec(t, k, `UPDATE users SET password = '`+signin.HashPassword(goodPassword)+`' WHERE id = 'carl'`)
	dead := linkFor(t, o, k, letters, "carl")
	apitest.Exec(t, k, `UPDATE users SET password = 'another' WHERE id = 'carl'`, `DELETE FROM audit_logs`)
	for range mostRefusals + 10 {
		if got := resets(t, o, k, dead, newPassword); got.status != unknown.status || got.raw != unknown.raw {
			t.Fatalf("a dead link: %d %s", got.status, got.raw)
		}
	}
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs`); n != mostRefusals {
		t.Errorf("%d rows about one dead link", n)
	}

	// Wrong tokens count together with those of invitations.
	o.guesses.by = nil
	for range mostGuesses {
		look(t, o, k, "wrong")
	}
	rows := one[int](t, k, `SELECT count(*) FROM audit_logs`)
	if got := resets(t, o, k, "wrong", newPassword); got.status != http.StatusTooManyRequests || got.header.Get("Retry-After") == "" || one[int](t, k, `SELECT count(*) FROM audit_logs`) != rows {
		t.Errorf("over the limit: %d %s", got.status, got.raw)
	}
	if got := whose(t, o, k, "wrong"); got.status != http.StatusTooManyRequests || got.header.Get("Retry-After") == "" || one[int](t, k, `SELECT count(*) FROM audit_logs`) != rows {
		t.Errorf("whose link it is, over the limit: %d %s", got.status, got.raw)
	}
	apitest.Exec(t, k, `UPDATE users SET password = '`+signin.HashPassword(goodPassword)+`' WHERE id = 'carl'`)
	right := linkFor(t, o, k, letters, "carl")
	if got := whose(t, o, k, right); got.status != 200 {
		t.Errorf("whose link it is, a right one over the limit: %d %s", got.status, got.raw)
	}
	if got := resets(t, o, k, right, newPassword); got.status != 200 {
		t.Errorf("a right one over the limit: %d %s", got.status, got.raw)
	}
}

// The letter is the way out for somebody whose password another person set.
func TestResetThenJoin(t *testing.T) {
	o, k := stage(t)
	token, _ := invited(t, o, k, "boss", "acme", `{"email":"carl@example.test","role":"role_tenant_viewer"}`)
	letters := post(t, k)
	apitest.Exec(t, k, `UPDATE users SET password = '`+signin.HashPassword("known to bea")+`' WHERE id = 'carl'`)
	if got := join(t, o, k, token, apitest.SignIn(t, k, "carl")); got.Code != "PASSWORD_NOT_OWN" {
		t.Fatalf("%d %s", got.status, got.raw)
	}
	link := linkFor(t, o, k, letters, "carl")
	if got := resets(t, o, k, link, "known to bea"); got.status != 400 || got.Code != "SAME_PASSWORD" {
		t.Errorf("the password that bea knows: %d %s", got.status, got.raw)
	}
	if got := resets(t, o, k, link, newPassword); got.status != 200 {
		t.Fatalf("%d %s", got.status, got.raw)
	}
	if got := join(t, o, k, token, apitest.SignIn(t, k, "carl")); got.status != 200 || tenantsOf(t, k, "carl") != "acme beta*" {
		t.Errorf("after the letter: %d %s", got.status, got.raw)
	}
}

// The answer that a password is the present one is a hint to whoever got hold of
// a link. A wrong guess sets the password and so ends the link, but many at once
// would all be compared before the first of them does.
func TestResetGuesses(t *testing.T) {
	o, k := stage(t)
	letters := post(t, k)
	apitest.Exec(t, k, `UPDATE users SET password = '`+signin.HashPassword(goodPassword)+`' WHERE id = 'carl'`)
	token := linkFor(t, o, k, letters, "carl")
	guess := func(password string) told {
		return stranger(t, k, o.reset, `{"token":"`+token+`","password":"`+password+`"}`, nil)
	}
	for n := range mostGuessed - 2 {
		if got := guess(goodPassword); got.status != 400 || got.Code != "SAME_PASSWORD" {
			t.Fatalf("guess %d: %d %s", n, got.status, got.raw)
		}
	}
	done := make(chan told, 2)
	if err := pgx.BeginFunc(t.Context(), k.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `SELECT 1 FROM users WHERE id = 'carl' FOR UPDATE`); err != nil {
			return err
		}
		for n := range cap(done) {
			go func() { done <- guess(fmt.Sprint("a wrong guess ", n)) }()
		}
		for one[int](t, k, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`) < cap(done) {
			time.Sleep(5 * time.Millisecond)
		}
		if got := guess(goodPassword); got.status != http.StatusTooManyRequests || got.Code != "TOO_OFTEN" || got.header.Get("Retry-After") == "" {
			t.Errorf("one more while they wait: %d %s", got.status, got.raw)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if a, b := <-done, <-done; a.status+b.status != 200+404 {
		t.Errorf("the wrong guesses: %d %s, %d %s", a.status, a.raw, b.status, b.raw)
	}
	o.after.Wait()
	if !passwordIs(t, k, "carl", "a wrong guess 0") && !passwordIs(t, k, "carl", "a wrong guess 1") {
		t.Error("the password is another one")
	}
	if got := guess(goodPassword); got.status != 404 {
		t.Errorf("the link after a wrong guess: %d %s", got.status, got.raw)
	}
}

func TestResetOnce(t *testing.T) {
	o, k := stage(t)
	letters := post(t, k)
	apitest.Exec(t, k, `UPDATE users SET password = '`+signin.HashPassword(goodPassword)+`' WHERE id = 'carl'`)
	token := linkFor(t, o, k, letters, "carl")
	done := make(chan told, 4)
	for n := range cap(done) {
		go func() {
			done <- stranger(t, k, o.reset, fmt.Sprintf(`{"token":"%s","password":"%s %d"}`, token, newPassword, n), nil)
		}()
	}
	worked := 0
	for range cap(done) {
		if a := <-done; a.status == 200 {
			worked++
		} else if a.status != 404 {
			t.Errorf("%d %s", a.status, a.raw)
		}
	}
	o.after.Wait()
	next(t, letters)
	noMore(t, letters)
	if worked != 1 {
		t.Errorf("%d of them worked", worked)
	}

	// An administrator who sets a password at that moment was first.
	token = linkFor(t, o, k, letters, "carl")
	var got told
	_ = apitest.Behind(t, k, []string{`UPDATE users SET password = 'by hand' WHERE id = 'carl'`}, func() error {
		got = resets(t, o, k, token, "a third password")
		return nil
	})
	if got.status != 404 || one[string](t, k, `SELECT password FROM users WHERE id = 'carl'`) != "by hand" {
		t.Errorf("a change at that moment: %d %s", got.status, got.raw)
	}
}

func TestPasswordRequests(t *testing.T) {
	o, k := stage(t)
	letters := post(t, k)
	var log bytes.Buffer
	k.Log = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	o.register(k)
	const path = "/api/v1/auth/password"
	unkeptAnswer(t, "forgot", send(t, k, "POST", path+"/forgot", `{"email":"carl@example.test"}`, nil), 202)
	token := tokenIn(t, next(t, letters).text, passwordPage)
	unkeptAnswer(t, "a bad password", send(t, k, "POST", path+"/reset", `{"token":"`+token+`","password":"secret1"}`, nil), 400)
	unkeptAnswer(t, "a wrong field", send(t, k, "POST", path+"/reset", `{"link":"`+token+`","new":"secret22"}`, nil), 400)
	// What the form gets wrong leaves no row, because anybody with a link can send it.
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE action = 'password_reset.done'`); n != 0 {
		t.Errorf("%d rows about forms", n)
	}
	for _, at := range []string{"/forgot", "/reset"} {
		if got := send(t, k, "POST", path+at, `{}`, nil, "Origin", "https://evil.test"); got.status != 403 || got.Code != "CROSS_ORIGIN_REQUEST" {
			t.Errorf("%s from another site: %d %s", at, got.status, got.raw)
		}
	}
	unkeptAnswer(t, "reset", send(t, k, "POST", path+"/reset", `{"token":"`+token+`","password":"secret333"}`, nil), 200)
	next(t, letters)
	unkeptAnswer(t, "an old link", send(t, k, "POST", path+"/reset", `{"token":"`+token+`","password":"secret4444"}`, nil), 404)
	o.after.Wait()
	leaks(t, k, log.String(), token, "secret1", "secret22", "secret333", "secret4444")
}
