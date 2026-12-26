package signin

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestChangeOwnPassword(t *testing.T) {
	k, own := ownStage(t)
	var log bytes.Buffer
	k.Log = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	Register(k)
	apitest.Exec(t, k, `UPDATE users SET password = '`+HashPassword("first password")+`' WHERE id = 'ann'`,
		`INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at) VALUES ('k1', 'default', 'k1', 'https://k', '', 'token', now())`,
		`INSERT INTO k8s_relay_tokens (id, tenant_id, cluster_id, user_id, user_email, token_hash, prefix, expires_at) VALUES ('r', 'default', 'k1', 'ann', '', 'x', 'x', now() + interval '1 day')`)
	here, there, root := apitest.SignIn(t, k, "ann"), apitest.SignIn(t, k, "ann"), apitest.SignIn(t, k, "root")

	type told struct {
		status int
		raw    string
		header http.Header
		Code   string
	}
	ask := func(cookie *http.Cookie, method, path, body string) (a told) {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		k.Answer(w, r)
		if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
			t.Fatalf("%d %q", w.Code, w.Body)
		}
		a.status, a.raw, a.header = w.Code, w.Body.String(), w.Header()
		return a
	}
	change := func(cookie *http.Cookie, old, code, next string) told {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"password": old, "totpCode": code, "new": next})
		return ask(cookie, "POST", "/api/v1/auth/password", string(body))
	}
	alive := func(cookie *http.Cookie) bool {
		return ask(cookie, "GET", "/api/v1/auth/2fa/status", "").status == 200
	}
	expect := func(what string, a told, status int, code string) {
		t.Helper()
		if a.status != status || a.Code != code {
			t.Errorf("%s: %d %s", what, a.status, a.raw)
		}
	}

	expect("nobody is signed in", change(nil, "first password", "", "second password"), 401, "")
	expect("a short one", change(here, "first password", "", "short"), 400, "PASSWORD_RULE")
	expect("the same", change(here, "first password", "", "first password"), 400, "SAME_PASSWORD")
	expect("a wrong one", change(here, "not the password", "", "second password"), 403, "WRONG_PASSWORD")
	// A stolen session must not find out the password by naming it as the new one.
	expect("a guess in the wrong place", change(here, "not the password", "", "first password"), 403, "WRONG_PASSWORD")
	expect("nonsense", ask(here, "POST", "/api/v1/auth/password", `{"passwort":"first password"}`), 400, "")
	if own("ann") || !alive(there) {
		t.Error("a refusal changed something")
	}

	expect("the right one", change(here, "first password", "", "second password"), 200, "")
	if !CheckPassword("second password", hashOfUser(t, k, "ann")) || !own("ann") || mailedPassword(t, k, "ann") {
		t.Error("the new password is not stored as hers, or as one that came with a letter")
	}
	if !alive(here) || alive(there) || !alive(root) {
		t.Errorf("this session %v, the other one %v, that of root %v", alive(here), alive(there), alive(root))
	}
	var tokens, rows int
	if err := k.DB.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM k8s_relay_tokens WHERE revoked_at IS NULL), (SELECT count(*) FROM audit_logs WHERE action = 'password_changed' AND status = 'success' AND user_id = 'ann')`).Scan(&tokens, &rows); err != nil || tokens != 0 || rows != 1 {
		t.Errorf("%d tokens for clusters, %d rows: %v", tokens, rows, err)
	}

	// With a second factor.
	secret := newSecret()
	sealed, err := k.Keys.Encrypt(secret)
	if err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, `UPDATE users SET totp_enabled = true, totp_secret_enc = '`+sealed+`' WHERE id = 'ann'`)
	key, err := base32Text.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	now := func() string { return code(key, time.Now().Unix()/30) }
	expect("no code", change(here, "second password", "", "third password"), 400, "TOTP_REQUIRED")
	expect("a wrong code", change(here, "second password", "abc", "third password"), 403, "WRONG_PASSWORD")
	expect("a right code and a wrong password", change(here, "not the password", now(), "third password"), 403, "WRONG_PASSWORD")
	// She knew a password that came with a letter, so the next one is as good.
	apitest.Exec(t, k, `UPDATE own_passwords SET mailed = true`)
	expect("both", change(here, "second password", now(), "third password"), 200, "")
	if !mailedPassword(t, k, "ann") {
		t.Error("the next password does not go back to the letter")
	}

	// An account that something else signs in.
	apitest.Exec(t, k, `UPDATE users SET auth_provider = 'oidc' WHERE id = 'ann'`)
	expect("of an identity provider", change(here, "third password", now(), "fourth password"), 409, "PASSWORD_ELSEWHERE")
	apitest.Exec(t, k, `UPDATE users SET auth_provider = 'credentials', totp_enabled = false WHERE id = 'ann'`)

	// Another password in between breaks the chain back to the letter.
	apitest.Exec(t, k, `UPDATE users SET password = '`+HashPassword("known to root")+`' WHERE id = 'ann'`)
	expect("one that root set", change(here, "known to root", "", "third password"), 200, "")
	if !own("ann") || mailedPassword(t, k, "ann") {
		t.Error("a password after one that root set goes back to the letter")
	}

	// Guessing ends, also with the right one.
	apitest.Exec(t, k, `DELETE FROM login_throttles`)
	for range maxCodes {
		expect("a guess", change(here, "not the password", "", "fourth password"), 403, "WRONG_PASSWORD")
	}
	a := change(here, "third password", "", "fourth password")
	expect("locked", a, 429, "TOO_OFTEN")
	if a.header.Get("Retry-After") == "" {
		t.Error("nobody learns for how long")
	}

	// The key "new" names no secret, so the body must stay out of the row.
	var all string
	if err := k.DB.QueryRow(t.Context(), `SELECT string_agg(a::text, E'\n') FROM audit_logs a`).Scan(&all); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"first password", "second password", "third password", "fourth password", "not the password"} {
		if strings.Contains(all, s) || strings.Contains(log.String(), s) {
			t.Errorf("%q is in a log", s)
		}
	}
}

// An administrator sets another password while somebody changes their own.
func TestPasswordChangesDuringChange(t *testing.T) {
	k, own := ownStage(t)
	Register(k)
	apitest.Exec(t, k, `UPDATE users SET password = '`+HashPassword("first password")+`' WHERE id = 'ann'`)
	here := apitest.SignIn(t, k, "ann")
	w := httptest.NewRecorder()
	_ = apitest.Behind(t, k, []string{`UPDATE users SET password = 'by root' WHERE id = 'ann'`}, func() error {
		r := httptest.NewRequest("POST", "/api/v1/auth/password", strings.NewReader(`{"password":"first password","new":"second password"}`))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(here)
		k.Answer(w, r)
		return nil
	})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "PASSWORD_CHANGED") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if got := hashOfUser(t, k, "ann"); got != "by root" || own("ann") {
		t.Errorf("the password of the administrator is gone: %s, her own %v", got, own("ann"))
	}
}
