package invites

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// send makes a whole request, with every check in front of the route.
func send(t *testing.T, k *api.Kit, method, path, body string, cookie *http.Cookie, header ...string) told {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	k.Answer(w, r)
	got := told{status: w.Code, raw: w.Body.String(), header: w.Header()}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("%s %s: %d %q", method, path, w.Code, w.Body)
	}
	return got
}

// leaks looks for secrets in the audit log and in the log of the server.
func leaks(t *testing.T, k *api.Kit, log string, secrets ...string) {
	t.Helper()
	rows := one[string](t, k, `SELECT coalesce(string_agg(a::text, E'\n'), '') FROM audit_logs a`)
	if rows == "" {
		t.Error("the audit log is empty")
	}
	for _, s := range secrets {
		if s == "" || strings.Contains(rows, s) || strings.Contains(log, s) {
			t.Errorf("%q is in a log:\n%s\n%s", s, rows, log)
		}
	}
}

func unkeptAnswer(t *testing.T, what string, got told, status int) {
	t.Helper()
	if got.status != status || got.header.Get("Cache-Control") != "no-store" {
		t.Errorf("%s: %d %s, Cache-Control %q", what, got.status, got.raw, got.header.Get("Cache-Control"))
	}
}

func TestInviteRequests(t *testing.T) {
	o, k := stage(t)
	var log bytes.Buffer
	k.Log = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	o.register(k)
	boss := apitest.SignIn(t, k, "boss")
	const path = "/api/v1/invites"

	made := send(t, k, "POST", path, `{"email":"new@example.test","role":"role_tenant_viewer"}`, boss)
	unkeptAnswer(t, "POST", made, 201)
	first, id := tokenIn(t, made.Link, invitePage), made.invite(t).ID
	unkeptAnswer(t, "GET", send(t, k, "GET", path, "", boss), 200)
	again := send(t, k, "POST", path+"/"+id+"/resend", "", boss)
	unkeptAnswer(t, "resend", again, 200)
	token := tokenIn(t, again.Link, invitePage)
	unkeptAnswer(t, "a look", send(t, k, "GET", path+"/accept", "", nil, tokenHeader, token), 200)
	unkeptAnswer(t, "a look with an old link", send(t, k, "GET", path+"/accept", "", nil, tokenHeader, first), 404)
	unkeptAnswer(t, "a bad password", send(t, k, "POST", path+"/accept", `{"token":"`+token+`","name":"Ann","password":"secret1"}`, nil), 400)
	// Also when a page puts them into the wrong field.
	unkeptAnswer(t, "a wrong field", send(t, k, "POST", path+"/accept", `{"link":"`+token+`","new":"secret22"}`, nil), 400)
	unkeptAnswer(t, "an old link", send(t, k, "POST", path+"/accept", `{"token":"`+first+`","name":"Ann","password":"secret333"}`, nil), 404)
	unkeptAnswer(t, "nobody is signed in", send(t, k, "POST", path+"/accept", `{"token":"`+token+`"}`, nil), 401)
	unkeptAnswer(t, "another account", send(t, k, "POST", path+"/accept", `{"token":"`+token+`"}`, boss), 403)
	unkeptAnswer(t, "an account", send(t, k, "POST", path+"/accept", `{"token":"`+token+`","name":"Ann","password":"secret4444"}`, nil), 200)
	unkeptAnswer(t, "DELETE", send(t, k, "DELETE", path+"/"+id, "", boss), 409)
	leaks(t, k, log.String(), token, first, "secret1", "secret22", "secret333", "secret4444")

	// Nothing from another site.
	for method, at := range map[string]string{"POST": path, "POST ": path + "/accept", "POST  ": path + "/" + id + "/resend", "DELETE": path + "/" + id} {
		if got := send(t, k, strings.TrimSpace(method), at, `{}`, boss, "Origin", "https://evil.test"); got.status != 403 || got.Code != "CROSS_ORIGIN_REQUEST" {
			t.Errorf("%s %s from another site: %d %s", method, at, got.status, got.raw)
		}
	}
	// No API token, whatever it may do.
	_, secret, err := k.Tokens.Create(t.Context(), "acme", apitoken.Request{Name: "all", Scopes: []string{"users:write", "rbac:write"}, Connections: principal.Connections{All: true}}, "boss", "")
	if err != nil {
		t.Fatal(err)
	}
	for method, at := range map[string]string{"GET": path, "POST": path, "POST ": path + "/" + id + "/resend", "DELETE": path + "/" + id} {
		if got := send(t, k, strings.TrimSpace(method), at, `{"email":"x@example.test","role":"role_tenant_viewer"}`, nil, "Authorization", "Bearer "+secret); got.status < 400 || got.status >= 500 {
			t.Errorf("%s %s with an API token: %d %s", method, at, got.status, got.raw)
		}
	}
	if n := one[int](t, k, `SELECT count(*) FROM invites`); n != 1 {
		t.Errorf("%d invitations", n)
	}
	// What anybody can send does not fill the log.
	o.guesses.by = nil
	apitest.Exec(t, k, `DELETE FROM audit_logs`)
	rows := func() int { return one[int](t, k, `SELECT count(*) FROM audit_logs`) }
	for n := range mostGuesses + 5 {
		want := 404
		if n >= mostGuesses {
			want = 429
		}
		unkeptAnswer(t, "a guess", send(t, k, "POST", path+"/accept", `{"token":"wrong"}`, nil), want)
		unkeptAnswer(t, "nonsense", send(t, k, "POST", path+"/accept", `{"tokens":"wrong"}`, nil), 400)
	}
	if rows() != mostGuesses {
		t.Errorf("%d rows after many guesses", rows())
	}
	late := tokenIn(t, send(t, k, "POST", path, `{"email":"late@example.test","role":"role_tenant_viewer"}`, boss).Link, invitePage)
	apitest.Exec(t, k, `UPDATE users SET enabled = false WHERE id = 'boss'`, `DELETE FROM audit_logs`)
	for range 3 {
		unkeptAnswer(t, "the inviter left", send(t, k, "POST", path+"/accept", `{"token":"`+late+`","name":"Ann","password":"`+goodPassword+`"}`, nil), 404)
	}
	if rows() != 1 {
		t.Errorf("%d rows about one reason", rows())
	}
	apitest.Exec(t, k, `UPDATE users SET enabled = true WHERE id = 'boss'`, `UPDATE invites SET problem = ''`, `DELETE FROM audit_logs`)
	for _, form := range []string{`"name":"","password":"x"`, `"name":"Ann","password":"x"`} {
		unkeptAnswer(t, "a bad form with a right link", send(t, k, "POST", path+"/accept", `{"token":"`+late+`",`+form+`}`, nil), 400)
	}
	if rows() != 0 {
		t.Errorf("%d rows about forms", rows())
	}
	// Here no password can be set, whoever asks.
	apitest.Exec(t, k, `INSERT INTO oidc_config (id, tenant_id, client_id, enabled, issuer_url, created_at, updated_at) VALUES ('acme', 'acme', 'cid', true, 'https://idp', now(), now())`)
	for range mostRefusals + 5 {
		unkeptAnswer(t, "a password where there is none", send(t, k, "POST", path+"/accept", `{"token":"`+late+`","name":"Ann","password":"`+goodPassword+`"}`, nil), 409)
	}
	if rows() != mostRefusals {
		t.Errorf("%d rows about a password where there is none", rows())
	}
	// A body has an end.
	if got := send(t, k, "POST", path+"/accept", `{"token":"`+strings.Repeat("a", longest)+`"}`, nil); got.status != 400 {
		t.Errorf("a long body: %d", got.status)
	}
}
