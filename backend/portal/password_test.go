package portal

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// TestPasswordAnswers has every answer of POST /api/v1/auth/password, as
// docs/portal.md describes it.
func TestPasswordAnswers(t *testing.T) {
	const old, next = "the-old-one", "the-new-one"
	var (
		status int
		body   string
		after  string
		sent   map[string]string
		factor = "false"
	)
	s := newStage(t, real()...)
	s.says("GET", "/api/auth/session", 200, `{"user":{"id":"ann","email":"ann@example.test","name":"Ann","authProvider":"credentials"}}`)
	s.says("GET", "/api/v1/auth/me/tenants", 200, `{"data":[{"id":"acme","name":"Acme","operatingModel":"iaas"}],"currentTenantId":"acme"}`)
	s.says("GET", "/api/v1/rbac/effective", 200, `{"data":{"permission_details":[]}}`)
	s.route("GET", "/api/v1/auth/2fa/status", func(c *api.Call) error {
		return c.JSON(200, json.RawMessage(`{"data":{"enabled":`+factor+`,"passwordRequired":true}}`))
	})
	s.route("POST", "/api/v1/auth/password", func(c *api.Call) error {
		sent = nil
		if err := json.NewDecoder(c.R.Body).Decode(&sent); err != nil {
			t.Error(err)
		}
		if after != "" {
			c.W.Header().Set("Retry-After", after)
		}
		c.W.WriteHeader(status)
		_, _ = io.WriteString(c.W, body)
		return nil
	})
	change := func(values ...string) (int, string, http.Header) {
		t.Helper()
		form := url.Values{"tenant": {"acme"}, "password": {old}, "new": {next}, "repeat": {next}}
		for i := 0; i < len(values); i += 2 {
			form.Set(values[i], values[i+1])
		}
		w := s.visits("/portal/account/password", form)
		if page := w.Body.String(); strings.Contains(page, old) || strings.Contains(page, next) {
			t.Errorf("the page has a password: %s", page)
		}
		return w.Code, w.Body.String(), w.Header()
	}

	if page := s.visits("/portal/account/password", nil).Body.String(); strings.Contains(page, `name="totpCode"`) {
		t.Error("the page asks for a code that nobody has")
	}
	for name, tt := range map[string]struct {
		status      int
		body, after string
		has         []string
	}{
		"wrong":      {status: 403, body: `{"error":"The password or the code is wrong.","code":"WRONG_PASSWORD"}`, has: []string{"The password or the code is wrong.", `name="new"`}},
		"the rule":   {status: 400, body: `{"error":"x","code":"PASSWORD_RULE","details":{"formErrors":[],"fieldErrors":{"new":["The password needs at least 12 characters."]}}}`, has: []string{`id="new-e">The password needs at least 12 characters.`}},
		"the same":   {status: 400, body: `{"error":"x","code":"SAME_PASSWORD","details":{"formErrors":[],"fieldErrors":{"new":["Choose another password than the one you have."]}}}`, has: []string{`id="new-e">Choose another password`}},
		"no code":    {status: 400, body: `{"error":"Enter a code of your second factor as well.","code":"TOTP_REQUIRED"}`, has: []string{"Enter a code of your second factor as well."}},
		"too often":  {status: 429, body: `{"error":"Too many wrong tries. Try again later.","code":"TOO_OFTEN"}`, after: "600", has: []string{"Wait 10 minutes"}},
		"elsewhere":  {status: 409, body: `{"error":"You sign in through an identity provider, so your password is changed there.","code":"PASSWORD_ELSEWHERE"}`, has: []string{"<h1>The place where you sign in keeps your password</h1>", "Nothing was changed."}},
		"meanwhile":  {status: 409, body: `{"error":"The password was changed at this moment.","code":"PASSWORD_CHANGED"}`, has: []string{"<h1>The password was changed at this moment", "Nothing was changed."}},
		"no session": {status: 401, body: `{"error":"Unauthorized"}`},
	} {
		status, body, after = tt.status, tt.body, tt.after
		code, page, header := change()
		if name == "no session" {
			if code != http.StatusSeeOther || !strings.HasPrefix(header.Get("Location"), "/portal/sign-in") {
				t.Errorf("%s: %d %v", name, code, header)
			}
			continue
		}
		if code != tt.status {
			t.Errorf("%s: %d", name, code)
		}
		for _, text := range tt.has {
			if !strings.Contains(page, text) {
				t.Errorf("%s: %q is missing in %s", name, text, page)
			}
		}
	}

	status, body, after, factor = 200, `{"data":{"ok":true,"sessionsEnded":2}}`, "", "true"
	sent = nil
	if code, page, _ := change("repeat", "something else"); code != 422 || sent != nil || !strings.Contains(page, `id="repeat-e">These two are not the same.`) {
		t.Errorf("two passwords: %d, sent %v, %s", code, sent, page)
	}
	if page := s.visits("/portal/account/password", nil).Body.String(); !strings.Contains(page, `name="totpCode"`) {
		t.Error("the page does not ask for the code")
	}
	code, page, header := change("totpCode", "123 456")
	if code != http.StatusSeeOther || header.Get("Location") != "/portal/account" || sent["password"] != old || sent["new"] != next || sent["totpCode"] != "123456" || len(sent) != 3 {
		t.Errorf("%d %s, sent %v, %s", code, header.Get("Location"), sent, page)
	}
}
