package harness

import (
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/session"
)

// The original takes the cookies Go hands out, so an installation can go back to
// it without a new sign-in. That Go takes Node's is tested in backend/session,
// with tokens NextAuth made.
func TestNodeTakesGoCookies(t *testing.T) {
	s := NewLab(t).Original().Start(t, "go", goServer)
	addPeople(t, s, siPerson{id: "ann", role: "role_viewer"})
	for _, step := range []Step{csrfStep("ann"), logIn("ann signs in", "ann", "ann", password, 200)} {
		if got := s.Run(t, step); got["status"] != 200 {
			t.Fatalf("%s: %s", step.Name, encode(got))
		}
	}
	at, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	cookies := s.client("ann").Jar.Cookies(at)
	for end := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) { // Go was up first
		if res, err := http.Get(s.node + "/api/health"); err == nil {
			_ = res.Body.Close()
			break
		} else if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	ask := func(cookies []*http.Cookie, path string) (int, string) {
		r, err := http.NewRequest(http.MethodGet, s.node+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode, res.Header.Get("Location")
	}
	if status, to := ask(cookies, "/home"); status != 200 {
		t.Errorf("a page answers %d and sends ann to %q", status, to)
	}
	if status, to := ask(nil, "/home"); status/100 != 3 || !strings.Contains(to, "/login") {
		t.Errorf("a page answers a visitor with %d and %q", status, to)
	}
}

// NextAuth itself opens what Go seals.
func TestNextAuthOpensGoTokens(t *testing.T) {
	sessions, err := session.New(nil, nil, session.Config{Secret: sessionSecret})
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("long ", 1000)
	for _, purpose := range []string{"", "next-auth.state", "__Secure-next-auth.pkce.code_verifier"} {
		token, err := sessions.Seal(purpose, map[string]any{"id": "ann", "value": long}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("node", "-e", `require("next-auth/jwt").decode({token: process.argv[1], secret: process.argv[2], salt: process.argv[3]})
			.then(c => process.stdout.write(new URLSearchParams({id: c.id, value: c.value, life: c.exp - c.iat}).toString()))`, token, sessionSecret, purpose)
		cmd.Dir = app()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%q: %v: %s", purpose, err, out)
		}
		got, _ := url.ParseQuery(string(out))
		if got.Get("id") != "ann" || got.Get("value") != long || got.Get("life") != "3600" {
			t.Errorf("%q: %.200s", purpose, out)
		}
	}
}
