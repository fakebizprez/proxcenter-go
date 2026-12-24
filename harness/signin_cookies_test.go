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

// Node still serves the pages, so it must take the cookies Go hands out. That
// Go takes Node's is tested in backend/session, with tokens NextAuth made.
func TestNodeTakesGoCookies(t *testing.T) {
	s := NewLab(t).Start(t, "go", goServer)
	addPeople(t, s, siPerson{id: "ann", role: "role_viewer"})
	for _, step := range []Step{csrfStep("ann"), logIn("ann signs in", "ann", "ann", password, 200)} {
		if got := s.Run(t, step); got["status"] != 200 {
			t.Fatalf("%s: %s", step.Name, encode(got))
		}
	}
	ask := func(client *http.Client, path string) (int, string) {
		client = &http.Client{Jar: client.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, err := client.Get(s.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode, res.Header.Get("Location")
	}
	if status, to := ask(s.client("ann"), "/home"); status != 200 {
		t.Errorf("a page answers %d and sends ann to %q", status, to)
	}
	if status, to := ask(&http.Client{}, "/home"); status/100 != 3 || !strings.Contains(to, "/login") {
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
		cmd.Dir = frontend()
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
