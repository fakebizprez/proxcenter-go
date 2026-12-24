package client

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/backend/server"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

const setupToken, password = "setup-token", "correct-horse-9"

// realServer starts the Go server behind HTTPS.
func realServer(t *testing.T) *httptest.Server {
	t.Helper()
	out := httptest.NewUnstartedServer(nil)
	env := map[string]string{"APP_SECRET": "unit-secret", "NEXTAUTH_SECRET": "unit-secret", "PROXCENTER_SETUP_TOKEN": setupToken, "NEXTAUTH_URL": "https://" + out.Listener.Addr().String()}
	log := slog.New(slog.NewTextHandler(t.Output(), nil))
	db := pgtest.New(t)
	if err := seed.Run(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	s, err := server.New(server.Config{NodeURL: "http://127.0.0.1:1", Getenv: func(k string) string { return env[k] }}, db, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	wait := s.Run(ctx, log)
	out.Config.Handler = s
	out.StartTLS()
	t.Cleanup(func() { out.Close(); cancel(); wait(); s.Close() })
	return out
}

func trusted(t *testing.T, s *httptest.Server) *Client {
	t.Helper()
	c, err := New(s.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	var no *Untrusted
	if _, err := c.NeedsSetup(t.Context()); !errors.As(err, &no) {
		t.Fatalf("a certificate nobody vouches for: %v", err)
	}
	if c, err = New(s.URL, no.Fingerprint); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSignIn(t *testing.T) {
	s := realServer(t)
	c, ctx := trusted(t, s), t.Context()
	if needed, err := c.NeedsSetup(ctx); err != nil || !needed {
		t.Fatalf("a new server: %v %v", needed, err)
	}
	if err := c.Setup(ctx, "wrong", "Ada", "ada@example.test", password); err == nil {
		t.Error("a wrong token made the first user")
	}
	if err := c.Setup(ctx, setupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if o, err := c.Options(ctx); err != nil || !o.Local || o.SSO {
		t.Errorf("options %+v %v", o, err)
	}
	if u, err := c.User(ctx); u != nil || err != nil {
		t.Errorf("before the sign-in: %+v %v", u, err)
	}
	if _, err := Get[any](ctx, c, "/api/v1/inventory"); !SignedOut(err) {
		t.Errorf("the inventory without a sign-in: %v", err)
	}
	var no *Error
	if _, err := c.SignIn(ctx, "ada@example.test", "nope", ""); !errors.As(err, &no) || no.Message != "Invalid credentials" {
		t.Errorf("a wrong password: %v", err)
	}
	u, err := c.SignIn(ctx, "ada@example.test", password, "")
	if err != nil || u.Email != "ada@example.test" || u.Tenant != "default" {
		t.Fatalf("signed in as %+v %v", u, err)
	}

	// The kept cookies sign in another client, until the session ends.
	other, err := New(s.URL, "00")
	if err != nil {
		t.Fatal(err)
	}
	other.http.Transport = c.http.Transport
	other.Restore(c.Cookies())
	if u, err := other.User(ctx); err != nil || u == nil || u.Email != "ada@example.test" {
		t.Errorf("restored as %+v %v", u, err)
	}
	if err := c.SignOut(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*Client{c, other} {
		if _, err := Get[any](ctx, c, "/api/v1/inventory"); !SignedOut(err) {
			t.Errorf("after the sign-out: %v", err)
		}
	}
}

func TestInventory(t *testing.T) {
	c, ctx := trusted(t, realServer(t)), t.Context()
	if err := c.Setup(ctx, setupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	if inv, err := c.Inventory(ctx, false); err != nil || inv.Clusters == nil || len(inv.Clusters) > 0 {
		t.Errorf("an empty inventory: %+v %v", inv, err)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var names []string
	err := c.Events(ctx, "/api/v1/inventory/stream", func(e Event) { names = append(names, e.Name) })
	if err != nil || len(names) == 0 || names[0] != "init" {
		t.Errorf("the stream gave %q %v", names, err)
	}
}

func TestStaysWithItsServer(t *testing.T) {
	asked := ""
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { asked = r.URL.Path }))
	defer other.Close()
	first := httptest.NewServer(http.RedirectHandler(other.URL+"/taken", http.StatusTemporaryRedirect))
	defer first.Close()
	c, err := New(first.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Send[any](t.Context(), c, "POST", "/x", map[string]string{"password": "p"}); err == nil || asked != "" {
		t.Errorf("a redirect went to another server: %q %v", asked, err)
	}
	for _, path := range []string{"//evil.example/x", "x", "@evil.example", ""} {
		if _, err := Get[any](t.Context(), c, path); err == nil || asked != "" {
			t.Errorf("%q was asked: %v", path, err)
		}
	}
	for _, address := range []string{"", "ftp://a", "https://", "https://u:p@a"} {
		if _, err := New(address, ""); !errors.Is(err, ErrAddress) {
			t.Errorf("%q: %v", address, err)
		}
	}
	if c, err := New("px.example/some/page?x=1", ""); err != nil || c.Server() != "https://px.example" {
		t.Errorf("a short address: %v %v", c.Server(), err)
	}
}

func TestEvents(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(": hello\n\nevent: a\ndata: {\"x\":\ndata: 1}\n\ndata: 2\n\nevent: lost\ndata: 3"))
	}))
	defer s.Close()
	c, err := New(s.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	if err := c.Events(t.Context(), "/", func(e Event) { got = append(got, e.Name+"="+string(e.Data)) }); err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(got, "|"); all != "a={\"x\":\n1}|=2" {
		t.Errorf("got %q", all)
	}
}
