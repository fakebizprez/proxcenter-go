package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness"
)

const password = "correct-horse-9"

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
	s := servertest.Start(t)
	c, ctx := trusted(t, s), t.Context()
	if needed, err := c.NeedsSetup(ctx); err != nil || !needed {
		t.Fatalf("a new server: %v %v", needed, err)
	}
	if err := c.Setup(ctx, "wrong", "Ada", "ada@example.test", password); err == nil {
		t.Error("a wrong token made the first user")
	}
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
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

func TestSSO(t *testing.T) {
	c, _, _ := signedIn(t)
	ctx, idp := t.Context(), harness.NewIdP(t)
	if _, err := Send[any](ctx, c, http.MethodPut, "/api/v1/auth/oidc", map[string]any{"enabled": true, "provider_name": "Lab SSO", "issuer_url": idp.URL,
		"client_id": harness.IdPClient, "client_secret": harness.IdPSecret, "auto_provision": true, "default_role": "viewer"}); err != nil {
		t.Fatal(err)
	}
	if err := c.SignOut(ctx); err != nil {
		t.Fatal(err)
	}
	o, err := c.Options(ctx)
	if err != nil || !o.SSO || o.SSOName != "Lab SSO" {
		t.Fatalf("options %+v %v", o, err)
	}
	j, err := c.StartSSO(ctx, o.SSOID)
	if err != nil {
		t.Fatal(err)
	}
	back := func(j Journey, code, state string) string {
		return j.Back + "?" + url.Values{"code": {code}, "state": {state}}.Encode()
	}
	for _, address := range []string{j.Address, idp.URL + "/api/auth/callback/oidc?code=1", strings.Replace(j.Back, "/callback/", "/error/", 1), ""} {
		if j.Arrived(address) {
			t.Errorf("%q is taken for the way back", address)
		}
		if _, err := c.FinishSSO(ctx, j, address); err == nil {
			t.Errorf("signed in with %q", address)
		}
	}
	code, state := idp.Authorize(t, j.Address, harness.Login{Claims: map[string]any{"sub": "eve", "email": "eve@example.test", "email_verified": true, "name": "Eve"}})
	if u, err := c.FinishSSO(ctx, j, back(j, code, "another state")); err == nil {
		t.Errorf("signed in with the state of someone else: %+v", u)
	}
	if j, err = c.StartSSO(ctx, o.SSOID); err != nil {
		t.Fatal(err)
	}
	code, state = idp.Authorize(t, j.Address, harness.Login{Claims: map[string]any{"sub": "eve", "email": "eve@example.test", "email_verified": true, "name": "Eve"}})
	if u, err := c.FinishSSO(ctx, j, back(j, code, state)); err != nil || u.Email != "eve@example.test" || u.Provider != "oidc" {
		t.Errorf("signed in as %+v %v", u, err)
	}
	idp.Break("/.well-known/openid-configuration")
	if _, err := c.StartSSO(ctx, "none"); err == nil {
		t.Error("a provider that is not there was started")
	}
}

func TestInventory(t *testing.T) {
	c, ctx := trusted(t, servertest.Start(t)), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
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
