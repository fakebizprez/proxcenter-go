package k8s

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// local lets a test call this machine.
func local(t *testing.T) {
	old := blocked
	blocked = []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16")}
	t.Cleanup(func() { blocked = old })
}

func serve(t *testing.T, h http.HandlerFunc) (*httptest.Server, *Client) {
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
	c, err := Connect(Credential{Server: s.URL, CA: ca, Kind: Token, Secret: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	return s, c
}

func TestClientStaysWithItsServer(t *testing.T) {
	calls := 0
	h := func(w http.ResponseWriter, _ *http.Request) { calls++; _, _ = w.Write([]byte(`{"kind":"Status"}`)) }
	_, c := serve(t, h)
	if _, err := c.Get(context.Background(), "/version"); !errors.Is(err, ErrBlocked) || calls != 0 {
		t.Fatalf("a loopback cluster: %v, %d calls", err, calls)
	}
	local(t)
	other := httptest.NewTLSServer(http.HandlerFunc(h))
	defer other.Close()
	s, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, other.URL+"/version", http.StatusFound)
		case "/plain":
			http.Redirect(w, r, "http://"+r.Host+"/version", http.StatusFound)
		case "/here":
			http.Redirect(w, r, "/version", http.StatusFound)
		default:
			_, _ = w.Write([]byte(`{"gitVersion":"v1"}`))
		}
	})
	for path, ok := range map[string]bool{"/away": false, "/plain": false, "/here": true, "/version": true} {
		if _, err := c.Get(context.Background(), path); (err == nil) != ok {
			t.Errorf("%s: %v", path, err)
		}
	}
	if calls != 0 {
		t.Error("a redirect reached another server")
	}
	if _, err := (Guard{Host: strings.TrimPrefix(s.URL, "https://")}).Dial(context.Background(), "tcp", strings.TrimPrefix(other.URL, "https://")); !errors.Is(err, ErrBlocked) {
		t.Errorf("another port: %v", err)
	}
}

func TestClientHeaders(t *testing.T) {
	local(t)
	var got http.Header
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) { got = r.Header; _, _ = w.Write([]byte(`{}`)) })
	as, err := c.As(Identity{"proxcenter:user:a@b.c", []string{"g1", "g2"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.Get(context.Background(), "/version"); err != nil {
		t.Fatal(err)
	}
	if got.Get("Authorization") != "Bearer tok" || got.Get("Impersonate-User") != "proxcenter:user:a@b.c" || !reflect.DeepEqual(got["Impersonate-Group"], []string{"g1", "g2"}) {
		t.Errorf("headers: %v", got)
	}
	if _, err := c.Get(context.Background(), "/version"); err != nil || got.Get("Impersonate-User") != "" {
		t.Errorf("the first client acts as someone else now: %v, %v", got, err)
	}
	for _, id := range []Identity{{"", []string{"g"}}, {"a b", []string{"g"}}, {"a", nil}, {"a", []string{"g\r\nX: y"}}, {"a", []string{""}}} {
		if _, err := c.As(id); err == nil {
			t.Errorf("%q is an identity", id)
		}
	}
}

func TestClientErrors(t *testing.T) {
	local(t)
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/401":
			w.WriteHeader(401)
		case "/403":
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"reason":"Forbidden","message":"no"}`))
		case "/404":
			w.WriteHeader(404)
		case "/409":
			w.WriteHeader(409)
		case "/500":
			w.WriteHeader(500)
		case "/list":
			_, _ = w.Write([]byte(`[]`))
		case "/page":
			_, _ = w.Write([]byte(`<html>`))
		}
	})
	for path, want := range map[string]string{"/401": AuthFailed, "/403": Forbidden, "/404": NotFound, "/409": Conflict, "/500": Unreachable, "/list": Unreachable, "/page": Unreachable, "": NotFound} {
		if _, err := c.Get(context.Background(), path); Code(err) != want {
			t.Errorf("%s: %v", path, err)
		}
	}
	if _, err := Connect(Credential{Server: "http://10.0.0.1", Kind: Token, Secret: "x"}); Code(err) != Config {
		t.Errorf("plain http: %v", err)
	}
	if got := Path("/api/v1/namespaces", "a", "pods", "../../secrets"); got != "" {
		t.Errorf("a path that walks away: %s", got)
	}
	if got := Path("/apis/x", "system:node", "a b"); got != "/apis/x/system:node/a%20b" {
		t.Error(got)
	}
}

func TestAllPages(t *testing.T) {
	local(t)
	var asked []string
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.RawQuery)
		if r.URL.Query().Get("continue") == "" {
			_, _ = w.Write([]byte(`{"items":[1,2],"metadata":{"continue":"next","remainingItemCount":1}}`))
			return
		}
		_, _ = w.Write([]byte(`{"items":[3],"metadata":{}}`))
	})
	l, err := c.All(context.Background(), "/x", nil)
	if err != nil || len(l.Items) != 3 || l.More || !reflect.DeepEqual(asked, []string{"limit=500", "continue=next&limit=500"}) {
		t.Errorf("%+v %v %v", l, err, asked)
	}
}
