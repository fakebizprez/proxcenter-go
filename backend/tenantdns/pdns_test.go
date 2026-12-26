package tenantdns

import (
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/modelhost"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

func TestWhereItCalls(t *testing.T) {
	s := dnstest.New(t)
	version := func(address, ca string) (string, error) {
		c, err := open(address, s.Key, "localhost", ca)
		if err != nil {
			return "", err
		}
		return c.version(t.Context())
	}
	for _, address := range []string{s.URL, s.URL + "/", s.URL + "/api", s.URL + "/api/v1", strings.Replace(s.URL, "127.0.0.1", "localhost", 1)} {
		if got, err := version(address, ""); got != "4.8.3" || err != nil {
			t.Errorf("%s: %q, %v", address, got, err)
		}
	}
	if _, err := version("http://169.254.169.254", ""); err == nil {
		t.Error("the address of a cloud was taken")
	}
	// A name can lead there too, so the dialer itself refuses it.
	c, err := open(s.URL, s.Key, "localhost", "")
	if err != nil {
		t.Fatal(err)
	}
	c.base = "http://169.254.169.254/api/v1/servers/localhost"
	if _, err := c.version(t.Context()); !errors.Is(err, modelhost.ErrForbidden) || maybeDone(err) {
		t.Errorf("a cloud was called: %v", err)
	}
	// Without TLS the key can be read on the way.
	if _, err := version("http://50.0.0.1:8081", ""); !errors.Is(err, errNoTLS) || maybeDone(err) {
		t.Errorf("without TLS: %v", err)
	}

	// Somebody who answers with a redirect does not get the key.
	called := 0
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called++ }))
	defer elsewhere.Close()
	away := httptest.NewServer(http.RedirectHandler(elsewhere.URL, http.StatusTemporaryRedirect))
	defer away.Close()
	if _, err := version(away.URL, ""); err == nil || called > 0 || maybeDone(err) {
		t.Errorf("a redirect was followed %d times: %v", called, err)
	}

	proxy := httptest.NewUnstartedServer(s)
	proxy.Config.ErrorLog = log.New(io.Discard, "", 0)
	proxy.StartTLS()
	defer proxy.Close()
	own := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}))
	if got, err := version(proxy.URL, own); got != "4.8.3" || err != nil {
		t.Errorf("with its authority: %q, %v", got, err)
	}
	if _, err := version(proxy.URL, ""); err == nil || maybeDone(err) {
		t.Errorf("without its authority: %v", err)
	}
	if _, err := version(proxy.URL, "no certificate"); err == nil {
		t.Error("a text that is no certificate was taken")
	}

	// The key is in no error.
	s.Down(true)
	if _, err := version(s.URL, ""); err == nil || strings.Contains(err.Error(), s.Key) {
		t.Errorf("the error is %v", err)
	}
}

func TestClient(t *testing.T) {
	s := dnstest.New(t)
	c, err := open(s.URL, s.Key, "localhost", "")
	if err != nil {
		t.Fatal(err)
	}
	s.Put("example.org", "pxc-1", dnstest.Set{Name: "www.example.org", Type: "A", TTL: 60, Records: []dnstest.Record{{Content: "50.0.0.1"}, {Content: "50.0.0.2", Disabled: true}}})
	all, err := c.zones(t.Context())
	if err != nil || len(all) != 1 || all[0].Name != "example.org" || all[0].Account != "pxc-1" {
		t.Errorf("%+v, %v", all, err)
	}
	z, err := c.zone(t.Context(), "example.org")
	if err != nil || z == nil || z.Name != "example.org" || len(z.Sets) != 3 {
		t.Errorf("%+v, %v", z, err)
	}
	if z, err := c.zone(t.Context(), "example.com"); z != nil || err != nil {
		t.Errorf("a zone that is not there: %+v, %v", z, err)
	}

	// No answer is never “no zones”.
	for name, answer := range map[string]string{"half a list": `[{"name":"a.org."},{"na`, "null": `null`, "an object": `{}`, "nothing": ``, "zones without a name": `[{}]`} {
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(answer)) }))
		c, err := open(bad.URL, "k", "localhost", "")
		if err != nil {
			t.Fatal(err)
		}
		if all, err := c.zones(t.Context()); err == nil {
			t.Errorf("%s was read as %+v", name, all)
		}
		if z, err := c.zone(t.Context(), "a.org"); err == nil {
			t.Errorf("%s was read as %+v", name, z)
		}
		bad.Close()
	}
	s.Broken(true)
	if all, err := c.zones(t.Context()); err == nil {
		t.Errorf("a list that breaks off: %+v", all)
	}
	s.Broken(false)

	// What may have been done.
	change := func() error { return c.mark(t.Context(), remote{Name: "example.org"}, "pxc-2") }
	s.LoseAnswer()
	if err := change(); !maybeDone(err) {
		t.Errorf("a lost answer: %v", err)
	}
	for status, want := range map[int]bool{400: false, 401: false, 409: false, 422: false, 307: false, 500: true, 502: true, 504: true} {
		s.Refuse(status, `{"error":"no"}`)
		var no *failure
		if err := change(); maybeDone(err) != want || !errors.As(err, &no) || no.status != status || no.said != "no" {
			t.Errorf("%d: %v", status, err)
		}
	}
	gone := httptest.NewServer(s)
	gone.Close()
	if c, err = open(gone.URL, s.Key, "localhost", ""); err != nil {
		t.Fatal(err)
	}
	if err := change(); err == nil || maybeDone(err) {
		t.Errorf("nobody was there: %v", err)
	}
	if err := (error)(nil); maybeDone(err) {
		t.Error("a success may have failed")
	}
}

// A variant of a zone stands for the zone itself.
func TestVariant(t *testing.T) {
	for in, want := range map[string]string{"example.org.": "example.org", "Example.Org..inside": "example.org", "example.org..inside.": "example.org", ".": ""} {
		if got := canon(in); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}
