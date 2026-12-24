package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/edge"
	"github.com/fakebizprez/proxcenter-go/harness/acmetest"
)

var lab = acmetest.NewAuthority("Lab Root")

type bench struct {
	*Manager
	kit  *api.Kit
	edge *edge.Edge
	port int
	env  map[string]string
}

// newBench is a server with a real HTTPS listener. The names below lab.test
// lead to it.
func newBench(t *testing.T) *bench {
	t.Helper()
	k := apitest.New(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{kit: k, port: l.Addr().(*net.TCPAddr).Port, env: map[string]string{"APP_URL": "https://pc.lab.test"}}
	_ = l.Close()
	b.env["TLS_PORT"] = strconv.Itoa(b.port)
	k.Getenv = func(name string) string { return b.env[name] }
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	k.Sessions = nil
	b.edge = edge.New(k.Log, k.Getenv, func() bool { return false }, http.HandlerFunc(k.Answer))
	t.Cleanup(b.edge.Close)
	b.Manager = newManager(k, b.edge)
	Register(k, b.edge) // for the address the authority asks
	front := httptest.NewServer(b.edge.Plain())
	t.Cleanup(front.Close)
	pool := x509.NewCertPool()
	pool.AddCert(lab.Cert)
	b.order.authority = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	b.order.direct = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if !strings.HasSuffix(address, ".lab.test:80") {
			return nil, errors.New("no route")
		}
		return new(net.Dialer).DialContext(ctx, network, front.Listener.Addr().String())
	}}}
	return b
}

func (b *bench) set(t *testing.T, f func(*config)) {
	t.Helper()
	if _, err := b.change(t.Context(), func(c *config) error { f(c); return nil }); err != nil {
		t.Fatal(err)
	}
}

func (b *bench) stored(t *testing.T) config {
	t.Helper()
	c, err := b.load(t.Context(), b.kit.DB)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// shown is the certificate a browser sees, and the version of TLS.
func (b *bench) shown(t *testing.T) (*x509.Certificate, uint16) {
	t.Helper()
	c, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(b.port)), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.ConnectionState().PeerCertificates[0], c.ConnectionState().Version
}

func (b *bench) must(t *testing.T, f func(context.Context) error) {
	t.Helper()
	if err := f(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func (b *bench) orderNow(t *testing.T) {
	t.Helper()
	time.Sleep(5 * time.Millisecond) // the lease ended in this very millisecond
	if mine, err := b.claim(t.Context()); !mine || err != nil {
		t.Fatal(mine, err)
	}
	b.underLease(t.Context(), func(ctx context.Context) { b.runOrder(ctx, "manual") })
}

func order(b *bench, ca *acmetest.Server, domains ...string) func(*config) {
	return func(c *config) {
		c.Enabled, c.Source = true, "acme"
		c.ACME.Directory, c.ACME.Domains, c.ACME.Challenge = ca.Directory(), domains, "http-01"
	}
}

func TestOrderByHTTP(t *testing.T) {
	b := newBench(t)
	b.must(t, b.first)
	ca := acmetest.New(t, lab)
	var asked []string
	ca.Validate = func(kind, name, token, key string) error {
		res, err := b.order.direct.Get("http://" + name + "/.well-known/acme-challenge/" + token)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		asked = append(asked, kind+" "+name)
		if string(body) != key {
			return fmt.Errorf("%s says %d %q", name, res.StatusCode, body)
		}
		return nil
	}
	b.set(t, order(b, ca, "pc.lab.test", "www.lab.test"))
	// Plain HTTP is sent to HTTPS, except for the authority.
	b.set(t, func(c *config) { c.Redirect = true })
	b.must(t, b.apply)
	before, _ := b.shown(t)
	b.orderNow(t)
	c := b.stored(t)
	if c.Order.Status != "ok" || c.LastError != nil || len(asked) != 2 {
		t.Fatalf("%+v, %+v, asked %v", c.Order, c.LastError, asked)
	}
	now, _ := b.shown(t)
	if now.Subject.CommonName != "pc.lab.test" || now.Equal(before) || now.Issuer.CommonName != "Test ACME" {
		t.Errorf("HTTPS shows %v from %v", now.Subject, now.Issuer)
	}
	var left, rows int
	if err := b.kit.DB.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM tls_acme_challenges), (SELECT count(*) FROM audit_logs WHERE action = 'tls.issue' AND status = 'success')`).Scan(&left, &rows); err != nil || left != 0 || rows != 1 {
		t.Errorf("%d answers stay, %d rows, %v", left, rows, err)
	}

	// The certificate is good for 90 days, so nothing is due. Then it is.
	ca.Take()
	time.Sleep(5 * time.Millisecond)
	b.must(t, b.renew)
	if calls := ca.Take(); len(calls) > 0 {
		t.Errorf("a renewal too early: %v", calls)
	}
	apitest.Exec(t, b.kit, `UPDATE tls_certificates SET not_after = now() + interval '20 days' WHERE is_active`)
	time.Sleep(5 * time.Millisecond)
	b.must(t, b.renew)
	if renewed, _ := b.shown(t); renewed.Equal(now) || len(ca.Take()) == 0 {
		t.Error("the certificate is not renewed")
	}

	// A name that fails costs a pause.
	ca.Validate = func(_, name, _, _ string) error { return errors.New("no answer from " + name) }
	apitest.Exec(t, b.kit, `UPDATE tls_certificates SET not_after = now() + interval '20 days' WHERE is_active`)
	time.Sleep(5 * time.Millisecond)
	b.must(t, b.renew)
	if c = b.stored(t); c.Order.Status != "error" || c.Failures != 1 || c.Next == nil || *c.Order.Message != "pc.lab.test: no answer from pc.lab.test" {
		t.Errorf("%+v, %d failures, message %v", c.Order, c.Failures, c.Order.Message)
	}
	ca.Take()
	time.Sleep(5 * time.Millisecond)
	b.must(t, b.renew)
	if calls := ca.Take(); len(calls) > 0 {
		t.Errorf("another try at once: %v", calls)
	}
}

func TestProbe(t *testing.T) {
	b := newBench(t)
	ca := acmetest.New(t, lab)
	b.set(t, order(b, ca, "*.lab.test", "pc.elsewhere.test", "pc.lab.test"))
	b.runOrder(t.Context(), "manual")
	message := *b.stored(t).Order.Message
	if want := "*.lab.test: a wildcard name can only be validated by DNS-01: switch the validation method to DNS-01 | pc.elsewhere.test: no route"; message != want || len(ca.Take()) > 0 {
		t.Errorf("%s", message)
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello") }))
	defer other.Close()
	b.order.direct = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, other.Listener.Addr().String())
	}}}
	if err := b.probeOne(t.Context(), "pc.lab.test"); err == nil || !strings.Contains(err.Error(), "something else") {
		t.Errorf("another server: %v", err)
	}
}

func TestLease(t *testing.T) {
	b := newBench(t)
	other := newManager(b.kit, b.edge)
	other.holder = "other"
	claim := func(m *Manager) bool {
		t.Helper()
		mine, err := m.claim(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return mine
	}
	if !claim(b.Manager) || claim(other) || claim(b.Manager) {
		t.Fatal("two orders at once")
	}
	b.underLease(t.Context(), func(ctx context.Context) {
		if err := b.keep(ctx, b.kit.DB); err != nil {
			t.Error(err)
		}
		if err := other.keep(ctx, b.kit.DB); !errors.Is(err, errLease) {
			t.Errorf("another server keeps it: %v", err)
		}
	})
	time.Sleep(5 * time.Millisecond)
	if !claim(other) {
		t.Fatal("the lease is not given back")
	}
	// A server that was too slow must not publish.
	ca := acmetest.New(t, lab)
	b.set(t, order(b, ca, "pc.lab.test"))
	b.runOrder(t.Context(), "renewal")
	active, err := b.active(t.Context())
	if c := b.stored(t); err != nil || active != nil || c.Order.Status != "error" || *c.Order.Message != errLease.Error() {
		t.Errorf("%+v, %+v, %v", c.Order, active, err)
	}
}

// Whatever becomes of the stored certificate, an administrator gets in.
func TestBrokenCertificate(t *testing.T) {
	b := newBench(t)
	b.must(t, b.first)
	b.set(t, func(c *config) { c.Enabled = true })
	b.must(t, b.apply)
	good, version := b.shown(t)
	if good.Subject.CommonName != "pc.lab.test" || version != tls.VersionTLS13 {
		t.Fatalf("%v, version %x", good.Subject, version)
	}
	var key string
	if err := b.kit.DB.QueryRow(t.Context(), `SELECT key_encrypted FROM tls_certificates`).Scan(&key); err != nil {
		t.Fatal(err)
	}
	for name, sql := range map[string]string{"a key nobody can open": `key_encrypted = 'v2:gone:AAAA.AAAA.AAAA'`, "a broken certificate": `cert_pem = 'hello'`} {
		apitest.Exec(t, b.kit, `UPDATE tls_certificates SET `+sql)
		b.must(t, b.apply)
		temporary, _ := b.shown(t)
		if temporary.Equal(good) || temporary.NotAfter.After(time.Now().Add(31*24*time.Hour)) {
			t.Errorf("%s: HTTPS shows %v until %v", name, temporary.Subject, temporary.NotAfter)
		}
		b.must(t, b.apply)
		if again, _ := b.shown(t); !again.Equal(temporary) {
			t.Errorf("%s: another temporary certificate each time", name)
		}
	}
	if _, err := b.kit.DB.Exec(t.Context(), `UPDATE tls_certificates SET key_encrypted = $1`, key); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, b.kit, `DELETE FROM tls_certificates`)
	b.must(t, b.apply) // nothing to show: what is open stays
	b.shown(t)
	b.must(t, b.first)
	b.must(t, b.apply)
	if now, _ := b.shown(t); now.NotAfter.Before(time.Now().Add(800 * 24 * time.Hour)) {
		t.Error("the temporary certificate stays")
	}
}

func TestListenerFollowsSettings(t *testing.T) {
	b := newBench(t)
	b.must(t, b.first)
	b.must(t, b.first)
	var n int
	if err := b.kit.DB.QueryRow(t.Context(), `SELECT count(*) FROM tls_certificates`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d first certificates, %v", n, err)
	}
	b.set(t, func(c *config) { c.Enabled, c.MinVersion = true, "TLSv1.3" })
	b.must(t, b.apply)
	if _, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(b.port)), &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}); err == nil {
		t.Error("TLS 1.2 is refused by nobody")
	}
	b.set(t, func(c *config) { c.MinVersion = "TLSv1.2" })
	b.must(t, b.apply)
	if b.edge.State().MinVersion != tls.VersionTLS12 {
		t.Errorf("%+v", b.edge.State())
	}
	b.set(t, func(c *config) { c.Enabled = false })
	b.must(t, b.apply)
	if b.edge.State().Listening {
		t.Error("HTTPS stays open")
	}
	// The port is taken: plain HTTP must stay usable.
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(b.port)))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	b.set(t, func(c *config) { c.Enabled, c.Redirect = true, true })
	if err := b.apply(t.Context()); err == nil {
		t.Error("a taken port is no problem")
	}
	w := httptest.NewRecorder()
	b.edge.Plain().ServeHTTP(w, httptest.NewRequest("GET", "http://pc.lab.test/.well-known/acme-challenge/x", nil))
	r := httptest.NewRecorder()
	b.edge.Plain().ServeHTTP(r, httptest.NewRequest("GET", "http://pc.lab.test/", nil))
	if w.Code != http.StatusNotFound || r.Code == http.StatusPermanentRedirect {
		t.Errorf("answers %d and %d while HTTPS is closed", w.Code, r.Code)
	}
}

func TestFirstSettings(t *testing.T) {
	for name, tt := range map[string]struct {
		env               map[string]string
		enabled, redirect bool
	}{
		"nothing":       {nil, false, false},
		"HTTPS":         {map[string]string{"TLS_ENABLED": "true"}, true, false},
		"HTTPS for all": {map[string]string{"TLS_ENABLED": "true", "APP_URL": "https://a", "NEXTAUTH_URL": "https://a"}, true, true},
	} {
		k := apitest.New(t)
		k.Getenv = func(key string) string { return tt.env[key] }
		m := newManager(k, nil)
		c, err := m.load(t.Context(), k.DB)
		if err != nil || c.Enabled != tt.enabled || c.Redirect != tt.redirect {
			t.Errorf("%s: %+v, %v", name, c, err)
		}
		tt.env = nil // it counts only once
		if again, err := m.load(t.Context(), k.DB); err != nil || again.Enabled != tt.enabled {
			t.Errorf("%s, later: %+v, %v", name, again, err)
		}
	}
}

// An order takes minutes. What an administrator saves meanwhile must stay.
func TestChangeDuringOrder(t *testing.T) {
	b := newBench(t)
	ca := acmetest.New(t, lab)
	b.set(t, order(b, ca, "pc.lab.test"))
	ca.Validate = func(string, string, string, string) error {
		b.set(t, func(c *config) { c.MinVersion = "TLSv1.3" })
		return nil
	}
	b.orderNow(t)
	if c := b.stored(t); c.Order.Status != "ok" || c.MinVersion != "TLSv1.3" {
		t.Errorf("%+v, %s, %v", c.Order, c.MinVersion, c.LastError)
	}
}

func TestSecretsStaySecret(t *testing.T) {
	b := newBench(t)
	call := apitest.Call(t, b.kit, `{"enabled": false, "redirectHttp": false, "minVersion": "TLSv1.2", "source": "acme", "hsts": {"enabled": false, "maxAge": 3600, "includeSubDomains": false, "preload": false},
		"acme": {"directoryUrl": "https://ca", "email": "", "domains": [], "renewBeforeDays": 30, "eab": {"kid": "k", "hmacKey": "hush-1"}, "challenge": "dns-01",
		"dns": {"provider": "rfc2136", "credentials": {"server": "ns", "keyName": "n", "keyAlgorithm": "hmac-sha256", "keySecret": "hush-2"}, "validationDelaySeconds": 0}},
		"order": {"status": "idle", "step": "", "startedAt": null, "finishedAt": null, "message": null}, "lastError": null, "failureCount": 0, "nextAttemptAt": null}`)
	if err := b.update(call); err != nil {
		t.Fatal(err)
	}
	var stored, logged string
	if err := pgx.BeginFunc(t.Context(), b.kit.DB, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT (SELECT value::text FROM settings WHERE key = 'tls'), (SELECT string_agg(a::text, ' ') FROM audit_logs a)`).Scan(&stored, &logged)
	}); err != nil {
		t.Fatal(err)
	}
	if answered := call.W.(*httptest.ResponseRecorder).Body.String(); strings.Contains(stored+logged+answered, "hush") || strings.Contains(answered, "v2:") {
		t.Errorf("%s\n%s\n%s", stored, logged, answered)
	}
	c, err := b.stored(t).open(b.kit.Keys)
	if err != nil || c["keySecret"] != "hush-2" {
		t.Errorf("%v, %v", c, err)
	}
}
