package signin

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/session"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

func none(string) string { return "" }

func settings(pairs ...string) func(string) string {
	return func(name string) string {
		for i := 0; i < len(pairs); i += 2 {
			if pairs[i] == name {
				return pairs[i+1]
			}
		}
		return ""
	}
}

func TestPasswords(t *testing.T) {
	const old = "0123456789abcdef0123456789abcdef:"
	legacy := old + saltedHash("hunter2!", strings.TrimSuffix(old, ":"), 100000)
	fresh := HashPassword("hunter2!")
	for name, tt := range map[string]struct {
		password, stored  string
		matches, outdated bool
	}{
		"new":                {"hunter2!", fresh, true, false},
		"new, wrong":         {"hunter3!", fresh, false, false},
		"old":                {"hunter2!", legacy, true, true},
		"old, wrong":         {"hunter3!", legacy, false, true},
		"nothing":            {"", "", false, true},
		"half of a hash":     {"", "salt:", false, true},
		"too much memory":    {"x", "$argon2id$v=19$m=99999999,t=2,p=1$c2FsdHNhbHQ$dGFndGFndGFn", false, true},
		"no memory":          {"x", "$argon2id$v=19$m=0,t=2,p=1$c2FsdHNhbHQ$dGFndGFndGFn", false, true},
		"another algorithm":  {"x", "$argon2i$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$dGFndGFndGFn", false, true},
		"a tag of one byte":  {"x", "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$dA", false, true},
		"numbers too large ": {"x", "$argon2id$v=19$m=99999999999999999999,t=2,p=1$c2FsdHNhbHQ$dGFn", false, true},
	} {
		if got := CheckPassword(tt.password, tt.stored); got != tt.matches {
			t.Errorf("%s: matches is %v", name, got)
		}
		if got := outdated(tt.stored); got != tt.outdated {
			t.Errorf("%s: outdated is %v", name, got)
		}
	}
	if HashPassword("a") == HashPassword("a") {
		t.Error("two hashes share a salt")
	}
}

// The values are from RFC 6238, cut to six digits.
func TestCodes(t *testing.T) {
	key := []byte("12345678901234567890")
	secret := base32Text.EncodeToString(key)
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := code(key, at/30); got != want {
			t.Errorf("at %d: %s, want %s", at, got, want)
		}
		for off, ok := range map[int64]bool{-60: false, -30: true, 0: true, 30: true, 60: false} {
			if at+off < 0 {
				continue
			}
			step, got := matchCode(secret, want, time.Unix(at+off, 0))
			if got != ok || got && step != at/30 {
				t.Errorf("%d seconds off: step %d, %v", off, step, got)
			}
		}
	}
	if _, ok := matchCode("AAAA", code(nil, 1), time.Unix(30, 0)); ok {
		t.Error("a secret of three bytes was used")
	}
	codes := newRecoveryCodes()
	if len(codes) != 10 || slices.ContainsFunc(codes, func(s string) bool { return !recoveryForm.MatchString(s) }) {
		t.Errorf("recovery codes %q", codes)
	}
}

func TestEnrollToken(t *testing.T) {
	at := time.Now()
	token := signEnrollment("u1", "sealed", "secret", at)
	if got, ok := readEnrollment(token, "secret", at); !ok || got.User != "u1" || got.Sealed != "sealed" {
		t.Fatalf("%+v, %v", got, ok)
	}
	part := base64.RawURLEncoding.EncodeToString
	body := strings.Split(token, ".")[1]
	unsigned := part([]byte(`{"alg":"none"}`)) + "." + body
	for name, tt := range map[string]struct {
		token, secret string
		at            time.Time
	}{
		"another secret": {token, "other", at},
		"too late":       {token, "secret", at.Add(11 * time.Minute)},
		"changed":        {strings.Replace(token, body, part([]byte(`{"userId":"u2","secretEnc":"x","exp":99999999999}`)), 1), "secret", at},
		"no signature":   {unsigned + ".", "secret", at},
		"another way":    {unsigned + "." + signature(unsigned, "secret"), "secret", at},
		"not a token":    {"a.b", "secret", at},
		"nothing in it":  {enrollHeader + "." + part([]byte(`{}`)) + "." + signature(enrollHeader+"."+part([]byte(`{}`)), "secret"), "secret", at},
	} {
		if _, ok := readEnrollment(tt.token, tt.secret, tt.at); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestClientKey(t *testing.T) {
	for ip, want := range map[string]string{
		"192.0.2.7": "192.0.2.7", "::ffff:192.0.2.7": "192.0.2.7", "2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64", "[2001:db8:1:2::9]": "2001:db8:1:2::/64",
		"fe80::1%en0": "fe80:0:0:0::/64", "": "", "nonsense": "nonsense",
	} {
		if got := ClientKey(ip); got != want {
			t.Errorf("%q: %q, want %q", ip, got, want)
		}
	}
}

func TestAllowedTarget(t *testing.T) {
	a := address{origin: "https://pve.example"}
	for target, want := range map[string]string{
		"/x?y=1": "https://pve.example/x?y=1", "https://pve.example/x": "https://pve.example/x", "https://PVE.example:443/x": "https://PVE.example:443/x",
		"//evil.example": "https://pve.example//evil.example", "https://evil.example": a.origin, "https://pve.example.evil.example": a.origin, "https://pve.example@evil.example": a.origin,
		"https://pve.example:80@evil.example/": a.origin, `https://pve.example\@evil.example`: a.origin, `https:\\evil.example`: a.origin, "https://pve.example\t.evil.example": a.origin,
		"http://pve.example": a.origin, "https://pve.example:8443": a.origin, "https://u:p@pve.example/": a.origin, "javascript:alert(1)": a.origin, "https:evil.example": a.origin, "": a.origin,
	} {
		if got := a.allowed(target); got != want {
			t.Errorf("%q: %q, want %q", target, got, want)
		}
	}
}

func TestReadMapping(t *testing.T) {
	const row = `[{"group":"g","tenantId":"default","vdcId":null,"role":"r"}]`
	for in, want := range map[string]string{
		`[{"group":" g ","role":" r "}]`:                                           row,
		`"[{\"group\":\"g\",\"role\":\"r\"}]"`:                                     row,
		`{"g":"r"}`:                                                                row,
		`{"b":"1","10":"2","a":"3","9":"4","01":"5"}`:                              `[{"group":"9","tenantId":"default","vdcId":null,"role":"4"},{"group":"10","tenantId":"default","vdcId":null,"role":"2"},{"group":"b","tenantId":"default","vdcId":null,"role":"1"},{"group":"a","tenantId":"default","vdcId":null,"role":"3"},{"group":"01","tenantId":"default","vdcId":null,"role":"5"}]`,
		`[{"group":"g","role":"r","tenant":"t","vdc":"v","tenantId":"no"}]`:        `[{"group":"g","tenantId":"t","vdcId":"v","role":"r"}]`,
		`[{"group":"g"},{"role":"r"},null,1,"x",{"group":"__proto__","role":"r"}]`: `[]`,
		`null`: `[]`, ``: `[]`, `"nonsense"`: `[]`, `"`: `[]`,
	} {
		if got := jsonText(readMapping([]byte(in))); got != want {
			t.Errorf("%s:\n got %s\nwant %s", in, got, want)
		}
	}
}

func TestMatching(t *testing.T) {
	o := connection{Mapping: []grant{{Group: "a", Tenant: "t", Role: "one"}, {Group: "b", Tenant: "t", Role: "role_two"}, {Group: "a", Tenant: "u", Role: "one"}, {Group: "b", Tenant: "t", Role: "one"}}}
	roles := func(groups ...string) string {
		var out []string
		for _, g := range o.matching(groups) {
			out = append(out, g.Tenant+" "+g.Role)
		}
		return strings.Join(out, ", ")
	}
	if got := roles("b", "a"); got != "t role_one, u role_one" {
		t.Errorf("the first row wins: %s", got)
	}
	o.Cumulative = true
	if got := roles("a", "b"); got != "t role_one, t role_two, u role_one" {
		t.Errorf("all rows count: %s", got)
	}
	if got := roles("A", ""); got != "" {
		t.Errorf("other groups: %s", got)
	}
}

func TestGrantable(t *testing.T) {
	text := func(s string) *string { return &s }
	for name, tt := range map[string]struct {
		role role
		want bool
	}{
		"missing":                   {role{}, false},
		"of the system":             {role{ID: "role_tenant_admin", System: true}, true},
		"super admin":               {role{ID: "role_super_admin", System: true}, false},
		"for the provider":          {role{ID: "role_operator", System: true}, false},
		"its own":                   {role{ID: "x", Tenant: text("acme")}, true},
		"its own, with the network": {role{ID: "x", Tenant: text("acme"), Network: true}, false},
		"of another":                {role{ID: "x", Tenant: text("beta")}, false},
		"published, no audience":    {role{ID: "x", Tenant: text(home), Published: []string{"acme"}}, false},
		"published to it":           {role{ID: "x", Tenant: text(home), Audience: text("tenant"), Published: []string{"acme"}}, true},
		"published to another":      {role{ID: "x", Tenant: text(home), Audience: text("tenant"), Published: []string{"beta"}}, false},
		"published to all":          {role{ID: "x", Tenant: text(home), Audience: text("tenant"), PublishAll: true}, true},
		"of the service desk":       {role{ID: "x", Tenant: text(home), Audience: text("service_desk"), PublishAll: true}, false},
		"kept by the provider":      {role{ID: "x", Tenant: text(home), Audience: text("provider"), PublishAll: true}, false},
	} {
		if got := tt.role.grantableBy("acme"); got != tt.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestDomains(t *testing.T) {
	got := domainsOf(" @Acme.test, b.test;acme.test\nnodot -x.test a..b ü.test")
	if !slices.Equal(got, []string{"acme.test", "b.test"}) {
		t.Errorf("%q", got)
	}
	o := connection{Domains: got}
	for email, want := range map[string]bool{"a@acme.test": true, "a@sub.acme.test": false, "a@evil.test": false, "a@evil.test@acme.test": false, "@acme.test": false, "acme.test": false, "": false} {
		if o.allowsDomain(email) != want {
			t.Errorf("%q: %v", email, !want)
		}
	}
}

func TestPublicAddresses(t *testing.T) {
	for ip, want := range map[string]bool{
		"93.184.215.14": true, "2606:4700::1111": true, "::ffff:93.184.215.14": true,
		"127.0.0.1": false, "10.1.2.3": false, "172.31.0.1": false, "192.168.1.1": false, "169.254.169.254": false, "100.100.0.1": false, "0.0.0.0": false, "224.0.0.1": false, "255.255.255.255": false,
		"::1": false, "::": false, "::ffff:127.0.0.1": false, "::127.0.0.1": false, "fd00::1": false, "fe80::1%en0": false, "64:ff9b::7f00:1": false, "2002:7f00:1::": false, "ff02::1": false,
	} {
		if got := public(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
	for _, address := range []string{"http://93.184.215.14/", "https://127.0.0.1/", "https://localhost/", "https://[::1]/", "ftp://93.184.215.14", "nonsense"} {
		if checkPublic(t.Context(), address) == nil {
			t.Errorf("%s passes", address)
		}
	}
	if err := checkPublic(t.Context(), "https://93.184.215.14/idp"); err != nil {
		t.Error(err)
	}
}

// A strict connection must not reach this host, whatever the address says.
func TestStrictCalls(t *testing.T) {
	reached := false
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer s.Close()
	for _, address := range []string{s.URL, strings.Replace(s.URL, "127.0.0.1", "localhost", 1), "http://93.184.215.14/"} {
		r, _ := http.NewRequest("GET", address, nil)
		_, _, err := call(t.Context(), r, proxySettings{}, true, false, none)
		if no := refusedAddress(""); !errors.As(err, &no) {
			t.Errorf("%s: %v", address, err)
		}
	}
	r, _ := http.NewRequest("GET", "https://93.184.215.14/", nil)
	if _, _, err := call(t.Context(), r, proxySettings{}, true, false, settings("HTTPS_PROXY", "http://127.0.0.1:1")); err == nil || err.Error() != proxyInTheWay {
		t.Errorf("through a proxy: %v", err)
	}
	if reached {
		t.Error("the server was reached")
	}
}

func TestProxyFor(t *testing.T) {
	env := settings("HTTPS_PROXY", "http://env.example:3128", "http_proxy", "http://plain.example", "NO_PROXY", "corp.example, .local.example other:8443")
	saved := proxySettings{url: "http://saved.example:80", user: "u", password: "p%w", bypass: "*.skip.example"}
	for _, tt := range []struct {
		settings proxySettings
		target   string
		env      func(string) string
		want     string
	}{
		{proxySettings{}, "https://idp.example", none, ""}, {proxySettings{}, "https://idp.example", env, "http://env.example:3128"}, {proxySettings{}, "http://idp.example", env, "http://plain.example"},
		{proxySettings{}, "https://corp.example", env, ""}, {proxySettings{}, "https://a.corp.example", env, ""}, {proxySettings{}, "https://notcorp.example", env, "http://env.example:3128"},
		{proxySettings{}, "https://a.local.example", env, ""}, {proxySettings{}, "https://other:8443", env, ""}, {proxySettings{}, "https://other", env, "http://env.example:3128"},
		{saved, "https://idp.example", env, "http://saved.example"}, {saved, "https://a.skip.example", env, ""}, {saved, "https://corp.example", env, ""},
	} {
		u, _ := url.Parse(tt.target)
		got := ""
		if route := proxyFor(tt.settings, u, tt.env); route != nil {
			got = route.shown
			if pass, _ := route.url.User.Password(); tt.settings.password != pass {
				t.Errorf("%s: password %q", tt.target, pass)
			}
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q", tt.target, got, tt.want)
		}
	}
	for typed, ok := range map[string]bool{"http://p.example:3128/x": true, "p.example:3128": false, "socks5://p.example": false, "http://u:p@p.example": false, "": false} {
		if _, problem := checkProxy(typed); (problem == "") != ok {
			t.Errorf("%q: %q", typed, problem)
		}
	}
}

func TestDescribe(t *testing.T) {
	target, _ := url.Parse("https://idp.example/x")
	route := &proxyRoute{shown: "http://proxy.example:3128"}
	for _, tt := range []struct {
		err        error
		route      *proxyRoute
		code, text string
	}{
		{&net.DNSError{Name: "idp.example", IsNotFound: true}, nil, "dns", "set it under Outbound proxy"},
		{context.DeadlineExceeded, route, "timeout", "through the proxy http://proxy.example:3128"},
		{syscall.ECONNREFUSED, route, "unreachable", "Cannot connect to proxy.example:3128 (ECONNREFUSED)"},
		{proxyStatus(407), route, "proxy_auth", "asks for authentication"},
		{proxyStatus(403), route, "proxy_refused", "(HTTP 403)"},
		{errors.New("password=x"), nil, "other", "usable answer"},
	} {
		if got := describe(fmt.Errorf("call: %w", tt.err), target, tt.route); got.code != tt.code || !strings.Contains(got.message, tt.text) {
			t.Errorf("%v: %+v", tt.err, got)
		}
	}
	s := httptest.NewTLSServer(http.NotFoundHandler())
	defer s.Close()
	r, _ := http.NewRequest("GET", s.URL, nil)
	_, _, err := call(t.Context(), r, proxySettings{}, false, false, none)
	if got := describe(err, r.URL, nil); got.code != "tls" {
		t.Errorf("an unknown certificate: %+v", got)
	}
}

func TestWithQuery(t *testing.T) {
	u, _ := url.Parse("https://idp.example/a?keep=a%20b&scope=old&flag")
	if got := withQuery(u, []field{{"scope", "openid email"}, {"state", "x&y"}}, escape); got != "https://idp.example/a?keep=a%20b&flag&scope=openid%20email&state=x%26y" {
		t.Error(got)
	}
}

// idpKeys serves the keys of an identity provider and signs its tokens.
type idpKeys struct {
	*httptest.Server
	key    *rsa.PrivateKey
	keys   []map[string]any
	issuer string // in its discovery document
}

func newIDP(t *testing.T) *idpKeys {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &idpKeys{key: key}
	p.keys = []map[string]any{p.jwk("k1")}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/keys", http.StatusFound)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/.well-known/") {
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": p.issuer, "jwks_uri": "http://" + r.Host + "/keys"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": p.keys})
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *idpKeys) jwk(kid string) map[string]any {
	b64 := base64.RawURLEncoding.EncodeToString
	return map[string]any{"kty": "RSA", "kid": kid, "use": "sig", "n": b64(p.key.N.Bytes()), "e": b64(big.NewInt(int64(p.key.E)).Bytes())}
}

func (p *idpKeys) sign(header, claims map[string]any) string {
	part := func(v any) string { return base64.RawURLEncoding.EncodeToString([]byte(jsonText(v))) }
	text := part(header) + "." + part(claims)
	sum := sha256.Sum256([]byte(text))
	sig, _ := rsa.SignPKCS1v15(nil, p.key, crypto.SHA256, sum[:])
	return text + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerify(t *testing.T) {
	idp := newIDP(t)
	p := &providers{getenv: none}
	o := &connection{ID: home, ClientID: "cid"}
	doc := discovery{Issuer: "https://idp.example", Keys: idp.URL + "/keys"}
	at := time.Now().Unix()
	sum := sha256.Sum256([]byte("access"))
	hash := base64.RawURLEncoding.EncodeToString(sum[:16])

	type change = func(header, claims map[string]any)
	set := func(name string, value any) change { return func(_, c map[string]any) { c[name] = value } }
	drop := func(name string) change { return func(_, c map[string]any) { delete(c, name) } }
	head := func(name string, value any) change { return func(h, _ map[string]any) { h[name] = value } }
	for name, tt := range map[string]struct {
		change change
		ok     bool
	}{
		"a good token":           {func(_, _ map[string]any) {}, true},
		"several audiences":      {func(_, c map[string]any) { c["aud"], c["azp"] = []string{"cid", "x"}, "cid" }, true},
		"no name of a key":       {func(h, _ map[string]any) { delete(h, "kid") }, true},
		"just expired":           {set("exp", at-5), true},
		"expired":                {set("exp", at-11), false},
		"no end":                 {drop("exp"), false},
		"no start":               {drop("iat"), false},
		"the end is text":        {set("exp", "99999999999"), false},
		"not yet":                {set("nbf", at+60), false},
		"another issuer":         {set("iss", "https://idp.example/"), false},
		"no issuer":              {drop("iss"), false},
		"no user":                {drop("sub"), false},
		"an empty user":          {set("sub", ""), false},
		"another client":         {set("aud", "other"), false},
		"no client":              {drop("aud"), false},
		"several, no party":      {set("aud", []string{"cid", "x"}), false},
		"another party":          {set("azp", "x"), false},
		"a nonce":                {set("nonce", "n"), false},
		"another access token":   {set("at_hash", "x"), false},
		"an unknown key":         {head("kid", "k2"), false},
		"no signature":           {head("alg", "none"), false},
		"signed with a secret":   {head("alg", "HS256"), false},
		"a stronger signature":   {head("alg", "RS512"), false},
		"something it must know": {head("crit", []string{"x"}), false},
	} {
		header := map[string]any{"alg": "RS256", "kid": "k1"}
		claims := map[string]any{"iss": doc.Issuer, "sub": "ann", "aud": "cid", "exp": at + 60, "iat": at, "at_hash": hash}
		tt.change(header, claims)
		got, err := p.verify(t.Context(), o, doc, idp.sign(header, claims), "access")
		if (err == nil) != tt.ok || err == nil && got["sub"] != "ann" {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}

	header, claims := map[string]any{"alg": "RS256", "kid": "k1"}, map[string]any{"iss": doc.Issuer, "sub": "ann", "aud": "cid", "exp": at + 60, "iat": at}
	good := idp.sign(header, claims)
	parts := strings.Split(good, ".")
	claims["sub"] = "bob"
	other := strings.Split(idp.sign(header, claims), ".")
	for _, token := range []string{"", "a.b", parts[0] + "." + other[1] + "." + parts[2], parts[0] + "." + parts[1] + "."} {
		if _, err := p.verify(t.Context(), o, doc, token, ""); err == nil {
			t.Errorf("accepted %q", token)
		}
	}
	idp.keys = append(idp.keys, idp.jwk("k2"))
	if _, err := p.verify(t.Context(), o, doc, good, ""); err != nil {
		t.Errorf("two keys: %v", err)
	}
	delete(header, "kid")
	if _, err := p.verify(t.Context(), o, doc, idp.sign(header, claims), ""); err == nil {
		t.Error("two keys, and the token does not say which")
	}
	// With typed endpoints, only the discovery document names the keys.
	idp.issuer = doc.Issuer
	typed, by := discovery{Issuer: doc.Issuer}, &connection{ID: home, ClientID: "cid", Issuer: idp.URL}
	if _, err := p.verify(t.Context(), by, typed, good, ""); err != nil {
		t.Errorf("typed endpoints: %v", err)
	}
	idp.issuer, p = "https://other.example", &providers{getenv: none}
	if _, err := p.verify(t.Context(), by, typed, good, ""); err == nil {
		t.Error("the keys of another issuer")
	}
	doc.Keys = idp.URL + "/moved"
	if _, err := p.verify(t.Context(), o, doc, good, ""); err == nil {
		t.Error("the keys came from a redirect")
	}
}

func testCall(t *testing.T) *api.Call {
	t.Helper()
	db, log := pgtest.New(t), slog.New(slog.DiscardHandler)
	for _, sql := range []string{
		`INSERT INTO tenants (id, slug, name, created_at, updated_at) VALUES ('default', 'default', 'Provider', now(), now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('role_super_admin', 'Super Admin', true, now(), now()) ON CONFLICT DO NOTHING`,
	} {
		if _, err := db.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	sessions, err := session.New(db, log, session.Config{Secret: "unit-secret"})
	if err != nil {
		t.Fatal(err)
	}
	k := &api.Kit{Sessions: sessions}
	k.DB, k.Log, k.Audit, k.Getenv = db, log, audit.New(db, log), none
	r := httptest.NewRequest("POST", "/", nil)
	return &api.Call{Kit: k, W: httptest.NewRecorder(), R: r.WithContext(t.Context())}
}

// Without a token in the settings, the server makes one: whoever comes first
// must not become the administrator.
func TestSetupWithoutToken(t *testing.T) {
	c := testCall(t)
	s := newSetup(c.Kit)
	if len(s.token) < 20 {
		t.Fatalf("the token is %q", s.token)
	}
	for _, sent := range []string{"", "wrong"} {
		c.R.Header.Set("X-Setup-Token", sent)
		var no *api.Refusal
		if err := s.run(c); !errors.As(err, &no) || no.Status != http.StatusForbidden {
			t.Errorf("token %q: %v", sent, err)
		}
	}
	try := func(email string) error {
		r := httptest.NewRequest("POST", "/", strings.NewReader(`{"email":"`+email+`","password":"long enough"}`)).WithContext(t.Context())
		r.Header.Set("X-Setup-Token", s.token)
		return s.run(&api.Call{Kit: c.Kit, W: httptest.NewRecorder(), R: r})
	}
	long := httptest.NewRequest("POST", "/", strings.NewReader(`{"email":"a@example.test","password":"long enough","name":"`+strings.Repeat("x", 201)+`"}`)).WithContext(t.Context())
	long.Header.Set("X-Setup-Token", s.token)
	var no *api.Refusal
	if err := s.run(&api.Call{Kit: c.Kit, W: httptest.NewRecorder(), R: long}); !errors.As(err, &no) || no.Status != http.StatusBadRequest {
		t.Errorf("a long name: %v", err)
	}
	// Several at once make one user.
	var all sync.WaitGroup
	errs := make([]error, 5)
	for i := range errs {
		all.Go(func() { errs[i] = try(fmt.Sprintf("a%d@example.test", i)) })
	}
	all.Wait()
	made := 0
	for _, err := range errs {
		if err == nil {
			made++
		} else if !errors.Is(err, errSetupDone) {
			t.Error(err)
		}
	}
	var users int
	if err := c.DB.QueryRow(t.Context(), `SELECT count(*) FROM users`).Scan(&users); err != nil || made != 1 || users != 1 {
		t.Errorf("%d setups worked and there are %d users: %v", made, users, err)
	}
	at := time.Now().Truncate(time.Minute).Add(time.Hour)
	for range setupTries {
		if d := s.wait(at); d != 0 {
			t.Fatal("too few tries")
		}
	}
	if d := s.wait(at.Add(20 * time.Second)); d != 40*time.Second {
		t.Errorf("wait %v", d)
	}
	if d := s.wait(at.Add(time.Minute)); d != 0 {
		t.Errorf("wait %v a minute later", d)
	}
}

// Failures at the same time all count, and only one of them locks.
func TestCountFailureAtOnce(t *testing.T) {
	c := testCall(t)
	var all sync.WaitGroup
	var mu sync.Mutex
	locks := 0
	for range 20 {
		all.Go(func() {
			_, until, err := countFailure(t.Context(), c, "account", "ann", 10, time.Hour, time.Hour)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			}
			if !until.IsZero() {
				locks++
			}
		})
	}
	all.Wait()
	var count int
	if err := c.DB.QueryRow(t.Context(), `SELECT failed_count FROM login_throttles WHERE key = 'ann'`).Scan(&count); err != nil || count != 20 || locks != 1 {
		t.Errorf("%d failures and %d locks: %v", count, locks, err)
	}
}

// Someone who has the password must not get more tries at the code by sending
// them all at once.
func TestCodesAtOnce(t *testing.T) {
	c := testCall(t)
	if _, err := c.DB.Exec(t.Context(), `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'viewer', now(), now())`); err != nil {
		t.Fatal(err)
	}
	var all sync.WaitGroup
	var checks atomic.Int32
	for range 30 {
		all.Go(func() {
			call := &api.Call{Kit: c.Kit, W: httptest.NewRecorder(), R: httptest.NewRequest("POST", "/", nil).WithContext(audit.Attach(c.R).Context())}
			if _, err := throttle(call, "ann", "login", func() (bool, error) {
				checks.Add(1)
				time.Sleep(20 * time.Millisecond) // a recovery code takes longer
				return false, nil
			}); err != nil {
				t.Error(err)
			}
		})
	}
	all.Wait()
	if n := checks.Load(); n != maxCodes {
		t.Errorf("%d codes were checked, want %d", n, maxCodes)
	}
}

// Anyone can make the server hash a password, and each hash needs 19 MiB.
func TestFewHashesAtOnce(t *testing.T) {
	stored := HashPassword("x")
	for range cap(hashing) {
		hashing <- struct{}{}
	}
	done := make(chan bool, 1)
	go func() { done <- CheckPassword("x", stored) }()
	waited := false
	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
		waited = true
	}
	for range cap(hashing) {
		<-hashing
	}
	if !waited || !<-done {
		t.Error("the hash did not wait for its turn, or is wrong")
	}
}

// The address of one user must never become that of another.
func TestLowered(t *testing.T) {
	for in, want := range map[string]string{"Ann@Example.TEST": "ann@example.test", "adm\u0130n@x": "admi\u0307n@x", "ÄÖ": "äö"} {
		if got := lowered(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// An administrator sets another password while somebody signs in with the old one.
func TestPasswordChangesDuringSignIn(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k, `INSERT INTO users (id, email, role, auth_provider, password, enabled, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'user', 'credentials', '00:`+saltedHash("old", "00", 100000)+`', true, now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 'default', true, now())`)
	signIn := func() error {
		_, err := withPassword(apitest.Call(t, k, ""), "ann@example.test", "old", "")
		return err
	}
	if err := apitest.Behind(t, k, []string{`UPDATE users SET password = 'new' WHERE id = 'ann'`}, signIn); err == nil {
		t.Error("the old password still signs in")
	}
	var now string
	if err := k.DB.QueryRow(t.Context(), `SELECT password FROM users WHERE id = 'ann'`).Scan(&now); err != nil || now != "new" {
		t.Errorf("the new password is lost: %q %v", now, err)
	}
	apitest.Exec(t, k, `UPDATE users SET password = '00:`+saltedHash("old", "00", 100000)+`' WHERE id = 'ann'`)
	if err := signIn(); err != nil {
		t.Errorf("without a change: %v", err)
	}
}
