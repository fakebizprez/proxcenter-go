// Package acmetest is a certificate authority that speaks ACME, for tests. It
// checks what a real one checks: nonces, signatures, the account binding and
// the answers to challenges.
package acmetest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Authority signs certificates.
type Authority struct {
	Cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// NewAuthority makes an authority.
func NewAuthority(name string) Authority {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	model := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour * 3650),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, model, model, key.Public(), key)
	if err != nil {
		panic(err)
	}
	cert, _ := x509.ParseCertificate(raw)
	return Authority{cert, key}
}

// PEM is the certificate of the authority.
func (a Authority) PEM() string { return encode(a.Cert.Raw) }

func encode(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Sign makes a certificate for names and addresses.
func (a Authority) Sign(public any, days int, names ...string) []byte {
	from := time.Now().Add(-time.Hour)
	return a.SignFor(public, from, from.Add(time.Duration(days)*24*time.Hour), names...)
}

// SignFor is Sign with a start and an end.
func (a Authority) SignFor(public any, from, until time.Time, names ...string) []byte {
	model := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]}, NotBefore: from, NotAfter: until,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			model.IPAddresses = append(model.IPAddresses, ip)
		} else {
			model.DNSNames = append(model.DNSNames, name)
		}
	}
	raw, err := x509.CreateCertificate(rand.Reader, model, a.Cert, public, a.key)
	if err != nil {
		panic(err)
	}
	return raw
}

// Server is the authority on the network.
type Server struct {
	*httptest.Server
	Authority Authority // of the certificates it gives

	// Set these before the first request, or hold Lock.
	sync.Mutex
	// KID and HMAC make the server want an external account.
	KID  string
	HMAC []byte
	// Known makes every name valid from the start, without a challenge.
	Known bool
	// Validate checks an answer to a challenge. key is what must be served.
	Validate func(kind, name, token, key string) error
	// Refuse answers a request with a problem, when it returns one.
	Refuse func(what string) (status int, kind, detail string)
	// Days is how long certificates last.
	Days int

	calls    []string
	nonces   map[string]bool
	accounts map[string]account
	orders   []*order
}

type account struct {
	key   *ecdsa.PublicKey
	print string
}

type order struct {
	names  []string
	status string
	authz  []*authorization
	cert   string
}

type authorization struct {
	name, status, token, print, problem string
	wildcard                            bool
}

// New starts a server whose own certificate is signed by trusted.
func New(t testing.TB, trusted Authority) *Server {
	s := &Server{Authority: NewAuthority("Test ACME"), Days: 90, nonces: map[string]bool{}, accounts: map[string]account{}}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{trusted.Sign(key.Public(), 30, "127.0.0.1")}, PrivateKey: key}}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// Directory is the address of the server.
func (s *Server) Directory() string { return s.URL + "/directory" }

// Take returns the calls since the last Take. Polls and nonces are left out,
// because their number is a matter of time.
func (s *Server) Take() []string {
	s.Lock()
	defer s.Unlock()
	calls := s.calls
	s.calls = nil
	return calls
}

func (s *Server) note(format string, args ...any) {
	s.calls = append(s.calls, fmt.Sprintf(format, args...))
}

func random() string { return base64.RawURLEncoding.EncodeToString([]byte(rand.Text())) }

type problem struct {
	status       int
	kind, detail string
}

func (p *problem) Error() string { return p.detail }

func refuse(status int, kind, detail string) error { return &problem{status, kind, detail} }

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.Lock()
	defer s.Unlock()
	nonce := random()
	s.nonces[nonce] = true
	w.Header().Set("Replay-Nonce", nonce)
	answer := func(status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	fail := func(err error) {
		p := err.(*problem)
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(p.status)
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "urn:ietf:params:acme:error:" + p.kind, "detail": p.detail})
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	what := parts[0]
	if s.Refuse != nil {
		if status, kind, detail := s.Refuse(what); status != 0 {
			fail(refuse(status, kind, detail))
			return
		}
	}
	switch what {
	case "directory":
		answer(200, map[string]any{"newNonce": s.URL + "/new-nonce", "newAccount": s.URL + "/new-account", "newOrder": s.URL + "/new-order", "revokeCert": s.URL + "/revoke", "keyChange": s.URL + "/key-change",
			"meta": map[string]any{"externalAccountRequired": s.KID != "", "termsOfService": s.URL + "/terms"}})
		return
	case "new-nonce":
		return
	}
	body, who, err := s.open(r, what == "new-account")
	if err != nil {
		fail(err)
		return
	}
	if what == "new-account" {
		status, location, err := s.newAccount(body, who)
		if err != nil {
			fail(err)
			return
		}
		w.Header().Set("Location", location)
		answer(status, map[string]any{"status": "valid"})
		return
	}
	if what == "new-order" {
		id := s.newOrder(body, who.print)
		w.Header().Set("Location", fmt.Sprintf("%s/order/%d", s.URL, id))
		answer(201, s.show(id))
		return
	}
	var at []int
	for _, p := range parts[1:] {
		n, _ := strconv.Atoi(p)
		at = append(at, n)
	}
	o := s.orders[at[0]]
	switch what {
	case "order":
		answer(200, s.show(at[0]))
	case "authz":
		answer(200, s.showAuthorization(at[0], at[1]))
	case "challenge":
		a, kind := o.authz[at[1]], "http-01"
		if at[2] == 1 {
			kind = "dns-01"
		}
		s.note("answers %s for %s", kind, a.name)
		if a.status = "valid"; s.Validate != nil {
			key := a.token + "." + a.print
			if kind == "dns-01" {
				sum := sha256.Sum256([]byte(key))
				key = base64.RawURLEncoding.EncodeToString(sum[:])
			}
			s.Unlock() // it may take time, and ask the server
			err := s.Validate(kind, a.name, a.token, key)
			s.Lock()
			if err != nil {
				a.status, a.problem = "invalid", err.Error()
			}
		}
		if !slices.ContainsFunc(o.authz, func(a *authorization) bool { return a.status != "valid" }) {
			o.status = "ready"
		}
		answer(200, map[string]any{"type": kind, "url": s.URL + r.URL.Path, "token": a.token, "status": "processing"})
	case "finalize":
		if err := s.finalize(o, body); err != nil {
			fail(err)
			return
		}
		answer(200, s.show(at[0]))
	case "cert":
		s.note("fetches the certificate")
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = io.WriteString(w, o.cert)
	default:
		fail(refuse(404, "malformed", "no such page"))
	}
}

// open checks a signed request and returns its payload and who sent it.
func (s *Server) open(r *http.Request, byKey bool) (map[string]any, account, error) {
	var none account
	var jws struct{ Protected, Payload, Signature string }
	if r.Method != "POST" || r.Header.Get("Content-Type") != "application/jose+json" || json.NewDecoder(r.Body).Decode(&jws) != nil {
		return nil, none, refuse(400, "malformed", "not a signed request")
	}
	var header struct {
		Alg, Nonce, URL, KID string
		JWK                  *struct{ Crv, Kty, X, Y string }
	}
	raw, _ := base64.RawURLEncoding.DecodeString(jws.Protected)
	if json.Unmarshal(raw, &header) != nil || header.Alg != "ES256" || header.URL != s.URL+r.URL.Path {
		return nil, none, refuse(400, "malformed", "a wrong header")
	}
	if !s.nonces[header.Nonce] {
		return nil, none, refuse(400, "badNonce", "an unknown nonce")
	}
	delete(s.nonces, header.Nonce)
	who, known := s.accounts[header.KID]
	if byKey && header.JWK != nil {
		x, _ := base64.RawURLEncoding.DecodeString(header.JWK.X)
		y, _ := base64.RawURLEncoding.DecodeString(header.JWK.Y)
		key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y))
		if err != nil {
			return nil, none, refuse(400, "badPublicKey", "not a key")
		}
		sum := sha256.Sum256(fmt.Appendf(nil, `{"crv":%q,"kty":%q,"x":%q,"y":%q}`, header.JWK.Crv, header.JWK.Kty, header.JWK.X, header.JWK.Y))
		who, known = account{key, base64.RawURLEncoding.EncodeToString(sum[:])}, true
	}
	if !known {
		return nil, none, refuse(400, "accountDoesNotExist", "an unknown account")
	}
	sum := sha256.Sum256([]byte(jws.Protected + "." + jws.Payload))
	signature, _ := base64.RawURLEncoding.DecodeString(jws.Signature)
	if len(signature) != 64 || !ecdsa.Verify(who.key, sum[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		return nil, none, refuse(400, "malformed", "a wrong signature")
	}
	body := map[string]any{}
	if payload, _ := base64.RawURLEncoding.DecodeString(jws.Payload); len(payload) > 0 && json.Unmarshal(payload, &body) != nil {
		return nil, none, refuse(400, "malformed", "a wrong payload")
	}
	return body, who, nil
}

func (s *Server) newAccount(body map[string]any, who account) (int, string, error) {
	location := fmt.Sprintf("%s/account/%d", s.URL, len(s.accounts)+1)
	for at, other := range s.accounts {
		if other.print == who.print {
			location = at
		}
	}
	binding, _ := body["externalAccountBinding"].(map[string]any)
	s.note("account contact=%v agreed=%v binding=%v", body["contact"], body["termsOfServiceAgreed"], binding != nil)
	if s.KID != "" {
		protected, _ := binding["protected"].(string)
		payload, _ := binding["payload"].(string)
		signature, _ := binding["signature"].(string)
		var header struct{ Alg, KID, URL string }
		raw, _ := base64.RawURLEncoding.DecodeString(protected)
		_ = json.Unmarshal(raw, &header)
		mac := hmac.New(sha256.New, s.HMAC)
		mac.Write([]byte(protected + "." + payload))
		if header.Alg != "HS256" || header.KID != s.KID || header.URL != s.URL+"/new-account" || base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) != signature {
			return 0, "", refuse(403, "externalAccountRequired", "the external account binding is wrong")
		}
	}
	if _, ok := s.accounts[location]; ok {
		return 200, location, nil
	}
	s.accounts[location] = who
	return 201, location, nil
}

func (s *Server) newOrder(body map[string]any, print string) int {
	o := &order{status: "pending"}
	list, _ := body["identifiers"].([]any)
	for _, i := range list {
		id := i.(map[string]any)
		name := id["value"].(string)
		o.names = append(o.names, name)
		a := &authorization{name: strings.TrimPrefix(name, "*."), wildcard: strings.HasPrefix(name, "*."), status: "pending", token: random(), print: print}
		if s.Known {
			a.status, o.status = "valid", "ready"
		}
		o.authz = append(o.authz, a)
		s.note("orders %s %s", id["type"], name)
	}
	s.orders = append(s.orders, o)
	return len(s.orders) - 1
}

func (s *Server) show(id int) map[string]any {
	o := s.orders[id]
	var authz []string
	identifiers := []any{}
	for i, name := range o.names {
		authz = append(authz, fmt.Sprintf("%s/authz/%d/%d", s.URL, id, i))
		kind := "dns"
		if net.ParseIP(name) != nil {
			kind = "ip"
		}
		identifiers = append(identifiers, map[string]any{"type": kind, "value": name})
	}
	out := map[string]any{"status": o.status, "identifiers": identifiers, "authorizations": authz, "finalize": fmt.Sprintf("%s/finalize/%d", s.URL, id)}
	if o.cert != "" {
		out["certificate"] = fmt.Sprintf("%s/cert/%d", s.URL, id)
	}
	return out
}

func (s *Server) showAuthorization(id, i int) map[string]any {
	a := s.orders[id].authz[i]
	var challenges []any
	for n, kind := range []string{"http-01", "dns-01"} {
		if a.wildcard && kind == "http-01" {
			continue
		}
		c := map[string]any{"type": kind, "status": a.status, "token": a.token, "url": fmt.Sprintf("%s/challenge/%d/%d/%d", s.URL, id, i, n)}
		if a.problem != "" {
			c["error"] = map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": a.problem}
		}
		challenges = append(challenges, c)
	}
	return map[string]any{"status": a.status, "identifier": map[string]any{"type": "dns", "value": a.name}, "wildcard": a.wildcard, "challenges": challenges}
}

func (s *Server) finalize(o *order, body map[string]any) error {
	if o.status != "ready" {
		return refuse(403, "orderNotReady", "the order is not ready")
	}
	text, _ := body["csr"].(string)
	der, _ := base64.RawURLEncoding.DecodeString(text)
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil {
		return refuse(400, "badCSR", "not a request")
	}
	key, _ := csr.PublicKey.(*rsa.PublicKey)
	names := slices.Clone(csr.DNSNames)
	for _, ip := range csr.IPAddresses {
		names = append(names, ip.String())
	}
	bits := 0
	if key != nil {
		bits = key.N.BitLen()
	}
	s.note("finalizes name=%q names=%v rsa=%d", csr.Subject.CommonName, names, bits)
	wanted := slices.Clone(o.names)
	slices.Sort(names)
	slices.Sort(wanted)
	if !slices.Equal(names, wanted) {
		return refuse(400, "badCSR", "other names than in the order")
	}
	o.status, o.cert = "valid", encode(s.Authority.Sign(csr.PublicKey, s.Days, o.names...))+s.Authority.PEM()
	return nil
}
