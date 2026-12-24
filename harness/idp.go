package harness

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

// What the servers know about themselves at the identity provider.
const (
	IdPClient = "proxcenter client" // the space shows how it is escaped
	IdPSecret = "idp secret/+%"
)

var idpKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
})

// IdP is a stand-in OpenID Connect identity provider. It checks what a real one
// checks and issues real signed tokens.
type IdP struct {
	URL string

	mu     sync.Mutex
	calls  []string
	codes  map[string]idpGrant
	broken string // a path that answers 500
}

type idpGrant struct {
	redirect, challenge string
	idToken             string
}

// Login is what the identity provider says about someone. Change, when set,
// makes the token wrong before it is signed.
type Login struct {
	Claims obj
	Change func(header, claims obj)
	Forge  bool // sign with another key
}

// NewIdP starts a stand-in on its own, for the tests of other packages.
func NewIdP(t testing.TB) *IdP { return newIdP(t) }

func newIdP(t testing.TB) *IdP {
	p := &IdP{codes: map[string]idpGrant{}}
	server := httptest.NewServer(p)
	t.Cleanup(server.Close)
	p.URL = server.URL
	return p
}

// identity providers of the sides that asked for one.
var idps sync.Map

// startIdP gives a side its identity provider, as {{idp}}.
func startIdP(t testing.TB, s *Side) {
	p := newIdP(t)
	idps.Store(s, p)
	s.AddStandIn("idp", p.URL, p.take)
}

func (s *Side) idp(t testing.TB) *IdP {
	p, ok := idps.Load(s)
	if !ok {
		t.Fatal("this side has no identity provider")
	}
	return p.(*IdP)
}

// Break makes a path fail, or nothing when it is empty.
func (p *IdP) Break(path string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.broken = path
}

func (p *IdP) take() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.calls
	p.calls = nil
	return out
}

// Authorize does what the browser and the identity provider do between them:
// it opens the address the server sent the browser to, signs someone in, and
// returns the parameters the browser comes back with.
func (p *IdP) Authorize(t testing.TB, address string, who Login) (code, state string) {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Path != "/authorize" || q.Get("client_id") != IdPClient || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" {
		t.Errorf("the identity provider was sent %s", address)
	}
	header := obj{"alg": "RS256", "kid": "k1", "typ": "JWT"}
	now := time.Now()
	claims := obj{"iss": p.URL, "aud": IdPClient, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()}
	for k, v := range who.Claims {
		claims[k] = v
	}
	if who.Change != nil {
		who.Change(header, claims)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	code = fmt.Sprintf("code-%d", len(p.codes)+1)
	p.codes[code] = idpGrant{q.Get("redirect_uri"), q.Get("code_challenge"), signJWT(t, header, claims, who.Forge)}
	return code, q.Get("state")
}

func signJWT(t testing.TB, header, claims obj, forge bool) string {
	t.Helper()
	part := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	text := part(header) + "." + part(claims)
	var signature []byte
	switch header["alg"] {
	case "none":
	case "HS256":
		mac := hmac.New(sha256.New, []byte(IdPSecret))
		mac.Write([]byte(text))
		signature = mac.Sum(nil)
	default:
		key := idpKey()
		if forge {
			var err error
			if key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
				t.Fatal(err)
			}
		}
		sum := sha256.Sum256([]byte(text))
		var err error
		if signature, err = rsa.SignPKCS1v15(nil, key, crypto.SHA256, sum[:]); err != nil {
			t.Fatal(err)
		}
	}
	return text + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func (p *IdP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	call := obj{"method": r.Method, "path": r.URL.RequestURI(), "accept": r.Header.Get("Accept")}
	answer := func(status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	defer func() { p.calls = append(p.calls, encode(call)) }()
	switch {
	case r.URL.Path == p.broken:
		http.Error(w, "out of order", http.StatusInternalServerError)
	case r.URL.Path == "/.well-known/openid-configuration":
		answer(200, obj{"issuer": p.URL, "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token", "userinfo_endpoint": p.URL + "/userinfo",
			"jwks_uri": p.URL + "/keys", "end_session_endpoint": p.URL + "/logout"})
	case r.URL.Path == "/bare/.well-known/openid-configuration":
		answer(200, obj{"issuer": p.URL + "/bare"})
	case r.URL.Path == "/keys":
		key := idpKey().PublicKey
		b64 := base64.RawURLEncoding.EncodeToString
		answer(200, obj{"keys": list{
			obj{"kty": "RSA", "kid": "old", "use": "sig", "alg": "RS256", "n": b64([]byte{1, 2, 3}), "e": "AQAB"},
			obj{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256", "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())},
		}})
	case r.URL.Path == "/token":
		_ = r.ParseForm()
		id, secret, _ := r.BasicAuth()
		form := obj{}
		for name, values := range r.PostForm {
			form[name] = values[0]
		}
		code := r.PostForm.Get("code")
		grant, known := p.codes[code]
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if known && base64.RawURLEncoding.EncodeToString(sum[:]) == grant.challenge {
			form["code_verifier"] = "<matches the challenge>"
		} else {
			known, form["code_verifier"] = false, "<does not match>"
		}
		call["client"], call["secret"], call["form"], call["type"] = id, secret, form, r.Header.Get("Content-Type")
		if !known || id != url.QueryEscape(IdPClient) || secret != url.QueryEscape(IdPSecret) || r.PostForm.Get("redirect_uri") != grant.redirect || r.PostForm.Get("grant_type") != "authorization_code" {
			answer(400, obj{"error": "invalid_grant"})
			return
		}
		delete(p.codes, code)
		p.codes[code+" used"] = idpGrant{}
		body := obj{"access_token": "access-" + code, "token_type": "Bearer", "expires_in": 300}
		if grant.idToken != "" {
			body["id_token"] = grant.idToken
		}
		answer(200, body)
	default:
		http.NotFound(w, r)
	}
}
