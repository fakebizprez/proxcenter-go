package signin

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/secret"
)

// providers talks to the identity providers.
type providers struct {
	kit    *api.Kit
	getenv func(string) string

	mu    sync.Mutex
	known map[string]discovered
}

const keepDiscovery = 5 * time.Minute

type discovered struct {
	at  time.Time
	doc discovery
}

// discovery is what an identity provider says about itself.
type discovery struct {
	Issuer        string `json:"issuer"`
	Authorization string `json:"authorization_endpoint"`
	Token         string `json:"token_endpoint"`
	Userinfo      string `json:"userinfo_endpoint"`
	Keys          string `json:"jwks_uri"`
	EndSession    string `json:"end_session_endpoint"`
}

func discoveryAddress(issuer string) string {
	return strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
}

// discover reads the discovery document of a connection. It is kept for five
// minutes.
func (p *providers) discover(ctx context.Context, o *connection) (discovery, error) {
	address := discoveryAddress(o.Issuer)
	key := fmt.Sprint(o.ID, " ", o.Strict, " ", address)
	p.mu.Lock()
	kept, ok := p.known[key]
	p.mu.Unlock()
	if ok && time.Since(kept.at) < keepDiscovery {
		return kept.doc, nil
	}
	var doc discovery
	if err := p.fetch(ctx, o, address, "application/json", !o.Strict, &doc); err != nil {
		return doc, fmt.Errorf("read the discovery document: %w", err)
	}
	p.mu.Lock()
	if p.known == nil {
		p.known = map[string]discovered{}
	}
	p.known[key] = discovered{time.Now(), doc}
	p.mu.Unlock()
	return doc, nil
}

// endpoints returns the addresses of a sign-in: those typed in the settings, or
// those the identity provider announces.
func (p *providers) endpoints(ctx context.Context, o *connection) (discovery, error) {
	if o.AuthorizationURL != "" {
		return discovery{Issuer: o.Issuer, Authorization: o.AuthorizationURL, Token: o.TokenURL}, nil
	}
	doc, err := p.discover(ctx, o)
	if err != nil {
		return doc, err
	}
	if doc.Issuer == "" || doc.Authorization == "" {
		return doc, errors.New("the discovery document lacks issuer or authorization_endpoint")
	}
	if o.Strict {
		for _, address := range []string{doc.Token, doc.Userinfo, doc.Keys} {
			if address != "" {
				if err := checkPublic(ctx, address); err != nil {
					return doc, err
				}
			}
		}
	}
	return doc, nil
}

func (p *providers) fetch(ctx context.Context, o *connection, address, accept string, follow bool, into any) error {
	if _, ok := parseHTTP(address); !ok {
		return errors.New("the address is not http or https")
	}
	r, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	r.Header.Set("Accept", accept)
	return p.answer(ctx, o, r, follow, into)
}

func (p *providers) answer(ctx context.Context, o *connection, r *http.Request, follow bool, into any) error {
	status, body, err := call(ctx, r, o.Proxy, o.Strict, follow, p.getenv)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("the identity provider answered HTTP %d", status)
	}
	return json.Unmarshal(body, into)
}

// withQuery adds parameters to an address, in place of any it has by the same
// name.
func withQuery(u *url.URL, params []field, escape func(string) string) string {
	var parts []string
	for part := range strings.SplitSeq(u.RawQuery, "&") {
		name, _, _ := strings.Cut(part, "=")
		name, err := url.QueryUnescape(name)
		if part != "" && err == nil && !slices.ContainsFunc(params, func(f field) bool { return f.name == name }) {
			parts = append(parts, part)
		}
	}
	for _, f := range params {
		parts = append(parts, escape(f.name)+"="+escape(f.value.(string)))
	}
	u.RawQuery = strings.Join(parts, "&")
	return u.String()
}

const clockSlack = 10 * time.Second

// redeem swaps the code of a callback for an ID token and returns its claims
// once everything about it is right.
func (p *providers) redeem(ctx context.Context, o *connection, doc discovery, callback, code, verifier string) (claims map[string]any, idToken string, err error) {
	if _, ok := parseHTTP(doc.Token); !ok {
		return nil, "", errors.New("there is no token endpoint")
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}, "code_verifier": {verifier}}
	r, err := http.NewRequest(http.MethodPost, doc.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, "", err
	}
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	part := func(s string) string { return strings.ReplaceAll(escape(s), "%20", "+") }
	r.SetBasicAuth(part(o.ClientID), part(o.Secret))
	var tokens struct {
		ID     string `json:"id_token"`
		Access string `json:"access_token"`
	}
	if err := p.answer(ctx, o, r, false, &tokens); err != nil {
		return nil, "", fmt.Errorf("swap the code: %w", err)
	}
	claims, err = p.verify(ctx, o, doc, tokens.ID, tokens.Access)
	return claims, tokens.ID, err
}

// verify checks an ID token as OpenID Connect Core 3.1.3.7 asks. Only RS256 is
// accepted.
func (p *providers) verify(ctx context.Context, o *connection, doc discovery, token, access string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("there is no ID token")
	}
	var raw [3][]byte
	for i := range parts {
		var err error
		if raw[i], err = base64.RawURLEncoding.DecodeString(parts[i]); err != nil {
			return nil, errors.New("the ID token cannot be read")
		}
	}
	var header struct {
		Alg  string          `json:"alg"`
		Kid  string          `json:"kid"`
		Crit json.RawMessage `json:"crit"`
	}
	if json.Unmarshal(raw[0], &header) != nil || header.Alg != "RS256" || header.Crit != nil {
		return nil, errors.New("the ID token is not signed with RS256")
	}
	claims, _ := decoded(raw[1]).(map[string]any)
	if err := checkClaims(claims, doc.Issuer, o.ClientID, time.Now()); err != nil {
		return nil, err
	}
	if doc.Keys == "" { // the endpoints are typed in, and the settings have none for the keys
		announced, err := p.discover(ctx, o)
		if err != nil {
			return nil, err
		}
		if announced.Issuer != doc.Issuer {
			return nil, errors.New("the discovery document is of another issuer")
		}
		doc.Keys = announced.Keys
	}
	keys, err := p.signingKeys(ctx, o, doc.Keys, header.Kid)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !slices.ContainsFunc(keys, func(k *rsa.PublicKey) bool { return rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], raw[2]) == nil }) {
		return nil, errors.New("the signature of the ID token is wrong")
	}
	return claims, checkBinding(claims, access)
}

func checkClaims(claims map[string]any, issuer, client string, at time.Time) error {
	number := func(name string) (float64, bool) {
		n, ok := claims[name].(json.Number)
		if !ok {
			return 0, false
		}
		f, err := n.Float64()
		return f, err == nil
	}
	now, slack := float64(at.Unix()), clockSlack.Seconds()
	expires, hasEnd := number("exp")
	if _, issued := number("iat"); !hasEnd || !issued {
		return errors.New("the ID token has no times")
	}
	if now-slack >= expires {
		return errors.New("the ID token has expired")
	}
	if claims["nbf"] != nil {
		if from, ok := number("nbf"); !ok || from > now+slack {
			return errors.New("the ID token is not valid yet")
		}
	}
	if s, _ := claims["iss"].(string); issuer == "" || s != issuer {
		return errors.New("the ID token comes from another issuer")
	}
	if s, _ := claims["sub"].(string); s == "" {
		return errors.New("the ID token names nobody")
	}
	switch audience := claims["aud"].(type) {
	case string:
		if audience != client {
			return errors.New("the ID token is for another client")
		}
	case []any:
		if !slices.Contains(audience, any(client)) || len(audience) > 1 && !truthy(claims["azp"]) {
			return errors.New("the ID token is for another client")
		}
	default:
		return errors.New("the ID token is for nobody")
	}
	if party, sent := claims["azp"]; sent && party != client {
		return errors.New("the ID token was made for another client")
	}
	return nil
}

// checkBinding ties an ID token to the rest of the answer it came in.
func checkBinding(claims map[string]any, access string) error {
	if truthy(claims["nonce"]) {
		return errors.New("the ID token has a nonce that was not asked for")
	}
	if hash, sent := claims["at_hash"]; sent && access != "" {
		sum := sha256.Sum256([]byte(access))
		s, _ := hash.(string)
		if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:16])), []byte(s)) != 1 {
			return errors.New("the ID token belongs to another access token")
		}
	}
	return nil
}

// signingKeys reads the keys of the identity provider and returns those that may
// have signed a token. A token may leave out the name of its key only when there
// is just one.
func (p *providers) signingKeys(ctx context.Context, o *connection, address, kid string) ([]*rsa.PublicKey, error) {
	var set struct {
		Keys []struct{ Kty, Kid, Use, Alg, N, E string }
	}
	if err := p.fetch(ctx, o, address, "application/json, application/jwk-set+json", false, &set); err != nil {
		return nil, fmt.Errorf("read the signing keys: %w", err)
	}
	var found []*rsa.PublicKey
	matches := 0
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Use != "" && k.Use != "sig" || k.Alg != "" && k.Alg != "RS256" || kid != "" && k.Kid != kid {
			continue
		}
		matches++
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) > 4 {
			continue
		}
		key := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if key.N.BitLen() >= 2048 {
			found = append(found, key)
		}
	}
	if len(found) == 0 || kid == "" && matches > 1 {
		return nil, fmt.Errorf("cannot tell the signing key: %d match", matches)
	}
	return found, nil
}

// signOutAddress answers with the page where the identity provider ends its own
// session, or null.
func (p *providers) signOutAddress(c *api.Call) error {
	none := map[string]any{"url": nil}
	claims, err := c.Sessions.Claims(c.R)
	if err != nil {
		return api.Refuse(http.StatusUnauthorized, notSignedIn)
	}
	if claims["mustEnroll2fa"] == true {
		return &api.Refusal{Status: http.StatusForbidden, Body: map[string]any{"error": "ENROLLMENT_REQUIRED", "redirect": "/profile/2fa/enrollment"}}
	}
	if claims["authProvider"] != "oidc" {
		return c.JSON(http.StatusOK, none)
	}
	address, err := p.endSession(c, claims)
	if err != nil {
		// The user signs out here all the same.
		c.Log.Warn("cannot tell where to end the single sign-on session", "error", err)
		return c.JSON(http.StatusOK, none)
	}
	if address == "" {
		return c.JSON(http.StatusOK, none)
	}
	return c.JSON(http.StatusOK, map[string]any{"url": address})
}

func (p *providers) endSession(c *api.Call, claims map[string]any) (string, error) {
	ctx := c.Context()
	user, _ := claims["id"].(string)
	id, err := connectionOf(ctx, c, user)
	if err != nil {
		return "", err
	}
	o, err := readConnection(ctx, c, id)
	if err != nil || o == nil || !o.Enabled || o.Issuer == "" {
		return "", err
	}
	doc, err := p.discover(ctx, o)
	if err != nil {
		return "", err
	}
	u, ok := parseHTTP(doc.EndSession)
	if !ok {
		return "", nil
	}
	page := "/login"
	if o.ID != home {
		var slug string
		if err := c.DB.QueryRow(ctx, `SELECT slug FROM tenants WHERE id = $1`, o.ID).Scan(&slug); err != nil {
			return "", err
		}
		page += "/" + escape(slug)
	}
	back, ok := parseHTTP(publicOrigin(c))
	if !ok {
		return "", errors.New("the public address of this server is not http or https")
	}
	params := []field{{"post_logout_redirect_uri", shownAddress(back) + page}}
	sid, _ := claims["sid"].(string)
	token, err := idTokenOf(ctx, c, sid, user)
	if err != nil {
		return "", err
	}
	if token == "" { // older versions kept it in the cookie
		token, _ = claims["idToken"].(string)
	}
	if token != "" {
		params = append(params, field{"id_token_hint", token})
	} else {
		params = append(params, field{"client_id", o.ClientID})
	}
	return withQuery(u, params, url.QueryEscape), nil
}

// idTokenOf returns the ID token kept with a session that is still alive.
func idTokenOf(ctx context.Context, c *api.Call, sid, user string) (string, error) {
	at := now()
	rows, err := c.DB.Query(ctx, `SELECT coalesce(id_token, '') FROM sessions WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND last_seen_at >= $3 AND created_at >= $4`,
		sid, user, at.Add(-c.Sessions.Idle()), at.Add(-c.Sessions.Absolute()))
	if err != nil {
		return "", err
	}
	kept, err := pgx.CollectOneRow(rows, pgx.RowTo[string])
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil || !secret.IsSealed(kept) {
		return kept, err
	}
	return opened(c, &kept, "ID token"), nil
}
