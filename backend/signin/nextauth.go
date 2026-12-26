package signin

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	_ "embed"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/session"
)

// address is where users find the sign-in routes.
type address struct {
	origin string // https://host
	base   string // with the path, /api/auth unless NEXTAUTH_URL has another
	host   string
	secure bool // https
}

func addressOf(c *api.Call) address {
	set := orElse(c.Getenv("NEXTAUTH_URL"), "http://localhost:3000")
	if !strings.HasPrefix(set, "http") {
		set = "https://" + set
	}
	u, ok := parseHTTP(set)
	if !ok {
		u, _ = url.Parse("http://localhost:3000")
	}
	a := address{origin: shownAddress(u), secure: u.Scheme == "https"}
	a.host = strings.SplitN(a.origin, "://", 2)[1]
	path := strings.TrimSuffix(u.Path, "/")
	a.base = a.origin + orElse(path, "/api/auth")
	return a
}

// secureRequest reports whether the browser uses https, so that a cookie may
// be limited to it.
func secureRequest(c *api.Call) bool {
	return strings.HasPrefix(c.Getenv("NEXTAUTH_URL"), "https://") || strings.HasPrefix(requestOrigin(c.R), "https://")
}

// cookie makes a cookie that scripts cannot read.
func cookie(c *api.Call, name, value string) *http.Cookie {
	return &http.Cookie{Name: name, Value: escape(value), Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secureRequest(c)}
}

func gone(c *api.Call, name string) *http.Cookie {
	k := cookie(c, name, "")
	k.MaxAge = -1
	return k
}

// maxBody is the most that someone who is not signed in may send.
const maxBody = 1 << 20

// exchange is one request to /api/auth.
type exchange struct {
	*api.Call
	p        *providers
	at       address
	cookies  map[string]string
	query    map[string]string
	form     map[string]any
	oidc     []*connection // those the request may use
	set      []*http.Cookie
	csrf     string
	verified bool   // the form token is right
	target   string // where the user goes after signing in or out
}

// reply is an answer. With a target, it sends the browser there.
type reply struct {
	status int
	target string
	body   any // JSON
	text   string
	page   string // HTML
	fresh  bool   // must not be kept
	bare   bool   // without the cookies of the form
}

func unsupported(method string) reply {
	return reply{status: http.StatusBadRequest, text: "Error: This action with HTTP " + method + " is not supported by NextAuth.js", bare: true}
}

// prefix is what NextAuth puts before the name of a cookie under https.
func (x *exchange) prefix(kind string) string {
	if x.at.secure {
		return kind
	}
	return ""
}

func (x *exchange) callbackCookie() string { return x.prefix("__Secure-") + "next-auth.callback-url" }
func (x *exchange) csrfCookie() string     { return x.prefix("__Host-") + "next-auth.csrf-token" }
func (x *exchange) stateCookie() string    { return x.prefix("__Secure-") + "next-auth.state" }
func (x *exchange) pkceCookie() string     { return x.prefix("__Secure-") + "next-auth.pkce.code_verifier" }

// nextAuth answers /api/auth/{action}/{provider}.
func (p *providers) nextAuth(c *api.Call) error {
	x := &exchange{Call: c, p: p, at: addressOf(c), cookies: map[string]string{}, query: map[string]string{}}
	c.R.Body = http.MaxBytesReader(c.W, c.R.Body, maxBody)
	action, provider := c.Param("action"), c.Param("provider")
	for _, k := range c.R.Cookies() {
		value, err := url.PathUnescape(k.Value)
		if err != nil {
			value = k.Value
		}
		x.cookies[k.Name] = value
	}
	for name, values := range c.R.URL.Query() {
		x.query[name] = values[len(values)-1]
	}

	// A tenant's connection only shows to a request that names it: the list of
	// providers is open to everyone, and must not name the customers.
	list, err := readConnections(c.Context(), c, `WHERE o.enabled AND t.enabled ORDER BY o.id <> 'default', o.id`)
	if err != nil {
		return err
	}
	for _, o := range list {
		if o.live() && (o.ID == home || o.provider() == provider && (action == "signin" || action == "callback")) {
			x.oidc = append(x.oidc, o)
		}
	}
	if err := x.readForm(); err != nil {
		return err
	}
	for _, target := range []string{x.query["callbackUrl"], x.cookies[x.callbackCookie()]} {
		if target != "" && !isHTTP(target) {
			c.Log.Warn("a sign-in request names a target that is no address")
			if c.R.Method == http.MethodGet && slices.Contains([]string{"signin", "signout", "error", "verify-request"}, action) {
				return x.send(reply{target: "/login?error=Configuration"})
			}
			return c.JSON(http.StatusInternalServerError, map[string]any{"message": "There is a problem with the server configuration. Check the server logs for more information."})
		}
	}
	x.prepare()

	r, err := x.route(action, provider)
	if err != nil {
		return err
	}
	if r.bare {
		x.set = nil
	}
	return x.send(r)
}

func (x *exchange) route(action, provider string) (reply, error) {
	method := x.R.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}
	oidc := x.connection(provider)
	form := provider == "credentials" || provider == "ldap"
	unverified := func(page string) (reply, error) { return reply{target: x.at.base + page + "?csrf=true"}, nil }

	switch method + " " + action {
	case "GET providers":
		return reply{body: x.providerList(), bare: true}, nil
	case "GET csrf":
		return reply{body: map[string]any{"csrfToken": x.csrf}, fresh: true}, nil
	case "GET session":
		r, err := x.session()
		r.fresh = true
		return r, err
	case "POST session":
		if !x.verified {
			return reply{status: http.StatusBadRequest, text: "[object Object]"}, nil
		}
		return x.session()
	case "GET signin":
		target := "/login?callbackUrl=" + escape(x.target)
		if e, ok := x.query["error"]; ok && e != "" {
			target += "&error=" + escape(e)
		} else if !ok && provider != "" {
			target += "&error=" + escape(provider)
		}
		return reply{target: target}, nil
	case "POST signin":
		switch {
		case !x.verified || oidc == nil && !form:
			return unverified("/signin")
		case form:
			return reply{target: x.at.base + "/signin"}, nil
		}
		return x.start(oidc)
	case "GET signout":
		return reply{page: page("Sign Out", "signout", fmt.Sprintf(`<h1>Signout</h1><p>Are you sure you want to sign out?</p><form action="%s/signout" method="POST"><input type="hidden" name="csrfToken" value="%s" /><button id="submitButton" type="submit">Sign out</button></form>`,
			html.EscapeString(x.at.base), html.EscapeString(x.csrf)))}, nil
	case "POST signout":
		if !x.verified {
			return unverified("/signout")
		}
		return x.signOut()
	case "GET verify-request":
		return reply{page: page("Verify Request", "verify-request", fmt.Sprintf(`<h1>Check your email</h1><p>A sign in link has been sent to your email address.</p><p><a class="site" href="%s">%s</a></p>`,
			html.EscapeString(x.at.origin), html.EscapeString(x.at.host)))}, nil
	case "GET error":
		e, ok := x.query["error"]
		if !ok {
			e = orElse(provider, "undefined")
		}
		if slices.Contains(shownBySignIn, e) {
			return reply{target: x.at.base + "/signin?error=" + e}, nil
		}
		return reply{target: "/login?error=" + e}, nil
	case "GET callback", "POST callback":
		switch {
		case oidc != nil:
			return x.identityCallback(oidc)
		case form && method == http.MethodGet:
			return reply{status: http.StatusInternalServerError, text: "Error: Callback for provider type credentials not supported"}, nil
		case form && !x.verified:
			return unverified("/signin")
		case form:
			return x.formCallback(provider)
		}
	case "POST _log":
		x.Log.Warn("a browser reports a sign-in problem", "code", cut(words(x.form["code"]), 100))
		return reply{bare: true}, nil
	}
	return unsupported(method), nil
}

var shownBySignIn = []string{
	"Signin", "OAuthSignin", "OAuthCallback", "OAuthCreateAccount", "EmailCreateAccount", "Callback", "OAuthAccountNotLinked", "EmailSignin", "CredentialsSignin", "SessionRequired",
}

func (x *exchange) connection(provider string) *connection {
	for _, o := range x.oidc {
		if o.provider() == provider {
			return o
		}
	}
	return nil
}

// readForm reads a body that is a form or JSON.
func (x *exchange) readForm() error {
	if x.R.Method != http.MethodPost {
		return nil
	}
	kind, _, _ := mime.ParseMediaType(x.R.Header.Get("Content-Type"))
	if kind == "application/json" {
		var body any
		if err := x.Decode(&body); err != nil {
			return err
		}
		x.form, _ = body.(map[string]any)
		return nil
	}
	if kind != "application/x-www-form-urlencoded" {
		return nil
	}
	raw, err := io.ReadAll(x.R.Body)
	if err != nil {
		return err
	}
	values, err := url.ParseQuery(string(raw))
	if err != nil {
		return api.Refuse(http.StatusBadRequest, "The form cannot be read")
	}
	x.form = map[string]any{}
	for name, v := range values {
		x.form[name] = v[len(v)-1]
	}
	return nil
}

// isHTTP reports whether a target is a path or an http address.
func isHTTP(s string) bool {
	if strings.HasPrefix(s, "/") {
		return true
	}
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https")
}

// allowed returns a target when it is on this server, and the start page
// otherwise.
func (a address) allowed(target string) string {
	if strings.HasPrefix(target, "/") {
		return a.origin + target
	}
	// Browsers read a backslash as a slash, and drop some control characters.
	if strings.ContainsFunc(target, func(r rune) bool { return r <= ' ' || r == '\\' || r == 0x7f }) {
		return a.origin
	}
	if u, ok := parseHTTP(target); ok && u.User == nil && shownAddress(u) == a.origin {
		return target
	}
	return a.origin
}

// prepare finds the form token and the target, and sets their cookies when
// they change.
func (x *exchange) prepare() {
	hash := func(token string) string {
		sum := sha256.Sum256([]byte(token + x.Getenv("NEXTAUTH_SECRET")))
		return hex.EncodeToString(sum[:])
	}
	token, sent, _ := strings.Cut(x.cookies[x.csrfCookie()], "|")
	if token != "" && hmac.Equal([]byte(sent), []byte(hash(token))) {
		x.csrf = token
		typed, _ := x.form["csrfToken"].(string)
		x.verified = x.R.Method == http.MethodPost && hmac.Equal([]byte(typed), []byte(token))
	} else {
		b := make([]byte, 32)
		_, _ = rand.Read(b) // never fails
		x.csrf = hex.EncodeToString(b)
		x.set = append(x.set, cookie(x.Call, x.csrfCookie(), x.csrf+"|"+hash(x.csrf)))
	}

	kept := x.cookies[x.callbackCookie()]
	wanted := kept
	if v, ok := x.form["callbackUrl"]; ok && v != nil {
		if s := words(v); s != "" {
			wanted = s
		}
	} else if s := x.query["callbackUrl"]; s != "" {
		wanted = s
	}
	x.target = x.at.origin
	if wanted != "" {
		x.target = x.at.allowed(wanted)
	}
	if x.target != kept {
		x.set = append(x.set, cookie(x.Call, x.callbackCookie(), x.target))
	}
}

func (x *exchange) send(r reply) error {
	h := x.W.Header()
	for _, k := range x.set {
		http.SetCookie(x.W, k)
	}
	if r.fresh {
		h.Set("Cache-Control", "private, no-cache, no-store")
		h.Set("Pragma", "no-cache")
		h.Set("Expires", "0")
	}
	if r.status == 0 {
		r.status = http.StatusOK
	}
	switch {
	case r.target != "" && x.form["json"] == "true":
		return x.JSON(r.status, map[string]any{"url": r.target})
	case r.target != "":
		h.Set("Location", r.target)
		r.status = http.StatusFound
	case r.body != nil:
		return x.JSON(r.status, r.body)
	case r.text != "":
		h.Set("Content-Type", "text/plain;charset=UTF-8")
	case r.page != "":
		h.Set("Content-Type", "text/html")
	}
	x.W.WriteHeader(r.status)
	_, _ = io.WriteString(x.W, r.text+r.page)
	return nil
}

func (x *exchange) providerList() any {
	list := map[string]any{}
	add := func(id, name, kind string) {
		list[id] = map[string]any{"id": id, "name": name, "type": kind, "signinUrl": x.at.base + "/signin/" + id, "callbackUrl": x.at.base + "/callback/" + id}
	}
	add("credentials", "Email & Password", "credentials")
	add("ldap", "LDAP / Active Directory", "credentials")
	for _, o := range x.oidc {
		add(o.provider(), o.Name, "oauth")
	}
	return list
}

// sessionPieces are the names of the session cookies of the request. A long
// token is in several.
func (x *exchange) sessionPieces() []string {
	var names []string
	name := x.Sessions.CookieName()
	for n := range x.cookies {
		if n == name || strings.HasPrefix(n, name+".") {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names
}

// One cookie may have 4096 bytes, and NextAuth keeps 163 for its attributes.
const pieceSize = 4096 - 163

// keepSession sets the cookies for a session token and drops those of the one
// before.
func (x *exchange) keepSession(claims map[string]any) error {
	// An identity provider can send a name of any length.
	switch name := claims["name"].(type) {
	case string:
		claims["name"] = cut(name, session.LongestName)
	case *string:
		if name != nil {
			claims["name"] = cut(*name, session.LongestName)
		}
	}
	life := x.Sessions.Absolute()
	token, err := x.Sessions.Seal("", claims, life)
	if err != nil {
		return err
	}
	name := x.Sessions.CookieName()
	pieces := map[string]string{name: token}
	names := []string{name}
	if len(token) > pieceSize {
		names = nil
		for i := 0; len(token) > 0; i++ {
			n := min(pieceSize, len(token))
			piece := fmt.Sprintf("%s.%d", name, i)
			names = append(names, piece)
			pieces[piece], token = token[:n], token[n:]
		}
	}
	for _, n := range x.sessionPieces() {
		if _, ok := pieces[n]; !ok {
			x.set = append(x.set, gone(x.Call, n))
		}
	}
	for _, n := range names {
		k := cookie(x.Call, n, pieces[n])
		k.Expires = time.Now().Add(life)
		x.set = append(x.set, k)
	}
	return nil
}

func (x *exchange) dropSession() {
	for _, n := range x.sessionPieces() {
		x.set = append(x.set, gone(x.Call, n))
	}
}

// session answers with who is signed in, or with an empty object. It also
// renews the cookie. How long the session lasts is up to its row.
func (x *exchange) session() (reply, error) {
	nobody := reply{body: map[string]any{}}
	if len(x.sessionPieces()) == 0 {
		return nobody, nil
	}
	claims, err := x.Sessions.Claims(x.R)
	if err != nil {
		x.dropSession()
		return nobody, nil
	}
	u, err := x.Sessions.Find(x.R, session.Rules{Own: true, Enrolling: true})
	if session.IsSignedOut(err) {
		x.dropSession()
		return nobody, nil
	}
	if err != nil {
		return reply{}, err
	}
	var avatar *string
	if err := x.DB.QueryRow(x.Context(), `SELECT nullif(avatar, '') FROM users WHERE id = $1`, u.ID).Scan(&avatar); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return reply{}, err
	}
	claims["tenantId"], claims["mustEnroll2fa"] = u.Tenant, u.Enrolling
	if !truthy(claims["authAt"]) {
		claims["authAt"] = u.SignedIn.UnixMilli()
	}
	if err := x.keepSession(claims); err != nil {
		return reply{}, err
	}
	user := map[string]any{"avatar": avatar, "tenantId": u.Tenant}
	for _, name := range []string{"id", "email", "name", "role", "authProvider"} {
		if v, ok := claims[name]; ok {
			user[name] = v
		}
	}
	if u.Enrolling {
		user["mustEnroll2fa"] = true
	}
	return reply{body: map[string]any{"user": user, "expires": time.Now().Add(x.Sessions.Absolute()).UTC().Format(jsTime)}}, nil
}

// signOut takes the cookie away even when the row of the session cannot be
// ended. The row then times out.
func (x *exchange) signOut() (reply, error) {
	x.dropSession()
	done := reply{target: x.target}
	claims, err := x.Sessions.Claims(x.R)
	if err != nil {
		return done, nil
	}
	id, _ := claims["id"].(string)
	sid, _ := claims["sid"].(string)
	email, _ := claims["email"].(string)
	if id != "" && sid != "" {
		if _, err := x.DB.Exec(x.Context(), `UPDATE sessions SET revoked_at = $3 WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`, sid, id, now()); err != nil {
			x.Log.Error("cannot end a session at sign-out", "error", err)
		}
	}
	if err := record(x.Call, audit.Entry{Action: "logout", Category: "auth", UserID: id, Email: email}); err != nil {
		x.Log.Error("cannot record a sign-out", "error", err)
	}
	return done, nil
}

func (x *exchange) failed(message string) reply {
	return reply{target: x.at.base + "/error?error=" + escape(message)}
}

// formCallback signs in with what the user typed.
func (x *exchange) formCallback(provider string) (reply, error) {
	typed := func(name string) string {
		if !truthy(x.form[name]) {
			return ""
		}
		return words(x.form[name])
	}
	var (
		p   *person
		err error
	)
	if provider == "ldap" {
		p, err = withDirectory(x.Call, typed("username"), typed("password"), typed("totpCode"))
	} else {
		p, err = withPassword(x.Call, typed("email"), typed("password"), typed("totpCode"))
	}
	var no refused
	if errors.As(err, &no) {
		r := x.failed(string(no))
		r.status = http.StatusUnauthorized
		return r, nil
	}
	if err != nil {
		return reply{}, err
	}
	return x.welcome(p, "")
}

// welcome opens a session for someone who proved who they are.
func (x *exchange) welcome(p *person, idToken string) (reply, error) {
	ctx, at := x.Context(), now()
	var tenant string
	err := x.DB.QueryRow(ctx, `SELECT coalesce((SELECT m.tenant_id FROM user_tenants m JOIN tenants t ON t.id = m.tenant_id WHERE m.user_id = $1
		ORDER BY t.enabled DESC, m.is_default DESC, m.joined_at LIMIT 1), 'default')`, p.id).Scan(&tenant)
	if err != nil {
		return reply{}, err
	}
	enroll, err := mustEnroll(ctx, x.Call, p.id)
	if err != nil {
		return reply{}, err
	}
	if enroll {
		if err := x.DB.QueryRow(ctx, `SELECT NOT totp_enabled FROM users WHERE id = $1`, p.id).Scan(&enroll); err != nil {
			return reply{}, err
		}
	}
	var kept *string
	if idToken != "" {
		sealed, err := x.Keys.Encrypt(idToken)
		if err != nil {
			return reply{}, err
		}
		kept = &sealed
	}
	sid := newID(32)
	if _, err := x.DB.Exec(ctx, `INSERT INTO sessions (id, user_id, created_at, last_seen_at, ip_address, user_agent, id_token) VALUES ($1, $2, $3, $3, nullif($4, ''), nullif($5, ''), $6)`,
		sid, p.id, at, x.Audit.ClientIP(x.R), cut(x.R.UserAgent(), 255), kept); err != nil {
		return reply{}, err
	}
	err = x.keepSession(map[string]any{
		"name": p.name, "email": p.email, "sub": p.id, "id": p.id, "role": p.role, "authProvider": p.via,
		"sid": sid, "authAt": at.UnixMilli(), "tenantId": tenant, "mustEnroll2fa": enroll,
	})
	if err != nil {
		return reply{}, err
	}
	return reply{target: x.target}, record(x.Call, audit.Entry{Action: "login", Category: "auth", UserID: p.id, Email: p.email, Details: map[string]any{"provider": p.via}})
}

// cut shortens a text to a number of characters.
func cut(s string, most int) string {
	s = strings.ToValidUTF8(s, "")
	if r := []rune(s); len(r) > most {
		return string(r[:most])
	}
	return s
}

const stateLife = 15 * time.Minute

// remember keeps a secret of a running sign-in in the browser, sealed.
func (x *exchange) remember(name, value, provider string) error {
	token, err := x.Sessions.Seal(name, map[string]any{"value": value, "provider": provider}, stateLife)
	if err != nil {
		return err
	}
	k := cookie(x.Call, name, token)
	k.MaxAge, k.Expires = int(stateLife.Seconds()), time.Now().Add(stateLife)
	x.set = append(x.set, k)
	return nil
}

func (x *exchange) recall(name, provider string) (string, error) {
	claims, err := x.Sessions.Unseal(name, x.cookies[name])
	if err != nil {
		return "", err
	}
	value, _ := claims["value"].(string)
	if value == "" || claims["provider"] != provider {
		return "", errors.New("the cookie is for another sign-in")
	}
	return value, nil
}

func randomText() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

// start sends the browser to an identity provider.
func (x *exchange) start(o *connection) (reply, error) {
	doc, err := x.p.endpoints(x.Context(), o)
	if err != nil {
		x.Log.Error("cannot start single sign-on", "connection", o.ID, "error", err)
		return x.failed("OAuthSignin"), nil
	}
	params := []field{{"client_id", o.ClientID}, {"scope", o.Scopes}, {"response_type", "code"}, {"redirect_uri", x.callbackAddress(o)}}
	put := func(name, value string) {
		if i := slices.IndexFunc(params, func(f field) bool { return f.name == name }); i >= 0 {
			params[i].value = value
		} else {
			params = append(params, field{name, value})
		}
	}
	names := make([]string, 0, len(x.query))
	for name := range x.query {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		put(name, x.query[name])
	}
	state, verifier := randomText(), randomText()
	challenge := sha256.Sum256([]byte(verifier))
	put("state", state)
	put("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	put("code_challenge_method", "S256")
	u, ok := parseHTTP(doc.Authorization)
	if !ok {
		x.Log.Error("cannot start single sign-on: the authorization endpoint is not http or https", "connection", o.ID)
		return x.failed("OAuthSignin"), nil
	}
	if err := x.remember(x.stateCookie(), state, o.provider()); err != nil {
		return reply{}, err
	}
	return reply{target: withQuery(u, params, escape)}, x.remember(x.pkceCookie(), verifier, o.provider())
}

func (x *exchange) callbackAddress(o *connection) string {
	return x.at.base + "/callback/" + o.provider()
}

// identityCallback takes the user back from an identity provider.
func (x *exchange) identityCallback(o *connection) (reply, error) {
	param := func(name string) (string, bool) {
		if x.R.Method == http.MethodPost {
			v, ok := x.form[name]
			return words(v), ok
		}
		v, ok := x.query[name]
		return v, ok
	}
	if truthy(x.form["error"]) || x.query["error"] != "" {
		x.Log.Warn("an identity provider answered with an error", "connection", o.ID, "code", cut(orElse(words(x.form["error"]), x.query["error"]), 100))
		return x.failed("Callback"), nil
	}
	claims, idToken, err := func() (map[string]any, string, error) {
		doc, err := x.p.endpoints(x.Context(), o)
		if err != nil {
			return nil, "", err
		}
		state, err := x.recall(x.stateCookie(), o.provider())
		if err != nil {
			return nil, "", fmt.Errorf("read the state: %w", err)
		}
		verifier, err := x.recall(x.pkceCookie(), o.provider())
		if err != nil {
			return nil, "", fmt.Errorf("read the code verifier: %w", err)
		}
		if _, signed := param("response"); signed {
			return nil, "", errors.New("signed answers are not supported")
		}
		if sent, _ := param("state"); !hmac.Equal([]byte(sent), []byte(state)) {
			return nil, "", errors.New("the state is not the one that was sent")
		}
		if issuer, sent := param("iss"); sent && issuer != doc.Issuer {
			return nil, "", errors.New("the answer comes from another issuer")
		}
		code, _ := param("code")
		if code == "" {
			return nil, "", errors.New("the answer has no code")
		}
		return x.p.redeem(x.Context(), o, doc, x.callbackAddress(o), code, verifier)
	}()
	if err != nil {
		x.Log.Error("single sign-on failed", "connection", o.ID, "error", err)
		return x.failed("OAuthCallback"), nil
	}
	x.set = append(x.set, gone(x.Call, x.stateCookie()), gone(x.Call, x.pkceCookie()))

	p, err := withIdentity(x.Call, o, claims)
	var (
		no    refused
		other elsewhere
	)
	switch {
	case errors.As(err, &no):
		return x.failed(string(no)), nil
	case errors.As(err, &other):
		return reply{target: string(other)}, nil
	case err != nil:
		return reply{}, err
	}
	return x.welcome(p, idToken)
}

// The style of NextAuth's own pages, from next-auth 4.24.15 by Iain Collins
// and contributors, under the ISC License.
//
//go:embed nextauth.css
var style string

func page(title, class, body string) string {
	return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta http-equiv="X-UA-Compatible" content="IE=edge"><meta name="viewport" content="width=device-width, initial-scale=1.0"><style>` +
		style + `</style><title>` + title + `</title></head><body class="__next-auth-theme-auto"><div class="page"><div class="` + class + `"><div class="card">` + body + `</div></div></div></body></html>`
}

// signInOptions tells the sign-in page what to show. Nobody is signed in yet, so
// it answers with the plain form even when the settings cannot be read.
func signInOptions(c *api.Call) error {
	answer := map[string]any{
		"credentialsEnabled": true, "ldapEnabled": false, "oidcEnabled": false, "oidcProviderId": "oidc", "oidcProviderName": "SSO", "showLocalLogin": true, "forceSsoRedirect": false,
	}
	ctx := c.Context()
	slug := c.R.URL.Query().Get("tenant")
	var ldap bool
	err := c.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ldap_config WHERE id = 'default' AND enabled)`).Scan(&ldap)
	if err != nil {
		c.Log.Error("cannot read the sign-in settings", "error", err)
		return c.JSON(http.StatusOK, answer)
	}
	list, err := readConnections(ctx, c, `WHERE o.enabled AND (o.id = 'default' OR t.slug = $1) ORDER BY o.id = 'default'`, slug)
	if err != nil {
		c.Log.Error("cannot read the sign-in settings", "error", err)
		return c.JSON(http.StatusOK, answer)
	}
	answer["ldapEnabled"] = ldap
	for _, o := range list {
		if o.ID != home && !o.live() {
			continue
		}
		answer["oidcEnabled"], answer["oidcProviderId"], answer["oidcProviderName"] = true, o.provider(), o.Name
		answer["showLocalLogin"], answer["forceSsoRedirect"] = o.ShowLocal, o.ForceSSO
		break
	}
	return c.JSON(http.StatusOK, answer)
}

// jsonText is a value as JSON inside text, as some settings are sent.
func jsonText(v any) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v) // plain values
	return strings.TrimSuffix(b.String(), "\n")
}
