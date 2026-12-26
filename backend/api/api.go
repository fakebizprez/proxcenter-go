// Package api is what every ported route is built on. It finds out who calls,
// checks permissions and tenant, writes the audit log and words the errors, so
// that a route cannot forget one of them.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/gateway"
	"github.com/fakebizprez/proxcenter-go/backend/keyring"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/session"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Kit holds the shared parts of the server.
type Kit struct {
	DB       *pgxpool.Pool
	Log      *slog.Logger
	Keys     *keyring.Keys
	Audit    *audit.Log
	Tokens   *apitoken.Tokens
	Tenants  *tenant.Store
	Proxmox  *proxmox.Client
	Loader   *proxmox.Loader
	SSH      *nodessh.Runner
	SSHNodes *nodessh.Resolver
	Sessions *session.Sessions
	Getenv   func(string) string
	Version  string // of the server

	front   *gateway.Gateway
	shared  sync.Map // by type, see Shared
	ownURLs []string
	jobs    []func(context.Context)
	reads   map[string]func(*Call) error // the GET routes by path, see Read
	routes  []string                     // all of them, see Routes

	requests *once.Store // those with a key
	once     []string    // see OnceRoutes
}

// Background adds work that runs beside the routes until its context ends. Add
// it while the routes are registered.
func (k *Kit) Background(job func(context.Context)) { k.jobs = append(k.jobs, job) }

// OnChange calls f after each request that changed something. Add it while the routes are registered.
func (k *Kit) OnChange(f func(method, path string)) { k.front.OnChange(f) }

// Tree takes over everything under a prefix that ends in a slash, for what is no
// route of the API, such as the relay for kubectl. The handler makes every check
// itself. It gets no request while the stored secrets cannot be read.
func (k *Kit) Tree(prefix string, h http.Handler) { k.front.HandleTree(prefix, k.Keys.Require(h)) }

// Door takes over one path for what is no route of the API, such as /mcp. As
// with Tree, the handler makes every check itself.
func (k *Kit) Door(path string, h http.Handler) { k.front.HandlePath(path, k.Keys.Require(h)) }

// Answer answers a request as if it had come in from outside: with every check,
// audit row and OnChange of its route. A route that does what another one does
// uses Ask.
func (k *Kit) Answer(w http.ResponseWriter, r *http.Request) { k.front.ServeHTTP(w, r) }

// Shared returns the one T of a server, which make creates for whoever asks
// first. Areas that need the same thing in memory share it this way.
func Shared[T any](k *Kit, make func() *T) *T {
	key := reflect.TypeFor[T]()
	if v, ok := k.shared.Load(key); ok {
		return v.(*T)
	}
	v, _ := k.shared.LoadOrStore(key, make())
	return v.(*T)
}

// Run does the background work and returns when all of it has stopped.
func (k *Kit) Run(ctx context.Context) {
	ctx = k.Audit.With(ctx)
	var wg sync.WaitGroup
	for _, job := range k.jobs {
		wg.Go(func() { job(ctx) })
	}
	wg.Wait()
}

// Config has what New cannot make itself.
type Config struct {
	DB       *pgxpool.Pool
	Log      *slog.Logger
	Keys     *keyring.Keys
	Sessions *session.Sessions
	Front    *gateway.Gateway
	Getenv   func(string) string
	Version  string
}

// New joins the shared parts.
func New(c Config) (*Kit, error) {
	k := &Kit{
		DB: c.DB, Log: c.Log, Keys: c.Keys, Sessions: c.Sessions, Getenv: c.Getenv, Version: c.Version, front: c.Front,
		Audit:   audit.New(c.DB, c.Log),
		Tenants: tenant.New(c.DB),
		Proxmox: proxmox.New(c.DB, c.Log, proxmox.TimeoutsFromEnv(c.Getenv, c.Log)),
		Loader:  &proxmox.Loader{DB: c.DB, Secrets: c.Keys},
		ownURLs: []string{c.Getenv("NEXTAUTH_URL"), c.Getenv("APP_URL")},
		reads:   map[string]func(*Call) error{},

		requests: &once.Store{DB: c.DB, Keys: c.Keys, Log: c.Log, Getenv: c.Getenv},
	}
	k.Audit.HideHosts = k.hideHosts
	k.Keys.Record = func(ctx context.Context, tx pgx.Tx, action, kid string, details map[string]any) error {
		_, err := k.Audit.RecordTx(ctx, tx, audit.Entry{Action: action, Category: "security", ResourceType: "encryption_key", ResourceID: kid, Details: details})
		return err
	}
	k.SSH = nodessh.New(c.DB, c.Keys, k.recordRefusedCommand, c.Log)
	k.SSHNodes = &nodessh.Resolver{DB: c.DB, Networks: networks{k}}
	var err error
	k.Tokens, err = apitoken.New(apitoken.Config{
		DB: c.DB, Log: c.Log, Pepper: c.Keys, Tenants: tokenTenants{k}, Journal: tokenJournal{k}, ClientIP: k.Audit.ClientIP, Version: c.Version,
	})
	return k, err
}

// Route is one method of a path.
type Route struct {
	// Do answers the request. An error it returns becomes the answer.
	Do func(*Call) error
	// Token is the entry of the API token allowlist. Without it, only a signed-in
	// user can call the route.
	Token string
	// Audit describes the rows of a route that changes something.
	Audit *audit.Route
	// NoAudit says why a method other than GET leaves no row.
	NoAudit string
	// Public says why the route answers callers nobody knows. Its Call has no
	// Caller.
	Public string
	// Own marks a route that only shows or changes the caller's own account. It
	// also lets in a user who belongs to no tenant. The text is what the route
	// says to someone whose session has ended.
	Own string
	// Enrolling lets in a user who must still set up a second factor. Only for a
	// route with Own.
	Enrolling bool
	// OtherSites says why pages of other sites may call a method other than GET.
	OtherSites string
	// NoKeys lets the route answer while the stored secrets cannot be read.
	NoKeys bool
	// Once lets a client send a request again without having it done twice. It is
	// for a POST that makes something which could be there twice. Such a route
	// answers with JSON that has no secret, because the answer is kept.
	Once *once.Route
}

// Path takes over a path, with every method it has. GET also answers HEAD.
// Path parameters are written {id}. A mistake in a route panics at startup.
func (k *Kit) Path(path string, methods map[string]Route) {
	allowed := []string{http.MethodOptions}
	handlers := map[string]http.Handler{}
	public := false
	otherSites := map[string]bool{}
	for method, route := range methods {
		switch {
		case route.Do == nil:
			panic(fmt.Sprintf("api: %s %s does nothing", method, path))
		case method != http.MethodGet && (route.Audit == nil) == (route.NoAudit == ""):
			panic(fmt.Sprintf("api: %s %s needs either Audit or NoAudit", method, path))
		case route.Public != "" && route.Token != "":
			panic(fmt.Sprintf("api: %s %s is public and takes tokens", method, path))
		case route.Own != "" && (route.Public != "" || route.Token != "") || route.Own == "" && route.Enrolling:
			panic(fmt.Sprintf("api: %s %s mixes who may call it", method, path))
		case route.Once != nil && (method != http.MethodPost || route.Public != "" || route.NoKeys || route.Once.Right == "" || route.Once.Makes == nil):
			panic(fmt.Sprintf("api: %s %s cannot take keys", method, path))
		}
		if route.Once != nil {
			k.once = append(k.once, method+" "+path)
			route.Do = route.onlyOnce
		}
		if entries := apitoken.Entries(method, path); route.Token == "" && len(entries) > 0 || route.Token != "" && !slices.Contains(entries, route.Token) {
			panic(fmt.Sprintf("api: %s %s has the token entry %q, but the allowlist has %q", method, path, route.Token, entries))
		}
		otherSites[method] = route.OtherSites != ""
		public = public || route.Public != ""
		allowed = append(allowed, method)
		k.routes = append(k.routes, method+" "+path)
		handlers[method] = k.handler(route)
		if route.Token == "" && route.Public == "" {
			// A token may have other methods of the path, and learns which.
			handlers[method] = apitoken.Methods(handlers[method])
		}
		if method == http.MethodGet {
			if route.Public == "" && route.Own == "" {
				k.reads[path] = route.Do
			}
			allowed = append(allowed, http.MethodHead)
			handlers[http.MethodHead] = handlers[method]
		}
	}
	slices.Sort(allowed)
	var other http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", strings.Join(allowed, ", "))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})
	if !public {
		other = k.Sessions.HasCookie(other)
	}
	other = apitoken.Methods(other)
	k.front.HandlePath(path, web.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := handlers[r.Method]; h != nil {
			h.ServeHTTP(w, r)
			return
		}
		other.ServeHTTP(w, r)
	}), k.Log, func(r *http.Request) bool { return otherSites[r.Method] || apitoken.Allowed(r) }, k.ownURLs...))
}

// Prefer has the paths below a prefix that ends with / go before those with a
// parameter in its place. Call it before the paths below it.
func (k *Kit) Prefer(prefix string) { k.front.Prefer(prefix) }

// handler puts the checks in the order Node has them: keys, cookie or token,
// audit, session, and then the route.
func (k *Kit) handler(route Route) http.Handler {
	var do http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := &Call{Kit: k, W: w, R: r}
		c.Caller, _ = principal.From(r.Context())
		if err := route.Do(c); err != nil {
			c.fail(err)
		}
	})
	logged := func(h http.Handler) http.Handler {
		if route.Audit == nil {
			return h
		}
		return k.Audit.Wrap(*route.Audit, h)
	}
	attach := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, audit.Attach(r.WithContext(k.Audit.With(r.Context()))))
		})
	}
	var h http.Handler
	if route.Public != "" {
		h = attach(logged(do))
	} else {
		rules := session.Rules{Own: route.Own != "", Enrolling: route.Enrolling}
		// The cookie is read outside the audit, as Node does it in front of
		// every route.
		signed := k.Sessions.Gate(rules, logged(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, err := k.Sessions.Find(r, rules)
			if route.Own != "" && session.IsSignedOut(err) {
				err = Refuse(http.StatusUnauthorized, route.Own)
			}
			if err != nil {
				(&Call{Kit: k, W: w, R: r}).fail(err)
				return
			}
			audit.SetActor(r.Context(), audit.Actor{UserID: u.ID, Email: u.Email, Tenant: u.Tenant})
			do.ServeHTTP(w, r.WithContext(principal.With(r.Context(), principal.Principal{
				Kind: principal.Session, Tenant: u.Tenant, UserID: u.ID, Email: u.Email, SessionID: u.Session,
				Connections: principal.Connections{All: true},
			})))
		})))
		if route.Token != "" {
			// The guard writes a row for each change by a token, also for one it
			// refuses, so Wrap must not add a second.
			written := logged(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				audit.HasRow(r.Context())
				do.ServeHTTP(w, r)
			}))
			token := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p, _ := principal.From(r.Context())
				audit.SetActor(r.Context(), audit.Actor{TokenID: p.TokenID, Tenant: p.Tenant})
				written.ServeHTTP(w, r)
			})
			signed = k.Tokens.Guard(route.Token, token, signed)
		}
		h = attach(signed)
	}
	if !route.NoKeys {
		h = k.Keys.Require(h)
	}
	return h
}

// Call is one request being answered.
type Call struct {
	*Kit
	W      http.ResponseWriter
	R      *http.Request
	Caller principal.Principal

	grants *authz.Grants
	infra  *tenant.Infra
}

// Context returns the context of the request.
func (c *Call) Context() context.Context { return c.R.Context() }

// Param returns a path parameter.
func (c *Call) Param(name string) string { return c.R.PathValue(name) }

// JSON answers with a value.
func (c *Call) JSON(status int, body any) error {
	web.JSON(c.W, status, body)
	return nil
}

// Refusal is an answer that ends the request.
type Refusal struct {
	Status int
	Body   any
}

func (r *Refusal) Error() string {
	switch body := r.Body.(type) {
	case web.Error:
		return body.Error
	case map[string]any:
		if text, ok := body["error"].(string); ok {
			return text
		}
	}
	return fmt.Sprintf("refused with status %d", r.Status)
}

// Refuse returns an answer with an error message.
func Refuse(status int, message string) error { return &Refusal{status, web.Error{Error: message}} }

// Worded is an error that words itself, because who may read what differs from
// caller to caller. It goes through every function that only wraps errors.
type Worded interface {
	error
	Answer(*Call) (status int, body any)
}

// DecodeStrict reads a JSON body of at most 1 MiB into v. A field that v does not know is
// a mistake.
func (c *Call) DecodeStrict(v any) error {
	return Strict(http.MaxBytesReader(c.W, c.R.Body, 1<<20), v)
}

// Strict is DecodeStrict for what does not come in the body of a request.
func Strict(from io.Reader, v any) error {
	d := json.NewDecoder(from)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return &Refusal{http.StatusBadRequest, map[string]any{"error": "The request cannot be read: " + err.Error(), "code": "INVALID", "field": ""}}
	}
	return nil
}

// Decode reads a JSON body into v, for a route that answers 500 to a body it
// cannot read, as most of Node's do.
func (c *Call) Decode(v any) error {
	d := json.NewDecoder(c.R.Body)
	d.UseNumber()
	if err := d.Decode(v); err != nil {
		return Refuse(http.StatusInternalServerError, "The request body is not valid JSON")
	}
	if d.More() {
		return Refuse(http.StatusInternalServerError, "The request body is not valid JSON")
	}
	return nil
}

// fail answers with an error. The text of an unknown one goes only to the log.
func (c *Call) fail(err error) {
	var (
		worded  Worded
		own     *Refusal
		scope   *tenant.Refusal
		token   *apitoken.Refusal
		status  *proxmox.StatusError
		connect *proxmox.ConnError
	)
	switch {
	case errors.As(err, &worded):
		status, body := worded.Answer(c)
		web.JSON(c.W, status, body)
	case errors.As(err, &own):
		web.JSON(c.W, own.Status, own.Body)
	case errors.As(err, &scope):
		if cause := scope.Unwrap(); cause != nil {
			c.Log.Error("request refused", "method", c.R.Method, "path", c.R.URL.Path, "error", cause)
		}
		scope.Write(c.W)
	case errors.As(err, &token):
		token.Write(c.W)
	case session.WriteRefusal(c.W, err):
	case errors.Is(err, proxmox.ErrNotFound):
		web.Fail(c.W, http.StatusInternalServerError, err.Error())
	case errors.As(err, &status):
		web.Fail(c.W, http.StatusInternalServerError, status.Error())
	case errors.As(err, &connect):
		web.Fail(c.W, http.StatusInternalServerError, connect.Error())
	default:
		web.ServerError(c.W, c.R, c.Log, err)
	}
}

// Grants returns what a signed-in user holds in the tenant. A token has none:
// use Can, CanGlobally or Holds, which know both.
func (c *Call) Grants() (authz.Grants, error) {
	if c.Caller.Kind != principal.Session {
		return authz.Grants{}, nil
	}
	if c.grants == nil {
		g, err := authz.Load(c.Context(), c.DB, c.Caller.UserID, c.Caller.Tenant, time.Now())
		if err != nil {
			return authz.Grants{}, fmt.Errorf("load permissions: %w", err)
		}
		c.grants = &g
	}
	return *c.grants, nil
}

// Renew looks up the session again, for a stream that stays open. The new call
// has the rights the user has now. After an error the stream must end: the
// session ended, or belongs to another tenant now.
func (c *Call) Renew() (*Call, error) {
	u, err := c.Sessions.Find(c.R, session.Rules{Quiet: true})
	if err != nil {
		return nil, err
	}
	if u.ID != c.Caller.UserID || u.Tenant != c.Caller.Tenant {
		return nil, denied("session")
	}
	return &Call{Kit: c.Kit, W: c.W, R: c.R, Caller: c.Caller}, nil
}

func denied(permission string) error {
	return Refuse(http.StatusForbidden, "Permission denied: "+permission)
}

// Can returns nil when the caller holds a permission on a resource, and the
// refusal otherwise. It says nothing about the tenant: see Infra.
func (c *Call) Can(permission string, on authz.Resource) error {
	if c.Caller.Kind == principal.Token {
		return c.Tokens.Check(c.Context(), c.Caller, permission, on)
	}
	g, err := c.Grants()
	if err != nil {
		return err
	}
	if g.Can(permission, on) {
		return nil
	}
	if on.Kind == authz.KindVM && g.NeedsGuestDetails() {
		detailed, err := c.guestDetails(on)
		if err != nil {
			return err
		}
		if g.Can(permission, detailed) {
			return nil
		}
	}
	return denied(permission)
}

// guestDetails adds the tags and pool of a guest. Node takes them from its
// inventory cache and refuses while that is empty. Go asks the cluster.
func (c *Call) guestDetails(on authz.Resource) (authz.Resource, error) {
	connection, rest, _ := strings.Cut(on.ID, ":")
	conn, err := c.PVE(connection) // never the cluster of a tenant the caller has nothing to do with
	if errors.Is(err, proxmox.ErrNotFound) {
		return on, nil
	}
	if err != nil {
		return on, err
	}
	guests, err := proxmox.Get[[]tenant.Row](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		return on, err
	}
	for _, g := range guests {
		if fmt.Sprintf("%v:%v:%s", g["node"], g["type"], loose.Text(g["vmid"])) == rest {
			on.Tags = tenant.Tags(g["tags"])
			on.Pool, _ = g["pool"].(string)
		}
	}
	return on, nil
}

// CanGlobally returns nil when the caller holds a permission over the whole
// tenant. Use it for anything that names no resource. A token limited to some
// connections never does.
func (c *Call) CanGlobally(permission string) error {
	if c.Caller.Kind == principal.Token {
		if c.Caller.Connections.All && c.Caller.Holds(permission) {
			return nil
		}
		return denied(permission)
	}
	g, err := c.Grants()
	if err != nil {
		return err
	}
	if !g.CanGlobally(permission) {
		return denied(permission)
	}
	return nil
}

// Scope returns where the caller holds a permission, for a list that shows only
// that. It refuses a caller who holds it nowhere.
func (c *Call) Scope(permission string) (tenant.RoleScope, error) {
	if c.Caller.Kind == principal.Token {
		if !c.Caller.Holds(permission) {
			return tenant.RoleScope{}, denied(permission)
		}
		if c.Caller.Connections.All {
			return tenant.AllScope(), nil
		}
		return tenant.ConnectionScope(c.Caller.Connections.IDs...), nil
	}
	g, err := c.Grants()
	if err != nil {
		return tenant.RoleScope{}, err
	}
	if len(g.ScopesFor(permission)) == 0 {
		return tenant.RoleScope{}, denied(permission)
	}
	return tenant.ScopeOf(g, permission), nil
}

// TenantCaller is the caller in the form backend/tenant takes.
func (c *Call) TenantCaller() tenant.Caller {
	return tenant.Caller{UserID: c.Caller.UserID, Tenant: c.Caller.Tenant, Token: c.Caller.Kind == principal.Token}
}

// Infra returns the infrastructure the tenant of the caller may see.
func (c *Call) Infra() (tenant.Infra, error) {
	if c.infra == nil {
		i, err := c.Tenants.CallerInfra(c.Context(), c.TenantCaller(), "")
		if err != nil {
			return tenant.Infra{}, err
		}
		c.infra = &i
	}
	return *c.infra, nil
}

// ProviderOnly refuses every tenant but the provider.
func (c *Call) ProviderOnly() error { return c.Tenants.RequireProvider(c.Context(), c.TenantCaller()) }

// ProviderAdmin refuses everyone but an administrator of the provider.
func (c *Call) ProviderAdmin(permission string) error {
	if err := c.ProviderOnly(); err != nil {
		return err
	}
	return c.CanGlobally(permission)
}

// ForProvider lets only who passes ProviderAdmin into a route.
func ForProvider(permission string, do func(*Call) error) func(*Call) error {
	return func(c *Call) error {
		if err := c.ProviderAdmin(permission); err != nil {
			return err
		}
		return do(c)
	}
}

// NotIaaS refuses a tenant that only has virtual datacenters.
func (c *Call) NotIaaS() error { return c.Tenants.DenyIaaS(c.Context(), c.TenantCaller()) }

// WholeClusters returns the Proxmox VE connections of the caller's tenant where
// the caller holds a permission for the whole connection: names by id. It
// refuses a tenant that only has virtual datacenters, and who holds the
// permission nowhere.
func (c *Call) WholeClusters(permission string) (map[string]string, error) {
	if err := c.NotIaaS(); err != nil {
		return nil, err
	}
	if _, err := c.Scope(permission); err != nil {
		return nil, err
	}
	infra, err := c.Infra()
	if err != nil {
		return nil, err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT id, name FROM "Connection" WHERE type = 'pve'`)
	if err != nil {
		return nil, fmt.Errorf("list the clusters: %w", err)
	}
	mine, every := infra.Connections()
	out := map[string]string{}
	var id, name string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error {
		if (every || mine.Has(id)) && c.Can(permission, authz.Connection(id)) == nil {
			out[id] = name
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("list the clusters: %w", err)
	}
	return out, nil
}

// PVE loads a Proxmox VE connection the tenant may use. The caller must check
// the permission first.
func (c *Call) PVE(id string) (proxmox.Connection, error) {
	who, err := c.loaderCaller(id)
	if err != nil {
		return proxmox.Connection{}, err
	}
	return c.Loader.PVE(c.Context(), who, id)
}

// PBS loads a Backup Server connection the tenant may use. The caller must
// check the permission first.
func (c *Call) PBS(id string) (proxmox.Connection, error) {
	who, err := c.loaderCaller(id)
	if err != nil {
		return proxmox.Connection{}, err
	}
	return c.Loader.PBS(c.Context(), who, id)
}

func (c *Call) loaderCaller(id string) (proxmox.Caller, error) {
	g, err := c.Grants()
	if err != nil {
		return proxmox.Caller{}, err
	}
	if c.Caller.Kind == principal.Token {
		if !c.Caller.Connections.Has(id) {
			return proxmox.Caller{}, Refuse(http.StatusNotFound, "Connection not found")
		}
		g.Add(authz.Scope{Type: authz.ScopeGlobal}, c.Caller.Permissions...)
	}
	return proxmox.User(c.Caller.Tenant, g), nil
}
