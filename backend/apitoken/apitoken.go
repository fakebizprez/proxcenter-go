// Package apitoken lets programs call the API with a token instead of a
// session. It ports legacy/frontend/src/lib/api-tokens and the token parts of
// src/proxy.ts, src/lib/auth/principal.ts and src/lib/rbac/index.ts.
//
// The license check of the API access option is left out: every install has it.
package apitoken

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Config is what the package needs from the rest of the server.
type Config struct {
	DB      *pgxpool.Pool
	Log     *slog.Logger
	Pepper  Pepper
	Tenants Tenants
	Journal Journal
	// ClientIP returns the address of the caller, or "" when it is not known.
	ClientIP func(*http.Request) string
	// Version of the server, sent with every answer to a token.
	Version string
}

// Pepper is the key of the token hashes. backend/keyring has one.
type Pepper interface{ Pepper() string }

// Tenants knows what each tenant can reach.
type Tenants interface {
	// Connections returns every connection of the tenant, PBS included: its
	// own, and those its virtual datacenters use. The provider has them all.
	Connections(ctx context.Context, tenant string) (map[string]bool, error)
	// InVDC reports whether the tenant has only virtual datacenters on the
	// provider's clusters, and no cluster of its own.
	InVDC(ctx context.Context, tenant string) (bool, error)
	// CheckGuests returns nil when every guest is inside the tenant's virtual
	// datacenters, a *Refusal when one is not, and any other error when that
	// cannot be found out.
	CheckGuests(ctx context.Context, guests Guests) error
}

// Guests names guests of one connection.
type Guests struct {
	Tenant, Connection string
	Type, Node         string // empty for any
	VMIDs              []string
	MayMove            bool // the guests may have left Node
}

// Journal writes the audit log.
type Journal interface {
	// Record adds a row of category "api_tokens", in tx when it is not nil.
	// The user, address and user agent of the request are for it to add.
	Record(ctx context.Context, tx pgx.Tx, e Event) error
}

// Event is one row of the audit log.
type Event struct {
	Action       string
	Tenant       string // empty for the tenant of the caller
	TokenID      string // the token that made the request
	ResourceType string
	ResourceID   string
	ResourceName string
	Failed       bool
	Details      map[string]any
}

// Tokens checks, makes and removes API tokens.
type Tokens struct {
	Config
	limits  limiter
	creator verdicts
	now     func() time.Time
	served  map[string]bool // the entries that have a route, see Unserved
}

// New returns a Tokens. Every part of the config is needed but Version.
func New(c Config) (*Tokens, error) {
	if c.DB == nil || c.Log == nil || c.Pepper == nil || c.Tenants == nil || c.Journal == nil || c.ClientIP == nil {
		return nil, errors.New("API tokens: the configuration is incomplete")
	}
	return &Tokens{Config: c, now: time.Now, served: map[string]bool{}}, nil
}

// Refusal is an answer that ends the request.
type Refusal struct {
	Status  int
	Message string
	body    any // when there is more to say than the message
	header  map[string]string
	reason  string // for the audit log, when it is not the message

	tokenID, tenant, entry string // for the audit log
}

func (r *Refusal) Error() string { return r.Message }

// Write answers the request.
func (r *Refusal) Write(w http.ResponseWriter) {
	for k, v := range r.header {
		w.Header().Set(k, v)
	}
	if r.body != nil {
		web.JSON(w, r.Status, r.body)
		return
	}
	web.Fail(w, r.Status, r.Message)
}

// invalid is the one answer for an unknown, wrong, revoked or expired token,
// so it tells a caller nothing about which.
func invalid() *Refusal {
	return &Refusal{Status: http.StatusUnauthorized, Message: "Invalid or expired API token",
		header: map[string]string{"WWW-Authenticate": `Bearer realm="proxcenter"`}}
}

const (
	bearer    = "Bearer "
	mark      = "pxc_"
	prefixLen = len(mark) + 8
)

// SecretOf returns the token a request carries. Anything else in the header is
// not for this package.
func SecretOf(r *http.Request) (string, bool) {
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), bearer)
	return secret, ok && strings.HasPrefix(secret, mark)
}

// prefixOf returns the part of a secret that is stored and shown. One that is
// not UTF-8 is no prefix, because the database fails on it.
func prefixOf(secret string) string {
	if len(secret) < prefixLen || !strings.HasPrefix(secret, mark) {
		return ""
	}
	prefix := secret[:prefixLen]
	if !utf8.ValidString(prefix) {
		return ""
	}
	return prefix
}

func (t *Tokens) hash(secret string) (string, error) {
	pepper := t.Pepper.Pepper()
	if pepper == "" {
		return "", errors.New("hash an API token: there is no pepper")
	}
	h := hmac.New(sha256.New, []byte(pepper))
	h.Write([]byte(secret))
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (t *Tokens) generate() (secret, hash string, err error) {
	var b [32]byte
	_, _ = rand.Read(b[:]) // never fails
	secret = mark + base64.RawURLEncoding.EncodeToString(b[:])
	hash, err = t.hash(secret)
	return secret, hash, err
}

const lookupSQL = `
SELECT t.id, t.token_hash, t.revoked_at IS NOT NULL OR coalesce(t.expires_at <= $2, false),
       coalesce(t.service_account_id, ''), coalesce(a.enabled AND a.service_account, false), coalesce(t.created_by_user_id, ''),
       t.tenant_id, coalesce(n.enabled, false), t.scopes, t.connection_ids, t.rate_limit_per_min, t.write_rate_limit_per_min
FROM api_tokens t
LEFT JOIN users a ON a.id = t.service_account_id
LEFT JOIN tenants n ON n.id = t.tenant_id
WHERE t.token_prefix = $1`

// limits are how many requests a token may make in a minute.
type limits struct{ read, write int }

// identify finds who a token stands for. The error is a *Refusal unless
// something broke.
func (t *Tokens) identify(ctx context.Context, secret string) (principal.Principal, limits, error) {
	var none principal.Principal
	prefix := prefixOf(secret)
	if prefix == "" {
		return none, limits{}, invalid()
	}
	var (
		row                               Token
		stored, account, creator          string
		dead, accountEnabled, tenantAlive bool
		connections                       []byte
		most                              limits
	)
	err := t.DB.QueryRow(ctx, lookupSQL, prefix, t.now().UTC()).Scan(&row.ID, &stored, &dead, &account, &accountEnabled, &creator,
		&row.TenantID, &tenantAlive, (*[]byte)(&row.Scopes), &connections, &most.read, &most.write)
	if errors.Is(err, pgx.ErrNoRows) {
		return none, limits{}, invalid()
	}
	if err != nil {
		return none, limits{}, fmt.Errorf("look up an API token: %w", err)
	}
	hash, err := t.hash(secret)
	if err != nil {
		return none, limits{}, err
	}
	if !hmac.Equal([]byte(hash), []byte(stored)) || dead || account != "" && !accountEnabled {
		return none, limits{}, invalid()
	}
	row.Connections, row.ServiceAccountID, row.CreatedByUserID = readConnections(connections), &account, &creator
	p := row.Principal()
	if !tenantAlive {
		return none, limits{}, about(p, &Refusal{Status: http.StatusForbidden, Message: "API token tenant is disabled or missing"})
	}
	return p, most, nil
}

// about names the token of a refusal for the audit log.
func about(p principal.Principal, refusal *Refusal) *Refusal {
	refusal.tokenID, refusal.tenant = p.TokenID, p.Tenant
	return refusal
}

// count counts one request of a token, or refuses it.
func (t *Tokens) count(p principal.Principal, bucket string, limit int) (usage, error) {
	used, ok := t.limits.use(bucket, limit, t.now().UTC())
	if ok {
		return used, nil
	}
	seconds := strconv.Itoa(used.reset)
	return usage{}, about(p, &Refusal{Status: http.StatusTooManyRequests, Message: "Rate limit exceeded",
		body: struct {
			Error      string `json:"error"`
			RetryAfter int    `json:"retryAfter"`
		}{"Rate limit exceeded", used.reset},
		header: map[string]string{"Retry-After": seconds, "RateLimit-Limit": strconv.Itoa(used.limit), "RateLimit-Remaining": "0", "RateLimit-Reset": seconds}})
}

// authenticate finds who a token stands for, and counts the request. The
// error is a *Refusal unless something broke.
func (t *Tokens) authenticate(r *http.Request, secret string, e *entry) (principal.Principal, usage, error) {
	var none principal.Principal
	p, most, err := t.identify(r.Context(), secret)
	if err != nil {
		return none, usage{}, err
	}
	// Counted before the scopes are checked, so a refused call counts too.
	bucket, limit := p.TokenID, most.read
	if e.writes() {
		bucket, limit = p.TokenID+":write", most.write
	}
	used, err := t.count(p, bucket, limit)
	if err != nil {
		return none, usage{}, err
	}
	if !e.opensTo(p) {
		const message = "Token holds none of the required scopes"
		return none, usage{}, about(p, &Refusal{Status: http.StatusForbidden, Message: message, body: struct {
			Error    string   `json:"error"`
			Required []string `json:"requiredScopes"`
			Route    string   `json:"route"`
		}{message, e.scopes, r.URL.EscapedPath()}})
	}
	t.saveUse(r, p)
	return p, used, nil
}

// saveUse remembers when a token was used. Node fails the request when this
// write fails. The answer does not depend on it, so here it is only logged.
func (t *Tokens) saveUse(r *http.Request, p principal.Principal) {
	if err := t.touch(r.Context(), p.TokenID, t.ClientIP(r), t.now().UTC()); err != nil {
		t.Log.Warn("cannot save the last use of an API token", "error", err)
	}
}

// touch saves the last use at most once a minute, in one statement, so many
// requests at once write one time.
func (t *Tokens) touch(ctx context.Context, id, ip string, now time.Time) error {
	at := now.Truncate(time.Millisecond)
	_, err := t.DB.Exec(ctx, `UPDATE api_tokens SET last_used_at = $2, last_used_ip = nullif($3, ''), updated_at = $2
		WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < $4)`, id, at, ip, at.Add(-time.Minute))
	return err
}

// readConnections reads the connection_ids column, where null means all. Node
// also takes a damaged value for all. Here it allows none.
func readConnections(raw []byte) principal.Connections {
	if len(raw) == 0 || string(raw) == "null" {
		return principal.Connections{All: true}
	}
	ids, _ := texts(raw)
	return principal.Connections{IDs: ids}
}

// texts reads the strings of a JSON list, and leaves out anything else in it.
func texts(raw []byte) ([]string, bool) {
	var list []any
	if json.Unmarshal(raw, &list) != nil {
		return nil, false
	}
	var out []string
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out, true
}

// Visible returns the connections a caller may see: those of its tenant,
// narrowed to the token's own limit. A list that names no connection in its
// permission check must be filtered with it. Connections removed since the
// token was made drop out.
func (t *Tokens) Visible(ctx context.Context, p principal.Principal) (map[string]bool, error) {
	of, err := t.Tenants.Connections(ctx, p.Tenant)
	if err != nil {
		return nil, fmt.Errorf("list the connections of a tenant: %w", err)
	}
	out := make(map[string]bool, len(of))
	for id, ok := range of {
		if ok && p.Connections.Has(id) {
			out[id] = true
		}
	}
	return out, nil
}

// Filter keeps the items whose every connection a token may see. A session
// keeps them all, because its grants decide.
func Filter[T any](ctx context.Context, t *Tokens, p principal.Principal, items []T, connections func(T) []string) ([]T, error) {
	if p.Kind == principal.Session {
		return items, nil
	}
	visible, err := t.Visible(ctx, p)
	if err != nil {
		return nil, err
	}
	out := []T{}
	for _, item := range items {
		if !slices.ContainsFunc(connections(item), func(id string) bool { return !visible[id] }) {
			out = append(out, item)
		}
	}
	return out, nil
}

// Check returns nil when a token holds a permission on a resource, and a
// *Refusal when it does not. For a check about no resource in particular use
// Principal.Holds, and then Visible to narrow the result. Node lets a check
// without a resource pass here, even one that lost its id by mistake.
func (t *Tokens) Check(ctx context.Context, p principal.Principal, permission string, r authz.Resource) error {
	denied := &Refusal{Status: http.StatusForbidden, Message: "Permission denied: " + permission}
	if !p.Holds(permission) {
		return denied
	}
	// A Kubernetes cluster belongs to a tenant, not to a connection. The
	// handler has found it in the tenant already.
	if r.Kind == authz.KindK8sCluster || r.Kind == authz.KindK8sTenant {
		return nil
	}
	ofProvider := p.Tenant == authz.DefaultTenant
	if ofProvider && p.Connections.All {
		return nil
	}
	conn := r.ID
	if r.Kind != authz.KindConnection && r.Kind != authz.KindPBS {
		conn, _, _ = strings.Cut(conn, ":")
	}
	if r.Kind == "" || conn == "" || !p.Connections.Has(conn) {
		return denied
	}
	if ofProvider {
		return nil
	}
	of, err := t.Tenants.Connections(ctx, p.Tenant)
	if err != nil {
		t.Log.Error("cannot list the connections of a token's tenant", "error", err)
		return &Refusal{Status: http.StatusServiceUnavailable, Message: unverifiable}
	}
	if !of[conn] {
		return denied
	}
	return nil
}
