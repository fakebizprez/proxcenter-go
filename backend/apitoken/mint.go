package apitoken

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// ErrNotFound means there is no token with this id.
var ErrNotFound = errors.New("API token not found")

// Request is what someone asks of a new token.
type Request struct {
	Name           string
	Description    *string
	Scopes         []string
	Connections    principal.Connections
	Expires        *time.Time
	RateLimit      int // requests per minute
	WriteRateLimit int
}

// Token is a stored token, as the API shows it. It never has the secret or its
// hash.
type Token struct {
	ID              string                `json:"id"`
	TenantID        string                `json:"tenantId"`
	Tenant          Named                 `json:"tenant"`
	Name            string                `json:"name"`
	Description     *string               `json:"description"`
	Prefix          string                `json:"tokenPrefix"`
	Scopes          json.RawMessage       `json:"scopes"`
	Connections     principal.Connections `json:"connectionIds"`
	Expires         *web.Time             `json:"expiresAt"`
	Revoked         *web.Time             `json:"revokedAt"`
	LastUsed        *web.Time             `json:"lastUsedAt"`
	LastUsedIP      *string               `json:"lastUsedIp"`
	RateLimit       int                   `json:"rateLimitPerMin"`
	WriteRateLimit  int                   `json:"writeRateLimitPerMin"`
	CreatedByUserID *string               `json:"createdByUserId"`
	// CreatedByEmail is copied when the token is made, and stays when the
	// account is gone.
	CreatedByEmail   *string  `json:"createdByEmail"`
	ServiceAccountID *string  `json:"serviceAccountId"`
	ServiceAccount   *Named   `json:"serviceAccount"`
	Created          web.Time `json:"createdAt"`
}

// Named is the name of something a token belongs to.
type Named struct {
	Name *string `json:"name"`
}

// Principal is who a request with this token acts as. Whether the token still
// works is not looked at.
func (t Token) Principal() principal.Principal {
	p := principal.Principal{Kind: principal.Token, Tenant: t.TenantID, TokenID: t.ID, Connections: t.Connections}
	p.Scopes, _ = texts(t.Scopes)
	p.Permissions = expand(p.Scopes)
	if t.CreatedByUserID != nil {
		p.CreatorID = *t.CreatedByUserID
	}
	if t.ServiceAccountID != nil && *t.ServiceAccountID != "" {
		p.ServiceAccountID = *t.ServiceAccountID
		p.CreatorID = p.ServiceAccountID
	}
	return p
}

func bad(message string) *Refusal { return &Refusal{Status: http.StatusBadRequest, Message: message} }

func badScope(message, id string) *Refusal {
	r := bad(message)
	r.body = struct {
		Error string `json:"error"`
		Scope string `json:"scope"`
	}{message, id}
	return r
}

// ParseRequest checks the body that asks for a token. body is decoded JSON.
func (t *Tokens) ParseRequest(body any) (Request, *Refusal) {
	fields, _ := body.(map[string]any)
	name, _ := fields["name"].(string)
	req := Request{Name: strings.TrimSpace(name), Connections: principal.Connections{All: true}}
	if req.Name == "" {
		return Request{}, bad("name is required")
	}

	list, _ := fields["scopes"].([]any)
	for _, v := range list {
		id, _ := v.(string)
		if _, known := scopesByID[id]; !known {
			list = nil
			break
		}
		req.Scopes = append(req.Scopes, id)
	}
	if len(list) == 0 {
		return Request{}, bad("scopes must be a non-empty array of known scope ids")
	}

	if v := fields["connectionIds"]; v != nil {
		list, ok := v.([]any)
		ids := []string{}
		for _, v := range list {
			id, _ := v.(string)
			ok = ok && id != ""
			ids = append(ids, id)
		}
		if !ok {
			return Request{}, bad("connectionIds must be null or an array of connection ids")
		}
		req.Connections = principal.Connections{IDs: ids}
		if i := slices.IndexFunc(req.Scopes, func(s string) bool { return is(s, fleet) }); i >= 0 {
			id := req.Scopes[i]
			return Request{}, badScope(id+" reaches every connection: it needs a token not restricted to connections", id)
		}
	}

	if v := fields["expiresInDays"]; v != nil {
		// Node fails on a date it cannot store. Here it is refused.
		days := number(v)
		if !(days > 0) || days > 100_000_000 {
			return Request{}, bad("expiresInDays must be a positive number")
		}
		at := time.UnixMilli(t.now().UnixMilli() + int64(days*24*60*60*1000)).UTC()
		if at.Year() > 9999 { // as far as an ISO date goes
			return Request{}, bad("expiresInDays must be a positive number")
		}
		req.Expires = &at
	}
	if s, _ := fields["description"].(string); s != "" {
		req.Description = &s
	}

	for _, limit := range []struct {
		name  string
		usual int
		to    *int
	}{{"rateLimitPerMin", 600, &req.RateLimit}, {"writeRateLimitPerMin", 60, &req.WriteRateLimit}} {
		n := number(fields[limit.name])
		switch {
		case !(n > 0) || math.IsInf(n, 0):
			*limit.to = limit.usual
		case n > math.MaxInt32: // Node fails when it stores this one
			return Request{}, bad(limit.name + " is too large")
		default:
			*limit.to = int(n)
		}
	}
	return req, nil
}

var decimal = regexp.MustCompile(`^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$`)

// number converts a JSON value the way JavaScript's Number does, or to NaN.
func number(v any) float64 {
	switch v := v.(type) {
	case float64:
		return v
	case bool:
		if v {
			return 1
		}
		return 0
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0
		}
		if decimal.MatchString(s) {
			n, _ := strconv.ParseFloat(s, 64) // infinite when out of range
			return n
		}
	}
	return math.NaN()
}

// Mintable returns why no token of this tenant can have these scopes and
// connections, or nil. Whether the user may grant them is for NotHeld.
func (t *Tokens) Mintable(ctx context.Context, tenant string, req Request) (*Refusal, error) {
	if tenant != authz.DefaultTenant {
		if i := slices.IndexFunc(req.Scopes, func(s string) bool { return is(s, providerOnly) }); i >= 0 {
			id := req.Scopes[i]
			return badScope(id+" only works on a provider token", id), nil
		}
	}
	if req.Connections.All || len(req.Connections.IDs) == 0 {
		return nil, nil
	}
	var foreign bool
	err := t.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM unnest($1::text[]) AS wanted(id)
		WHERE NOT EXISTS (SELECT 1 FROM "Connection" c WHERE c.id = wanted.id AND c.tenant_id = $2))`, req.Connections.IDs, tenant).Scan(&foreign)
	if err != nil {
		return nil, fmt.Errorf("check the connections of an API token: %w", err)
	}
	if foreign {
		return bad("connectionIds must belong to the target tenant"), nil
	}
	return nil, nil
}

// SelfService returns why a tenant cannot manage its own service accounts and
// tokens, or nil. The provider opens it for each tenant.
func (t *Tokens) SelfService(ctx context.Context, tenant string) (*Refusal, error) {
	if tenant == authz.DefaultTenant {
		return nil, nil
	}
	var open bool
	err := t.DB.QueryRow(ctx, `SELECT coalesce((SELECT api_self_service FROM tenants WHERE id = $1), false)`, tenant).Scan(&open)
	if err != nil {
		return nil, fmt.Errorf("look up a tenant: %w", err)
	}
	if !open {
		return &Refusal{Status: http.StatusForbidden, Message: "The provider manages this tenant's service accounts and API tokens"}, nil
	}
	return nil, nil
}

// Create stores a token and its audit record together, or neither. The secret
// is returned only here. user is who makes it, and serviceAccount the account
// it acts as; both may be empty. It checks no permission.
func (t *Tokens) Create(ctx context.Context, tenant string, req Request, user, serviceAccount string) (Token, string, error) {
	secret, hash, err := t.generate()
	if err != nil {
		return Token{}, "", err
	}
	scopes, err := json.Marshal(req.Scopes)
	if err != nil {
		return Token{}, "", err
	}
	var connections []byte // null for all of them
	if !req.Connections.All {
		if connections, err = json.Marshal(req.Connections); err != nil {
			return Token{}, "", err
		}
	}
	details := map[string]any{"tenantId": tenant, "scopes": req.Scopes, "connectionIds": req.Connections, "expiresAt": nil,
		"writeRateLimitPerMin": req.WriteRateLimit}
	if req.Expires != nil {
		details["expiresAt"] = web.Time{Time: *req.Expires}
	}
	if serviceAccount != "" {
		details["serviceAccountId"] = serviceAccount
	}
	id := newID()
	token, err := t.change(ctx, id, Event{Action: "apitoken.create", ResourceName: req.Name, Details: details}, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO api_tokens (id, tenant_id, name, description, token_prefix, token_hash, scopes, connection_ids, expires_at,
				rate_limit_per_min, write_rate_limit_per_min, created_by_user_id, created_by_email, service_account_id, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, nullif($12::text, ''), (SELECT email FROM users WHERE id = $12), nullif($13, ''), $14, $14)`,
			id, tenant, req.Name, req.Description, prefixOf(secret), hash, scopes, connections, req.Expires,
			req.RateLimit, req.WriteRateLimit, user, serviceAccount, t.stamp())
		return err
	})
	if err != nil {
		return Token{}, "", fmt.Errorf("create an API token: %w", err)
	}
	return token, secret, nil
}

// Rotate gives a token a new secret. The old one stops working at once, and
// user, who receives the new one, becomes its creator. Everything else stays.
func (t *Tokens) Rotate(ctx context.Context, id, user string) (Token, string, error) {
	secret, hash, err := t.generate()
	if err != nil {
		return Token{}, "", err
	}
	details := map[string]any{"tokenPrefix": prefixOf(secret)}
	event := Event{Action: "apitoken.rotate", Details: details}
	token, err := t.change(ctx, id, event, func(tx pgx.Tx) error {
		var old string
		err := tx.QueryRow(ctx, `SELECT token_prefix FROM api_tokens WHERE id = $1 FOR UPDATE`, id).Scan(&old)
		if err != nil {
			return err
		}
		details["previousPrefix"] = old
		_, err = tx.Exec(ctx, `UPDATE api_tokens SET token_prefix = $2, token_hash = $3, updated_at = $5,
				created_by_user_id = nullif($4::text, ''), created_by_email = (SELECT email FROM users WHERE id = $4)
			WHERE id = $1`, id, prefixOf(secret), hash, user, t.stamp())
		return err
	})
	if err != nil {
		return Token{}, "", fmt.Errorf("rotate an API token: %w", notFound(err))
	}
	return token, secret, nil
}

// change runs a change to one token with its audit record, and returns the
// token as it is afterwards.
func (t *Tokens) change(ctx context.Context, id string, e Event, do func(pgx.Tx) error) (Token, error) {
	var token Token
	err := pgx.BeginFunc(ctx, t.DB, func(tx pgx.Tx) error {
		if err := do(tx); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, tokenSQL+` WHERE t.id = $1`, id)
		if err != nil {
			return err
		}
		if token, err = pgx.CollectExactlyOneRow(rows, scanToken); err != nil {
			return err
		}
		e.ResourceType, e.ResourceID, e.ResourceName = "api_token", id, token.Name
		return t.Journal.Record(ctx, tx, e)
	})
	return token, err
}

// Delete removes a token for good, with its audit record. Node does not keep
// revoked tokens either, but still refuses the ones it kept in the past.
func (t *Tokens) Delete(ctx context.Context, id string) error {
	err := pgx.BeginFunc(ctx, t.DB, func(tx pgx.Tx) error {
		var name, prefix string
		if err := tx.QueryRow(ctx, `DELETE FROM api_tokens WHERE id = $1 RETURNING name, token_prefix`, id).Scan(&name, &prefix); err != nil {
			return err
		}
		return t.Journal.Record(ctx, tx, Event{Action: "apitoken.delete", ResourceType: "api_token", ResourceID: id, ResourceName: name,
			Details: map[string]any{"tokenPrefix": prefix}})
	})
	if err != nil {
		return fmt.Errorf("delete an API token: %w", notFound(err))
	}
	return nil
}

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

const tokenSQL = `
SELECT t.id, t.tenant_id, n.name, t.name, t.description, t.token_prefix, t.scopes, t.connection_ids, t.expires_at, t.revoked_at,
       t.last_used_at, t.last_used_ip, t.rate_limit_per_min, t.write_rate_limit_per_min, t.created_by_user_id, t.created_by_email,
       t.service_account_id, a.name, t.created_at
FROM api_tokens t JOIN tenants n ON n.id = t.tenant_id LEFT JOIN users a ON a.id = t.service_account_id`

func scanToken(row pgx.CollectableRow) (Token, error) {
	var (
		t           Token
		connections []byte
		account     *string
	)
	err := row.Scan(&t.ID, &t.TenantID, &t.Tenant.Name, &t.Name, &t.Description, &t.Prefix, (*[]byte)(&t.Scopes), &connections, &t.Expires, &t.Revoked,
		&t.LastUsed, &t.LastUsedIP, &t.RateLimit, &t.WriteRateLimit, &t.CreatedByUserID, &t.CreatedByEmail,
		&t.ServiceAccountID, &account, &t.Created)
	t.Connections = readConnections(connections)
	if t.ServiceAccountID != nil {
		t.ServiceAccount = &Named{account}
	}
	return t, err
}

// Get returns one token, or ErrNotFound. The caller checks its tenant.
func (t *Tokens) Get(ctx context.Context, id string) (Token, error) {
	rows, err := t.DB.Query(ctx, tokenSQL+` WHERE t.id = $1`, id)
	if err != nil {
		return Token{}, fmt.Errorf("look up an API token: %w", err)
	}
	token, err := pgx.CollectExactlyOneRow(rows, scanToken)
	if err != nil {
		return Token{}, fmt.Errorf("look up an API token: %w", notFound(err))
	}
	return token, nil
}

// List returns the tokens of a tenant, newest first, or of every tenant when
// tenant is empty.
func (t *Tokens) List(ctx context.Context, tenant string) ([]Token, error) {
	return t.list(ctx, ` WHERE $1 = '' OR t.tenant_id = $1 ORDER BY t.created_at DESC`, tenant)
}

// ListOf returns the tokens of a service account, newest first.
func (t *Tokens) ListOf(ctx context.Context, serviceAccount string) ([]Token, error) {
	return t.list(ctx, ` WHERE t.service_account_id = $1 ORDER BY t.created_at DESC`, serviceAccount)
}

// The tokens a user made that still work. Those of a service account act for
// the account and stay when the person goes.
const madeBySQL = ` t.created_by_user_id = $1 AND t.service_account_id IS NULL AND t.revoked_at IS NULL
	AND (t.expires_at IS NULL OR t.expires_at > $2) AND ($3 = '' OR t.tenant_id = $3)`

// ListMadeBy returns the working tokens a user made, in one tenant or, when
// tenant is empty, in all. They keep working when the account is disabled, so
// an administrator must see them.
func (t *Tokens) ListMadeBy(ctx context.Context, user, tenant string) ([]Token, error) {
	return t.list(ctx, ` WHERE`+madeBySQL+` ORDER BY t.created_at DESC`, user, t.now().UTC(), tenant)
}

func (t *Tokens) list(ctx context.Context, where string, args ...any) ([]Token, error) {
	rows, err := t.DB.Query(ctx, tokenSQL+where, args...)
	if err != nil {
		return nil, fmt.Errorf("list API tokens: %w", err)
	}
	tokens, err := pgx.CollectRows(rows, scanToken)
	if err != nil {
		return nil, fmt.Errorf("list API tokens: %w", err)
	}
	return tokens, nil
}

// Removed names a deleted token for the audit log.
type Removed struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Prefix string `json:"tokenPrefix"`
}

// DeleteMadeBy deletes what ListMadeBy returns. Call it before deleting the
// user, because afterwards nothing says who made them. The caller records the
// result with the change to the user, in the same transaction.
func (t *Tokens) DeleteMadeBy(ctx context.Context, tx pgx.Tx, user, tenant string) ([]Removed, error) {
	rows, err := tx.Query(ctx, `DELETE FROM api_tokens t WHERE`+madeBySQL+` RETURNING t.id, t.name, t.token_prefix`, user, t.now().UTC(), tenant)
	if err != nil {
		return nil, fmt.Errorf("delete the API tokens of a user: %w", err)
	}
	removed, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Removed])
	if err != nil {
		return nil, fmt.Errorf("delete the API tokens of a user: %w", err)
	}
	return removed, nil
}

func (t *Tokens) stamp() time.Time { return t.now().UTC().Truncate(time.Millisecond) }

// newID makes an id in the form of Node's nanoid.
func newID() string {
	const letters = "useandom-26T198340PX75pxJACKVERYMINDBUSHWOLF_GQZbfghjklqvwyzrict"
	b := make([]byte, 21)
	_, _ = rand.Read(b) // never fails
	for i := range b {
		b[i] = letters[b[i]&63]
	}
	return string(b)
}
