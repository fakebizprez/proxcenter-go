// Package audit writes and reads the audit log: who did what, from where and
// with which result. Rows have the form Node gives them.
package audit

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// The results a row can have.
const (
	Success = "success"
	Failure = "failure"
	Warning = "warning"
)

const defaultTenant = "default"

// Log is the audit log. Set the functions before the first request.
type Log struct {
	// Forward, when set, gets every row once it is written, for syslog. It must
	// not block. A row of RecordTx may still be rolled back.
	Forward func(Row)
	// HideHosts, when set, removes from an error the names of hosts that the
	// tenant may not know. It is not called for the default tenant.
	HideHosts func(ctx context.Context, tenant, text string) string

	db      *pgxpool.Pool
	log     *slog.Logger
	proxies proxies
}

// New returns the audit log kept in db.
func New(db *pgxpool.Pool, log *slog.Logger) *Log { return &Log{db: db, log: log} }

// Entry is a row to write. Action and Category are needed. The actor, the
// tenant, the address and the user agent come from the request when empty, and
// an empty Status means success. Details must hold no credential: only Wrap
// redacts.
type Entry struct {
	Action, Category                       string
	ResourceType, ResourceID, ResourceName string
	Details                                map[string]any
	Status, Error                          string
	UserID, Email, TokenID, Tenant         string
	IP, UserAgent                          string
}

// Row is a row of the log, in the form the API answers with.
type Row struct {
	ID           string   `json:"id"`
	Time         web.Time `json:"timestamp"`
	UserID       *string  `json:"user_id"`
	Email        *string  `json:"user_email"`
	Action       string   `json:"action"`
	Category     string   `json:"category"`
	ResourceType *string  `json:"resource_type"`
	ResourceID   *string  `json:"resource_id"`
	ResourceName *string  `json:"resource_name"`
	Details      *string  `json:"details"` // JSON as text
	IP           *string  `json:"ip_address"`
	UserAgent    *string  `json:"user_agent"`
	Status       string   `json:"status"`
	Error        *string  `json:"error_message"`
	Tenant       string   `json:"tenant_id"`
	TokenID      *string  `json:"api_token_id"`
	// Looked up when the row is read.
	TokenName      *string `json:"api_token_name"`
	TokenPrefix    *string `json:"api_token_prefix"`
	ServiceAccount *string `json:"service_account_name"`
}

// Record writes a row and returns its id. Inside Wrap, it replaces the row
// that Wrap would write, even when it fails. A client that left does not stop
// it.
func (l *Log) Record(ctx context.Context, e Entry) (string, error) { return l.record(ctx, l.db, e) }

// RecordTx is Record as part of a transaction, for a change that must not
// happen without its row.
func (l *Log) RecordTx(ctx context.Context, tx pgx.Tx, e Entry) (string, error) {
	return l.record(ctx, tx, e)
}

// RecordFor is Record for a change to what belongs to a tenant, whoever makes it. The row
// is in the log of that tenant, also when a job made the change. When somebody of another
// tenant did, who can only be the provider, their own log has the row, and that of the
// tenant one that says who it was, and not from which address and with which browser.
// hidden names details that the tenant does not get. db is the pool or a transaction.
func (l *Log) RecordFor(ctx context.Context, db querier, tenant string, e Entry, hidden ...string) error {
	theirs := e
	theirs.Tenant, theirs.Details = tenant, maps.Clone(e.Details)
	for _, key := range hidden {
		delete(theirs.Details, key)
	}
	s := scopeOf(ctx)
	if s == nil || cmp.Or(s.who().Tenant, defaultTenant) == tenant {
		_, err := l.record(ctx, db, theirs)
		return err
	}
	if _, err := l.record(ctx, db, e); err != nil {
		return err
	}
	by := s.who()
	theirs.UserID, theirs.Email, theirs.TokenID = cmp.Or(e.UserID, by.UserID), cmp.Or(e.Email, by.Email), cmp.Or(e.TokenID, by.TokenID)
	_, err := l.record(context.Background(), db, theirs)
	return err
}

type logKey struct{}

// With returns a context that knows the log, for code that is only given a context and
// a transaction. Those of requests and of background work know it already.
func (l *Log) With(ctx context.Context) context.Context {
	return context.WithValue(ctx, logKey{}, l)
}

// RecordTx is Log.RecordTx with the log that the context knows. Without one the row is
// written all the same, and only nobody is told about it.
func RecordTx(ctx context.Context, tx pgx.Tx, e Entry) (string, error) {
	return known(ctx).record(ctx, tx, e)
}

// RecordFor is Log.RecordFor with the log that the context knows, as RecordTx.
func RecordFor(ctx context.Context, tx pgx.Tx, tenant string, e Entry) error {
	return known(ctx).RecordFor(ctx, tx, tenant, e)
}

func known(ctx context.Context) *Log {
	if l, _ := ctx.Value(logKey{}).(*Log); l != nil {
		return l
	}
	return &Log{}
}

// querier is the pool or a transaction. A row in a transaction makes its
// lookups there too: with a second connection, as many transactions as the
// pool has connections would wait for each other.
type querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (l *Log) record(ctx context.Context, db querier, e Entry) (string, error) {
	s := scopeOf(ctx)
	if s != nil {
		s.explicit.Store(true)
	}
	details, err := encode(withOrigin(ctx, e.Details))
	if err != nil {
		return "", fmt.Errorf("encode the details of an audit row: %w", err)
	}
	ctx, cancel := detach(ctx)
	defer cancel()

	if s != nil {
		actor := s.who()
		if e.UserID == "" || e.Email == "" {
			if actor.TokenID != "" {
				e.TokenID = cmp.Or(e.TokenID, actor.TokenID)
			} else {
				e.UserID, e.Email = cmp.Or(e.UserID, actor.UserID), cmp.Or(e.Email, actor.Email)
			}
		}
		e.Tenant = cmp.Or(e.Tenant, actor.Tenant)
		if e.IP == "" {
			e.IP = clientIP(s.request, l.trustedProxies(ctx, db))
		}
		e.UserAgent = cmp.Or(e.UserAgent, s.request.UserAgent(), "unknown")
	}
	if e.TokenID != "" && e.UserID == "" {
		nameServiceAccount(ctx, db, &e)
	}

	row := Row{
		ID: newID(), Time: web.Time{Time: time.Now().UTC().Truncate(time.Millisecond)}, Tenant: clean(cmp.Or(e.Tenant, defaultTenant)),
		UserID: optional(e.UserID), Email: optional(e.Email), TokenID: optional(e.TokenID),
		Action: clean(e.Action), Category: clean(e.Category), Status: clean(cmp.Or(e.Status, Success)), Error: optional(e.Error),
		ResourceType: optional(e.ResourceType), ResourceID: optional(e.ResourceID), ResourceName: optional(e.ResourceName),
		Details: details, IP: optional(e.IP), UserAgent: optional(e.UserAgent),
	}
	_, err = db.Exec(ctx, `INSERT INTO audit_logs (id, tenant_id, timestamp, user_id, user_email, action, category, resource_type,
			resource_id, resource_name, details, ip_address, user_agent, status, error_message, api_token_id, source)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::text::jsonb, $12, $13, $14, $15, $16, 'app')`,
		row.ID, row.Tenant, row.Time.Time, row.UserID, row.Email, row.Action, row.Category, row.ResourceType,
		row.ResourceID, row.ResourceName, row.Details, row.IP, row.UserAgent, row.Status, row.Error, row.TokenID)
	if err != nil {
		return "", fmt.Errorf("write an audit row: %w", err)
	}
	if l.Forward != nil {
		l.Forward(row)
	}
	return row.ID, nil
}

// nameServiceAccount adds the service account behind a token, so that the row
// still says who acted once the token is deleted. Without it the row is
// written all the same.
func nameServiceAccount(ctx context.Context, db querier, e *Entry) {
	var id, email string
	err := db.QueryRow(ctx, `SELECT u.id, u.email FROM api_tokens t JOIN users u ON u.id = t.service_account_id WHERE t.id = $1`, clean(e.TokenID)).Scan(&id, &email)
	if err == nil {
		e.UserID, e.Email = id, cmp.Or(e.Email, email)
	}
}

// detach returns a context that outlives the request, with a limit of its own.
func detach(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
}

func encode(details map[string]any) (*string, error) {
	if details == nil {
		return nil, nil
	}
	raw, err := json.Marshal(details)
	if err != nil {
		return nil, err
	}
	if bytes.Contains(raw, []byte(`\u0000`)) {
		v, _ := parse(raw)
		raw = []byte(stringify(cleanAll(v), false))
	}
	s := string(raw)
	return &s, nil
}

// clean replaces what PostgreSQL cannot store. Node loses the whole row then,
// so a caller could hide an action by adding a zero byte to the request.
func clean(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\ufffd"), "\x00", "\ufffd")
}

func cleanAll(v any) any {
	switch v := v.(type) {
	case string:
		return clean(v)
	case []any:
		for i := range v {
			v[i] = cleanAll(v[i])
		}
	case object:
		cleaned := object{values: map[string]any{}}
		for _, k := range v.keys {
			c := clean(k)
			if _, seen := cleaned.values[c]; !seen {
				cleaned.keys = append(cleaned.keys, c)
			}
			cleaned.values[c] = cleanAll(v.values[k])
		}
		return cleaned
	}
	return v
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	s = clean(s)
	return &s
}

// newID returns 21 characters of the alphabet nanoid uses.
func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails
	return base64.RawURLEncoding.EncodeToString(b[:])[:21]
}
