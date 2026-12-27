package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// paper takes an answer that stays in the server.
type paper struct {
	head   http.Header
	status int
	body   bytes.Buffer
}

func (p *paper) Header() http.Header { return p.head }

func (p *paper) WriteHeader(status int) {
	if p.status == 0 && status >= http.StatusOK {
		p.status = status
	}
}

func (p *paper) Write(b []byte) (int, error) {
	p.WriteHeader(http.StatusOK)
	return p.body.Write(b)
}

// Read answers a GET of another route as its caller gets it, and puts the
// answer into out. The route makes its checks as always. Only a user can read this way, and no API
// token. address is its path
// without a parameter in it, and may have a query.
func (c *Call) Read(address string, out any) error {
	u, err := url.Parse(address)
	if err != nil {
		return err
	}
	if c.Caller.Kind != principal.Session {
		return Refuse(http.StatusForbidden, "This needs a signed-in user") // the allowlist of tokens is outside the routes
	}
	do := c.reads[u.Path]
	if do == nil || strings.Contains(u.Path, "{") {
		return fmt.Errorf("api: nothing reads %s", u.Path)
	}
	r, err := http.NewRequestWithContext(principal.With(c.Context(), c.Caller), http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	p := &paper{head: http.Header{}}
	if err := do(&Call{Kit: c.Kit, W: p, R: r, Caller: c.Caller}); err != nil {
		return err
	}
	if err := json.Unmarshal(p.body.Bytes(), out); err != nil {
		return fmt.Errorf("read the answer of %s: %w", u.Path, err)
	}
	return nil
}

// ReadRoutes returns the paths that a signed-in user can read, for a test that looks for
// something in all of them.
func (k *Kit) ReadRoutes() []string { return slices.Sorted(maps.Keys(k.reads)) }

// Routes returns every route, such as "GET /api/v1/things", for a test that asks whether it
// knows them all.
func (k *Kit) Routes() []string { return slices.Sorted(slices.Values(k.routes)) }

// IsRefusal reports whether an error says that the caller may not do
// something, or that it is not there.
func IsRefusal(err error) bool {
	var (
		own   *Refusal
		scope *tenant.Refusal
	)
	return errors.As(err, &own) && (own.Status == http.StatusForbidden || own.Status == http.StatusNotFound) || errors.As(err, &scope) && scope.Unwrap() == nil
}

// ErrNobody says that a user may not sign in to a tenant any more.
var ErrNobody = errors.New("that user is gone, disabled or no longer in this tenant")

// Acting returns a call for work that goes on without a request, such as a
// report that is sent every week. It has the rights that the user holds at this
// moment.
func (k *Kit) Acting(ctx context.Context, user, in string) (*Call, error) {
	var email string
	err := k.DB.QueryRow(ctx, `SELECT u.email FROM users u JOIN tenants t ON t.id = $2 AND t.enabled WHERE u.id = $1 AND u.enabled AND NOT u.service_account
		AND (EXISTS (SELECT 1 FROM user_tenants m WHERE m.user_id = u.id AND m.tenant_id = t.id)
			OR t.id = 'default' AND NOT EXISTS (SELECT 1 FROM user_tenants m WHERE m.user_id = u.id)
				AND EXISTS (SELECT 1 FROM rbac_user_roles r WHERE r.user_id = u.id AND r.role_id = 'role_super_admin' AND (r.expires_at IS NULL OR r.expires_at > now() AT TIME ZONE 'UTC')))`, user, in).Scan(&email)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNobody
	}
	if err != nil {
		return nil, fmt.Errorf("look up a user: %w", err)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	if err != nil {
		return nil, err
	}
	who := principal.Principal{Kind: principal.Session, UserID: user, Email: email, Tenant: in, Connections: principal.Connections{All: true}}
	return &Call{Kit: k, W: &paper{head: http.Header{}}, R: r.WithContext(principal.With(ctx, who)), Caller: who}, nil
}
