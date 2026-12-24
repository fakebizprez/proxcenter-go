package tenant

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// Caller is who sent a request, and the tenant they work in.
type Caller struct {
	UserID, Tenant string
	// Token marks an API token. It has no user, and whoever read it has
	// already checked that its tenant exists and is enabled.
	Token bool
}

var errNotSignedIn = refuse(http.StatusUnauthorized, "Not authenticated")

func (c Caller) nobody() bool { return !c.Token && c.UserID == "" && c.Tenant == "" }

// CheckTenant refuses a caller whose tenant is gone, disabled or no longer
// theirs. Node answers this with status 500.
func (s *Store) CheckTenant(ctx context.Context, c Caller) error {
	if c.nobody() {
		return errNotSignedIn
	}
	if c.Token && c.Tenant != "" {
		return nil
	}
	enabled, err := s.enabled(ctx, c.Tenant)
	if err != nil {
		return err
	}
	member := false
	if enabled {
		if member, err = s.HasAccess(ctx, c.UserID, c.Tenant); err != nil {
			return err
		}
	}
	if !member {
		return refuse(http.StatusInternalServerError, "Tenant not available for this session")
	}
	return nil
}

func (s *Store) enabled(ctx context.Context, tenantID string) (bool, error) {
	var yes bool
	err := s.db.QueryRow(ctx, `SELECT enabled FROM tenants WHERE id = $1`, tenantID).Scan(&yes)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, fmt.Errorf("read a tenant: %w", err)
	}
	return yes, nil
}

// RequireProvider refuses everyone but the provider's own users and tokens.
func (s *Store) RequireProvider(ctx context.Context, c Caller) error {
	if c.nobody() {
		return errNotSignedIn
	}
	ok := c.Tenant == authz.DefaultTenant
	if ok && !c.Token {
		var err error
		if ok, err = s.HasAccess(ctx, c.UserID, c.Tenant); err != nil {
			return err
		}
	}
	if !ok {
		return refuse(http.StatusForbidden, "This operation is only available from the provider tenant")
	}
	return nil
}

// RequireProviderAdmin also needs a permission. It is for settings of the whole
// platform: a tenant's admin holds the same permission, but only inside the
// tenant. Node accepts a grant on any single object; this needs a global one.
func (s *Store) RequireProviderAdmin(ctx context.Context, c Caller, g authz.Grants, permission string) error {
	if err := s.RequireProvider(ctx, c); err != nil {
		return err
	}
	if !g.CanGlobally(permission) {
		return refuse(http.StatusForbidden, "Permission denied: "+permission)
	}
	return nil
}

// hidden says nothing about why. The cause is for the log.
func hidden(cause error) *Refusal {
	return &Refusal{Status: http.StatusNotFound, Message: "Not found", cause: cause}
}

// CallerInfra returns what the caller's tenant may see, after checking that the
// caller still belongs to it. A tenant that cannot be checked is refused with
// 404. vdc is as in Infra.
func (s *Store) CallerInfra(ctx context.Context, c Caller, vdc string) (Infra, error) {
	if c.nobody() {
		return Infra{}, errNotSignedIn
	}
	if c.Tenant == "" {
		return Infra{}, hidden(nil)
	}
	if !c.Token {
		if ok, err := s.HasAccess(ctx, c.UserID, c.Tenant); err != nil || !ok {
			return Infra{}, hidden(err)
		}
	}
	infra, err := s.Infra(ctx, c.Tenant, vdc)
	if err != nil {
		return Infra{}, hidden(err)
	}
	if infra.Kind == MSP && !c.Token {
		if ok, err := s.enabled(ctx, c.Tenant); err != nil || !ok {
			return Infra{}, hidden(err)
		}
	}
	return infra, nil
}

// DenyIaaS refuses an IaaS tenant with 404. It guards what reads or changes a
// whole cluster or node, which belongs to the provider.
func (s *Store) DenyIaaS(ctx context.Context, c Caller) error {
	infra, err := s.CallerInfra(ctx, c, "")
	if err != nil {
		return err
	}
	if infra.Kind != Provider && infra.Kind != MSP {
		return hidden(nil)
	}
	return nil
}

// CheckBackupServer returns the namespaces a tenant may use on a Backup Server.
// all means no limit; otherwise the caller must filter what it shows by them.
func (i Infra) CheckBackupServer(connection string) (allowed []Namespace, all bool, err error) {
	switch {
	case i.Kind == Provider, i.Kind == MSP && i.Owned.Has(connection):
		return nil, true, nil
	case i.Kind == IaaS && i.VDC != nil && len(i.VDC.Backups[connection]) > 0:
		return i.VDC.Backups[connection], false, nil
	}
	return nil, false, refuse(http.StatusForbidden, "PBS not accessible for this tenant")
}
