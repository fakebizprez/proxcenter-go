package proxmox

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// Decrypter opens a stored secret.
type Decrypter interface {
	Decrypt(sealed string) (string, error)
}

// Caller is who a connection is loaded for. The zero value may load nothing.
type Caller struct {
	tenant string
	system bool
	grants authz.Grants
}

// User is a signed-in user or an API token working in a tenant.
func User(tenant string, grants authz.Grants) Caller { return Caller{tenant: tenant, grants: grants} }

// System is the server itself, in a background job for a tenant. Node takes
// any call without a session for one; here the code has to say so.
func System(tenant string) Caller { return Caller{tenant: tenant, system: true} }

// Loader reads connections from the database.
type Loader struct {
	DB      *pgxpool.Pool
	Secrets Decrypter
}

// ErrNotFound matches a connection that does not exist, or that the caller
// may not know about. The message is the same, so ids cannot be guessed.
var ErrNotFound = errors.New("connection not found")

type notFound string

func (e notFound) Error() string        { return string(e) }
func (e notFound) Is(target error) bool { return target == ErrNotFound }

// PVE loads a connection to Proxmox VE. The owner may have it, and so may a
// tenant with an enabled virtual datacenter on it. The provider supervises
// the connections of all tenants, but its users need connection.view on those
// of others. The route still has to check the caller's permission.
func (l *Loader) PVE(ctx context.Context, who Caller, id string) (Connection, error) {
	if id == "" {
		return Connection{}, errors.New("Missing connection id")
	}
	if id == "default" {
		return Connection{}, errors.New("Default connection is not configured. Create a connection in SQLite (POST /api/v1/connections).")
	}
	missing := notFound("Connection not found: " + id)
	r, err := l.row(ctx, id, missing)
	if err != nil {
		return Connection{}, err
	}
	if who.tenant == "" {
		return Connection{}, missing
	}
	if r.Tenant != who.tenant {
		allowed := false
		if who.tenant == authz.DefaultTenant {
			allowed = who.system || who.grants.Can("connection.view", authz.Connection(id))
		} else if err := l.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM vdcs WHERE tenant_id = $1 AND connection_id = $2 AND enabled)`,
			who.tenant, id).Scan(&allowed); err != nil {
			return Connection{}, fmt.Errorf("check access to connection %s: %w", id, err)
		}
		if !allowed {
			return Connection{}, missing
		}
	}
	conn, err := l.open(r, "Connection ")
	if err != nil {
		return Connection{}, err
	}
	if !who.system && who.tenant != authz.DefaultTenant {
		if conn.HideHosts, err = l.hiddenHosts(ctx, who.tenant); err != nil {
			return Connection{}, err
		}
	}
	return conn, nil
}

// PBS loads a connection to Proxmox Backup Server, for its owner or the
// provider, whose users need backup.view on those of others. A tenant that
// only has a namespace on the server is refused, because the connection opens
// the whole server.
func (l *Loader) PBS(ctx context.Context, who Caller, id string) (Connection, error) {
	return l.pbs(ctx, id, func(owner string) bool {
		if who.tenant == "" {
			return false
		}
		if owner == who.tenant {
			return true
		}
		return who.tenant == authz.DefaultTenant &&
			(who.system || who.grants.Can("backup.view", authz.Resource{Kind: authz.KindPBS, ID: id}))
	})
}

// PBSUnchecked loads a connection to Proxmox Backup Server for anyone. Use it
// only after checking the caller's right in another way, such as the
// namespace of a virtual datacenter.
func (l *Loader) PBSUnchecked(ctx context.Context, id string) (Connection, error) {
	return l.pbs(ctx, id, func(string) bool { return true })
}

func (l *Loader) pbs(ctx context.Context, id string, allowed func(owner string) bool) (Connection, error) {
	if id == "" {
		return Connection{}, errors.New("Missing PBS connection id")
	}
	missing := notFound("PBS Connection not found: " + id)
	r, err := l.row(ctx, id, missing)
	if err != nil {
		return Connection{}, err
	}
	if !allowed(r.Tenant) {
		return Connection{}, missing
	}
	if r.Type != "pbs" {
		return Connection{}, fmt.Errorf("Connection %s is not a PBS connection", id)
	}
	return l.open(r, "PBS Connection ")
}

type row struct {
	ID, Name, Type, BaseURL, Sealed, Tenant, Kind, PEM, Fingerprint string
	BehindProxy, Insecure, CheckName                                bool
}

func (l *Loader) row(ctx context.Context, id string, missing error) (r row, err error) {
	err = l.DB.QueryRow(ctx, `SELECT id, name, type, "baseUrl", "apiTokenEnc", tenant_id, "behindProxy", "insecureTLS",
		coalesce(tls_trust_kind, ''), coalesce(tls_trust_pem, ''), coalesce(tls_trust_fingerprint, ''), tls_check_name
		FROM "Connection" WHERE id = $1`, id).Scan(&r.ID, &r.Name, &r.Type, &r.BaseURL, &r.Sealed, &r.Tenant,
		&r.BehindProxy, &r.Insecure, &r.Kind, &r.PEM, &r.Fingerprint, &r.CheckName)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, missing
	}
	if err != nil {
		return r, fmt.Errorf("load connection %s: %w", id, err)
	}
	return r, nil
}

func (l *Loader) open(r row, label string) (Connection, error) {
	if r.BaseURL == "" {
		return Connection{}, fmt.Errorf("%s%s has no baseUrl", label, r.ID)
	}
	if r.Sealed == "" {
		return Connection{}, fmt.Errorf("%s%s has no apiTokenEnc", label, r.ID)
	}
	trust, err := r.trust()
	if err != nil {
		return Connection{}, err
	}
	token, err := l.Secrets.Decrypt(r.Sealed)
	if err != nil {
		return Connection{}, fmt.Errorf("open the API token of connection %s: %w", r.ID, err)
	}
	return Connection{
		ID: r.ID, Name: r.Name, BaseURL: r.BaseURL, Token: Token(token), InsecureTLS: r.Insecure,
		Trust: trust, BehindProxy: r.BehindProxy, Tenant: r.Tenant,
	}, nil
}

// trust reads the trust columns. As in Node, a kind that is not known leaves
// the check to the system's authorities.
func (r row) trust() (*Trust, error) {
	if r.PEM == "" || r.Kind != ClusterCA && r.Kind != Certificate {
		return nil, nil
	}
	t := &Trust{Kind: r.Kind, PEM: r.PEM, Fingerprint: r.Fingerprint, CheckName: r.CheckName || r.Kind != ClusterCA}
	if t.Fingerprint == "" {
		c, err := parsePEM(r.PEM)
		if err != nil {
			return nil, fmt.Errorf("read the trusted certificate of connection %s: %w", r.ID, err)
		}
		t.Fingerprint = fingerprint(c)
	}
	return t, nil
}

// hiddenHosts lists the nodes a tenant must not see in messages: those behind
// its virtual datacenters, unless it is a tenant that owns whole clusters.
// Node shows the names when this lookup fails; here the load fails.
func (l *Loader) hiddenHosts(ctx context.Context, tenant string) ([]string, error) {
	rows, err := l.DB.Query(ctx, `SELECT DISTINCT n.node_name FROM vdc_nodes n JOIN vdcs v ON v.id = n.vdc_id
		WHERE v.tenant_id = $1 AND v.enabled AND n.node_name <> ''
		AND NOT EXISTS (SELECT 1 FROM tenants WHERE id = $1 AND operating_model = 'msp') ORDER BY 1`, tenant)
	if err != nil {
		return nil, fmt.Errorf("list the hidden nodes of a tenant: %w", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list the hidden nodes of a tenant: %w", err)
	}
	return names, nil
}
