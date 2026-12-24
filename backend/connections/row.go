package connections

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// row is a stored connection.
type row struct {
	ID, Tenant, Name, Type                             string
	SubType, Datacenter, Share                         *string
	BaseURL                                            string
	BehindProxy, InsecureTLS, HasCeph                  bool
	CephExporterPort                                   int
	Latitude, Longitude                                *float64
	Location, Country                                  *string
	Token                                              string // sealed
	Fingerprint, TrustKind, TrustPEM, TrustFingerprint *string
	CheckName                                          bool
	ConfirmedBy                                        *string
	ConfirmedAt                                        *web.Time
	AccessProfile                                      string
	LicenseExcluded                                    bool
	Tags                                               *string
	SSH                                                bool
	SSHPort                                            int
	SSHUser                                            string
	SSHMethod, SSHKey, SSHPassword                     *string // the last two sealed
	Sudo                                               bool
	Replication                                        *string
	ZeroRate                                           *int
	Integrity                                          *bool
	Regions, RegionSize                                *int
	MaxParallel, MaxPerNode, MaxPerSourceHost          *int
	CopyRate, SyncInterval                             *int
	Created, Updated                                   web.Time
}

const columns = `id, tenant_id, name, type, sub_type, vmware_datacenter, hyperv_share_name, "baseUrl", "behindProxy", "insecureTLS", "hasCeph", "cephExporterPort", latitude, longitude, "locationLabel", country,
	"apiTokenEnc", fingerprint, tls_trust_kind, tls_trust_pem, tls_trust_fingerprint, tls_check_name, tls_confirmed_by, tls_confirmed_at, access_profile, license_excluded, tags,
	"sshEnabled", "sshPort", "sshUser", "sshAuthMethod", "sshKeyEnc", "sshPassEnc", "sshUseSudo", "replicationNetwork", "warmZeroRateLimitMBps", "integrityCheckEnabled", "integrityRegionCount", "integrityRegionSizeMiB",
	"migrationMaxParallel", "migrationMaxPerNode", "migrationMaxPerSourceHost", "migrationCopyRateLimitPerHostMBps", "migrationSyncIntervalSec", "createdAt", "updatedAt"`

// renamed has the columns whose name in the API is another.
var renamed = map[string]string{
	"tenantId": "tenant_id", "subType": "sub_type", "vmwareDatacenter": "vmware_datacenter", "hypervShareName": "hyperv_share_name",
	"tlsTrustKind": "tls_trust_kind", "tlsTrustPem": "tls_trust_pem", "tlsTrustFingerprint": "tls_trust_fingerprint", "tlsCheckName": "tls_check_name",
	"tlsConfirmedBy": "tls_confirmed_by", "tlsConfirmedAt": "tls_confirmed_at",
}

func column(name string) string {
	if other := renamed[name]; other != "" {
		name = other
	}
	return pgx.Identifier{name}.Sanitize()
}

type object = map[string]any

// fields is everything a user may see. The secrets are only counted.
func (r row) fields() object {
	return object{
		"id": r.ID, "tenantId": r.Tenant, "name": r.Name, "type": r.Type, "subType": r.SubType, "vmwareDatacenter": r.Datacenter, "hypervShareName": r.Share,
		"baseUrl": r.BaseURL, "behindProxy": r.BehindProxy, "insecureTLS": r.InsecureTLS, "hasCeph": r.HasCeph, "cephExporterPort": r.CephExporterPort,
		"latitude": r.Latitude, "longitude": r.Longitude, "locationLabel": r.Location, "country": r.Country, "fingerprint": r.Fingerprint,
		"tlsTrustKind": r.TrustKind, "tlsTrustFingerprint": r.TrustFingerprint, "tlsCheckName": r.CheckName, "tlsConfirmedBy": r.ConfirmedBy, "tlsConfirmedAt": r.ConfirmedAt,
		"accessProfile": r.AccessProfile, "licenseExcluded": r.LicenseExcluded, "tags": r.Tags,
		"sshEnabled": r.SSH, "sshPort": r.SSHPort, "sshUser": r.SSHUser, "sshAuthMethod": r.SSHMethod, "sshUseSudo": r.Sudo, "replicationNetwork": r.Replication,
		"warmZeroRateLimitMBps": r.ZeroRate, "integrityCheckEnabled": r.Integrity, "integrityRegionCount": r.Regions, "integrityRegionSizeMiB": r.RegionSize,
		"migrationMaxParallel": r.MaxParallel, "migrationMaxPerNode": r.MaxPerNode, "migrationMaxPerSourceHost": r.MaxPerSourceHost,
		"migrationCopyRateLimitPerHostMBps": r.CopyRate, "migrationSyncIntervalSec": r.SyncInterval, "createdAt": r.Created, "updatedAt": r.Updated,
		"sshKeyConfigured": filled(r.SSHKey), "sshPassConfigured": filled(r.SSHPassword), "sshConfigured": filled(r.SSHKey) || filled(r.SSHPassword),
	}
}

func without(o object, names ...string) object {
	for _, name := range names {
		delete(o, name)
	}
	return o
}

func filled(s *string) bool { return s != nil && *s != "" }

func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// server reports whether this is a Proxmox server, which takes a token. The
// others take a user and a password.
func (r row) server() bool { return r.Type == "pve" || r.Type == "pbs" }

// trust is what an operator confirmed about the certificate. As in Node, a kind
// that is not known leaves the check to the authorities of the system.
func (r row) trust() *proxmox.Trust {
	kind := text(r.TrustKind)
	if !filled(r.TrustPEM) || kind != proxmox.ClusterCA && kind != proxmox.Certificate {
		return nil
	}
	return &proxmox.Trust{Kind: kind, PEM: *r.TrustPEM, Fingerprint: text(r.TrustFingerprint), CheckName: r.CheckName || kind != proxmox.ClusterCA}
}

// find reads a connection. tenant limits it to those the tenant owns, and an
// empty one does not.
func find(ctx context.Context, db authz.Querier, id, tenant string) (row, error) {
	rows, err := db.Query(ctx, `SELECT `+columns+` FROM "Connection" WHERE id = $1 AND ($2 = '' OR tenant_id = $2)`, id, tenant)
	if err != nil {
		return row{}, err
	}
	r, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[row])
	if errors.Is(err, pgx.ErrNoRows) {
		return row{}, proxmox.ErrNotFound
	}
	return r, err
}

// own reads a connection of the tenant of the caller, or refuses. The provider
// does not get those of the tenants.
func own(c *api.Call, id string) (row, error) {
	r, err := find(c.Context(), c.DB, id, c.Caller.Tenant)
	if errors.Is(err, proxmox.ErrNotFound) {
		return row{}, api.Refuse(http.StatusNotFound, "Connection not found")
	}
	return r, err
}

// managed is find for the routes where the provider also gets the connections
// of the tenants.
func managed(c *api.Call, id string) (row, error) {
	tenant := c.Caller.Tenant
	if tenant == authz.DefaultTenant {
		tenant = ""
	}
	return find(c.Context(), c.DB, id, tenant)
}

// insert adds a connection and returns it.
func insert(ctx context.Context, tx pgx.Tx, set object) (row, error) {
	set = maps.Clone(set)
	set["id"], set["createdAt"], set["updatedAt"] = ids.CUID(), now(), now()
	names, marks, args := []string{}, []string{}, []any{}
	for _, name := range slices.Sorted(maps.Keys(set)) {
		names, args = append(names, column(name)), append(args, set[name])
		marks = append(marks, fmt.Sprintf("$%d", len(args)))
	}
	return one(ctx, tx, `INSERT INTO "Connection" (`+strings.Join(names, ", ")+`) VALUES (`+strings.Join(marks, ", ")+`) RETURNING `+columns, args)
}

// update changes a connection and returns it. No changes leave it untouched.
func update(ctx context.Context, tx pgx.Tx, id string, set object) (row, error) {
	if len(set) == 0 {
		return find(ctx, tx, id, "")
	}
	set = maps.Clone(set)
	set["updatedAt"] = now()
	parts, args := []string{}, []any{id}
	for _, name := range slices.Sorted(maps.Keys(set)) {
		args = append(args, set[name])
		parts = append(parts, fmt.Sprintf("%s = $%d", column(name), len(args)))
	}
	return one(ctx, tx, `UPDATE "Connection" SET `+strings.Join(parts, ", ")+` WHERE id = $1 RETURNING `+columns, args)
}

func one(ctx context.Context, tx pgx.Tx, sql string, args []any) (row, error) {
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return row{}, err
	}
	return pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[row])
}
