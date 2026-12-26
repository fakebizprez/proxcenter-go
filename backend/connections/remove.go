package connections

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// links is what still uses a connection.
type links struct {
	// Blocking keeps it from being deleted, by kind of link.
	Blocking map[string][]string `json:"blocking"`
	// Tokens are limited to it, and reach nothing once it is gone.
	Tokens []string `json:"apiTokens"`
}

// owned names something with the tenant it belongs to, unless that is the
// provider.
const owned = `CASE WHEN t.id IS NULL THEN v.name ELSE v.name || ' (' || t.name || ')' END`

// uses are the queries that find each kind of link. The micro-segmentation of the
// closed orchestrator is missing, because only that knows it. Node goes without
// it when that does not answer.
var uses = []struct{ kind, types, sql string }{
	{"vdcs", "pve", `SELECT ` + owned + ` FROM vdcs v LEFT JOIN tenants t ON t.id = v.tenant_id AND t.id <> 'default' WHERE v.connection_id = $1 ORDER BY v.name`},
	{"pbsVdcs", "pbs", `SELECT name FROM (SELECT ` + owned + ` AS name, min(b.id) AS first FROM vdc_pbs_namespaces b JOIN vdcs v ON v.id = b.vdc_id LEFT JOIN tenants t ON t.id = v.tenant_id AND t.id <> 'default' WHERE b.pbs_connection_id = $1 GROUP BY 1) n ORDER BY first`},
	{"migrations", "", `SELECT coalesce(nullif(source_vm_name, ''), source_vm_id) FROM migration_jobs WHERE $1 IN (source_connection_id, target_connection_id) AND status NOT IN ('completed', 'failed', 'cancelled') ORDER BY created_at, id`},
	{"vdcMoves", "pve", `SELECT coalesce(nullif(guest_name, ''), vmid::text) FROM vdc_moves WHERE $1 IN (source_connection_id, target_connection_id) AND status IN ('queued', 'copying', 'finalizing') ORDER BY created_at, id`},
	{"complianceProfiles", "", `SELECT name FROM compliance_profiles WHERE connection_id = $1 ORDER BY created_at, id`},
	{"replicationPlans", "pve", `SELECT ` + owned + ` FROM replication_plans v LEFT JOIN tenants t ON t.id = v.tenant_id AND t.id <> 'default' WHERE $1 IN (v.source_id, v.target_id) ORDER BY v.name`},
	{"recoveryPlans", "pve", `SELECT ` + owned + ` FROM site_plans v LEFT JOIN tenants t ON t.id = v.tenant_id AND t.id <> 'default' WHERE $1 IN (v.source_id, v.target_id) ORDER BY v.name`},
	{"drillPlans", "pve", `SELECT name FROM drill_plans WHERE connection_id = $1 ORDER BY name`},
	// Its machine would stay behind.
	{"drills", "pve", `SELECT coalesce(nullif(name, ''), vmid::text) FROM drills WHERE connection_id = $1 AND (status IN ('queued', 'running') OR machine_state IN ('asked', 'there')) ORDER BY created_at`},
	// Something of them may be in the firewall of the cluster.
	{"zones", "pve", `SELECT name FROM zones WHERE connection_id = $1 AND made ORDER BY name`},
	// Their machines would stay behind. A template of the provider is not ours to keep.
	{"balancers", "pve", `SELECT b.name || ' (' || t.name || ')' FROM balancers b JOIN vdcs v ON v.id = b.vdc_id JOIN tenants t ON t.id = v.tenant_id WHERE v.connection_id = $1 ORDER BY 1`},
	{"balancerMachines", "pve", `SELECT m.vmid || ' on ' || m.node FROM balancer_machines m WHERE m.connection_id = $1 AND NOT EXISTS (SELECT FROM balancers b WHERE b.id = m.balancer_id) ORDER BY m.vmid`},
	{"balancerTemplates", "pve", `SELECT vmid || ' on ' || node FROM balancer_templates WHERE connection_id = $1 AND ours AND vmid <> 0 ORDER BY vmid`},
	// Tenants have them. A pool that nobody has an address of goes with its cluster.
	{"publicIps", "pve", `SELECT i.address FROM public_ips i JOIN public_ip_pools p ON p.id = i.pool_id WHERE p.connection_id = $1 AND i.given_back_at IS NULL ORDER BY i.address::inet`},
	// Windows that are over are history.
	{"slaWindows", "", `SELECT reason || ' (' || to_char(starts_at, 'YYYY-MM-DD') || ')' FROM sla_maintenance_windows WHERE connection_id = $1 AND ends_at > $2 ORDER BY starts_at`},
}

// orchestratorUses are tables the orchestrator makes in the shared database, so
// they may not be there.
var orchestratorUses = []struct{ kind, sql string }{
	{"drsRules", `SELECT coalesce(nullif(name, ''), id::text) FROM affinity_rule_records WHERE connection_id = $1 ORDER BY name`},
	{"logForwarders", `SELECT node FROM logfwd_nodes WHERE connection_id = $1 AND node <> '' ORDER BY node`},
}

// usedBy finds what uses a connection. A lookup that fails is an error, so that
// a connection in use is not taken for one that is free.
func usedBy(ctx context.Context, db authz.Querier, r row, caller string) (links, error) {
	out := links{Blocking: map[string][]string{}, Tokens: []string{}}
	names := func(sql string, args ...any) ([]string, error) {
		rows, err := db.Query(ctx, sql, args...)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, pgx.RowTo[string])
	}
	add := func(kind string, found []string, err error) error {
		if len(found) > 0 {
			out.Blocking[kind] = found
		}
		return err
	}
	if r.Tenant != authz.DefaultTenant && r.Tenant != caller {
		found, err := names(`SELECT coalesce((SELECT nullif(name, '') FROM tenants WHERE id = $1), $1)`, r.Tenant)
		if err := add("tenantOwner", found, err); err != nil {
			return out, err
		}
	}
	for _, u := range uses {
		if u.types != "" && u.types != r.Type {
			continue
		}
		args := []any{r.ID}
		if u.kind == "slaWindows" {
			args = append(args, time.Now().UTC())
		}
		found, err := names(u.sql, args...)
		if err := add(u.kind, found, err); err != nil {
			return out, err
		}
	}
	for _, u := range orchestratorUses {
		if r.Type != "pve" {
			break
		}
		found, err := names(u.sql, r.ID)
		if e := (*pgconn.PgError)(nil); errors.As(err, &e) && e.Code == "42P01" {
			continue // no such table
		}
		if err := add(u.kind, found, err); err != nil {
			return out, err
		}
	}
	found, err := names(`SELECT name FROM api_tokens WHERE connection_ids @> to_jsonb($1::text) AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $2) ORDER BY created_at, id`, r.ID, time.Now().UTC())
	if len(found) > 0 {
		out.Tokens = found
	}
	return out, err
}

func usage(c *api.Call) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	id := c.Param("id")
	if err := c.Can(manage, authz.Connection(id)); err != nil {
		return err
	}
	r, err := managed(c, id)
	if errors.Is(err, proxmox.ErrNotFound) {
		return api.Refuse(http.StatusNotFound, "Not found")
	}
	if err != nil {
		return err
	}
	used, err := usedBy(c.Context(), c.DB, r, c.Caller.Tenant)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, used)
}

func remove(c *api.Call) error {
	ctx, id := c.Context(), c.Param("id")
	if err := c.Can(manage, authz.Connection(id)); err != nil {
		return err
	}
	r, err := managed(c, id)
	if err != nil {
		return err
	}
	used, err := usedBy(ctx, c.DB, r, c.Caller.Tenant)
	if err != nil {
		return err
	}
	if len(used.Blocking) > 0 {
		return &api.Refusal{Status: http.StatusConflict, Body: object{"error": "This connection is still in use: remove the links listed first.", "code": "CONNECTION_IN_USE", "usage": used}}
	}
	// Read while the nodes are still known.
	hosts, err := c.SSH.Keys.OwnedBy(ctx, id)
	if err != nil {
		return err
	}
	err = c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM "ManagedHost" WHERE "connectionId" = $1`, id); err != nil {
			return err
		}
		// Those that own a connection are blocked above, so it is the caller's.
		tag, err := tx.Exec(ctx, `DELETE FROM "Connection" WHERE id = $1 AND tenant_id = $2`, id, c.Caller.Tenant)
		if err == nil && tag.RowsAffected() == 0 {
			err = proxmox.ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "delete", Category: "connections", ResourceType: "connection", ResourceID: id, ResourceName: r.Name, Details: object{"type": r.Type, "baseUrl": r.BaseURL}})
		return err
	})
	if err != nil {
		return err
	}
	// A host that is set up again and added again must not meet its old key.
	for _, host := range hosts {
		if _, err := c.SSH.Keys.Forget(ctx, host); err != nil {
			c.Log.Error("cannot forget the SSH key of a host whose connection was deleted", "connection", id, "error", err)
		}
	}
	return c.JSON(http.StatusOK, object{"ok": true})
}

// give moves a connection between the provider and a tenant that owns clusters.
func give(c *api.Call) error {
	ctx, id := c.Context(), c.Param("id")
	if err := c.Can(manage, authz.Connection(id)); err != nil {
		return err
	}
	if err := c.ProviderOnly(); err != nil {
		return err
	}
	r, err := loose.Read(c.R.Body)
	if errors.Is(err, loose.ErrSyntax) {
		return bad("Invalid body")
	}
	to, _ := r["tenantId"].(string)
	if to == "" {
		return bad("tenantId is required")
	}
	conn, err := find(ctx, c.DB, id, "")
	if errors.Is(err, proxmox.ErrNotFound) {
		return api.Refuse(http.StatusNotFound, "Connection not found")
	}
	if err != nil {
		return err
	}
	if to != authz.DefaultTenant {
		t, err := c.Tenants.Get(ctx, to)
		if errors.Is(err, tenant.ErrNotFound) || err == nil && !t.Enabled {
			return api.Refuse(http.StatusNotFound, "Target tenant not found or disabled")
		}
		if err != nil {
			return err
		}
		if text(t.OperatingModel) != string(tenant.MSP) {
			return bad("Target tenant must be an MSP tenant")
		}
	}
	err = c.Tx(func(tx pgx.Tx) error {
		if err := moveOwner(ctx, tx, id, to); err != nil {
			return err
		}
		_, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "update", Category: "connections", ResourceType: "connection", ResourceID: id, ResourceName: conn.Name, Details: object{"from": conn.Tenant, "to": to}})
		return err
	})
	if e := (*pgconn.PgError)(nil); errors.As(err, &e) && (e.Code == "23503" || e.Code == "23001") {
		return api.Refuse(http.StatusConflict, "Connection "+id+" still has virtual datacenters or storage policies; remove them before assigning it to a tenant")
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, object{"success": true, "connectionId": id, "tenantId": to})
}

func moveOwner(ctx context.Context, tx pgx.Tx, id, to string) error {
	var owner, kind string
	if err := tx.QueryRow(ctx, `SELECT tenant_id, type FROM "Connection" WHERE id = $1 FOR UPDATE`, id).Scan(&owner, &kind); err != nil {
		return err
	}
	if to == authz.DefaultTenant && owner == authz.DefaultTenant {
		return nil
	}
	conflict := func(what string) error { return api.Refuse(http.StatusConflict, "Connection "+id+" "+what) }
	if to != authz.DefaultTenant {
		if owner != authz.DefaultTenant {
			return conflict("is already owned by tenant " + owner)
		}
		// A cluster with virtual datacenters or storage policies cannot leave the
		// pool: the database refuses it.
		sql := `DELETE FROM provider_connections WHERE connection_id = $1`
		if kind != "pve" {
			sql = `SELECT 1 FROM vdc_pbs_namespaces WHERE pbs_connection_id = $1 LIMIT 1`
		}
		tag, err := tx.Exec(ctx, sql, id)
		if err != nil {
			return err
		}
		if kind != "pve" && tag.RowsAffected() > 0 {
			return conflict("has vDC PBS namespace bindings; remove them before assigning it to a tenant")
		}
		if kind == "pve" && tag.RowsAffected() == 0 {
			return conflict("is not in the provider pool")
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE "Connection" SET tenant_id = $2, "updatedAt" = $3 WHERE id = $1`, id, to, now()); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE "ManagedHost" SET tenant_id = $2, "updatedAt" = $3 WHERE "connectionId" = $1`, id, to, now()); err != nil {
		return err
	}
	if to == authz.DefaultTenant && kind == "pve" {
		_, err := tx.Exec(ctx, `INSERT INTO provider_connections (connection_id) VALUES ($1)`, id)
		return err
	}
	return nil
}
