package vdcadmin

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
)

type member struct {
	kind string // qemu or lxc
	vmid int
}

func poolPath(name string) string { return "/pools/" + proxmox.Escape(name) }

// poolMembers lists the guests a pool names. Some may be gone from the cluster.
func poolMembers(ctx context.Context, k *api.Kit, conn proxmox.Connection, name string) ([]member, error) {
	pool, err := proxmox.Get[struct {
		Members *[]struct{ Type, VMID any }
	}](ctx, k.Proxmox, conn, poolPath(name))
	if err == nil && pool.Members == nil {
		err = &proxmox.StatusError{Status: http.StatusBadGateway, Message: "Proxmox does not say what is in the pool " + name}
	}
	if err != nil {
		return nil, err
	}
	var out []member
	for _, m := range *pool.Members {
		kind := loose.Text(m.Type)
		if kind != "qemu" && kind != "lxc" {
			continue
		}
		id, ok := loose.Whole(m.VMID)
		if !ok {
			return nil, fmt.Errorf("a guest in the pool %s has the id %v", name, m.VMID)
		}
		out = append(out, member{kind, id})
	}
	return out, nil
}

func deletePool(ctx context.Context, k *api.Kit, conn proxmox.Connection, name string) error {
	_, err := k.Proxmox.PVE(ctx, conn, proxmox.Request{Method: http.MethodDelete, Path: poolPath(name)})
	if err != nil && !vdcnet.Gone(err) {
		return err
	}
	return nil
}

// checkEmpty refuses while the pool of a vDC has guests, or when nobody can
// tell. It takes guests out of the pool that are gone from the cluster.
func checkEmpty(ctx context.Context, k *api.Kit, conn proxmox.Connection, v vdc.Details) error {
	guests, err := poolMembers(ctx, k, conn, v.Pool)
	if vdcnet.Gone(err) {
		return nil
	}
	if err != nil {
		return failed(http.StatusBadGateway, `Cannot check vDC "`+v.Name+`" for guests: `, err)
	}
	if len(guests) == 0 {
		return nil
	}
	full := func(n int) error {
		return conflict(`Cannot delete vDC "%s": PVE pool "%s" still contains %d VM(s)/container(s). Remove them first.`, v.Name, v.Pool, n)
	}
	live, err := proxmox.Get[[]struct{ Type, VMID any }](ctx, k.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		k.Log.Warn("cannot list the guests of a cluster, so all of a pool count", "pool", v.Pool, "error", err)
		return full(len(guests))
	}
	there := map[member]bool{}
	for _, g := range live {
		if id, ok := loose.Whole(g.VMID); ok {
			there[member{loose.Text(g.Type), id}] = true
		}
	}
	var gone []member
	for _, g := range guests {
		if !there[g] {
			gone = append(gone, g)
		}
	}
	for _, g := range gone {
		if _, err := k.Proxmox.PVE(ctx, conn, proxmox.Request{Method: http.MethodPut, Path: poolPath(v.Pool), Body: proxmox.Form{{"delete", "1"}, {"vms", strconv.Itoa(g.vmid)}}}); err != nil {
			k.Log.Warn("cannot take a guest that is gone out of a pool", "pool", v.Pool, "vmid", g.vmid, "error", err)
		}
	}
	if left := len(guests) - len(gone); left > 0 {
		return full(left)
	}
	return nil
}

// remove deletes a vDC that nothing needs any more. Its row goes last, so that a
// deletion that failed can be repeated: what is already gone from Proxmox is fine.
func remove(c *api.Call) error {
	ctx := context.WithoutCancel(c.Context())
	var (
		pve      vdcnet.Cluster
		networks []string
		warnings []string
		held     bool
	)
	if err := vdcnet.Alone(ctx, c.Kit, func() error {
		v, err := find(c)
		if err != nil {
			return err
		}
		// First of all, because checkEmpty already changes the pool.
		if err := vdc.Free(ctx, c.DB, "vdc", v.ID); err != nil {
			return err
		}
		if pve, err = vdcnet.Open(ctx, c.Kit, v.Connection); err != nil {
			return err
		}
		// The look comes after everything that only reads, and before checkEmpty,
		// which takes guests that are gone out of the pool.
		if networked, err := hasNetworks(ctx, c.Kit, v); err != nil {
			return err
		} else if networked {
			if err := pve.Clear(); err != nil {
				return failed(http.StatusBadGateway, "", err)
			}
		}
		if err := checkEmpty(ctx, c.Kit, pve.Conn, v); err != nil {
			return err
		}
		if networks, err = vdcnet.NetworksOf(ctx, c.Kit, v.ID); err != nil {
			return err
		}
		if warnings, err = unbindAll(ctx, c.Kit, v.ID); err != nil {
			return err
		}
		if held, err = clearCluster(ctx, c.Kit, pve, v); err != nil {
			return err
		}
		details := map[string]any{"slug": v.Slug, "tenantId": v.TenantID, "connectionId": v.Connection}
		if len(warnings) > 0 {
			details["warnings"] = warnings
		}
		return tx(ctx, c.Kit, func(tx pgx.Tx) error {
			if err := forget(ctx, tx, v); err != nil {
				return err
			}
			_, err := c.Audit.RecordTx(ctx, tx, record("delete", v.ID, v.Name, details))
			return err
		})
	}); err != nil {
		return err
	}
	if len(networks) > 0 {
		held = vdcnet.Resync(ctx, c.Kit, networks) || held
		// A network of an EVPN zone goes with the last vDC that carries it.
		if _, err := c.DB.Exec(ctx, `DELETE FROM tenant_networks t WHERE id = ANY ($1) AND evpn_zone_id IS NOT NULL AND NOT EXISTS (SELECT FROM tenant_network_members WHERE tenant_network_id = t.id)`, networks); err != nil {
			c.Log.Error("cannot delete the networks of a deleted vDC", "vdc", c.Param("id"), "error", err)
		}
	}
	out := map[string]any{"success": true}
	if len(warnings) > 0 {
		out["warnings"] = warnings
	}
	return c.JSON(http.StatusOK, done{out, held})
}

// hasNetworks reports whether the deletion of a vDC changes the network of its
// cluster.
func hasNetworks(ctx context.Context, k *api.Kit, v vdc.Details) (is bool, err error) {
	if v.Zone != nil && *v.Zone != "" {
		return true, nil
	}
	return is, k.DB.QueryRow(ctx, `SELECT EXISTS (SELECT FROM vdc_vnets WHERE vdc_id = $1)`, v.ID).Scan(&is)
}

// clearCluster deletes the networks, the zone and the pool of a vDC. The zones
// for VLANs stay, because other vDCs may use them. held says that somebody else
// is changing the network of the cluster, so that this is not applied.
func clearCluster(ctx context.Context, k *api.Kit, pve vdcnet.Cluster, v vdc.Details) (held bool, err error) {
	rows, _ := k.DB.Query(ctx, `SELECT pve_name FROM vdc_vnets WHERE vdc_id = $1 ORDER BY pve_name`, v.ID)
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, err
	}
	touched := false
	defer func() {
		if touched {
			if err := pve.Apply(); err != nil {
				held = vdcnet.Waits(err)
				k.Log.Warn("cannot apply the deletion of the networks of a vDC", "vdc", v.ID, "error", err)
			}
		}
	}()
	for _, name := range names {
		touched = true
		if err := pve.DeleteNetwork(name); err != nil {
			return false, failed(http.StatusBadGateway, "", err)
		}
	}
	if v.Zone != nil && *v.Zone != "" {
		touched = true
		if err := pve.DeleteZone(*v.Zone); err != nil {
			return false, failed(http.StatusBadGateway, "", err)
		}
	}
	if err := deletePool(ctx, k, pve.Conn, v.Pool); err != nil {
		return false, failed(http.StatusBadGateway, `Failed to delete PVE pool "`+v.Pool+`": `, err)
	}
	return false, nil
}

// forget deletes the row of a vDC, and with it all that belongs to it, and the
// grants its tenant had on parts of the cluster. It looks once more whether
// something needs the vDC or one of its networks, and the locks make it wait for what
// is being stored.
func forget(ctx context.Context, tx pgx.Tx, v vdc.Details) error {
	for _, lock := range []string{`SELECT FROM vdcs WHERE id = $1 FOR UPDATE`, `SELECT FROM vdc_vnets WHERE vdc_id = $1 ORDER BY id FOR UPDATE`} {
		if _, err := tx.Exec(ctx, lock, v.ID); err != nil {
			return err
		}
	}
	if err := vdc.Free(ctx, tx, "vdc", v.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM rbac_user_roles WHERE tenant_id = $1 AND tenant_id <> 'default' AND (scope_type = 'connection' AND scope_target = $2
		OR scope_type = 'node' AND scope_target IN (SELECT $2 || ':' || node_name FROM vdc_nodes WHERE vdc_id = $3)
		OR scope_type = 'vm' AND starts_with(scope_target, $2 || ':') OR scope_type = 'pool' AND scope_target = $4)`, v.TenantID, v.Connection, v.ID, v.Pool); err != nil {
		return err
	}
	done, err := tx.Exec(ctx, `DELETE FROM vdcs WHERE id = $1`, v.ID)
	if err == nil && done.RowsAffected() == 0 {
		return errNoVDC
	}
	return err
}
