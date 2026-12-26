package guests

import (
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// remove answers DELETE: it destroys a stopped guest with its disks.
func (i *inventory) remove(c *api.Call) error {
	g, query := fromPath(c), c.R.URL.Query()
	if g.kind != "qemu" && g.kind != "lxc" {
		return api.Refuse(http.StatusBadRequest, "Invalid type")
	}
	conn, err := g.allowed(c, "vm.delete")
	if err != nil {
		return err
	}
	now, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/status/current"))
	if isGone(err) {
		return g.elsewhere(c, conn)
	}
	if err != nil {
		return err
	}
	if held := now["lock"]; loose.Truthy(held) {
		return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{
			"error": "VM is locked in state '" + loose.Text(held) + "'", "code": "vm_locked", "lock": held,
		}}
	}
	if now["status"] == "running" {
		return &api.Refusal{Status: http.StatusBadRequest, Body: map[string]any{
			"error": "VM must be stopped before being deleted", "code": "vm_running",
		}}
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	public, err := g.publicCard(c.Context(), c.Kit, conn)
	if err != nil && public == nil {
		return err
	}

	var options []string
	if query.Get("purge") == "1" {
		options = append(options, "purge=1")
	}
	var kept []string // nil unless unreferenced disks stay
	if query.Get("destroy-unreferenced-disks") == "1" {
		var destroy bool
		if destroy, kept = g.unreferenced(c, conn); destroy {
			options, kept = append(options, "destroy-unreferenced-disks=1"), nil
		} else if infra.Kind == tenant.IaaS {
			kept = []string{} // the storages may lie outside its vDC
		}
	}
	path := g.path("")
	if len(options) > 0 {
		path += "?" + strings.Join(options, "&")
	}
	task, err := change(c, conn, http.MethodDelete, path, nil)
	if err != nil {
		return err
	}

	i.forget(g)

	answer := map[string]any{"success": true, "data": task, "message": "VM " + g.vmid + " deleted"}
	if public != nil {
		held.Deleting(c.Kit)
	}
	if public != nil && public.Owner == "" && public.IsFor(c.Caller.Tenant) {
		answer["publicAddress"] = public.Address
		answer["notice"] = "The virtual datacenter keeps the public address " + public.Address + ", and it still costs. Take it off and give it back when nobody needs it."
	}
	details := map[string]any{"upid": task}
	if g.kind == "qemu" {
		// A guest created later with this number must not inherit the addresses.
		if _, err := c.DB.Exec(c.Context(), `DELETE FROM vdc_ipam_allocations WHERE connection_id = $1 AND vmid::text = $2`, g.conn, strings.TrimLeft(g.vmid, "0")); err != nil {
			c.Log.Error("cannot release the addresses of a deleted guest", "connection", g.conn, "vmid", g.vmid, "error", err)
			warning := "IPAM release failed: the database did not answer"
			answer["warning"], details["ipamReleaseError"] = warning, warning
		}
	}
	if err := wallGoes(c.Context(), c.DB, g.conn, g.vmid); err != nil {
		c.Log.Error("cannot say that the wall of a guest goes", "connection", g.conn, "vmid", g.vmid, "error", err) // the job finds out
	}
	if kept != nil {
		answer["keptVolumes"], details["keptVolumes"] = kept, kept
	}
	if err := g.record(c, "delete", details); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, answer)
}

// elsewhere refuses to delete a guest its node does not have. The node that has
// it is named only to a caller who may see the guest there.
func (g guest) elsewhere(c *api.Call, conn proxmox.Connection) error {
	node, err := g.locate(c.Context(), c.Proxmox, conn)
	if err != nil {
		return err
	}
	if node == "" {
		return api.Refuse(http.StatusNotFound, "Guest not found")
	}
	g.node = node
	if err := c.Can("vm.view", g.resource()); err != nil {
		return err
	}
	return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": "The guest is now on node " + node, "code": "vm_moved", "node": node}}
}

// unreferenced decides whether Proxmox may also destroy the disks named after
// the guest that its configuration does not mention. On a storage that another
// cluster reaches, they can belong to a guest there with the same number. Then
// they stay, and kept names them. It is empty when they could not be listed.
func (g guest) unreferenced(c *api.Call, conn proxmox.Connection) (destroy bool, kept []string) {
	orphans, err := g.orphans(c, conn)
	if err == nil && len(orphans) == 0 {
		return true, nil
	}
	if !g.numberElsewhere(c) {
		return true, nil
	}
	if err != nil {
		return false, []string{}
	}
	orphans = g.withoutSnapshots(c, conn, orphans)
	return len(orphans) == 0, orphans
}

// orphans lists the disks on shared storages that carry the number of the guest
// but are not in its configuration.
func (g guest) orphans(c *api.Call, conn proxmox.Connection) ([]string, error) {
	node := "/nodes/" + proxmox.Escape(g.node) + "/storage"
	storages, err := proxmox.Get[[]object](c.Context(), c.Proxmox, conn, node+"?enabled=1")
	if err != nil {
		return nil, err
	}
	var shared []string
	for _, s := range storages {
		is, _ := loose.Numeric(s["shared"])
		content := strings.Split(loose.Text(s["content"]), ",")
		if is == 1 && (slices.Contains(content, "images") || slices.Contains(content, "rootdir")) {
			shared = append(shared, loose.Text(s["storage"]))
		}
	}
	if len(shared) == 0 {
		return nil, nil
	}
	config, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/config"))
	if err != nil {
		return nil, err
	}
	used := map[string]bool{}
	addVolumes(used, config)
	lists, err := all(shared, func(storage string) ([]object, error) {
		return proxmox.Get[[]object](c.Context(), c.Proxmox, conn, node+"/"+proxmox.Escape(storage)+"/content?vmid="+proxmox.Escape(g.vmid))
	})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, v := range slices.Concat(lists...) {
		id, ok := v["volid"].(string)
		content, typed := v["content"]
		disk := !typed || content == "images" || content == "rootdir"
		if ok && disk && loose.Text(v["vmid"]) == g.vmid && !used[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

// withoutSnapshots leaves out what a snapshot of the guest uses, because
// Proxmox deletes that with the guest. A failure leaves the list as it is.
func (g guest) withoutSnapshots(c *api.Call, conn proxmox.Connection, orphans []string) []string {
	snapshots, err := g.snapshotConfigs(c, conn)
	if err != nil {
		return orphans
	}
	used := map[string]bool{}
	for _, s := range snapshots {
		addVolumes(used, s.config)
	}
	return slices.DeleteFunc(orphans, func(id string) bool { return used[id] })
}

var volumeID = regexp.MustCompile(`^[A-Za-z][\w.-]*:\S+$`)

// addVolumes adds the volumes a configuration names: what stands before the
// first comma of a value.
func addVolumes(to map[string]bool, config object) {
	for _, value := range config {
		s, _ := value.(string)
		head, _, _ := strings.Cut(s, ",")
		if head = strings.TrimSpace(head); volumeID.MatchString(head) && !strings.Contains(head, "=") {
			to[head] = true
		}
	}
}

// numberElsewhere reports whether another cluster has a guest with this number.
// One that cannot be read counts as if it had.
func (g guest) numberElsewhere(c *api.Call) bool {
	type other struct{ ID, Tenant string }
	rows, err := c.DB.Query(c.Context(), `SELECT id, tenant_id FROM "Connection" WHERE type = 'pve' AND id <> $1`, g.conn)
	if err != nil {
		return true
	}
	others, err := pgx.CollectRows(rows, pgx.RowToStructByPos[other])
	if err != nil {
		return true
	}
	// The whole fleet is read, whatever the caller may see. Nothing of it is
	// shown.
	found, err := all(others, func(o other) (bool, error) {
		conn, err := c.Loader.PVE(c.Context(), proxmox.System(o.Tenant), o.ID)
		if err != nil {
			return true, nil
		}
		guests, err := proxmox.Get[[]object](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm")
		return err != nil || guests == nil || slices.ContainsFunc(guests, func(r object) bool { return sameID(r["vmid"], g.vmid) }), nil
	})
	return err != nil || slices.Contains(found, true)
}

type snapshotConfig struct {
	name   string
	config object
}

// snapshotConfigs reads the configuration of every snapshot of the guest.
func (g guest) snapshotConfigs(c *api.Call, conn proxmox.Connection) ([]snapshotConfig, error) {
	list, err := proxmox.Get[[]object](c.Context(), c.Proxmox, conn, g.path("/snapshot"))
	if err != nil {
		return nil, err
	}
	var names []string
	for _, s := range list {
		if name := loose.Text(s["name"]); name != "" && name != "current" {
			names = append(names, name)
		}
	}
	return all(names, func(name string) (snapshotConfig, error) {
		config, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/snapshot/"+proxmox.Escape(name)+"/config"))
		return snapshotConfig{name, config}, err
	})
}
