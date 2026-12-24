// Package guests answers the routes about virtual machines and containers: the
// lists of guests, and the power, state, snapshots, notes, tasks, backups,
// migration and deletion of one. Ported from
// legacy/frontend/src/app/api/v1/connections/[id]/guests, guests/[vmid] and vms.
//
// Creation, clone, configuration, disk changes, consoles, moves between
// virtual datacenters and moves between clusters stay in Node. They share
// quota reservations, locks and sessions that live only in its memory. Of the
// moves between clusters, Go has the checks, the preparation and the move without
// a copy.
//
// Intended differences from Node:
//
//   - Node drops its cached inventory after a change. Go cannot reach that
//     cache, so a list Node still answers shows the change when Node next reads
//     the cluster.
//   - The snapshot quota counts snapshots that were asked for and are not listed
//     yet, and a guest whose snapshots cannot be read refuses the request.
//   - The list of guests reads each configuration at most every 15 minutes. Go
//     does not see that Node changed a disk or an option until then, or until
//     the list is asked for with refresh=1.
//   - Before a move to another cluster, Node also warns about replication jobs of
//     the closed orchestrator. Go does what Node does without one.
//   - The proof that two clusters share a storage writes an audit record, because
//     it creates and deletes a volume. Node writes none.
//   - The backups of a guest need backup.view on that guest, or everywhere.
package guests

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	onePath = "/api/v1/connections/{id}/guests/{type}/{node}/{vmid}"
	keyPath = "/api/v1/guests/{vmid}"
)

// Register adds the routes.
func Register(k *api.Kit) {
	logged := func(action string) *audit.Route {
		return &audit.Route{Category: "vms", ResourceType: "guest", ResourceTypeParam: "type", ResourceParam: "vmid", Action: action}
	}
	keyed := func(action string) *audit.Route {
		return &audit.Route{Category: "vms", ResourceType: "guest", ResourceParam: "vmid", Action: action}
	}
	a := &agents{}
	list := &inventory{agents: a}
	k.Path("/api/v1/vms", map[string]api.Route{"GET": {Do: list.show, Token: "vms-list"}})
	k.Path("/api/v1/vms/ips", map[string]api.Route{
		"POST": {Do: (&addresses{agents: a}).show, NoAudit: "reads the addresses of guests, with a POST for a large body"},
	})
	k.Path("/api/v1/vms/networks", map[string]api.Route{
		"POST": {Do: networkSegments, NoAudit: "reads the networks of guests, with a POST for a large body"},
	})
	k.Path(keyPath+"/backups", map[string]api.Route{"GET": {Do: backups}})
	k.Path(onePath, map[string]api.Route{"DELETE": {Do: list.remove, Token: "vm-delete", Audit: logged("")}})
	k.Path(onePath+"/{action}", map[string]api.Route{"POST": {Do: power, Token: "vm-power", Audit: logged("execute")}})
	for _, name := range []string{"clone", "config", "console", "move-vdc", "remote-migrate", "spice"} {
		k.KeepInNode(onePath + "/" + name)
	}
	k.Path(onePath+"/status", map[string]api.Route{"GET": {Do: status, Token: "vm-status"}})
	k.Path(onePath+"/template", map[string]api.Route{"POST": {Do: template, Token: "vm-template", Audit: logged("update")}})
	k.Path(onePath+"/unlock", map[string]api.Route{
		"GET":  {Do: lock, Token: "vm-unlock-get"},
		"POST": {Do: unlock, Token: "vm-unlock", Audit: logged("update")},
	})
	k.Path(onePath+"/migrate", map[string]api.Route{"POST": {Do: migrate, Token: "vm-migrate", Audit: logged("migrate")}})
	k.Path(onePath+"/migrate/pending-check", map[string]api.Route{"GET": {Do: pendingChanges}})
	k.Path(onePath+"/migrate/snapshot-check", map[string]api.Route{"GET": {Do: snapshotCheck}})
	k.Path(onePath+"/migrate/storage-check", map[string]api.Route{"GET": {Do: storageCheck}})
	var screen screens
	k.Path(onePath+"/guest", map[string]api.Route{"GET": {Do: a.info}})
	k.Path(onePath+"/green", map[string]api.Route{"GET": {Do: green}})
	k.Path(onePath+"/screenshot", map[string]api.Route{"GET": {Do: screen.show}})
	k.Path("/api/v1/connections/{id}/guests/trends", map[string]api.Route{
		"POST": {Do: trends, NoAudit: "reads metrics, with a POST for a large body"},
	})
	var remote remotes
	k.Path(onePath+"/remote-migrate/check", map[string]api.Route{
		"POST": {Do: remote.check, Token: "vm-remote-migrate-check", NoAudit: "checks a migration to another cluster and changes nothing"},
	})
	k.Path(onePath+"/remote-migrate/prepare", map[string]api.Route{
		"GET":  {Do: holds, Token: "vm-remote-migrate-prepare-get"},
		"POST": {Do: remote.clear, Token: "vm-remote-migrate-prepare", Audit: logged("")},
	})
	k.Path(onePath+"/remote-migrate/shared-storage", map[string]api.Route{
		"POST": {Do: sharedStorage, Token: "vm-remote-migrate-shared-storage", Audit: logged("execute")},
	})
	k.Path(onePath+"/remote-migrate/handover", map[string]api.Route{
		"POST": {Do: list.handover, Token: "vm-remote-migrate-handover", Audit: logged("migrate")},
	})
	k.Path(onePath+"/disk/snapshot-refs", map[string]api.Route{"GET": {Do: diskReferences}})

	var s snapshots
	k.Path(keyPath+"/snapshots", map[string]api.Route{
		"GET":    {Do: listSnapshots, Token: "vm-snapshots-list"},
		"POST":   {Do: s.create, Token: "vm-snapshot-create", Audit: keyed("snapshot")},
		"DELETE": {Do: deleteSnapshot, Token: "vm-snapshot-delete", Audit: keyed("")},
	})
	one := &audit.Route{Category: "vms", ResourceType: "snapshot", ResourceParam: "snapname"}
	k.Path(keyPath+"/snapshots/{snapname}", map[string]api.Route{
		"POST": {Do: rollBack, Token: "vm-snapshot-rollback", Audit: one},
		"PUT":  {Do: describeSnapshot, Token: "vm-snapshot-update", Audit: one},
	})
	k.Path(keyPath+"/notes", map[string]api.Route{
		"GET": {Do: readNotes, Token: "vm-notes-get"},
		"PUT": {Do: writeNotes, Token: "vm-notes-update", Audit: keyed("")},
	})
	k.Path(keyPath+"/tasks", map[string]api.Route{"GET": {Do: tasks, Token: "vm-tasks-list"}})
	k.Path(keyPath+"/features", map[string]api.Route{"GET": {Do: feature}})
}

// guest is the guest a request names.
type guest struct{ conn, kind, node, vmid string }

// fromPath reads the guest of a path that has a parameter for each part.
func fromPath(c *api.Call) guest {
	return guest{c.Param("id"), c.Param("type"), c.Param("node"), c.Param("vmid")}
}

// fromKey reads the guest of a path that has them in one parameter.
func fromKey(c *api.Call) (guest, error) {
	ref, err := tenant.ParseGuestKey(c.Param("vmid"))
	return guest{ref.Connection, ref.Type, ref.Node, ref.VMID}, err
}

func (g guest) resource() authz.Resource { return authz.VM(g.conn, g.node, g.kind, g.vmid) }

// path is where Proxmox keeps the guest. rest starts with a slash.
func (g guest) path(rest string) string {
	return "/nodes/" + proxmox.Escape(g.node) + "/" + proxmox.Escape(g.kind) + "/" + proxmox.Escape(g.vmid) + rest
}

func (g guest) category() string {
	if g.kind == "lxc" {
		return "containers"
	}
	return "vms"
}

// open loads the connection of a guest and refuses a guest outside the virtual
// datacenters of the caller. The permission must be checked first.
func (g guest) open(c *api.Call, mayHaveMoved bool) (proxmox.Connection, error) {
	conn, err := c.PVE(g.conn)
	if err != nil {
		return conn, err
	}
	return conn, c.Tenants.CheckGuests(c.Context(), c.Clusters(), c.Caller.Tenant, tenant.GuestCheck{
		Connection: g.conn, Type: g.kind, Node: g.node, VMIDs: []string{g.vmid}, AllowMoved: mayHaveMoved,
	})
}

// allowed checks a permission on the guest, then opens it.
func (g guest) allowed(c *api.Call, permission string) (proxmox.Connection, error) {
	if err := c.Can(permission, g.resource()); err != nil {
		return proxmox.Connection{}, err
	}
	return g.open(c, false)
}

// openKeyed is open for the routes with a key, which answer 404 for a
// connection that is not there.
func (g guest) openKeyed(c *api.Call) (proxmox.Connection, error) {
	conn, err := g.open(c, false)
	if errors.Is(err, proxmox.ErrNotFound) {
		err = api.Refuse(http.StatusNotFound, "Connection not found")
	}
	return conn, err
}

// record writes the audit row of a change to the guest.
func (g guest) record(c *api.Call, action string, details map[string]any) error {
	if _, there := details["sourceNode"]; !there {
		details["node"] = g.node
	}
	details["connectionId"] = g.conn
	_, err := c.Audit.Record(c.Context(), audit.Entry{Action: action, Category: g.category(), ResourceType: g.kind, ResourceID: g.vmid, Details: details})
	return err
}

// change sends a change to Proxmox, once.
func change(c *api.Call, conn proxmox.Connection, method, path string, form proxmox.Form) (json.RawMessage, error) {
	r := proxmox.Request{Method: method, Path: path}
	if form != nil {
		r.Body = form
	}
	return c.Proxmox.PVE(c.Context(), conn, r)
}

type object = map[string]any

// body puts an answer under "data".
func body(v any) any {
	return struct {
		Data any `json:"data"`
	}{v}
}

// isGone reports whether Proxmox says that the node does not have the guest.
func isGone(err error) bool {
	return err != nil && strings.Contains(err.Error(), "Configuration file") && strings.Contains(err.Error(), "does not exist")
}

// locate returns the node that runs the guest now, or "" when the cluster does
// not have it.
func (g guest) locate(ctx context.Context, p *proxmox.Client, conn proxmox.Connection) (string, error) {
	rows, err := proxmox.Get[[]object](ctx, p, conn, "/cluster/resources?type=vm")
	if err != nil {
		return "", err
	}
	if rows == nil {
		return "", errors.New("the cluster returned no guest list")
	}
	for _, r := range rows {
		if node, ok := r["node"].(string); ok && r["type"] == g.kind && sameID(r["vmid"], g.vmid) {
			return node, nil
		}
	}
	return "", nil
}

// sameID compares a VM id Proxmox sent, as a number or text, with one of a path.
func sameID(v any, vmid string) bool {
	want, err := strconv.Atoi(vmid)
	if err != nil {
		return false
	}
	switch v := v.(type) {
	case float64:
		return v == float64(want)
	case string:
		got, err := strconv.Atoi(v)
		return err == nil && got == want
	}
	return false
}

// all runs f on every item, a few at a time, and returns the results in order,
// or the first error.
func all[T, R any](items []T, f func(T) (R, error)) ([]R, error) {
	out, errs := make([]R, len(items)), make([]error, len(items))
	var wg sync.WaitGroup
	free := make(chan struct{}, 8)
	for i, item := range items {
		free <- struct{}{}
		wg.Go(func() {
			defer func() { <-free }()
			out[i], errs[i] = f(item)
		})
	}
	wg.Wait()
	if i := slices.IndexFunc(errs, func(err error) bool { return err != nil }); i >= 0 {
		return nil, errs[i]
	}
	return out, nil
}
