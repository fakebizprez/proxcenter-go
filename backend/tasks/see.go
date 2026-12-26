package tasks

import (
	"context"
	"regexp"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const view = "connection.view"

// task is a line of a task list of Proxmox.
type task struct {
	upid, node, kind, id, user, status string
	start, end                         int64 // end is 0 while the task runs
}

func readTasks(rows []fleet.Row) []task {
	out := make([]task, len(rows))
	for i, r := range rows {
		out[i] = task{
			upid: fleet.Text(r["upid"]), node: fleet.Text(r["node"]), kind: fleet.Text(r["type"]), id: loose.Text(r["id"]), user: fleet.Text(r["user"]), status: loose.Text(r["status"]),
			start: int64(fleet.Number(r["starttime"])), end: int64(fleet.Number(r["endtime"])),
		}
	}
	return out
}

// The id of a task about a guest is its number, or the name high availability
// has for it, with the node it goes to.
var guestID = regexp.MustCompile(`^(?:(?:qemu|lxc)/|)(\d+)$|^(?:vm|ct):(\d+)(?:@\S+)?$`)

// vmid is the number of the guest a task is about, or "".
func (t task) vmid() string {
	if m := guestID.FindStringSubmatch(t.id); m != nil {
		return m[1] + m[2]
	}
	return ""
}

// watcher is what a caller may see of the tasks of all clusters.
type watcher struct {
	*api.Call
	infra  tenant.Infra
	scope  tenant.RoleScope
	grants authz.Grants
	mask   *tenant.Scope
	masked bool // an IaaS tenant
}

// newWatcher follows the virtual datacenter the user chose to look at.
func newWatcher(c *api.Call) (watcher, error) {
	w := watcher{Call: c}
	var err error
	if w.scope, err = c.Scope(view); err != nil {
		return w, err
	}
	if w.grants, err = c.Grants(); err != nil {
		return w, err
	}
	w.infra, err = c.Tenants.CallerInfra(c.Context(), c.TenantCaller(), tenant.Chosen(c.R))
	w.mask, w.masked = w.infra.Mask()
	return w, err
}

// connections lists the clusters with tasks the caller may see.
func (w watcher) connections() ([]fleet.Connection, error) {
	all, err := fleet.Visible(w.Call, w.infra)
	out := []fleet.Connection{}
	for _, conn := range all {
		if w.scope.MayShowGuests(conn.ID) {
			out = append(out, conn)
		}
	}
	return out, err
}

// needsGuests reports whether sees must be given the guests of a cluster.
func (w watcher) needsGuests() bool { return w.masked || w.scope.ByGuest() }

// guests are those of one cluster by number.
type guests map[string]fleet.Row

func byNumber(rows []fleet.Row) guests {
	out := guests{}
	for _, r := range rows {
		if n := loose.Text(r["vmid"]); n != "" {
			out[n] = r
		}
	}
	return out
}

// guests lists the guests of a cluster. told is false when it did not answer and the
// caller sees only the tasks of some guests: without the list nobody knows which.
func (w watcher) guests(ctx context.Context, open proxmox.Connection) (known guests, told bool) {
	rows, err := fleet.Rows(ctx, w.Kit, open, "/cluster/resources?type=vm")
	if err != nil {
		w.Log.Warn("cannot list the guests of a cluster", "connection", open.ID, "error", err)
	}
	return byNumber(rows), err == nil || !w.needsGuests()
}

// silent is a cluster or a node whose tasks could not be read, so that a list without
// them does not look complete.
type silent struct {
	Connection string `json:"connectionName"`
	Node       string `json:"node"` // "" for the whole cluster, and for one that the caller may not know
}

// missing says what of a cluster could not be read. A node on which the caller has
// nothing is not worth a word.
func (w watcher) missing(conn fleet.Connection, nodes []string) (out []silent) {
	for _, name := range nodes {
		switch {
		case w.masked && name != "" && !w.mask.On(conn.ID).Nodes.Has(name):
			continue
		case w.masked, !w.seesNode(conn.ID, name):
			name = ""
		}
		if s := (silent{conn.Name, name}); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// seesNode reports whether a role covers a node, not only a guest on it.
func (w watcher) seesNode(connection, node string) bool {
	return w.scope.All() || w.grants.Can(view, authz.Connection(connection)) || node != "" && w.grants.Can(view, authz.Node(connection, node))
}

// sees reports whether the caller may see a task: it is about one of their
// guests or ran on one of their nodes. A tenant with a virtual datacenter sees
// only the tasks of its guests.
func (w watcher) sees(connection string, t task, known guests) bool {
	vmid := t.vmid()
	guest := known[vmid]
	if w.masked {
		mine := w.mask.On(connection)
		if t.node != "" && !mine.Nodes.Has(t.node) || guest == nil || !mine.Pools.Has(fleet.Text(guest["pool"])) {
			return false
		}
	}
	if w.seesNode(connection, t.node) {
		return true
	}
	if vmid == "" {
		return false
	}
	// A grant on one guest holds for its number, wherever it was then. A node
	// that has the guest now does not count.
	return slices.ContainsFunc(w.grants.ScopesFor(view), func(s authz.Scope) bool {
		switch s.Type {
		case authz.ScopeVM:
			m := vmTarget.FindStringSubmatch(s.Target)
			return m != nil && m[1] == connection && m[2] == vmid
		case authz.ScopeTag:
			return guest != nil && slices.Contains(tenant.Tags(guest["tags"]), s.Target)
		case authz.ScopePool:
			return s.Target != "" && s.Target == guest["pool"]
		}
		return false
	})
}

var vmTarget = regexp.MustCompile(`^([^:]+):[^:]+:[^:]+:(\d+)$`)

// clusterTasks reads the tasks of a cluster. A node that is alone may not have
// the list of the cluster, so each node is asked for its own. unread are the nodes
// that did not answer, or "" for all of them.
func (w watcher) clusterTasks(open proxmox.Connection) (all []task, unread []string) {
	ctx := w.Context()
	rows, err := fleet.Rows(ctx, w.Kit, open, "/cluster/tasks")
	if err == nil {
		return readTasks(rows), nil
	}
	nodes, err := fleet.Rows(ctx, w.Kit, open, "/nodes")
	if err != nil {
		w.Log.Warn("cannot list the tasks of a cluster", "connection", open.ID, "error", err)
		return nil, []string{""}
	}
	for _, n := range nodes {
		if name := fleet.Text(n["node"]); name != "" {
			own, err := fleet.Rows(ctx, w.Kit, open, "/nodes/"+proxmox.Escape(name)+"/tasks")
			if err != nil {
				w.Log.Warn("cannot list the tasks of a node", "connection", open.ID, "node", name, "error", err)
				unread = append(unread, name)
			}
			rows = append(rows, own...)
		}
	}
	return readTasks(rows), unread
}

// withMissing adds what could not be read to the meta of an answer. Node leaves it out
// without a word, so the field is there only when something is missing.
func withMissing(meta map[string]any, all ...[]silent) map[string]any {
	if gone := slices.Concat(all...); len(gone) > 0 {
		meta["unavailable"] = gone
	}
	return meta
}
