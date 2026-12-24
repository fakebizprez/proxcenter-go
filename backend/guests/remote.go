package guests

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// This file clears what keeps a guest from moving to another cluster: high
// availability, replication and snapshots. Proxmox refuses the move with any of
// them. The first two can be set up again from what clear returns. Snapshots
// are gone for good.

// remotes remembers for a moment which version of the migration tunnel the
// nodes have, because the dialog checks again after every change.
type remotes struct{ versions recent[string] }

const versionFor = 5 * time.Minute

// tunnel is a target that is too old for the source.
type tunnel struct {
	Package  string `json:"pkg"`
	Required string `json:"required"`
	Source   string `json:"sourceVersion"`
	Target   string `json:"targetVersion"`
}

func (t tunnel) String() string {
	return "The target node runs " + t.Package + " " + t.Target + ": the source (" + t.Package + " " + t.Source + ", Proxmox VE 9.3) migrates only to " +
		t.Package + " " + t.Required + " or later. Upgrade the target cluster to Proxmox VE 9.3 first."
}

var leadingVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*`)

// version reads which version of a package a node has, "" when it does not say.
func (r *remotes) version(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, node, name string) string {
	key := guest{conn: conn.ID + " " + conn.BaseURL, node: node, kind: name}
	if v, ok := r.versions.get(key); ok {
		return v
	}
	rows, _ := proxmox.Get[[]object](ctx, p, conn, "/nodes/"+proxmox.Escape(node)+"/apt/versions")
	for _, row := range rows {
		if row["Package"] == name {
			// With an update waiting, "Version" is the new one.
			v := leadingVersion.FindString(strings.TrimSpace(loose.Text(either(row["OldVersion"], row["Version"]))))
			if v != "" {
				r.versions.keep(key, v, versionFor)
			}
			return v
		}
	}
	return ""
}

// tooOld returns why the target cannot take a guest from the source, or nil,
// also when a version is not known. Proxmox VE 9.3 changed the tunnel, and says
// so only once the task runs.
func (r *remotes) tooOld(ctx context.Context, p *proxmox.Client, kind string, source proxmox.Connection, node string, target proxmox.Connection, targetNode string) *tunnel {
	t := tunnel{Package: "qemu-server", Required: "9.2.21"}
	if kind == "lxc" {
		t.Package, t.Required = "pve-container", "6.1.25"
	}
	var wg sync.WaitGroup
	wg.Go(func() { t.Source = r.version(ctx, p, source, node, t.Package) })
	wg.Go(func() { t.Target = r.version(ctx, p, target, targetNode, t.Package) })
	wg.Wait()
	if t.Source == "" || t.Target == "" || olderThan(t.Source, t.Required) || !olderThan(t.Target, t.Required) {
		return nil
	}
	return &t
}

func olderThan(a, b string) bool {
	parts := func(s string) (out []int) {
		for _, p := range strings.Split(s, ".") {
			n, _ := strconv.Atoi(p)
			out = append(out, n)
		}
		for len(out) > 1 && out[len(out)-1] == 0 { // 9.2 is 9.2.0
			out = out[:len(out)-1]
		}
		return out
	}
	return slices.Compare(parts(a), parts(b)) < 0
}

// mayLeave refuses a tenant that does not own all the clusters.
func mayLeave(c *api.Call, connections ...string) error {
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	if err = infra.CheckMigration(connections...); err != nil && len(connections) > 1 {
		return api.Refuse(http.StatusForbidden, "Migration is restricted to the provider or the MSP tenant that owns both connections")
	}
	return err
}

func validNames(g guest) bool {
	_, err1 := nodessh.VMID(g.vmid)
	_, err2 := nodessh.NodeName(g.node)
	return err1 == nil && err2 == nil
}

// objectOf reads a body, nil when it is not an object. valid is false when it
// is not JSON at all.
func objectOf(c *api.Call) (in loose.Object, valid bool, err error) {
	data, err := io.ReadAll(c.R.Body)
	if err != nil {
		return nil, false, err
	}
	if json.Unmarshal(data, &in) != nil {
		in = nil
	}
	return in, json.Valid(data), nil
}

type haResource struct {
	ID            string   `json:"sid"`
	State         string   `json:"state,omitempty"`
	Group         string   `json:"group,omitempty"`
	Comment       string   `json:"comment,omitempty"`
	MaxRestart    *float64 `json:"maxRestart,omitempty"`
	MaxRelocate   *float64 `json:"maxRelocate,omitempty"`
	Failback      *float64 `json:"failback,omitempty"`
	AutoRebalance *float64 `json:"autoRebalance,omitempty"`
}

type replication struct {
	ID       string   `json:"id"`
	Guest    float64  `json:"guest"`
	Target   string   `json:"target"`
	Schedule string   `json:"schedule,omitempty"`
	Rate     *float64 `json:"rate,omitempty"`
	Comment  string   `json:"comment,omitempty"`
	Disabled *float64 `json:"disable,omitempty"`
}

func maybeNumber(v any) *float64 {
	if n, ok := loose.Numeric(v); ok && v != "" {
		return &n
	}
	return nil
}

// notThere reports whether Proxmox says that a thing does not exist, with a 404
// or with a text. Node looks for 404 in the message, where a guest can have that
// number.
func notThere(err error, text string) bool {
	var refused *proxmox.StatusError
	return errors.As(err, &refused) && (refused.Status == http.StatusNotFound || strings.Contains(strings.ToLower(refused.Message), text))
}

// haOf reads the high availability of a guest, nil when it has none. Proxmox
// answers 500, not 404, for such a guest.
func haOf(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, id string) (*haResource, error) {
	r, err := proxmox.Get[object](ctx, p, conn, "/cluster/ha/resources/"+proxmox.Escape(id))
	if err != nil {
		if notThere(err, "no such resource") {
			return nil, nil
		}
		return nil, err
	}
	if r == nil {
		return nil, nil
	}
	return &haResource{
		ID: id, State: loose.Text(r["state"]), Group: loose.Text(r["group"]), Comment: loose.Text(r["comment"]),
		MaxRestart: maybeNumber(r["max_restart"]), MaxRelocate: maybeNumber(r["max_relocate"]),
		Failback: maybeNumber(r["failback"]), AutoRebalance: maybeNumber(r["auto-rebalance"]),
	}, nil
}

func replicationsOf(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, vmid string) ([]replication, error) {
	rows, err := proxmox.Get[[]object](ctx, p, conn, "/cluster/replication")
	out := []replication{}
	for _, r := range rows {
		if loose.Text(r["guest"]) == vmid {
			out = append(out, replication{
				ID: loose.Text(r["id"]), Guest: number(r["guest"]), Target: loose.Text(r["target"]), Schedule: loose.Text(r["schedule"]),
				Rate: maybeNumber(r["rate"]), Comment: loose.Text(r["comment"]), Disabled: maybeNumber(r["disable"]),
			})
		}
	}
	return out, err
}

func (g guest) snapshotNames(ctx context.Context, p *proxmox.Client, conn proxmox.Connection) ([]string, error) {
	rows, err := proxmox.Get[[]object](ctx, p, conn, g.path("/snapshot"))
	names := []string{}
	for _, r := range rows {
		if name := loose.Text(r["name"]); name != "" && name != "current" {
			names = append(names, name)
		}
	}
	return names, err
}

// holds answers GET remote-migrate/prepare: what keeps a virtual machine from
// moving to another cluster. What cannot be read is left out.
func holds(c *api.Call) error {
	answer := struct {
		HA           *haResource   `json:"ha"`
		Replication  []replication `json:"replication"`
		Snapshots    []string      `json:"snapshots"`
		SiteRecovery []any         `json:"siteRecoveryJobs"` // only the orchestrator has these
	}{Replication: []replication{}, Snapshots: []string{}, SiteRecovery: []any{}}
	g := fromPath(c)
	if g.kind != "qemu" {
		return c.JSON(http.StatusOK, answer)
	}
	if !validNames(g) {
		return api.Refuse(http.StatusBadRequest, "Invalid node name or vmid")
	}
	if err := c.Can("vm.migrate", g.resource()); err != nil {
		return err
	}
	if err := mayLeave(c, g.conn); err != nil {
		return err
	}
	conn, err := g.open(c, false)
	if err != nil {
		return err
	}
	ctx := c.Context()
	var wg sync.WaitGroup
	wg.Go(func() { answer.HA, _ = haOf(ctx, c.Proxmox, conn, "vm:"+g.vmid) })
	wg.Go(func() { answer.Replication, _ = replicationsOf(ctx, c.Proxmox, conn, g.vmid) })
	wg.Go(func() { answer.Snapshots, _ = g.snapshotNames(ctx, c.Proxmox, conn) })
	wg.Wait()
	return c.JSON(http.StatusOK, answer)
}

// clearing is what someone asks to clear.
type clearing struct {
	ha, replication bool
	snapshots       []string
	target          *struct{ connection, node string }
}

func clearingOf(in loose.Object) (r clearing, ok bool) {
	ok = true
	flag := func(name string) bool {
		v, there := in[name]
		on, isFlag := v.(bool)
		ok = ok && (!there || isFlag)
		return on
	}
	r.ha, r.replication = flag("removeHa"), flag("removeReplication")
	if v, there := in["removeSnapshots"]; there {
		names, isList := v.([]any)
		ok = ok && isList
		for _, v := range names {
			name, _ := v.(string)
			ok = ok && name != ""
			addNew(&r.snapshots, name)
		}
	}
	if v, there := in["target"]; there {
		target, _ := v.(map[string]any)
		connection, ok1 := target["connectionId"].(string)
		node, ok2 := target["node"].(string)
		ok = ok && ok1 && ok2
		r.target = &struct{ connection, node string }{connection, node}
	}
	return r, ok
}

// cleared is the outcome so far. Whoever asked needs it even after a failure,
// because Capture is the only copy of what was removed.
type cleared struct {
	Capture struct {
		HA          *haResource   `json:"ha"`
		Replication []replication `json:"replication"`
		Snapshots   []string      `json:"snapshotsDeleted"`
	} `json:"capture"`
	Cleared struct {
		HA          bool     `json:"ha"`
		Replication []string `json:"replicationJobs"`
		Snapshots   []string `json:"snapshots"`
	} `json:"cleared"`
	Pending struct {
		Replication []string `json:"replicationJobs"`
	} `json:"pending"`
}

func (r *cleared) failed(message string) error {
	return &api.Refusal{Status: http.StatusInternalServerError, Body: struct {
		Error string `json:"error"`
		*cleared
	}{message, r}}
}

// clear answers POST remote-migrate/prepare: it removes what the caller names.
func (r *remotes) clear(c *api.Call) error {
	g := fromPath(c)
	if g.kind != "qemu" {
		return api.Refuse(http.StatusBadRequest, "Clearing cross-cluster migration prerequisites is only available for virtual machines: remove them from the container itself")
	}
	if !validNames(g) {
		return api.Refuse(http.StatusBadRequest, "Invalid node name or vmid")
	}
	if err := c.Can("vm.migrate", g.resource()); err != nil {
		return err
	}
	in, valid, err := objectOf(c)
	if err != nil {
		return err
	}
	if !valid {
		return api.Refuse(http.StatusInternalServerError, "Invalid JSON")
	}
	ask, ok := clearingOf(in)
	if in == nil || !ok {
		return api.Refuse(http.StatusBadRequest, "Invalid prerequisite removal request")
	}
	if len(ask.snapshots) > 0 {
		if err := c.Can("vm.snapshot", g.resource()); err != nil {
			return err
		}
	}
	if ask.ha || ask.replication { // these belong to the cluster
		if err := c.Can("node.manage", authz.Connection(g.conn)); err != nil {
			return err
		}
	}
	if err := mayLeave(c, g.conn); err != nil {
		return err
	}
	conn, err := g.open(c, false)
	if err != nil {
		return err
	}
	if t := ask.target; t != nil {
		// Nothing is cleared for a move that Proxmox would refuse.
		if _, err := nodessh.NodeName(t.node); err != nil {
			return api.Refuse(http.StatusBadRequest, "Invalid target node name")
		}
		if err := c.Can("vm.migrate", authz.Connection(t.connection)); err != nil {
			return err
		}
		if err := mayLeave(c, g.conn, t.connection); err != nil {
			return err
		}
		target, err := c.PVE(t.connection)
		if err != nil {
			return err
		}
		if old := r.tooOld(c.Context(), c.Proxmox, "qemu", conn, g.node, target, t.node); old != nil {
			return &api.Refusal{Status: http.StatusConflict, Body: object{"error": old.String(), "code": "TARGET_TUNNEL_TOO_OLD", "context": old}}
		}
	}

	// From here on the work goes on when the caller leaves, as in Node.
	c.R = c.R.WithContext(context.WithoutCancel(c.Context()))
	ctx := c.Context()
	var out cleared
	out.Capture.Snapshots, out.Cleared.Replication, out.Cleared.Snapshots, out.Pending.Replication = []string{}, []string{}, []string{}, []string{}
	id := "vm:" + g.vmid
	if out.Capture.HA, err = haOf(ctx, c.Proxmox, conn, id); err != nil {
		return err
	}
	if out.Capture.Replication, err = replicationsOf(ctx, c.Proxmox, conn, g.vmid); err != nil {
		return err
	}
	if len(ask.snapshots) > 0 {
		there, err := g.snapshotNames(ctx, c.Proxmox, conn)
		if err != nil {
			return out.failed(err.Error())
		}
		unknown := slices.DeleteFunc(slices.Clone(ask.snapshots), func(name string) bool { return slices.Contains(there, name) })
		if len(unknown) > 0 {
			return api.Refuse(http.StatusBadRequest, "Cannot delete snapshot(s) "+strings.Join(unknown, ", ")+": names must exist on this guest and cannot be current")
		}
	}

	record := func(what, name, value string) error {
		_, err := c.Audit.Record(ctx, audit.Entry{Action: "delete", Category: "vms", ResourceType: g.kind, ResourceID: g.vmid,
			Details: map[string]any{"connectionId": g.conn, "node": g.node, "prerequisite": what, name: value}})
		if err != nil {
			c.Log.Error("cannot record a change", "vmid", g.vmid, "prerequisite", what, "error", err)
			return out.failed("Server error")
		}
		return nil
	}
	if ask.ha && out.Capture.HA != nil {
		if _, err := change(c, conn, http.MethodDelete, "/cluster/ha/resources/"+proxmox.Escape(id), nil); err != nil {
			return out.failed(err.Error())
		}
		out.Cleared.HA = true
		if err := record("ha", "sid", id); err != nil {
			return err
		}
	}
	if ask.replication {
		for _, job := range out.Capture.Replication {
			_, err := change(c, conn, http.MethodDelete, "/cluster/replication/"+proxmox.Escape(job.ID), nil)
			if err != nil && !notThere(err, "no such job") {
				return out.failed(err.Error())
			}
			out.Cleared.Replication = append(out.Cleared.Replication, job.ID)
			if err != nil {
				continue // it was gone
			}
			out.Pending.Replication = append(out.Pending.Replication, job.ID)
			if err := record("replication", "jobId", job.ID); err != nil {
				return err
			}
		}
	}
	// One at a time: Proxmox locks the configuration for each.
	stuck := ""
	for _, name := range ask.snapshots {
		if err := g.deleteSnapshotNow(c, conn, name); err != nil {
			stuck = "Could not delete snapshot " + name + ": " + err.Error()
			break
		}
		out.Cleared.Snapshots = append(out.Cleared.Snapshots, name)
		out.Capture.Snapshots = out.Cleared.Snapshots
	}
	for _, name := range out.Cleared.Snapshots {
		if err := record("snapshots", "name", name); err != nil {
			return err
		}
	}
	out.Pending.Replication = stillThere(ctx, c.Proxmox, conn, out.Pending.Replication, removalFor, removalEvery)
	out.Cleared.Replication = slices.DeleteFunc(out.Cleared.Replication, func(id string) bool { return slices.Contains(out.Pending.Replication, id) })
	if stuck != "" {
		return out.failed(stuck)
	}
	warnings := []string{}
	for _, id := range out.Pending.Replication {
		warnings = append(warnings, "Proxmox is still removing replication job "+id+" in the background. Migration stays blocked until it finishes.")
	}
	return c.JSON(http.StatusOK, struct {
		Success bool `json:"success"`
		*cleared
		Warnings []string `json:"warnings"`
	}{true, &out, warnings})
}

func (g guest) deleteSnapshotNow(c *api.Call, conn proxmox.Connection, name string) error {
	data, err := change(c, conn, http.MethodDelete, g.path("/snapshot/"+proxmox.Escape(name)), nil)
	if err != nil {
		return err
	}
	if task, err := strconv.Unquote(string(data)); err == nil && strings.HasPrefix(task, "UPID:") {
		return c.Proxmox.WaitForTask(c.Context(), conn, g.node, task, proxmox.TaskWait{})
	}
	return nil
}

// Proxmox only marks a replication job, and removes it within about a minute.
// The wait must end well before a proxy in front gives up, usually after a
// minute, or the caller loses the answer.
const (
	removalFor   = 30 * time.Second
	removalEvery = 5 * time.Second
)

// stillThere waits until replication jobs are gone, and returns those that are
// not in time.
func stillThere(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, ids []string, during, every time.Duration) []string {
	for start := time.Now(); len(ids) > 0; time.Sleep(every) {
		if rows, err := proxmox.Get[[]object](ctx, p, conn, "/cluster/replication"); err == nil {
			ids = slices.DeleteFunc(ids, func(id string) bool {
				return !slices.ContainsFunc(rows, func(r object) bool { return loose.Text(r["id"]) == id })
			})
		}
		if time.Since(start) >= during {
			break
		}
	}
	return ids
}
