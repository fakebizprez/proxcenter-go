package inventory

import (
	"context"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	pollEvery = 15 * time.Second
	beatEvery = 30 * time.Second
	waiting   = 16 // looks a client may be behind before it is cut off
)

// poller looks at the clusters while someone watches.
type poller struct {
	now     chan struct{} // asks for a look at once; one is enough for all who ask
	stopped chan struct{}
	before  map[string]map[string]Row // by connection and guest or node; only watch uses it

	mu       sync.Mutex
	watchers map[*watcher]bool
}

// watcher is an open stream of events.
type watcher struct {
	looks chan []Row
	slow  chan struct{} // closed when it does not keep up
}

func newPoller() *poller {
	return &poller{now: make(chan struct{}, 1), stopped: make(chan struct{}), before: map[string]map[string]Row{}, watchers: map[*watcher]bool{}}
}

func (p *poller) ask() {
	select {
	case p.now <- struct{}{}:
	default:
	}
}

func (p *poller) join() *watcher {
	w := &watcher{looks: make(chan []Row, waiting), slow: make(chan struct{})}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.watchers[w] = true
	if len(p.watchers) == 1 {
		p.ask()
	}
	return w
}

func (p *poller) leave(w *watcher) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.watchers, w)
}

func (p *poller) watched() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.watchers) > 0
}

func (p *poller) tell(events []Row) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for w := range p.watchers {
		select {
		case w.looks <- events:
		default:
			close(w.slow)
			delete(p.watchers, w)
		}
	}
}

// watch looks at the clusters until the server stops. One look ends before the
// next begins.
func (i *Inventory) watch(ctx context.Context) {
	defer close(i.poller.stopped)
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-i.poller.now:
		}
		if i.poller.watched() {
			i.look(ctx)
			tick.Reset(pollEvery)
		}
	}
}

func (i *Inventory) look(ctx context.Context) {
	all, err := i.sources(ctx)
	if err != nil {
		i.Log.Error("cannot look at the clusters", "error", err)
		return
	}
	all = slices.DeleteFunc(all, func(s Source) bool { return s.Type != "pve" })
	there := map[string]bool{}
	for _, s := range all {
		there[s.ID] = true
	}
	for id := range i.poller.before {
		if !there[id] {
			delete(i.poller.before, id)
		}
	}
	var (
		conns = make([]proxmox.Connection, len(all))
		found = make([][]Row, len(all))
	)
	fleet.Each(all, func(at int, s Source) {
		var err error
		if conns[at], err = fleet.Open(ctx, i.Kit, s.ID); err == nil {
			found[at], err = fleet.Rows(ctx, i.Kit, conns[at], "/cluster/resources")
		}
		if err != nil {
			found[at] = nil
			i.Log.Warn("cannot look at a cluster", "connection", s.ID, "error", err)
		}
	})
	perCluster, events := make([][]Row, len(all)), []Row{}
	for at, s := range all {
		if found[at] == nil {
			continue
		}
		before, looked := i.poller.before[s.ID]
		now := snapshot(found[at])
		if looked {
			perCluster[at] = compare(s.ID, before, now, found[at])
			events = append(events, perCluster[at]...)
		}
		i.poller.before[s.ID] = now
		i.reconcile(s.ID, found[at])
	}
	if len(events) == 0 {
		return
	}
	i.poller.tell(events)
	for at, s := range all {
		i.protect(ctx, s, conns[at], perCluster[at])
	}
}

func isGuest(r Row) bool { return r["type"] == "qemu" || r["type"] == "lxc" }

func resourceKey(r Row) string {
	switch {
	case isGuest(r):
		return guestKey(fleet.Text(r["type"]), vmid(r))
	case r["type"] == "node":
		return "node/" + fleet.Text(r["node"])
	}
	return ""
}

// snapshot has the guests and nodes of a cluster by key.
func snapshot(rows []Row) map[string]Row {
	out := map[string]Row{}
	for _, r := range rows {
		if key := resourceKey(r); key != "" {
			out[key] = r
		}
	}
	return out
}

func event(name, connection string, r Row, keys ...string) Row {
	e := Row{"event": name, "connId": connection}
	for _, key := range keys {
		give(e, key, r, key)
	}
	return e
}

func withStatus(e, r Row) Row {
	if e["status"] = "unknown"; loose.Truthy(r["status"]) {
		e["status"] = r["status"]
	}
	return e
}

// compare says what changed between two looks at a cluster. rows are what the
// second one found, in the order of Proxmox.
func compare(connection string, before, now map[string]Row, rows []Row) []Row {
	added := func(r Row) Row {
		return withStatus(event("vm:added", connection, r, "vmid", "node", "type", "name", "cpu", "mem", "maxmem", "template", "pool", "tags"), r)
	}
	removed := func(r Row) Row { return event("vm:removed", connection, r, "vmid", "node", "type", "pool", "tags") }
	changed := func(a, b Row) bool {
		return slices.ContainsFunc([]string{"status", "cpu", "mem", "maxmem", "name", "lock"}, func(key string) bool { return !reflect.DeepEqual(a[key], b[key]) })
	}
	var out []Row
	for _, r := range rows {
		key := resourceKey(r)
		if key == "" {
			continue
		}
		was := before[key]
		switch {
		case !isGuest(r):
			if was != nil && changed(was, r) {
				out = append(out, withStatus(event("node:update", connection, r, "node", "cpu", "mem", "maxmem"), r))
			}
		case was == nil:
			out = append(out, added(r))
		case was["node"] != r["node"]:
			// An update does not move a guest in the tree.
			out = append(out, removed(was), added(r))
		case changed(was, r):
			e := withStatus(event("vm:update", connection, r, "vmid", "node", "type", "cpu", "mem", "maxmem", "disk", "maxdisk", "uptime", "name", "pool", "tags"), r)
			e["lock"] = r["lock"] // null takes the lock away
			out = append(out, e)
		}
	}
	var gone []string
	for key, was := range before {
		if now[key] == nil && isGuest(was) {
			gone = append(gone, key)
		}
	}
	slices.Sort(gone)
	for _, key := range gone {
		out = append(out, removed(before[key]))
	}
	return out
}

// replica marks a copy made for disaster recovery. It must not be started.
const replica = "proxcenter-replica"

// protect puts new guests under high availability, if the connection is set to.
// A guest that only moved is there already.
func (i *Inventory) protect(ctx context.Context, s Source, conn proxmox.Connection, events []Row) {
	moved := map[string]bool{}
	for _, e := range events {
		if e["event"] == "vm:removed" {
			moved[resourceKey(e)] = true
		}
	}
	added := slices.DeleteFunc(slices.Clone(events), func(e Row) bool {
		isReplica := slices.ContainsFunc(strings.Split(fleet.Text(e["tags"]), ";"), func(tag string) bool { return strings.TrimSpace(tag) == replica })
		return e["event"] != "vm:added" || e["template"] == 1.0 || isReplica || moved[resourceKey(e)]
	})
	if len(added) == 0 {
		return
	}
	value, _, err := settings.Get(ctx, i.DB, "auto_ha:"+s.ID, authz.DefaultTenant)
	if err != nil {
		i.Log.Error("cannot read the settings of automatic high availability", "connection", s.ID, "error", err)
		return
	}
	set, _ := value.(map[string]any)
	if !loose.Truthy(set["enabled"]) {
		return
	}
	// A change that was sent must leave its row, also when the server stops.
	ctx = context.WithoutCancel(ctx)
	state := fleet.Text(set["state"])
	if state == "" {
		state = "started"
	}
	for _, e := range added {
		id := sid(e)
		form := proxmox.Form{{"sid", id}, {"state", state}}
		for _, name := range []string{"group", "max_restart", "max_relocate", "comment"} {
			if v := loose.Text(set[name]); v != "" {
				form.Add(name, v)
			}
		}
		_, err := i.Proxmox.PVE(ctx, conn, proxmox.Request{Method: http.MethodPost, Path: "/cluster/ha/resources", Body: form})
		details := map[string]any{"connectionId": s.ID, "reason": "auto_ha", "state": state}
		if group := fleet.Text(set["group"]); group != "" {
			details["group"] = group
		}
		row := audit.Entry{Action: "create", Category: "ha", ResourceType: "ha_resource", ResourceID: id, ResourceName: fleet.Text(e["name"]), Email: "system:auto-ha", Tenant: s.Tenant, Details: details}
		if err != nil {
			i.Log.Error("cannot put a new guest under high availability", "connection", s.ID, "guest", id, "error", err)
			row.Status, row.Error = audit.Failure, err.Error()
		}
		if _, err := i.Audit.Record(ctx, row); err != nil {
			i.Log.Error("cannot write an audit row", "error", err)
		}
	}
}

// poll asks for a look now, after someone changed a guest.
func (i *Inventory) poll(c *api.Call) error {
	if _, err := c.Scope("connection.view"); err != nil {
		return err
	}
	i.poller.ask()
	return c.JSON(http.StatusOK, map[string]bool{"ok": true})
}

// events tells of changes as they are found, until the session ends.
func (i *Inventory) events(c *api.Call) error {
	v, err := newViewer(c, "vm.view", true)
	if err != nil {
		return err
	}
	w := i.poller.join()
	defer i.poller.leave(w)
	out := newEvents(c.W)
	stamp := func() map[string]int64 { return map[string]int64{"ts": time.Now().UnixMilli()} }
	if out.send("connected", stamp()) != nil {
		return nil
	}
	beat := time.NewTicker(beatEvery)
	defer beat.Stop()
	for {
		var events []Row
		select {
		case <-c.Context().Done():
			return nil
		case <-i.poller.stopped:
			return nil
		case <-w.slow:
			return nil
		case <-beat.C:
		case events = <-w.looks:
		}
		// The user may have signed out, or lost a right, since the last time.
		next, err := c.Renew()
		if err != nil {
			return nil
		}
		if v, err = newViewer(next, "vm.view", true); err != nil {
			return nil
		}
		name, data := "heartbeat", any(stamp())
		if events != nil {
			mine := []Row{}
			for _, e := range events {
				if v.seesEvent(e) {
					mine = append(mine, e)
				}
			}
			if len(mine) == 0 {
				continue
			}
			name, data = "batch", mine
		}
		if out.send(name, data) != nil {
			return nil
		}
	}
}

func (v *viewer) seesEvent(e Row) bool {
	connection, node := fleet.Text(e["connId"]), fleet.Text(e["node"])
	ids, all := v.infra.Connections()
	if !all && !ids.Has(connection) || !v.scope.MayShowGuests(connection) {
		return false
	}
	// A virtual datacenter hears of its pools only, and nothing about nodes.
	if scope, masked := v.infra.Mask(); masked && !scope.On(connection).Pools.Has(fleet.Text(e["pool"])) {
		return false
	}
	if e["event"] == "node:update" {
		return v.scope.ShowsNode(connection, node)
	}
	return v.scope.All() || tenant.CanGuest(v.grants, "vm.view", connection, node, e)
}
