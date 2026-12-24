package assistant

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/backupjobs"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

var snapshotName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{1,39}$`)

// checks collects what was looked at before an action.
type checks struct{ all []check }

func (c *checks) add(level, format string, a ...any) {
	c.all = append(c.all, check{level, fmt.Sprintf(format, a...)})
}
func (c *checks) ok(format string, a ...any)    { c.add("ok", format, a...) }
func (c *checks) warn(format string, a ...any)  { c.add("warn", format, a...) }
func (c *checks) block(format string, a ...any) { c.add("block", format, a...) }
func (c *checks) blocked() bool {
	return slices.ContainsFunc(c.all, func(c check) bool { return c.Level == "block" })
}

// inspect says whether an action would work, and what to know before it. It is
// done for the card, and again right before the action runs. What cannot be
// checked is blocked. In a plan a step may depend on the ones before it, and
// nothing is read from Proxmox.
func (q *question) inspect(kind string, t target, params row, inPlan bool) preflight {
	c := &checks{all: []check{}}
	err := q.lookAt(c, kind, t, params, inPlan)
	if err != nil {
		q.Log.Warn("cannot check an action of the assistant", "kind", kind, "error", err)
		c.block("The action could not be checked: %s", head(reason(err), 160))
	}
	return preflight{OK: !c.blocked(), Checks: c.all}
}

func (q *question) lookAt(c *checks, kind string, t target, params row, inPlan bool) error {
	if kind == hostKind {
		q.lookAtHost(c, t, loose.Text(params["mode"]), inPlan)
		return nil
	}
	g := q.seen.guest(t)
	if g == nil {
		c.block("%s is not visible to you anymore.", t.label())
		return nil
	}
	if g.template {
		c.block("%s is a template.", g.name)
		return nil
	}
	switch kind {
	case "start", "shutdown", "reboot":
		q.lookAtPower(c, kind, *g, t)
	case "snapshot":
		name := loose.Text(params["name"])
		if !snapshotName.MatchString(name) {
			c.block(`"%s" is not a valid snapshot name: a letter, then 1 to 39 letters, digits, - or _.`, name)
		} else {
			c.ok(`Snapshot "%s" of %s, on %s.`, name, t.label(), g.node)
		}
	case "migrate":
		return q.lookAtMove(c, *g, t, loose.Text(params["target"]), inPlan)
	case "drs_apply":
		c.block("The DRS service is not reachable right now.")
	case "backup_add":
		return q.lookAtJob(c, *g, t, loose.Text(params["jobId"]))
	default:
		c.block(`Unknown action "%s".`, kind)
	}
	return nil
}

func (q *question) lookAtPower(c *checks, kind string, g guest, t target) {
	needs := "running"
	if kind == "start" {
		needs = "stopped"
	}
	if g.status != needs {
		done := map[string]string{"start": "started", "shutdown": "shut down", "reboot": "rebooted"}[kind]
		c.block("%s is %s: only a %s guest can be %s.", t.label(), g.status, needs, done)
		return
	}
	if h := q.seen.host(g.conn, g.node); h != nil && h.status != "online" {
		c.block("Host %s is %s.", h.name, h.status)
		return
	}
	c.ok("%s is %s on %s.", t.label(), g.status, g.node)
	if kind == "shutdown" && g.haState != "" {
		c.warn("HA manages %s: Proxmox hands the shutdown to HA, which then keeps it stopped.", g.name)
	}
}

func (q *question) lookAtHost(c *checks, t target, mode string, inPlan bool) {
	h := q.seen.host(t.Conn, t.Node)
	switch {
	case h == nil:
		c.block("Host %s is not visible to you anymore.", t.Node)
	case !q.mayNode("node.manage", *h):
		c.block("You do not have the permission to manage host %s.", h.name)
	case mode == "enter" && h.maintenance != "":
		c.block("%s is already in maintenance.", h.name)
	case mode == "enter" && h.status != "online":
		c.block("Host %s is %s.", h.name, h.status)
	case mode == "enter":
		c.ok("HA moves the guests it manages off %s and keeps it empty until maintenance ends.", h.name)
		stay := keep(q.seen.guests, func(g guest) bool {
			return g.conn == h.conn && g.node == h.name && g.status == "running" && g.haState == ""
		})
		if len(stay) > 0 {
			c.warn("%d running guest(s) on %s are not managed by HA and stay where they are.", len(stay), h.name)
		}
	case mode == "exit" && h.maintenance == "" && !inPlan:
		c.block("%s is not in maintenance.", h.name)
	case mode == "exit":
		c.ok("%s takes guests again once maintenance ends.", h.name)
	default:
		c.block(`Unknown maintenance mode "%s".`, mode)
	}
}

var whyNoJob = map[string]string{
	"pool": "it selects a pool, a guest joins it through the pool", "other_node": "it is pinned to another host",
	"already": "it already backs this guest up", "no_selection": "it selects no guest",
}

func jobOn(job row) bool {
	v := job["enabled"]
	return v == nil || v == true || v == 1.0 || v == "1"
}

func (q *question) lookAtJob(c *checks, g guest, t target, id string) error {
	q.steps.Lock()
	jobs, err := q.jobs(g.conn)
	q.steps.Unlock()
	if err != nil {
		return err
	}
	at := slices.IndexFunc(jobs, func(j row) bool { return j["id"] == id })
	if at < 0 {
		if id == "" {
			id = "(none)"
		}
		c.block("Backup job %s does not exist on %s.", id, g.cluster)
		return nil
	}
	if _, _, why := backupjobs.WithGuest(jobs[at], g.vmid, g.node); why != "" {
		c.block("Job %s cannot take %s: %s.", id, g.name, whyNoJob[why])
		return nil
	}
	c.ok("Adds %s to backup job %s; its schedule and retention stay as they are.", t.label(), id)
	if !jobOn(jobs[at]) {
		c.warn("Job %s is disabled: %s stays unprotected until it is enabled.", id, g.name)
	}
	return nil
}

// fittingJob finds a job that can take a guest: best one that is enabled.
func fittingJob(jobs []row, g guest) string {
	could := keep(jobs, func(j row) bool {
		_, _, why := backupjobs.WithGuest(j, g.vmid, g.node)
		return loose.Truthy(j["id"]) && why == ""
	})
	for _, j := range slices.Concat(keep(could, jobOn), could) {
		return loose.Text(j["id"])
	}
	return ""
}

func (q *question) lookAtMove(c *checks, g guest, t target, to string, inPlan bool) error {
	h := q.seen.host(g.conn, to)
	if g.status != "running" {
		c.block("%s is %s: the assistant only proposes the live move of a running guest.", t.label(), g.status)
	}
	switch {
	case h == nil && to == "":
		c.block("Host (none) is not a visible host of %s.", g.cluster)
	case h == nil:
		c.block("Host %s is not a visible host of %s.", to, g.cluster)
	case h.name == g.node:
		c.block("%s already runs on %s.", g.name, h.name)
	case h.status != "online":
		c.block("Host %s is %s.", h.name, h.status)
	case h.maintenance != "":
		c.block("Host %s is in maintenance.", h.name)
	default:
		f := q.seen.fit(g, *h, 1)
		level := "ok"
		if !f.ok {
			level = "block"
		}
		c.add(level, "%s has %s GB free after its reserve, %s needs %s GB.", h.name, js(f.free), t.label(), js(f.needed))
	}
	if g.kind == "lxc" {
		c.warn("The container restarts on the target host.")
	}
	if c.blocked() {
		return nil
	}
	if inPlan {
		c.warn("Storage is checked with Proxmox when this step runs.")
		return nil
	}
	// One read at a time: a node has only a few workers for such questions.
	q.steps.Lock()
	defer q.steps.Unlock()
	return q.askAboutMove(c, g, h.name)
}

// askAboutMove asks Proxmox whether a guest can move.
func (q *question) askAboutMove(c *checks, g guest, to string) error {
	conn, err := q.PVE(g.conn)
	var v any
	if err == nil {
		v, err = q.now(conn, g.path()+"/migrate")
	}
	if err != nil {
		q.Log.Warn("cannot ask about a move", "error", err)
		c.block("Proxmox could not confirm the move is possible: %s", head(reason(err), 160))
		return nil
	}
	answer, _ := v.(row)
	if disks, _ := answer["local_disks"].([]any); len(disks) > 0 {
		c.block("%s has disks on local storage (%s): the assistant only moves guests on shared storage.", g.name, names(cut(disks, 4), func(v any) string {
			d, _ := v.(row)
			for _, key := range []string{"volid", "drivename"} {
				if d[key] != nil {
					return loose.Text(d[key])
				}
			}
			return "?"
		}, ""))
	}
	tied, _ := answer["local_resources"].([]any)
	mapped, _ := answer["mapped-resources"].([]any)
	if tied = slices.Concat(tied, mapped); len(tied) > 0 {
		c.block("%s uses resources tied to its host (%s).", g.name, names(cut(tied, 4), text, ""))
	}
	either := func(names ...string) any {
		for _, name := range names {
			if answer[name] != nil {
				return answer[name]
			}
		}
		return nil
	}
	if allowed, _ := either("allowed_nodes", "allowed-nodes").([]any); !slices.Contains(allowed, any(to)) {
		refused, _ := either("not_allowed_nodes", "not-allowed-nodes").(row)
		c.block("Proxmox does not allow %s as a target: %s.", to, whyNot(refused[to]))
	}
	if g.kind == "lxc" && !c.blocked() {
		if err := q.lookAtVolumes(c, conn, g); err != nil {
			q.Log.Warn("cannot read the volumes of a container", "error", err)
			c.block("Could not read the volumes of %s: %s", g.name, head(reason(err), 160))
		}
	}
	if !c.blocked() {
		c.ok("Proxmox allows the move: no local disk, no host-bound resource.")
	}
	return nil
}

func whyNot(v any) string {
	r, _ := v.(row)
	if stores, _ := r["unavailable_storages"].([]any); len(stores) > 0 {
		return "storage " + names(stores, text, "") + " is not available there"
	}
	return names(sorted(r), func(s string) string { return s }, "no reason given")
}

var volumeKey = regexp.MustCompile(`^(?:rootfs|mp\d+|unused\d+)$`)

// lookAtVolumes blocks a container with something on a storage that is not
// shared. Proxmox itself compares only the names of storages.
func (q *question) lookAtVolumes(c *checks, conn proxmox.Connection, g guest) error {
	v, err := q.now(conn, g.path()+"/config")
	if err != nil {
		return err
	}
	config, ok := v.(row)
	if !ok && v != nil {
		return errors.New("no configuration")
	}
	v, err = q.read(g.conn, "/storage", time.Minute)
	if err != nil {
		return err
	}
	stores := map[string]row{}
	for _, r := range rowsOf(v) {
		stores[loose.Text(r["storage"])] = r
	}
	var local []string
	for _, key := range sorted(config) {
		value, ok := config[key].(string)
		if !ok || !volumeKey.MatchString(key) {
			continue
		}
		volume, _, _ := strings.Cut(value, ",")
		volume = strings.TrimPrefix(strings.TrimSpace(volume), "volume=")
		if strings.HasPrefix(volume, "/") {
			local = append(local, key+" bind mount "+volume)
			continue
		}
		name, _, _ := strings.Cut(volume, ":")
		def := stores[name]
		here := def != nil
		if nodes := someText(def["nodes"]); nodes != "" {
			here = slices.Contains(list(strings.Split(nodes, ","), strings.TrimSpace), g.node)
		}
		if !here || !fleet.IsShared(fleet.Text(def["type"]), def["shared"]) {
			local = append(local, key+" on "+name)
		}
	}
	if len(local) > 0 {
		c.block("%s has volumes on local storage (%s): the assistant only moves guests on shared storage.", g.name, strings.Join(cut(local, 4), ", "))
	}
	return nil
}
