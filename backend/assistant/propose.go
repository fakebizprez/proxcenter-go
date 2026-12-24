package assistant

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

const mostProposals = 3 // for one question. A plan is one of them

func (q *question) mayPropose() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.spent["proposal"] >= mostProposals {
		return outOfScope("At most %d actions can be proposed per question: answer with the cards already proposed.", mostProposals)
	}
	return nil
}

// spendProposal looks again: two calls of one round must not both get the last.
func (q *question) spendProposal() error {
	if !q.spend("proposal", mostProposals) {
		return q.mayPropose()
	}
	return nil
}

// need reads an argument that must be there.
func (a args) need(name string, allowed []string) (string, error) {
	s, _ := a.values[name].(string)
	s = lower(s)
	if s == "" {
		return "", badArgument(`Pass "%s", one of: %s.`, name, strings.Join(allowed, ", "))
	}
	if !slices.Contains(allowed, s) {
		return "", badArgument(`Invalid value "%s" for "%s". Accepted values: %s.`, s, name, strings.Join(allowed, ", "))
	}
	return s, nil
}

// proposed is what the model reads about a card. The card itself it never gets.
func proposed(c card) *result {
	r := &result{cards: []card{c}}
	if b := c.Preflight.block(); b != nil {
		r.value = o("status", "blocked", "proposed", "Proposed: "+c.String()+", blocked: "+b.Text, "checks", c.Preflight.Checks)
	} else {
		r.value = o("status", "awaiting-approval", "proposed", "Proposed: "+c.String()+", waiting for the user's approval", "checks", c.Preflight.Checks)
	}
	return r
}

func proposeAction(q *question, a args) (*result, error) {
	if q.can == nil {
		return nil, outOfScope("Actions are not enabled.")
	}
	kind, err := a.need("action", q.can.kinds)
	if err != nil {
		return nil, err
	}
	if err := q.mayPropose(); err != nil {
		return nil, err
	}
	if err := q.groundsCluster(a.text("cluster")); err != nil {
		return nil, err
	}
	if kind == "drs_apply" { // it belongs to the closed orchestrator
		if err := q.mayAutomate("DRS"); err != nil {
			return nil, err
		}
		return nil, outOfScope("The DRS service is not reachable right now.")
	}
	to := ""
	if kind == "migrate" {
		to = a.text("target_host")
	}
	t, err := q.findTarget(kind, a, to)
	if err != nil {
		return nil, err
	}
	if err := q.can.grounds(t, tierOf(kind, t) == "disruptive", kind == "migrate"); err != nil {
		return nil, err
	}
	if err := q.oneOnly(t, to); err != nil {
		return nil, err
	}
	if err := q.spendProposal(); err != nil {
		return nil, err
	}
	params, err := q.params(kind, a, t)
	if err != nil {
		return nil, err
	}
	c, err := q.issue(kind, t, params, q.inspect(kind, t, params, false))
	if err != nil {
		return nil, err
	}
	return proposed(c), nil
}

func (q *question) params(kind string, a args, t target) (row, error) {
	switch kind {
	case "snapshot":
		name := a.text("snapshot_name")
		if name == "" {
			name = q.snapshotName(time.Now())
		}
		if !snapshotName.MatchString(name) {
			return nil, badArgument(`Invalid snapshot_name "%s": a letter, then 1 to 39 letters, digits, - or _. Omit it for a dated name.`, name)
		}
		return row{"name": name}, nil
	case "migrate":
		to, err := q.destination(a, t)
		return row{"target": to, "online": true}, err
	case "backup_add":
		id, err := q.job(a, t)
		return row{"jobId": id}, err
	case hostKind:
		h := q.seen.host(t.Conn, t.Node)
		if h == nil || !q.mayNode("node.manage", *h) {
			return nil, outOfScope("You do not have the permission to put %s in or out of maintenance.", t.Name)
		}
		if a.text("mode") != "" {
			mode, err := a.need("mode", []string{"enter", "exit"})
			return row{"mode": mode}, err
		}
		if h.maintenance != "" {
			return row{"mode": "exit"}, nil
		}
		return row{"mode": "enter"}, nil
	}
	return row{}, nil
}

func (q *question) snapshotName(at time.Time) string {
	zone := q.zone
	if zone == nil {
		zone = time.UTC
	}
	return "ai-" + at.In(zone).Format("20060102-1504")
}

// best finds the node with the most room for a guest. taken is what else is on
// its way to each, in GB.
func (q *question) best(g guest, taken map[string]float64) string {
	var fits []fit
	for _, h := range q.seen.hosts {
		if h.conn != g.conn || h.name == g.node || h.status != "online" || h.maintenance != "" {
			continue
		}
		h.memUsed += taken[h.name]
		if f := q.seen.fit(g, h, 1); f.ok {
			fits = append(fits, f)
		}
	}
	if len(fits) == 0 {
		return ""
	}
	return slices.MaxFunc(fits, func(a, b fit) int { return cmp.Compare(a.free, b.free) }).host.name
}

// destination is where a guest moves: to the node that was named, or to the one
// with the most room. A node only the model names may come out of a tool.
func (q *question) destination(a args, t target) (string, error) {
	g := q.seen.guest(t)
	if g == nil {
		return "", outOfScope("No VM or container %s is visible to you.", t.Name)
	}
	if ref := strings.ToLower(a.text("target_host")); ref != "" {
		named := keep(q.seen.hosts, func(h host) bool { return is(h.name, ref) })
		at := slices.IndexFunc(named, func(h host) bool { return h.conn == g.conn })
		if at < 0 && len(named) > 0 {
			return "", outOfScope("%s is in cluster %s: the assistant only proposes a move within %s, the cluster of %s.", named[0].name, named[0].cluster, g.cluster, g.name)
		}
		if at < 0 {
			return "", outOfScope(`Unknown host "%s" in cluster %s.`, ref, g.cluster)
		}
		if inWords(q.can.seen, named[at].name) {
			return named[at].name, nil
		}
	}
	if to := q.best(*g, nil); to != "" {
		return to, nil
	}
	return "", outOfScope("No other host of %s can take %s right now (RAM, maintenance or offline).", g.cluster, g.name)
}

// job is the backup job a guest joins: the one that was named, or the first that
// can take it.
func (q *question) job(a args, t target) (string, error) {
	jobs, err := q.jobs(t.Conn)
	if err != nil {
		return "", err
	}
	if ref := a.text("job"); ref != "" && inWords(q.can.seen, ref) {
		if !slices.ContainsFunc(jobs, func(j row) bool { return j["id"] == ref }) {
			return "", outOfScope(`No backup job "%s" on %s. Jobs: %s.`, ref, t.Cluster, names(jobs, func(j row) string { return text(j["id"]) }, "none"))
		}
		return ref, nil
	}
	if g := q.seen.guest(t); g != nil {
		if id := fittingJob(jobs, *g); id != "" {
			return id, nil
		}
	}
	return "", outOfScope("No backup job of %s can take %s: create one from the Backups page.", t.Cluster, t.Name)
}

// The tools that propose are worded for the kinds that are on: a small model
// offers whatever it reads about.

type hint struct{ kind, text string }

var kindHints = []hint{
	{"start", "start"}, {"shutdown", "shutdown"}, {"reboot", "reboot"}, {"snapshot", "snapshot (snapshot_name optional)"}, {"migrate", "migrate (target_host optional)"},
	{"drs_apply", "drs_apply (guest or recommendation id)"}, {"backup_add", "backup_add (job optional)"}, {"maintenance", "maintenance (host, mode enter|exit)"},
}

// property describes a text argument of a tool.
func property(description string, allowed ...string) object {
	return o("type", "string", "description", description, "enum", when(len(allowed) > 0, allowed))
}

func schema(required string, properties object) json.RawMessage {
	raw, err := encode(o("type", "object", "properties", properties, "required", []string{required}))
	if err != nil {
		panic(err)
	}
	return raw
}

// proposers are the tools that propose what is on.
func proposers(kinds []string) []tool {
	if len(kinds) == 0 {
		return nil
	}
	on := func(kind string) bool { return slices.Contains(kinds, kind) }
	sample := kinds[0]
	if on("reboot") {
		sample = "reboot"
	}
	example := "action='" + sample + "', guest='web-01'"
	if sample == hostKind {
		example = "action='maintenance', host='pve1', mode='enter'"
	}
	description := "Propose ONE action on a guest or host the user named; nothing runs: the user gets a card and approves it with their own rights. " +
		"Use only when the user asks for the action. Kinds: " + names(keep(kindHints, func(h hint) bool { return on(h.kind) }), func(h hint) string { return h.text }, "") + ". Example: " + example
	if on("snapshot") {
		description += ". 'Take a snapshot of X' means action='snapshot': a Proxmox snapshot, a restorable copy of the guest, never a summary of it."
	}
	onGuest := slices.ContainsFunc(kinds, func(k string) bool { return k != hostKind })
	action := schema("action", o("action", property("What to do.", kinds...), "guest", when(onGuest, property("VM or container name or vmid, as the user wrote it.")),
		"host", when(on(hostKind), property("Host name, for maintenance.")), "cluster", property("Cluster name, only when two clusters share the name."),
		"target_host", when(on("migrate"), property("migrate: destination host the user named. Omit to let ProxCenter pick.")),
		"snapshot_name", when(on("snapshot"), property("snapshot: name, a letter then letters, digits, - or _.")),
		"recommendation", when(on("drs_apply"), property("drs_apply: recommendation id, else pass guest.")),
		"job", when(on("backup_add"), property("backup_add: backup job id. Omit for the first compatible job.")),
		"mode", when(on(hostKind), property("maintenance: enter or exit.", "enter", "exit"))))
	tools := []tool{newTool("propose_action", description, action, proposeAction)}

	found := findingsFor(kinds)
	if len(found) == 0 {
		return tools
	}
	ids := list(found, func(f finding) string { return f.name })
	ofHost := list(keep(found, func(f finding) bool { return f.ofHost }), func(f finding) string { return f.name })
	first := found[0]
	if last := found[len(found)-1]; last.name == "pending_updates" {
		first = last
	}
	example = "finding='" + first.name + "'"
	if first.ofHost {
		example += ", host='pve1'"
	}
	return append(tools, newTool("propose_remediation_plan", "Propose a step-by-step fix for a finding; nothing runs: the user approves each step on its card. "+
		strings.Join(list(found, func(f finding) string { return f.hint }), " ")+" Example: "+example,
		schema("finding", o("finding", property("What to fix.", ids...),
			"host", when(len(ofHost) > 0, property(fmt.Sprintf("Host the finding is about (%s).", strings.Join(ofHost, ", ")))),
			"cluster", property("Cluster name, when the user names one."))), proposePlan))
}
