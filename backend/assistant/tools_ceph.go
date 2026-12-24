package assistant

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ceph"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const (
	nearlyFull       = 85   // percent, when Ceph itself starts to warn
	unevenBy         = 15   // points above the mean
	groupDrift       = 0.25 // of the placement groups a pool should have
	mostNamed        = 8    // names in one finding
	mostCephClusters = 4
	tib              = 1 << 40
)

func size1(bytes float64) float64 {
	if bytes <= 0 {
		return 0
	}
	return one(bytes / gib)
}

// js writes a number as JavaScript does.
func js(n float64) string { return loose.Text(n) }

func isSet(v any) bool {
	s := strings.ToLower(loose.Text(v))
	return v == true || s == "1" || s == "true" || s == "up" || s == "in"
}

type osd struct {
	id                 float64
	name, host, status string
	up, in             bool
	class              string
	total, used, pct   float64
	apply, commit      *float64
	reweight, groups   *float64
	version            any
}

type pool struct {
	name                   string
	size, minSize          float64
	groups, target         float64
	autoscale, application string
	rule                   any
	used, free, pct        float64
	objects                *float64
}

type cephIssue struct {
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
}

// cephHost is a host in the CRUSH tree with what its OSDs add up to.
type cephHost struct {
	name        string
	osds, up    int
	classes     []string
	total, used float64
	pct         float64
}

// cephState is what a cluster says about its Ceph.
type cephState struct {
	asked                  string // the node that answered
	health                 string
	issues                 []cephIssue
	capacity, performance  object
	groups                 float64
	states                 object
	osdTotal, osdUp, osdIn float64
	osds                   []osd
	monitors, quorum       float64
	leader                 any
	manager                any
	standbys               []string
	pools                  []pool
	hosts                  []cephHost
}

// bucketsOf returns the top of the CRUSH tree. Some releases answer with a flat
// list, which has none.
func bucketsOf(v any) []row {
	if all := rowsOf(v); len(all) > 0 {
		if loose.Truthy(all[0]["children"]) {
			return all
		}
		return rowsOf(inner(all[0], "root")["children"])
	}
	r, _ := v.(row)
	return rowsOf(inner(r, "root")["children"])
}

func numbered(r row) bool { id, ok := r["id"].(float64); return ok && id >= 0 }

func flatten(from []row) (out []row) {
	for _, r := range from {
		if r["type"] == "osd" || numbered(r) {
			out = append(out, r)
		}
		out = append(out, flatten(rowsOf(r["children"]))...)
	}
	return out
}

func readOSD(r row) osd {
	status := strings.ToLower(loose.Text(r["status"]))
	d := osd{id: numberOr(r["id"], 0), name: cmp.Or(someText(r["name"]), "osd."+loose.Text(r["id"])), host: cmp.Or(someText(r["host"], inner(r, "crush_location")["host"]), "unknown"),
		up: isSet(r["up"]) || strings.Contains(status, "up"), reweight: num(r, "reweight"), class: cmp.Or(someText(r["device_class"], r["class"]), "unknown"),
		total: first(0, num(r, "crush_weight")) * tib, pct: first(0, num(r, "percent_used")), apply: num(r, "apply_latency_ms"), commit: num(r, "commit_latency_ms"),
		version: some(r["ceph_version_short"], r["version"])}
	d.in = isSet(r["in"]) || first(0, d.reweight) > 0
	d.status = cmp.Or(someText(r["status"]), map[bool]string{true: "up", false: "down"}[d.up])
	// Proxmox seldom says how much is used, but always the share.
	if d.used = first(0, num(r, "kb_used")) * 1024; d.used <= 0 {
		d.used = loose.Round(d.total*d.pct/100, 0)
	}
	if d.groups = num(r, "pgs"); d.groups == nil {
		d.groups = num(r, "num_pgs")
	}
	return d
}

func readPool(r row, inCephFS map[string]bool) pool {
	stats := inner(r, "statistics")
	if stats == nil {
		stats = inner(r, "stats")
	}
	p := pool{name: cmp.Or(someText(r["pool_name"], r["name"]), "pool-"+text(r["pool"])), size: first(3, num(r, "size")), minSize: first(2, num(r, "min_size")), groups: first(0, num(r, "pg_num")),
		autoscale: cmp.Or(someText(r["pg_autoscale_mode"]), "unknown"), application: "rbd", rule: some(r["crush_rule_name"]),
		used: first(0, num(stats, "bytes_used"), num(r, "bytes_used")), free: first(0, num(stats, "max_avail"), num(r, "max_avail")), pct: first(0, num(r, "percent_used"))}
	if p.pct <= 1 {
		p.pct *= 100 // a pool gives a fraction, an OSD a percentage
	}
	p.pct = one(p.pct)
	p.target = first(p.groups, num(r, "pg_num_target"))
	if inCephFS[p.name] {
		p.application = "cephfs"
	}
	// Mostly nobody says how many objects there are. That is not none.
	if p.objects = num(stats, "objects"); p.objects == nil {
		p.objects = num(r, "objects")
	}
	return p
}

// addUp sums what is under each host of the tree.
func addUp(from []row, osds map[string]osd, hosts *[]cephHost) cephHost {
	var all cephHost
	for _, r := range from {
		var sum cephHost
		if children, _ := r["children"].([]any); r["type"] == "osd" || children == nil && numberOr(r["id"], -1) >= 0 {
			if d, ok := osds[loose.Text(r["id"])]; ok {
				sum = cephHost{osds: 1, classes: []string{d.class}, total: d.total, used: d.used}
				if d.up {
					sum.up = 1
				}
				if d.used == 0 {
					sum.used = loose.Round(d.total*one(d.pct)/100, 0)
				}
			}
		} else {
			at := len(*hosts)
			if r["type"] == "host" {
				*hosts = append(*hosts, cephHost{})
			}
			sum = addUp(rowsOf(r["children"]), osds, hosts)
			if r["type"] == "host" {
				sum.name = loose.Text(r["name"])
				if sum.total > 0 {
					sum.pct = one(sum.used / sum.total * 100)
				}
				(*hosts)[at] = sum
			}
		}
		all.osds, all.up, all.total, all.used = all.osds+sum.osds, all.up+sum.up, all.total+sum.total, all.used+sum.used
		for _, c := range sum.classes {
			if !slices.Contains(all.classes, c) {
				all.classes = append(all.classes, c)
			}
		}
	}
	slices.SortFunc(all.classes, loose.Compare)
	return all
}

// readCeph reads all there is about Ceph from one node. It returns nil when the
// node has none.
func (q *question) readCeph(conn proxmox.Connection, node string) (*cephState, error) {
	parts := []string{"status", "osd", "mon", "pool", "mds", "rules", "fs"}
	answers, errs := make([]any, len(parts)), make([]error, len(parts))
	var all sync.WaitGroup
	for i, part := range parts {
		all.Go(func() { answers[i], errs[i] = q.now(conn, "/nodes/"+proxmox.Escape(node)+"/ceph/"+part) })
	}
	all.Wait()
	status, _ := answers[0].(row)
	if errs[0] != nil || status == nil {
		return nil, errs[0]
	}
	s := &cephState{asked: node, health: cmp.Or(someText(inner(status, "health")["status"]), "UNKNOWN"), issues: []cephIssue{}, states: object{}, standbys: []string{}}
	checks := inner(inner(status, "health"), "checks")
	for _, name := range sorted(checks) {
		check := inner(checks, name)
		s.issues = append(s.issues, cephIssue{name, cmp.Or(someText(check["severity"]), "UNKNOWN"), cmp.Or(someText(inner(check, "summary")["message"]), name)})
	}

	inCephFS := map[string]bool{}
	for _, fs := range rowsOf(answers[6]) {
		inCephFS[loose.Text(fs["data_pool"])], inCephFS[loose.Text(fs["metadata_pool"])] = true, true
	}
	s.pools = list(rowsOf(answers[3]), func(r row) pool { return readPool(r, inCephFS) })
	copies := 3.0
	if len(s.pools) > 0 {
		copies = 0
		for _, p := range s.pools {
			if p.size == 0 {
				copies += 3
			}
			copies += p.size
		}
		copies /= float64(len(s.pools))
	}
	rules := map[string]string{}
	for _, r := range rowsOf(answers[5]) {
		id, name := r["rule_id"], r["rule_name"]
		for _, key := range []string{"ruleset", "id"} {
			if id == nil {
				id = r[key]
			}
		}
		if id == nil {
			id = 0.0
		}
		if name == nil {
			name = r["name"]
		}
		rules[loose.Text(id)] = loose.Text(name)
	}
	for i, r := range rowsOf(answers[3]) {
		if s.pools[i].rule == nil {
			id := js(first(0, num(r, "crush_rule")))
			s.pools[i].rule = cmp.Or(rules[id], id)
		}
	}

	groups := inner(status, "pgmap")
	total, used, free := first(0, num(groups, "bytes_total")), first(0, num(groups, "bytes_used")), first(0, num(groups, "bytes_avail"))
	share := 0.0
	if total > 0 {
		share = one(used / total * 100)
	}
	s.capacity = o("totalGb", size1(total), "usedGb", size1(used), "availableGb", size1(free), "usedPct", share, "effectiveAvailableGb", size1(free/copies))
	s.performance = o("readBytesSec", first(0, num(groups, "read_bytes_sec")), "writeBytesSec", first(0, num(groups, "write_bytes_sec")),
		"readOpsSec", first(0, num(groups, "read_op_per_sec")), "writeOpsSec", first(0, num(groups, "write_op_per_sec")))
	s.groups = first(0, num(groups, "num_pgs"))
	for _, r := range rowsOf(groups["pgs_by_state"]) {
		if name := someText(r["state_name"]); name != "" {
			s.states = append(s.states, field{name, first(0, num(r, "count"))})
		}
	}

	top := bucketsOf(answers[1])
	flat := rowsOf(answers[1])
	if len(top) > 0 {
		flat = flatten(top)
	}
	byID, up, in := map[string]osd{}, 0.0, 0.0
	for _, r := range flat {
		id, there := r["id"]
		if n, ok := id.(float64); !there || ok && n < 0 {
			continue
		}
		d := readOSD(r)
		s.osds = append(s.osds, d)
		byID[js(d.id)] = d
		if d.up {
			up++
		}
		if d.in {
			in++
		}
	}
	slices.SortStableFunc(s.osds, func(a, b osd) int { return cmp.Compare(a.id, b.id) })
	counts := inner(status, "osdmap")
	if nested := inner(counts, "osdmap"); nested != nil {
		counts = nested
	}
	s.osdTotal, s.osdUp, s.osdIn = first(float64(len(s.osds)), num(counts, "num_osds")), first(up, num(counts, "num_up_osds")), first(in, num(counts, "num_in_osds"))
	addUp(top, byID, &s.hosts)
	if len(s.hosts) == 0 {
		// Without hosts in the tree, the OSDs say where they are.
		var made []row
		at := map[string]int{}
		for _, d := range s.osds {
			i, ok := at[d.host]
			if !ok {
				i = len(made)
				at[d.host], made = i, append(made, row{"name": d.host, "type": "host", "children": []any{}})
			}
			made[i]["children"] = append(made[i]["children"].([]any), row{"id": d.id, "type": "osd"})
		}
		addUp(made, byID, &s.hosts)
	}

	members, _ := status["quorum_names"].([]any)
	s.quorum = float64(len(members))
	if len(members) > 0 {
		s.leader = members[0]
	}
	mons := inner(status, "monmap")
	known := len(rowsOf(answers[2]))
	if all, ok := mons["mons"].([]any); ok {
		known = len(all)
	}
	s.monitors = first(float64(known), num(mons, "num_mons"))
	managers := inner(status, "mgrmap")
	s.manager = some(managers["active_name"])
	others, _ := managers["standbys"].([]any)
	for _, v := range others {
		if r, ok := v.(row); ok && r["name"] != nil {
			v = r["name"]
		}
		s.standbys = append(s.standbys, text(v))
	}
	return s, nil
}

func sorted(r row) []string {
	names := make([]string, 0, len(r))
	for name := range r {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// ceph reads the Ceph of a cluster, or returns nil when it has none. It goes
// only through nodes the caller sees.
func (q *question) ceph(c cluster) (*cephState, error) {
	hosts := keep(q.seen.hosts, func(h host) bool { return h.conn == c.id })
	if len(hosts) == 0 {
		return nil, outOfScope("No Proxmox host is visible to you in this cluster.")
	}
	conn, err := q.PVE(c.id)
	if err != nil {
		return nil, err
	}
	versions, _ := q.now(conn, "/cluster/ceph/metadata?scope=versions")
	online := list(keep(hosts, func(h host) bool { return h.status == "online" }), hostName)
	_, s, none, err := ceph.Ask(ceph.Order(online, hosts[0].name, versions), func(node string) (*cephState, error) {
		s, err := q.readCeph(conn, node)
		if err == nil || ceph.NoMonitor(err) {
			return s, err
		}
		q.Log.Warn("cannot read Ceph", "connection", c.id, "node", node, "error", err)
		return nil, nil
	})
	if none {
		return nil, nil
	}
	return s, err
}

func named(all []string) string {
	if len(all) <= mostNamed {
		return strings.Join(all, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(all[:mostNamed], ", "), len(all)-mostNamed)
}

func (d osd) at() string { return "osd." + js(d.id) + " on " + d.host }

// findings are what could be better, each with the figure it comes from. The
// model turns them into advice.
func (s *cephState) findings() []string {
	out := []string{}
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	if s.health != "HEALTH_OK" {
		add("Ceph health is %s with %d check(s) raised.", s.health, len(s.issues))
	}
	for _, i := range cut(s.issues, mostNamed) {
		add("Ceph check %s (%s): %s.", i.Name, i.Severity, i.Summary)
	}
	if more := len(s.issues) - mostNamed; more > 0 {
		add("%d more Ceph check(s) not listed: %s.", more, names(s.issues[mostNamed:], func(i cephIssue) string { return i.Name }, ""))
	}
	for _, p := range s.pools {
		if p.size < 3 {
			add(`Pool "%s" runs with size=%s, so it keeps fewer than 3 replicas.`, p.name, js(p.size))
		}
		if p.minSize < 2 {
			add(`Pool "%s" runs with min_size=%s.`, p.name, js(p.minSize))
		}
		if p.autoscale != "on" {
			add(`Pool "%s" has pg_autoscale_mode=%s.`, p.name, p.autoscale)
		}
		if p.target > 0 && math.Abs(p.groups-p.target)/p.target >= groupDrift {
			add(`Pool "%s" has pg_num=%s against pg_num_target=%s.`, p.name, js(p.groups), js(p.target))
		}
		if p.objects != nil && *p.objects == 0 {
			add(`Pool "%s" holds 0 objects while occupying %s PGs.`, p.name, js(p.groups))
		}
		if p.pct >= nearlyFull {
			add(`Pool "%s" is %s%% used.`, p.name, js(p.pct))
		}
	}
	s.osdFindings(add)
	for _, h := range s.hosts {
		if len(h.classes) > 1 {
			add(`CRUSH host bucket "%s" mixes device classes %s across %d OSDs.`, h.name, strings.Join(h.classes, ", "), h.osds)
		}
	}
	if s.monitors == 1 {
		add("The cluster runs 1 monitor, so it tolerates 0 monitor loss.")
	} else if s.monitors > 0 && math.Mod(s.monitors, 2) == 0 {
		add("The cluster runs %s monitors, an even number, so it tolerates the loss of only %s.", js(s.monitors), js(s.monitors/2-1))
	}
	if s.monitors > 0 && s.quorum < s.monitors {
		add("%s of %s monitors are in quorum.", js(s.quorum), js(s.monitors))
	}
	if s.manager == nil {
		add("0 active Ceph manager is reported.")
	} else if len(s.standbys) == 0 {
		add("1 Ceph manager is active and 0 standby manager is reported.")
	}
	if dirty := keep(s.states, func(f field) bool { return f.name != "active+clean" }); len(dirty) > 0 {
		add("PGs in a state other than active+clean: %s.", names(dirty, func(f field) string { return js(f.value.(float64)) + " " + f.name }, ""))
	}
	return out
}

func (s *cephState) osdFindings(add func(string, ...any)) {
	// An OSD without data would pull the mean down.
	carrying := keep(s.osds, func(d osd) bool { return d.up && d.in && d.total > 0 })
	if len(carrying) > 1 {
		mean := 0.0
		for _, d := range carrying {
			mean += d.pct
		}
		mean /= float64(len(carrying))
		if over := keep(carrying, func(d osd) bool { return d.pct-mean > unevenBy }); len(over) > 0 {
			add("Cluster mean OSD usage is %s%%, and these OSDs sit more than %d points above it: %s.", js(one(mean)), unevenBy, named(list(over, func(d osd) string { return d.at() + " at " + js(one(d.pct)) + "%" })))
		}
	}
	var fullest *osd
	for i, d := range s.osds {
		if d.total > 0 && (fullest == nil || d.pct > fullest.pct) {
			fullest = &s.osds[i]
		}
	}
	if fullest != nil && fullest.pct >= nearlyFull {
		add("%s is %s%% used, at or past the Ceph default nearfull_ratio of %d%%.", fullest.at(), js(one(fullest.pct)), nearlyFull)
	}
	if down := keep(s.osds, func(d osd) bool { return !d.up }); len(down) > 0 {
		add("%d OSD(s) are down: %s.", len(down), named(list(down, osd.at)))
	} else if s.osdTotal > s.osdUp {
		add("The OSD map reports %s OSD(s) down out of %s.", js(s.osdTotal-s.osdUp), js(s.osdTotal))
	}
	if out := keep(s.osds, func(d osd) bool { return d.up && !d.in }); len(out) > 0 {
		add("%d OSD(s) are up but out of the cluster: %s.", len(out), named(list(out, osd.at)))
	}
	if light := keep(s.osds, func(d osd) bool { return d.reweight != nil && *d.reweight < 1 }); len(light) > 0 {
		add("These OSDs carry a reweight below 1: %s.", named(list(light, func(d osd) string { return d.at() + " at reweight=" + js(*d.reweight) })))
	}
}

// cephLink is the address of a page about the Ceph of a cluster.
func cephLink(conn, tab, item string) string {
	link := "/storage/ceph?conn=" + proxmox.Escape(conn) + "&tab=" + tab
	if item != "" {
		link += "&item=" + item
	}
	return link
}

func poolLink(conn, name string) string { return cephLink(conn, "pools", "pool:"+proxmox.Escape(name)) }

// overCeph answers for each cluster a question is about: the named one, or those
// that have Ceph. More than one also get what combine makes of them.
func (q *question) overCeph(ref string, view func(cluster, *cephState) object, combine func([]object) object) (*result, error) {
	with := keep(q.seen.clusters, func(c cluster) bool { return c.ceph != "" })
	targets := cut(with, mostCephClusters)
	switch {
	case ref == "" && len(targets) > 0:
	case ref == "" && len(q.seen.clusters) > 1:
		return nil, outOfScope(`No visible cluster reports Ceph. If one should, pass the "cluster" argument with one of: %s.`, names(q.seen.clusters, clusterName, ""))
	default:
		c, err := q.seen.findCluster(ref)
		if err != nil {
			return nil, err
		}
		targets = []cluster{c}
	}
	found, err := together(targets, func(c cluster) (object, error) {
		if q.Can("connection.view", authz.Connection(c.id)) != nil {
			return o("cluster", c.name, "available", false, "reason", "You do not have the permission to view Ceph on this cluster."), nil
		}
		s, err := q.ceph(c)
		if err != nil {
			return nil, err
		}
		if s == nil {
			return o("hasCeph", false, "cluster", c.name), nil
		}
		return view(c, s), nil
	})
	if err != nil {
		return nil, err
	}
	if len(found) == 1 {
		return answer(found[0]), nil
	}
	out := o("clusterCount", len(targets), "note", when(len(with) > len(targets), fmt.Sprintf(`%d clusters run Ceph, only the first %d are shown. Pass "cluster" for another one.`, len(with), len(targets))))
	if combine != nil {
		out = append(out, combine(found)...)
	}
	return answer(append(out, field{"clusters", found})), nil
}

// tally counts by device class. The usual ones are always there: a small model
// takes one that is missing for one it must ask about.
type tally struct {
	names  []string
	counts map[string]float64
}

func newTally() *tally {
	return &tally{names: []string{"nvme", "ssd", "hdd"}, counts: map[string]float64{}}
}

func (t *tally) add(class string, n float64) {
	if !slices.Contains(t.names, class) {
		t.names = append(t.names, class)
	}
	t.counts[class] += n
}

func (t *tally) object() object {
	return list(t.names, func(name string) field { return field{name, t.counts[name]} })
}

func allFindings(found []object) object {
	all := []string{}
	for _, r := range found {
		some, _ := r.get("findings").([]string)
		for _, f := range some {
			all = append(all, text(r.get("cluster"))+": "+f)
		}
	}
	return o("findingCount", len(all), "findings", all, "allClear", len(all) == 0)
}

func allDevices(found []object) object {
	t := newTally()
	for _, r := range found {
		counts, _ := r.get("deviceClassCounts").(object)
		for _, f := range counts {
			t.add(f.name, f.value.(float64))
		}
	}
	return o("deviceClassCounts", t.object())
}

func getCephStatus(q *question, a args) (*result, error) {
	focus, err := a.choice("focus", "all", "all", "improvements", "capacity", "devices")
	if err != nil {
		return nil, err
	}
	combine := map[string]func([]object) object{"all": allFindings, "improvements": allFindings, "devices": allDevices}[focus]
	return q.overCeph(a.text("cluster"), func(c cluster, s *cephState) object {
		classes := newTally()
		for _, d := range s.osds {
			classes.add(d.class, 1)
		}
		switch focus {
		case "improvements":
			found := s.findings()
			return o("hasCeph", true, "cluster", c.name, "healthStatus", s.health, "cockpitLink", cephLink(c.id, "overview", ""), "findingCount", len(found), "findings", found, "allClear", len(found) == 0)
		case "capacity":
			return o("hasCeph", true, "cluster", c.name, "cockpitLink", cephLink(c.id, "pools", ""), "capacity", s.capacity, "pools", list(s.pools, func(p pool) object {
				return o("name", p.name, "cockpitLink", poolLink(c.id, p.name), "usedGb", size1(p.used), "maxAvailGb", size1(p.free), "percentUsed", p.pct)
			}))
		case "devices":
			return o("hasCeph", true, "cluster", c.name, "cockpitLink", cephLink(c.id, "osd", ""), "deviceClassCounts", classes.object(), "osdTotal", s.osdTotal, "osdUp", s.osdUp)
		}
		return o("hasCeph", true, "cluster", c.name, "nodeQueried", s.asked, "cockpitLink", cephLink(c.id, "overview", ""),
			"observations", s.findings(), // first, because a small model reads the head best
			"health", o("status", s.health, "issues", s.issues), "capacity", s.capacity, "performance", s.performance, "pgs", o("total", s.groups, "byState", s.states),
			"osdCounts", o("total", s.osdTotal, "up", s.osdUp, "in", s.osdIn, "down", max(0, s.osdTotal-s.osdUp), "out", max(0, s.osdTotal-s.osdIn)),
			"monitors", o("total", s.monitors, "inQuorum", s.quorum, "leader", s.leader), "managers", o("active", s.manager, "standbys", s.standbys),
			"pools", list(s.pools, func(p pool) object {
				return o("name", p.name, "cockpitLink", poolLink(c.id, p.name), "size", p.size, "minSize", p.minSize, "pgNum", p.groups, "pgAutoscaleMode", p.autoscale, "application", p.application,
					"crushRuleName", p.rule, "usedGb", size1(p.used), "maxAvailGb", size1(p.free), "percentUsed", p.pct, "objects", orNull(p.objects))
			}), "deviceClassCounts", classes.object())
	}, combine)
}

// latency is how slow an OSD is, or -1 when nobody knows. One that is down says
// 0, which is not fast.
func (d osd) latency() float64 { return first(-1, d.apply, d.commit) }

// inOrder sorts OSDs, and then puts each group together in the order of its
// worst one, so that a cut list keeps what matters.
func inOrder(osds []osd, groupBy, sortBy string) []osd {
	weight := func(d osd) float64 {
		switch {
		case sortBy == "usage":
			return d.pct
		case sortBy == "id":
			return -d.id
		case !d.up:
			return -1
		}
		return d.latency()
	}
	osds = slices.Clone(osds)
	slices.SortStableFunc(osds, func(a, b osd) int { return cmp.Compare(weight(b), weight(a)) })
	if groupBy == "none" {
		return osds
	}
	group := func(d osd) string {
		if groupBy == "device_class" {
			return d.class
		}
		return d.host
	}
	rank := map[string]int{}
	for _, d := range osds {
		if _, ok := rank[group(d)]; !ok {
			rank[group(d)] = len(rank)
		}
	}
	slices.SortStableFunc(osds, func(a, b osd) int { return rank[group(a)] - rank[group(b)] })
	return osds
}

func latencies(osds []osd) object {
	measured := keep(osds, func(d osd) bool { return d.up && (d.apply != nil || d.commit != nil) })
	stats := func(of func(osd) *float64) (mean, most any) {
		sum, top, n := 0.0, math.Inf(-1), 0
		for _, d := range measured {
			if v := of(d); v != nil {
				sum, top, n = sum+*v, max(top, *v), n+1
			}
		}
		if n == 0 {
			return nil, nil
		}
		return one(sum / float64(n)), top
	}
	apply, mostApply := stats(func(d osd) *float64 { return d.apply })
	commit, mostCommit := stats(func(d osd) *float64 { return d.commit })
	var worst any
	if len(measured) > 0 {
		at := measured[0]
		for _, d := range measured {
			if d.latency() > at.latency() {
				at = d
			}
		}
		worst = o("id", at.id, "host", at.host, "deviceClass", at.class, "applyMs", orNull(at.apply), "commitMs", orNull(at.commit))
	}
	return o("measuredOsds", len(measured), "avgApplyMs", apply, "avgCommitMs", commit, "maxApplyMs", mostApply, "maxCommitMs", mostCommit, "worstOsd", worst)
}

func listCephOSDs(q *question, a args) (*result, error) {
	var notes []string
	groupBy := a.order("groupBy", "host", &notes, "host", "device_class", "none")
	sortBy := a.order("sortBy", "latency", &notes, "latency", "usage", "id")
	limit := a.number("limit", 30, 1, 200)
	return q.overCeph(a.text("cluster"), func(c cluster, s *cephState) object {
		link := func(d osd) string { return cephLink(c.id, "osd", "osd."+js(d.id)) }
		hosts := slices.Clone(s.hosts)
		slices.SortStableFunc(hosts, func(a, b cephHost) int { return loose.Compare(a.name, b.name) })
		classes, up, total, used := newTally(), map[string]int{}, map[string]float64{}, map[string]float64{}
		for _, d := range s.osds {
			classes.add(d.class, 1)
			total[d.class] += d.total
			used[d.class] += d.used
			if d.up {
				up[d.class]++
			}
		}
		all := s.osdTotal
		if all == 0 {
			all = float64(len(s.osds))
		}
		return o("hasCeph", true, "cluster", c.name, "nodeQueried", s.asked, "cockpitLink", cephLink(c.id, "osd", ""), "osdTotal", all, "groupBy", groupBy, "sortBy", sortBy,
			"argumentNotes", when(len(notes) > 0, notes),
			"byHost", list(hosts, func(h cephHost) object {
				return o("host", h.name, "osdCount", h.osds, "osdUp", h.up, "deviceClasses", append([]string{}, h.classes...), "totalGb", size1(h.total), "usedGb", size1(h.used), "usedPct", h.pct)
			}),
			"byDeviceClass", object(list(classes.object(), func(f field) field {
				return field{f.name, o("count", f.value, "up", up[f.name], "totalGb", size1(total[f.name]), "usedGb", size1(used[f.name]))}
			})),
			"latency", latencies(s.osds),
			"downOsds", list(keep(s.osds, func(d osd) bool { return !d.up || !d.in }), func(d osd) object {
				return o("id", d.id, "host", d.host, "status", map[bool]string{true: "out", false: "down"}[d.up], "cockpitLink", link(d))
			}),
			"osdsListed", min(limit, len(s.osds)),
			"osds", list(cut(inOrder(s.osds, groupBy, sortBy), limit), func(d osd) object {
				var apply, commit any
				if d.up {
					apply, commit = orNull(d.apply), orNull(d.commit)
				}
				return o("id", d.id, "name", d.name, "cockpitLink", link(d), "host", d.host, "deviceClass", d.class, "up", d.up, "in", d.in, "status", d.status, "totalGb", size1(d.total), "usedGb", size1(d.used),
					"usedPct", one(d.pct), "applyMs", apply, "commitMs", commit, "reweight", orNull(d.reweight), "pgs", orNull(d.groups), "version", d.version)
			}))
	}, func(found []object) object {
		sum, classes, hosts := 0.0, newTally(), []object{}
		for _, r := range found {
			n, _ := r.get("osdTotal").(float64)
			sum += n
			by, _ := r.get("byDeviceClass").(object)
			for _, f := range by {
				classes.add(f.name, f.value.(object).get("count").(float64))
			}
			on, _ := r.get("byHost").([]object)
			for _, h := range on {
				hosts = append(hosts, o("cluster", r.get("cluster"), "host", h.get("host"), "osdCount", h.get("osdCount")))
			}
		}
		return o("osdTotal", sum, "osdCountByDeviceClass", classes.object(), "osdCountByHost", hosts)
	})
}
