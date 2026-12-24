package assistant

import (
	"cmp"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/coverage"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	mostUpkeepHosts = 12
	upkeepAge       = 15 * time.Minute // Proxmox looks for updates once a night
)

// jobs are the backup jobs of a cluster.
func (q *question) jobs(conn string) ([]row, error) {
	v, err := q.read(conn, "/cluster/backup", time.Minute)
	return rowsOf(v), err
}

type unprotected struct {
	guest
	reason string
}

type protection struct {
	total, covered      int
	templates, optedOut int
	tag                 string
	without             []unprotected
	unread              []string
	jobs                map[string][]row // of each cluster that could be read
}

// protection finds the guests that no backup job covers, as the page about
// backups does. When a guest was made would cost a read for each, so new ones
// count here.
func (q *question) protection(clusters []cluster) (protection, error) {
	saved, _, err := settings.Get(q.Context(), q.DB, "alert_thresholds", q.Caller.Tenant)
	if err != nil {
		return protection{}, err
	}
	p := protection{tag: coverage.OptOutTag(saved), jobs: map[string][]row{}, unread: []string{}}
	var mu sync.Mutex
	_, _ = together(clusters, func(c cluster) (any, error) {
		jobs, err := q.jobs(c.id)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			p.unread = append(p.unread, c.name)
		} else {
			p.jobs[c.id] = jobs
		}
		return nil, nil
	})
	slices.Sort(p.unread)
	for _, g := range q.seen.guests {
		// Without the jobs of its cluster every guest would seem to have none.
		jobs, read := p.jobs[g.conn]
		if !read {
			continue
		}
		if g.template {
			p.templates++
			continue
		}
		p.total++
		tags := []string{}
		if g.tags != nil {
			tags = tenant.Tags(*g.tags)
		}
		if reason := coverage.Reason(g.node, g.vmid, g.pool, jobs); reason == "" {
			p.covered++
		} else if p.tag != "" && slices.ContainsFunc(tags, func(t string) bool { return is(t, p.tag) }) {
			p.optedOut++
		} else {
			p.without = append(p.without, unprotected{g, reason})
		}
	}
	slices.SortStableFunc(p.without, func(a, b unprotected) int {
		return cmp.Or(loose.Compare(a.cluster, b.cluster), cmp.Compare(numberOr(a.vmid, 0), numberOr(b.vmid, 0)))
	})
	return p, nil
}

var whyUnprotected = map[string]string{
	"no_job": "no backup job exists on this cluster", "not_selected": "no job selects it", "excluded": "excluded from an all-guests job",
	"other_node": "its job is pinned to another host", "disabled_job": "only a disabled job selects it",
}

func (q *question) clustersOf(ref string) ([]cluster, error) {
	c, err := q.seen.clusterOf(ref)
	if err != nil || c == nil {
		return q.seen.clusters, err
	}
	return []cluster{*c}, nil
}

func getBackupCoverage(q *question, a args) (*result, error) {
	limit := a.number("limit", 60, 1, 150)
	clusters, err := q.clustersOf(a.text("cluster"))
	if err != nil {
		return nil, err
	}
	p, err := q.protection(clusters)
	if err != nil {
		return nil, err
	}
	type group struct {
		cluster, reason string
		guests          []string
	}
	var groups []*group
	for _, g := range cut(p.without, limit) {
		at := slices.IndexFunc(groups, func(o *group) bool { return o.cluster == g.cluster && o.reason == whyUnprotected[g.reason] })
		if at < 0 {
			at = len(groups)
			groups = append(groups, &group{cluster: g.cluster, reason: whyUnprotected[g.reason]})
		}
		groups[at].guests = append(groups[at].guests, fmt.Sprintf("%s (%s %s, %s)", g.name, g.label, g.vmid, g.node))
	}
	return answer(o("checked", p.total, "protected", p.covered, "unprotected", len(p.without), "ignoredTemplates", p.templates, "ignoredByOptOutTag", p.optedOut, "optOutTag", textOrNull(p.tag),
		"clustersNotChecked", when(len(p.unread) > 0, p.unread),
		"unprotectedByCluster", list(groups, func(g *group) object { return o("cluster", g.cluster, "reason", g.reason, "guests", g.guests) }),
		"notListed", when(len(p.without) > limit, len(p.without)-limit), "note", "Recently created guests are listed too: the grace period is not applied here.")), nil
}

// needHosts refuses who may not see the details of every host of a cluster.
func (q *question) needHosts(conns ...string) error {
	for _, conn := range conns {
		if q.Can("node.view", authz.Connection(conn)) != nil {
			return outOfScope("You do not have the permission to view host details on this cluster.")
		}
	}
	return nil
}

var (
	isSecurity  = regexp.MustCompile(`(?i)security`)
	fromProxmox = regexp.MustCompile(`^(?:pve-|proxmox-|qemu-server|pve-manager)`)
)

func (q *question) updates(h host) (any, error) {
	return q.read(h.conn, nodePath(h.name)+"/apt/update", upkeepAge)
}

func security(updates []row) int {
	return len(keep(updates, func(u row) bool {
		return isSecurity.MatchString(loose.Text(u["Origin"]) + " " + loose.Text(u["Section"]) + " " + loose.Text(u["Priority"]))
	}))
}

func getHostMaintenance(q *question, a args) (*result, error) {
	var hosts []host
	if node := a.text("node"); node != "" {
		_, h, err := q.seen.findHost(node, a.text("cluster"))
		if err != nil {
			return nil, err
		}
		hosts = []host{h}
	} else {
		on, err := q.seen.clusterOf(a.text("cluster"))
		if err != nil {
			return nil, err
		}
		hosts = keep(q.seen.hosts, func(h host) bool { return on == nil || h.conn == on.id })
	}
	hosts = keep(hosts, func(h host) bool { return h.status == "online" })
	if len(hosts) > mostUpkeepHosts {
		return nil, outOfScope("That is %d hosts; at most %d are read at once. Name a cluster or a host.", len(hosts), mostUpkeepHosts)
	}
	if err := q.needHosts(list(hosts, func(h host) string { return h.conn })...); err != nil {
		return nil, err
	}
	var mu sync.Mutex
	pending, urgent := 0, 0
	rows, err := apart(4, hosts, func(h host) (object, error) {
		var updates, subscription, certificates any
		var noUpdates, noSubscription error
		var all sync.WaitGroup
		all.Go(func() { updates, noUpdates = q.updates(h) })
		all.Go(func() { subscription, noSubscription = q.read(h.conn, nodePath(h.name)+"/subscription", upkeepAge) })
		all.Go(func() { certificates, _ = q.read(h.conn, nodePath(h.name)+"/certificates/info", upkeepAge) })
		all.Wait()

		unavailable := o("unavailable", true)
		shownUpdates, shownSubscription := unavailable, unavailable
		if l, ok := updates.([]any); ok && noUpdates == nil {
			packages := rowsOf(l)
			n := security(packages)
			mu.Lock()
			if len(packages) > 0 {
				pending++
			}
			if n > 0 {
				urgent++
			}
			mu.Unlock()
			own := keep(packages, func(u row) bool { return fromProxmox.MatchString(loose.Text(u["Package"])) })
			shownUpdates = o("pending", len(packages), "security", n, "proxmoxPackages", list(cut(own, 8), func(u row) string {
				return strings.TrimSpace(loose.Text(u["Package"]) + " " + loose.Text(u["OldVersion"]) + " -> " + loose.Text(u["Version"]))
			}))
		}
		if s, ok := subscription.(row); ok && noSubscription == nil {
			shownSubscription = o("status", s["status"], "level", s["level"], "nextDueDate", s["nextduedate"])
		}
		var expires, left, soon any
		soonest := math.Inf(1)
		for _, c := range rowsOf(certificates) {
			if at, ok := finite(c["notafter"]); ok {
				soonest = min(soonest, at)
			}
		}
		if !math.IsInf(soonest, 0) && soonest != 0 {
			away := soonest - float64(time.Now().UnixMilli())/1000
			expires, left, soon = q.date(seconds(soonest)), math.Floor(away/oneDay), away < 30*oneDay
		}
		return o("host", h.name, "cluster", h.cluster, "pveVersion", textOrNull(h.version), "updates", shownUpdates, "subscription", shownSubscription,
			"certificateExpires", expires, "certificateExpiresInDays", left, "certificateExpiresSoon", soon), nil
	})
	if err != nil {
		return nil, err
	}
	return answer(o("hosts", rows, "hostsWithUpdates", pending, "hostsWithSecurityUpdates", urgent, "note", "Pending updates are the list Proxmox refreshes nightly; installing them is up to the user.")), nil
}

func getHAStatus(q *question, a args) (*result, error) {
	clusters, err := q.clustersOf(a.text("cluster"))
	if err != nil {
		return nil, err
	}
	found, err := together(clusters, func(c cluster) (object, error) {
		v, err := q.read(c.id, "/cluster/ha/status/current", 30*time.Second)
		if err != nil {
			return o("cluster", c.name, "available", false), nil
		}
		rows := rowsOf(v)
		seesHost := func(v any) bool { name, _ := v.(string); return q.seen.host(c.id, name) != nil }
		of := func(r row) *guest {
			sid, _ := r["sid"].(string)
			parts := strings.Split(sid, ":")
			if len(parts) < 2 {
				return nil
			}
			for i, g := range q.seen.guests {
				if g.conn == c.id && g.vmid == parts[1] {
					return &q.seen.guests[i]
				}
			}
			return nil
		}
		var quorate, state, master any
		if i := slices.IndexFunc(rows, func(r row) bool { return r["id"] == "quorum" }); i >= 0 {
			quorate, state = loose.Truthy(rows[i]["quorate"]) || rows[i]["status"] == "OK", rows[i]["status"]
		}
		if i := slices.IndexFunc(rows, func(r row) bool { return r["type"] == "master" || r["id"] == "master" }); i >= 0 && seesHost(rows[i]["node"]) {
			master = rows[i]["node"]
		}
		services := keep(rows, func(r row) bool { return r["type"] == "service" && of(r) != nil })
		troubled := keep(services, func(r row) bool {
			return !slices.Contains([]string{"started", "stopped", "ignored", "disabled"}, loose.Text(r["state"]))
		})
		return o("cluster", c.name, "quorate", quorate, "quorumStatus", state, "master", master,
			"agents", list(keep(rows, func(r row) bool { return r["type"] == "lrm" && seesHost(r["node"]) }), func(r row) object {
				var state any
				if s, ok := r["status"].(string); ok {
					state = head(s, 80)
				}
				return o("host", r["node"], "status", state)
			}),
			"managedGuests", len(services),
			"guestsNeedingAttention", list(cut(troubled, 20), func(r row) object {
				var on any
				if seesHost(r["node"]) {
					on = r["node"]
				}
				state, there := r["state"]
				return o("guest", of(r).name, "state", when(there, state), "host", on)
			})), nil
	})
	if err != nil {
		return nil, err
	}
	return answer(o("clusters", found)), nil
}
