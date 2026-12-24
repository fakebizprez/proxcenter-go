package assistant

import (
	"cmp"
	"slices"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// store is a storage as it is ranked: a shared one once, and a local one once
// for each node.
type store struct {
	name, cluster, kind string
	nodes               []string
	shared              bool
	total, used, pct    float64
	content             []string
}

func (s store) free() float64 { return max(0, s.total-s.used) }

// stores reads the storages of a cluster that the caller may see.
func (q *question) stores(c cluster) ([]store, error) {
	sees, none, err := q.storageSight(c.id)
	if err != nil || none {
		return nil, err
	}
	var usage, settings any
	var fails error
	var both sync.WaitGroup
	both.Go(func() { usage, fails = q.live(c.id, "/cluster/resources?type=storage") })
	both.Go(func() { settings, _ = q.live(c.id, "/storage") }) // only says what they are
	both.Wait()
	if fails != nil {
		return nil, fails
	}
	configs := map[string]row{}
	for _, r := range rowsOf(settings) {
		configs[loose.Text(r["storage"])] = r
	}
	mounts := map[string][]string{}
	for _, r := range rowsOf(usage) {
		name := loose.Text(r["storage"])
		mounts[name] = append(mounts[name], fleet.Text(r["node"]))
	}
	var out []store
	for _, r := range rowsOf(usage) {
		name, node := loose.Text(r["storage"]), fleet.Text(r["node"])
		if name == "" {
			continue
		}
		config := configs[name]
		flag, content := config["shared"], config["content"]
		if flag == nil {
			flag = r["shared"]
		}
		if content == nil {
			content = r["content"]
		}
		s := store{name: name, cluster: c.name, kind: cmp.Or(someText(config["type"], r["plugintype"]), "unknown"), total: fleet.Number(r["maxdisk"]), used: fleet.Number(r["disk"])}
		s.shared = fleet.IsShared(s.kind, flag)
		if text := loose.Text(content); text != "" {
			s.content = strings.Split(text, ",")
		}
		if !sees(tenant.Storage{Name: name, Shared: s.shared, Node: node, Mounts: mounts[name]}) {
			continue
		}
		if node != "" {
			s.nodes = []string{node}
		}
		at := slices.IndexFunc(out, func(o store) bool {
			return o.name == name && o.shared == s.shared && (s.shared || slices.Equal(o.nodes, s.nodes))
		})
		if at < 0 {
			out = append(out, s)
			continue
		}
		if known := &out[at]; s.shared {
			if known.total <= 0 && s.total > 0 {
				known.total, known.used = s.total, s.used
			}
			if node != "" && !slices.Contains(known.nodes, node) {
				known.nodes = append(known.nodes, node)
			}
		}
	}
	for i, s := range out {
		if s.total > 0 {
			out[i].pct = one(s.used / s.total * 100)
		} else {
			out[i].used = 0
		}
	}
	return out, nil
}

func rankStorage(q *question, a args) (*result, error) {
	metric, err := a.choice("metric", "total", "total", "free", "used_pct")
	if err != nil {
		return nil, err
	}
	limit, content := a.number("limit", 10, 1, 50), strings.ToLower(a.text("content"))
	if slices.Contains([]string{"none", "all", "any", "*"}, content) {
		content = "" // what small models write for no filter
	}
	from := q.seen.clusters
	if ref := a.text("cluster"); ref != "" {
		c, err := q.seen.findCluster(ref)
		if err != nil {
			return nil, err
		}
		from = []cluster{c}
	}
	if len(from) == 0 {
		return nil, outOfScope("No cluster is visible to you.")
	}
	unread := make([]bool, len(from))
	at := map[string]int{}
	for i, c := range from {
		at[c.id] = i
	}
	found, _ := together(from, func(c cluster) ([]store, error) {
		all, err := q.stores(c)
		if err != nil {
			q.Log.Warn("cannot read the storages", "connection", c.id, "error", err)
			unread[at[c.id]] = true
		}
		return all, nil
	})
	unavailable, inactive := []string{}, []string{}
	for i, c := range from {
		if unread[i] {
			unavailable = append(unavailable, c.name)
		}
	}
	// The shared ones first, then node by node: that is the order of equals.
	all := slices.Concat(found...)
	stores := keep(all, func(s store) bool { return s.shared })
	seen := map[string]bool{}
	for _, s := range all {
		if key := s.cluster + ":" + strings.Join(s.nodes, ""); !s.shared && !seen[key] {
			seen[key] = true
			stores = append(stores, keep(all, func(o store) bool { return !o.shared && o.cluster+":"+strings.Join(o.nodes, "") == key })...)
		}
	}
	if content != "" {
		var present []string
		for _, s := range stores {
			for _, c := range s.content {
				if !slices.Contains(present, c) {
					present = append(present, c)
				}
			}
		}
		slices.SortFunc(present, loose.Compare)
		stores = keep(stores, func(s store) bool {
			return slices.ContainsFunc(s.content, func(c string) bool { return lower(c) == content })
		})
		// A small model fills in an empty ranking by itself.
		if len(stores) == 0 {
			return nil, badArgument(`No storage holds content "%s". Content types present: %s. Omit "content" to rank every storage.`, content, cmp.Or(strings.Join(present, ", "), "none"))
		}
	}
	// One that is off reports no space, and would win the ranking by free space.
	for _, s := range stores {
		if s.total <= 0 {
			inactive = append(inactive, s.name+" ("+s.cluster+")")
		}
	}
	ranked := keep(stores, func(s store) bool { return s.total > 0 })
	considered := len(ranked)
	slices.SortStableFunc(ranked, func(a, b store) int {
		switch metric {
		case "free":
			return cmp.Compare(a.free(), b.free())
		case "used_pct":
			return cmp.Compare(b.pct, a.pct)
		}
		return cmp.Compare(b.total, a.total)
	})
	ranked = cut(ranked, limit)
	where := func(s store) string {
		if s.shared || len(s.nodes) == 0 {
			return ""
		}
		return s.nodes[0]
	}
	rank := 0
	r := answer(o("metric", metric, "unit", "GB", "totalConsidered", considered, "unavailable", unavailable, "inactive", inactive, "ranking", list(ranked, func(s store) object {
		rank++
		return o("rank", rank, "name", s.name, "cluster", s.cluster, "host", textOrNull(where(s)), "type", s.kind, "shared", s.shared, "totalGb", gb(s.total, 1), "usedGb", gb(s.used, 1), "freeGb", gb(s.free(), 1),
			"usedPct", s.pct, "contentTypes", append([]string{}, s.content...), "nodeCount", len(s.nodes))
	})))
	r.chart = bars("storage-usage", "", "%", []string{"used"}, list(ranked, func(s store) chartRow {
		label := strings.TrimSpace(s.name)
		if at := where(s); at != "" {
			label += " (" + at + ")" // local ones often have the same name
		}
		return bar(label, s.cluster, s.pct)
	}))
	return r, nil
}
