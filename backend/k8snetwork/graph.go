package k8snetwork

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// The graph has one node for each workload, for a pod without one, and for what
// Cilium knows outside of pods, and one edge for each pair that talks.

const (
	workloadNode = "workload"
	podNode      = "pod"
	worldNode    = "world"
	identityNode = "identity"
	unmeshed     = "unmeshed" // a client without a proxy of Istio, wherever it is

	mostEdges   = 300
	mostRemotes = 8
)

type node struct {
	ID           string     `json:"id"`
	Kind         string     `json:"kind"`
	Name         string     `json:"name"`
	Namespace    string     `json:"namespace,omitempty"`
	WorkloadKind string     `json:"workloadKind,omitempty"`
	Identity     string     `json:"identity,omitempty"`
	System       bool       `json:"system"` // part of the cluster itself
	Isolation    *isolation `json:"isolation,omitempty"`
}

type portCount struct {
	Protocol string `json:"protocol"`
	Port     int64  `json:"port,omitempty"`
	Flows    int    `json:"flows"`
	Dropped  int    `json:"dropped"`
}

type reasonCount struct {
	Reason string `json:"reason"`
	Count  int    `json:"count"`
}

type httpCount struct {
	Requests int `json:"requests"`
	Errors   int `json:"errors"`
}

type mesh struct {
	Protocol    string   `json:"protocol"`
	Requests    float64  `json:"requests"`
	Errors      float64  `json:"errors"`
	TLS         float64  `json:"mtls"`
	Connections float64  `json:"connections"`
	P95         *float64 `json:"p95Ms,omitempty"`
}

type edge struct {
	ID       string        `json:"id"`
	Source   string        `json:"source"`
	Target   string        `json:"target"`
	Kind     string        `json:"kind"` // allowed, unprotected, blocked or unknown
	Flows    int           `json:"flows"`
	Dropped  int           `json:"dropped"`
	Ports    []portCount   `json:"ports"`
	Reasons  []reasonCount `json:"dropReasons"`
	DeniedBy []string      `json:"deniedBy"`
	Remotes  []string      `json:"remotes"` // some addresses outside
	Services []string      `json:"services"`
	HTTP     *httpCount    `json:"http,omitempty"`
	Mesh     *mesh         `json:"mesh,omitempty"`
	LastSeen int64         `json:"lastSeen"`
}

type graph struct {
	Sources      []string `json:"sources"` // hubble, istio
	Failed       []string `json:"failed,omitempty"`
	Window       string   `json:"window,omitempty"` // of Istio
	Flows        int      `json:"flows"`
	Since        int64    `json:"since,omitempty"`
	Until        int64    `json:"until,omitempty"`
	Replies      int      `json:"replies"`
	Unattributed int      `json:"unattributed"`
	Lost         int64    `json:"lost"`
	Nodes        []*node  `json:"nodes"`
	Edges        []*edge  `json:"edges"`
	Truncated    bool     `json:"truncated"`
	Coverage     bool     `json:"coverage"` // the policies could be read
}

func isSystem(namespace string) bool {
	return namespace == "kube-system" || namespace == "istio-system"
}

func nodeOf(e end) *node {
	switch {
	case e.workload != "" && e.namespace != "":
		return &node{ID: "w:" + e.namespace + "/" + e.workloadKind + "/" + e.workload, Kind: workloadNode, Name: e.workload, Namespace: e.namespace, WorkloadKind: e.workloadKind, System: isSystem(e.namespace)}
	case e.pod != "" && e.namespace != "":
		return &node{ID: "p:" + e.namespace + "/" + e.pod, Kind: podNode, Name: e.pod, Namespace: e.namespace, System: isSystem(e.namespace)}
	case strings.HasPrefix(e.reserved, "world"):
		return &node{ID: "world", Kind: worldNode, Name: "world"}
	case e.reserved != "" && e.reserved != "unknown":
		return &node{ID: "i:" + e.reserved, Kind: identityNode, Name: e.reserved, Identity: e.reserved, System: true}
	}
	return nil
}

// builder puts a graph together.
type builder struct {
	graph
	namespace string                      // only what comes from or goes to it, or ""
	policies  []policy                    // nil when they cannot be read
	labels    map[place]map[string]string // of the pods of workloads
	nodes     map[string]*node
	edges     map[string]*edge
}

// between returns the edge between two nodes.
func (b *builder) between(from, to *node) (*node, *node, *edge) {
	for _, n := range []**node{&from, &to} {
		if known := b.nodes[(*n).ID]; known != nil {
			*n = known
		} else {
			b.nodes[(*n).ID] = *n
		}
	}
	id := from.ID + ">" + to.ID
	e := b.edges[id]
	if e == nil {
		e = &edge{ID: id, Source: from.ID, Target: to.ID, Ports: []portCount{}, Reasons: []reasonCount{}, DeniedBy: []string{}, Remotes: []string{}, Services: []string{}}
		b.edges[id] = e
	}
	return from, to, e
}

// outside reports whether a pair has nothing to do with the wanted namespace.
func (b *builder) outside(from, to *node) bool {
	return b.namespace != "" && from.Namespace != b.namespace && to.Namespace != b.namespace
}

func (b *builder) isolate(n *node, labels []string) {
	if b.Coverage && n.Isolation == nil && n.Namespace != "" {
		n.Isolation = isolationOf(n.Namespace, labelsOf(labels), b.policies)
	}
}

func addOnce(all []string, one string) []string {
	if one == "" || slices.Contains(all, one) {
		return all
	}
	return append(all, one)
}

func (b *builder) addFlow(f flow) {
	if f.time > 0 {
		if b.Since == 0 || f.time < b.Since {
			b.Since = f.time
		}
		b.Until = max(b.Until, f.time)
	}
	from, to := nodeOf(f.from), nodeOf(f.to)
	switch {
	case f.reply: // a connection counts once, for who began it
		b.Replies++
		return
	case from == nil || to == nil || from.Kind == worldNode && to.Kind == worldNode: // frames on the link of a node
		b.Unattributed++
		return
	case b.outside(from, to):
		return
	}
	from, to, e := b.between(from, to)
	b.isolate(from, f.from.labels)
	b.isolate(to, f.to.labels)
	e.Flows++
	e.LastSeen = max(e.LastSeen, f.time)
	i := slices.IndexFunc(e.Ports, func(p portCount) bool { return p.Protocol == f.protocol && p.Port == f.port })
	if i < 0 {
		i = len(e.Ports)
		e.Ports = append(e.Ports, portCount{Protocol: f.protocol, Port: f.port})
	}
	e.Ports[i].Flows++
	if f.dropped {
		e.Dropped++
		e.Ports[i].Dropped++
		j := slices.IndexFunc(e.Reasons, func(r reasonCount) bool { return r.Reason == f.reason })
		if j < 0 {
			j = len(e.Reasons)
			e.Reasons = append(e.Reasons, reasonCount{Reason: f.reason})
		}
		e.Reasons[j].Count++
	}
	for _, name := range f.deniedBy {
		e.DeniedBy = addOnce(e.DeniedBy, name)
	}
	if remote := map[string]end{e.Target: f.to, e.Source: f.from}["world"]; len(e.Remotes) < mostRemotes {
		e.Remotes = addOnce(e.Remotes, cmp.Or(append(slices.Clone(remote.names), remote.ip)...))
	}
	e.Services = addOnce(e.Services, f.to.service)
	if f.http {
		if e.HTTP == nil {
			e.HTTP = &httpCount{}
		}
		e.HTTP.Requests++
		if f.httpCode >= 500 || f.httpCode == 0 {
			e.HTTP.Errors++
		}
	}
}

// addPairs adds what Istio measured. A workload that Hubble saw too is the same
// node.
func (b *builder) addPairs(all []*pair) {
	byName := map[place]*node{}
	for _, id := range sortedKeys(b.nodes) {
		if n := b.nodes[id]; n.Namespace != "" {
			byName[place{n.Namespace, n.Name}] = n
		}
	}
	at := func(p place) *node {
		n := byName[p]
		if n == nil {
			n = &node{ID: "w:" + p.namespace + "//" + p.name, Kind: workloadNode, Name: p.name, Namespace: p.namespace, System: isSystem(p.namespace)}
			if labels, ok := b.labels[p]; ok && b.Coverage {
				n.Isolation = isolationOf(p.namespace, labels, b.policies)
			}
			byName[p] = n
		}
		return n
	}
	for _, p := range all {
		from := &node{ID: "i:" + unmeshed, Kind: identityNode, Name: unmeshed, Identity: unmeshed}
		if p.from != (place{}) {
			from = at(p.from)
		}
		var to *node
		switch {
		case p.to != (place{}):
			to = at(p.to)
		case p.service != "":
			to = &node{ID: "world", Kind: worldNode, Name: "world"}
		default:
			b.Unattributed++
			continue
		}
		if b.outside(from, to) {
			continue
		}
		_, _, e := b.between(from, to)
		if e.Mesh == nil {
			e.Mesh = &mesh{Protocol: p.protocol}
		}
		m := e.Mesh
		m.Requests, m.Errors, m.TLS, m.Connections = m.Requests+p.requests, m.Errors+p.errors, m.TLS+p.tls, m.Connections+p.connections
		if p.p95 != nil && (m.P95 == nil || *m.P95 < *p.p95) {
			m.P95 = p.p95
		}
		if p.requests > 0 && m.Protocol == "tcp" {
			m.Protocol = p.protocol
		}
		if p.to == (place{}) && len(e.Remotes) < mostRemotes {
			e.Remotes = addOnce(e.Remotes, p.service)
		}
	}
}

// volume is what an edge is ranked by.
func (e *edge) volume() float64 {
	if e.Flows == 0 && e.Mesh != nil {
		return e.Mesh.Requests + e.Mesh.Connections
	}
	return float64(e.Flows)
}

// kind says whether a rule let the traffic of an edge through, or nothing filters
// it.
func (b *builder) kind(e *edge) string {
	from, to := b.nodes[e.Source], b.nodes[e.Target]
	unknown := func(n *node) bool { return n.Namespace != "" && n.Isolation == nil }
	switch {
	case e.Flows > 0 && e.Dropped == e.Flows:
		return "blocked"
	case !b.Coverage:
		return "unknown"
	case to.Isolation != nil && len(to.Isolation.Ingress) > 0, from.Isolation != nil && len(from.Isolation.Egress) > 0:
		return "allowed"
	case unknown(from), unknown(to):
		return "unknown"
	}
	return "unprotected"
}

func (b *builder) finish() *graph {
	b.Nodes, b.Edges = []*node{}, []*edge{}
	for _, e := range b.edges {
		e.Kind = b.kind(e)
		slices.SortStableFunc(e.Ports, func(a, b portCount) int { return b.Flows - a.Flows })
		slices.SortStableFunc(e.Reasons, func(a, b reasonCount) int { return b.Count - a.Count })
		slices.SortFunc(e.DeniedBy, loose.Compare)
		slices.SortFunc(e.Services, loose.Compare)
		b.Edges = append(b.Edges, e)
	}
	slices.SortFunc(b.Edges, func(a, b *edge) int {
		return cmp.Or(b.Dropped-a.Dropped, cmp.Compare(b.volume(), a.volume()), loose.Compare(a.ID, b.ID))
	})
	if b.Truncated = len(b.Edges) > mostEdges; b.Truncated {
		b.Edges = b.Edges[:mostEdges]
	}
	used := map[string]bool{}
	for _, e := range b.Edges {
		used[e.Source], used[e.Target] = true, true
	}
	for id := range used {
		b.Nodes = append(b.Nodes, b.nodes[id])
	}
	slices.SortFunc(b.Nodes, func(a, b *node) int { return loose.Compare(a.ID, b.ID) })
	return &b.graph
}

// network returns the network that holds only an address, or "" for a name.
func networkOf(address string) string {
	a, err := netip.ParseAddr(address)
	if err != nil || a.Zone() != "" {
		return ""
	}
	return netip.PrefixFrom(a, a.BitLen()).String()
}
