package k8stopology

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8snodes"
)

// infra is the part of the answer about Proxmox.
type infra struct {
	Status   string `json:"bridgeStatus"` // enabled or disabled_no_visibility
	External bool   `json:"external"`     // the cluster has no connection
	Hosts    []host `json:"hosts"`
	Nodes    []node `json:"k8sNodes"`
}

type host struct {
	ID         string `json:"id"`
	Name       string `json:"hostName"`
	Cluster    string `json:"clusterName,omitempty"`
	Connection string `json:"connectionId,omitempty"`
}

type node struct {
	UID     string    `json:"uid"`
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Ready   bool      `json:"ready"`
	Version string    `json:"version"`
	IP      string    `json:"internalIP,omitempty"`
	Host    string    `json:"hostId"`
	Detail  reference `json:"detailRef"`
	Match   *match    `json:"match,omitempty"`
	Reason  string    `json:"unmatchedReason,omitempty"` // why it has no guest

	guest *k8snodes.Machine
}

type match struct {
	Key        string `json:"key"` // how the guest was found
	VMID       int    `json:"vmid"`
	Name       string `json:"vmName"`
	Confidence string `json:"confidence"`
}

type correlation struct {
	Status     string         `json:"bridgeStatus"`
	Attempted  int            `json:"attempted"`
	Matched    int            `json:"matched"`
	ByKey      map[string]int `json:"byKey"`
	Unmapped   int            `json:"unmapped"`
	Ambiguous  int            `json:"ambiguous"`
	OutOfScope int            `json:"skippedOutOfScope"`
	Capped     bool           `json:"vmScanCapped"`
	Failed     int            `json:"configFetchFailed"`
}

const unmapped = "unmapped"

func nodeOf(o any) node {
	n := node{UID: k8s.Text(o, "metadata", "uid"), ID: "node/" + k8s.Name(o), Name: k8s.Name(o), Version: k8s.Text(o, "status", "nodeInfo", "kubeletVersion")}
	n.Detail = reference{Kind: "node", Name: n.Name, UID: n.UID}
	for _, a := range k8s.Items(o, "status", "addresses") {
		if k8s.Text(a, "type") == "InternalIP" {
			n.IP = k8s.Text(a, "address")
			break
		}
	}
	for _, c := range k8s.Items(o, "status", "conditions") {
		n.Ready = n.Ready || k8s.Text(c, "type") == "Ready" && k8s.Text(c, "status") == "True"
	}
	return n
}

// machinesOf finds the guests behind the nodes. Whoever administers the cluster
// writes what a node says of itself, so a guest is named only to who may view it.
func machinesOf(c *api.Call, view k8snodes.View, cl *k8s.Cluster, items []any) (infra, correlation, error) {
	out := infra{Status: "disabled_no_visibility", External: cl.Connection == nil || *cl.Connection == "", Hosts: []host{}, Nodes: []node{}}
	for _, o := range items {
		out.Nodes = append(out.Nodes, nodeOf(o))
	}
	stats := correlation{Status: out.Status, ByKey: map[string]int{}}
	if len(view.Connections) == 0 {
		return out, stats, nil
	}
	recorded, err := k8snodes.RecordedOf(c.Context(), c.DB, cl.ID)
	if err != nil {
		return out, stats, err
	}
	all, capped, failed := view.Machines(c)
	if err := c.Context().Err(); err != nil {
		return out, stats, err
	}
	out.Status = "enabled"
	stats = correlation{Status: out.Status, Attempted: len(items), ByKey: stats.ByKey, Capped: capped, Failed: failed}
	known, lone := map[string]bool{}, false
	for i, o := range items {
		n := &out.Nodes[i]
		n.find(o, all, recorded)
		if n.guest != nil && !view.May("vm.view", n.guest.Guest) {
			n.guest, n.Match, n.Reason = nil, nil, "out_of_scope"
			stats.OutOfScope++
		}
		switch {
		case n.guest != nil:
			stats.Matched++
			stats.ByKey[n.Match.Key]++
			g := n.guest
			if n.Host = g.Connection + "/" + g.Node; !known[n.Host] {
				known[n.Host] = true
				out.Hosts = append(out.Hosts, host{n.Host, g.Node, g.ConnectionName, g.Connection})
			}
			continue
		case n.Reason == "ambiguous":
			stats.Ambiguous++
		default:
			stats.Unmapped++
		}
		n.Host, lone = unmapped, true
	}
	if lone {
		out.Hosts = append(out.Hosts, host{ID: unmapped, Name: "Unmapped"})
	}
	return out, stats, nil
}

var uuid = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// find looks for the guest of a node: the recorded one, or else the only one with
// its UUID, its id, its address or its name. Several with the same one end the
// search, because a weaker sign would only guess.
func (n *node) find(o any, all []k8snodes.Machine, recorded []k8snodes.Recorded) {
	id := strings.ToLower(k8s.Text(o, "status", "nodeInfo", "systemUUID"))
	if !uuid.MatchString(id) {
		id = ""
	}
	provider := k8s.Text(o, "spec", "providerID")
	vmid, _ := strconv.Atoi(provider[strings.LastIndex(provider, "/")+1:])
	ip, _ := netip.ParseAddr(n.IP)
	short := k8snodes.Short(n.Name)
	for _, way := range []struct {
		key, confidence string
		is              func(*k8snodes.Machine) bool
	}{
		{"authoritative", "high", func(m *k8snodes.Machine) bool {
			for _, r := range recorded {
				if r.Node == n.Name {
					return r.Connection == m.Connection && r.VMID == m.VMID
				}
			}
			return false
		}},
		{"uuid", "high", func(m *k8snodes.Machine) bool { return id != "" && m.UUID == id }},
		{"providerID", "high", func(m *k8snodes.Machine) bool { return vmid > 0 && m.VMID == vmid }},
		{"ip", "medium", func(m *k8snodes.Machine) bool {
			for _, a := range m.IPs {
				if ip.IsValid() && a == ip {
					return true
				}
			}
			return false
		}},
		{"name", "low", func(m *k8snodes.Machine) bool { return short != "" && k8snodes.Short(m.Name) == short }},
	} {
		var same []*k8snodes.Machine
		for i := range all {
			if way.is(&all[i]) {
				same = append(same, &all[i])
			}
		}
		switch len(same) {
		case 0:
			continue
		case 1:
			n.guest, n.Match = same[0], &match{way.key, same[0].VMID, same[0].Name, way.confidence}
		default:
			n.Reason = "ambiguous"
		}
		return
	}
	n.Reason = "none"
}
