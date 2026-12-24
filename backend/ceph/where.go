package ceph

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Proxmox answers a question about Ceph on the node it is sent to, and only
// when that node has a monitor installed. A node that merely uses the storage
// refuses. Proxmox lists the nodes that once had one, and never takes a node
// off that list, so a read that is refused moves on to the next node.
var (
	noMonitor = regexp.MustCompile(`binary not installed: \S*ceph-mon|pveceph configuration not initialized`)
	noneHere  = regexp.MustCompile(`(?i)not (yet )?(installed|initialized|configured)|binary not installed`)
)

var errOffline = errors.New("no online node")

// unknownCall reports whether Proxmox does not know what was asked, because it
// is too old.
func unknownCall(err error) bool {
	var refusal *proxmox.StatusError
	return errors.As(err, &refusal) && refusal.Status == http.StatusNotImplemented
}

// absent reports whether an error means that the cluster has no Ceph.
func absent(err error) bool { return unknownCall(err) || noneHere.MatchString(err.Error()) }

// firstAble reads from the nodes in turn until one has a monitor.
func firstAble[T any](order []string, read func(node string) (T, error)) (node string, value T, skipped []string, err error) {
	err = errOffline
	for _, node := range order {
		if value, err = read(node); err == nil {
			return node, value, skipped, nil
		}
		if !noMonitor.MatchString(err.Error()) {
			break
		}
		skipped = append(skipped, node)
	}
	return "", value, skipped, err
}

// withMonitor lists the nodes known to have had a monitor, or nil when Proxmox
// does not tell.
func (r *request) withMonitor() Row {
	return rec(rec(r.try("/cluster/ceph/metadata?scope=versions"))["node"])
}

// orderOf puts the nodes to ask in order. first is a node to try when none is
// online.
func orderOf(online []string, first string, able Row) []string {
	online = slices.SortedStableFunc(slices.Values(online), loose.CompareNatural)
	var with []string
	for _, n := range online {
		if _, ok := able[n]; ok {
			with = append(with, n)
		}
	}
	switch {
	case len(with) > 0:
		return with
	case len(online) > 0:
		return online[:1]
	case first != "":
		return []string{first}
	}
	return nil
}

// members are the nodes of a cluster, as /nodes lists them.
type members struct {
	count  int
	names  []string
	states map[string]string
	order  []string // where to ask about Ceph
}

func (m *members) online() []string {
	var out []string
	for _, n := range m.names {
		if m.states[n] == "online" {
			out = append(out, n)
		}
	}
	return out
}

func (r *request) members() (*members, error) {
	var (
		rows any
		able Row
		err  error
	)
	together(func() { rows, err = r.get("/nodes") }, func() { able = r.withMonitor() })
	if err != nil {
		return nil, err
	}
	m := &members{count: len(list(rows)), states: map[string]string{}}
	for _, row := range list(rows) {
		name, ok := rec(row)["node"].(string)
		if !ok {
			continue
		}
		state, ok := rec(row)["status"].(string)
		if !ok {
			state = "unknown"
		}
		m.names = append(m.names, name)
		m.states[name] = state
	}
	first := ""
	if len(m.names) > 0 {
		first = m.names[0]
	}
	m.order = orderOf(m.online(), first, able)
	return m, nil
}

// has reports whether the cluster has the node of the request.
func (r *request) has(node string) (bool, error) {
	rows, err := r.get("/nodes")
	return slices.ContainsFunc(list(rows), func(n any) bool { return rec(n)["node"] == node }), err
}

func isOnline(row Row) bool { return row["online"] == 1.0 || row["online"] == true }

// onlineIn lists the online nodes in an answer of /cluster/status.
func onlineIn(status any) []string {
	var out []string
	for _, row := range list(status) {
		row := rec(row)
		if name, ok := row["name"].(string); ok && row["type"] == "node" && isOnline(row) {
			out = append(out, name)
		}
	}
	return out
}

// orderIn is members.order from an answer of /cluster/status.
func (r *request) orderIn(status any) []string {
	online := onlineIn(status)
	if len(online) == 0 {
		return nil
	}
	return orderOf(online, "", r.withMonitor())
}

// near returns an online node to ask: the given one when it is, and otherwise
// one with a monitor. When none is known to be online it is the given one.
func (r *request) near(status any, node string) string {
	online := onlineIn(status)
	if len(online) == 0 || slices.Contains(online, node) {
		return node
	}
	able := r.withMonitor()
	if i := slices.IndexFunc(online, func(n string) bool { _, ok := able[n]; return ok }); i >= 0 {
		return online[i]
	}
	return online[0]
}

// sameHost compares the name of a host in Ceph with a node: either may have a
// domain.
func sameHost(host, node string) bool {
	host, node = strings.ToLower(host), strings.ToLower(node)
	return host != "" && (host == node || before(host, ".") == node || before(node, ".") == host)
}

// nodeOf finds the node a host in Ceph stands for. It returns "" when there is
// none, or more than one.
func nodeOf(host string, nodes []string) string {
	if slices.Contains(nodes, host) {
		return host
	}
	match := ""
	for _, n := range nodes {
		if sameHost(host, n) {
			if match != "" {
				return ""
			}
			match = n
		}
	}
	return match
}

// Order puts online nodes in the order to ask them about Ceph. first is asked
// when none is online, and versions is what Proxmox says at
// /cluster/ceph/metadata?scope=versions.
func Order(online []string, first string, versions any) []string {
	return orderOf(online, first, rec(rec(versions)["node"]))
}

// Ask reads from the nodes in turn until one has a monitor. None is true when no
// node has one.
func Ask[T any](order []string, read func(node string) (T, error)) (node string, value T, none bool, err error) {
	node, value, _, err = firstAble(order, read)
	return node, value, err != nil && noMonitor.MatchString(err.Error()), err
}

// NoMonitor reports whether a node refused because it has no monitor.
func NoMonitor(err error) bool { return err != nil && noMonitor.MatchString(err.Error()) }
