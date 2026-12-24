package ceph

import (
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

var (
	plainNode  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)
	noPackages = regexp.MustCompile(`(?i)binary not installed`)
	noStart    = regexp.MustCompile(`(?i)not initialized|not enabled`)
)

// monitorWait is how long Proxmox may take to forget the monitors of a Ceph
// that was removed. Its list is renewed every 10 seconds.
var monitorWait = 5 * time.Second

const monitorTries = 4

func isNetwork(s string) bool {
	p, err := netip.ParsePrefix(s)
	return err == nil && p.IsValid()
}

func startFields(o loose.Object) (node string, form proxmox.Form, err error) {
	node = o.String("node")
	if !plainNode.MatchString(node) {
		return "", nil, bad("Invalid node")
	}
	if !isNetwork(o.String("network")) {
		return "", nil, bad("The public network must be a CIDR, such as 10.0.0.0/24")
	}
	form = proxmox.Form{{"network", o.String("network")}}
	if second, ok := o["clusterNetwork"]; ok && second != "" {
		if !isNetwork(text(second)) {
			return "", nil, bad("The cluster network must be a CIDR, such as 10.1.0.0/24")
		}
		form.Add("cluster-network", text(second))
	}
	size, ok := loose.Integer(o["size"])
	if !ok || size < 1 || size > maxCopies {
		return "", nil, bad(wrongCopies)
	}
	least, ok := loose.Integer(o["minSize"])
	if !ok || least < 1 || least > size {
		return "", nil, bad(wrongLeast)
	}
	if least == 1 && o["allowSingleCopy"] != true {
		return "", nil, bad(oneCopy)
	}
	form.Add("size", strconv.Itoa(size))
	form.Add("min_size", strconv.Itoa(least))
	return node, form, nil
}

// start writes the configuration of Ceph for the cluster and makes the first
// monitor. The connection counts as one with Ceph as soon as the configuration
// is there.
func start(r *request) error {
	o, err := r.body()
	if err != nil {
		return err
	}
	node, form, err := startFields(o)
	if err != nil {
		return err
	}
	if err := r.load(); err != nil {
		return err
	}
	if err := r.known(node); err != nil {
		return err
	}
	if _, err := r.send("POST", at(node, "/ceph/init"), form); err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	if _, err := r.DB.Exec(r.lasting(), `UPDATE "Connection" SET "hasCeph" = true, "updatedAt" = $2 WHERE id = $1`, r.id, now); err != nil {
		return err
	}
	upid, err := r.firstMonitor(node)
	if err != nil {
		return err
	}
	return r.data(Row{"upid": upid, "node": node, "hasCeph": true})
}

func (r *request) firstMonitor(node string) (upid any, err error) {
	for try := 1; ; try++ {
		upid, err = r.send("POST", at(node, "/ceph/mon/"+proxmox.Escape(node)), proxmox.Form{})
		if err == nil || try == monitorTries || !strings.Contains(err.Error(), "despite configured monitors") {
			return upid, err
		}
		time.Sleep(monitorWait)
	}
}

// known refuses a node the cluster does not have.
func (r *request) known(node string) error {
	ok, err := r.has(node)
	if err == nil && !ok {
		err = api.Refuse(http.StatusNotFound, "Node not found in this connection")
	}
	return err
}

var releases = []string{"tentacle", "squid"}

// preflight tells what each node lacks before Ceph can be installed.
func preflight(r *request) error {
	if err := r.load(); err != nil {
		return err
	}
	status, err := r.get("/cluster/status")
	if err != nil {
		return err
	}
	var rows []Row
	for _, row := range list(status) {
		if name, ok := rec(row)["name"].(string); ok && name != "" && rec(row)["type"] == "node" {
			rows = append(rows, rec(row))
		}
	}
	slices.SortStableFunc(rows, func(a, b Row) int { return loose.CompareNatural(text(a["name"]), text(b["name"])) })
	var (
		nodes  = make([]Row, len(rows))
		failed = make([]error, len(rows))
		looks  = make([]func(), len(rows))
		first  string
	)
	for i, row := range rows {
		name := text(row["name"])
		node := Row{"node": name, "online": isOnline(row), "address": nil, "ceph": "unknown", "pveVersion": nil, "repository": "no-subscription", "ssh": nil, "networks": []Row{}}
		if address, ok := row["ip"].(string); ok {
			node["address"] = address
		}
		nodes[i], looks[i] = node, func() {}
		if isOnline(row) {
			if first == "" {
				first = name
			}
			looks[i] = func() { failed[i] = r.look(name, node) }
		}
	}
	together(looks...)
	for _, err := range failed {
		if err != nil {
			return err
		}
	}
	var offered any
	if first != "" {
		offered = r.try(at(first, "/ceph/releases"))
	}
	return r.data(Row{"nodes": some(nodes), "releases": releasesIn(offered)})
}

// look fills in what a node that is online tells about itself.
func (r *request) look(name string, node Row) error {
	var (
		cephErr                           error
		version, subscription, interfaces any
	)
	together(
		func() { _, cephErr = r.get(at(name, "/ceph/status")) },
		func() { version = r.try(at(name, "/version")) },
		func() { subscription = r.try(at(name, "/subscription")) },
		func() { interfaces = r.try(at(name, "/network")) },
	)
	switch {
	case cephErr == nil:
		node["ceph"] = "initialized"
	case unknownCall(cephErr) || noPackages.MatchString(cephErr.Error()):
		node["ceph"] = "absent"
	case noStart.MatchString(cephErr.Error()):
		node["ceph"] = "installed"
	}
	if v, ok := rec(version)["version"].(string); ok {
		node["pveVersion"] = v
	}
	if strings.EqualFold(text(rec(subscription)["status"]), "active") {
		node["repository"] = "enterprise"
	}
	node["networks"] = networksIn(interfaces)
	to, err := r.shell(name)
	if err != nil {
		return err
	}
	verdict, _, err := to.allows(installArgs("tentacle", "no-subscription"))
	node["ssh"] = verdict
	return err
}

// networksIn lists the IPv4 networks of a node, one line for each.
func networksIn(interfaces any) []Row {
	type network struct {
		prefix netip.Prefix
		row    Row
	}
	var found []network
	for _, i := range list(interfaces) {
		i := rec(i)
		p, err := netip.ParsePrefix(text(i["cidr"]))
		if err != nil || !p.Addr().Is4() || slices.ContainsFunc(found, func(n network) bool { return n.prefix == p.Masked() }) {
			continue
		}
		found = append(found, network{p.Masked(), Row{"network": p.Masked().String(), "iface": loose.Text(i["iface"]), "type": loose.Text(i["type"]), "address": p.Addr().String()}})
	}
	slices.SortStableFunc(found, func(a, b network) int { return a.prefix.Addr().Compare(b.prefix.Addr()) })
	out := []Row{}
	for _, n := range found {
		out = append(out, n.row)
	}
	return out
}

// releasesIn returns the releases ProxCenter can install that a node offers,
// or all of them when the node offers none.
func releasesIn(offered any) []string {
	var out []string
	for _, name := range releases {
		if slices.ContainsFunc(list(offered), func(r any) bool {
			o := rec(r)
			return o["release"] == name && loose.Truthy(o["available"]) && !loose.Truthy(o["unsupported"])
		}) {
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return releases
	}
	return out
}
