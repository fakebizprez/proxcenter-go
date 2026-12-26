// Package firewall has the routes about the Proxmox firewall: aliases, IP sets,
// security groups, rules and options of a cluster, a node and a guest, their
// logs, and the views over all guests of a cluster.
//
// The firewall of a cluster and its nodes belongs to the provider. A tenant of
// virtual datacenters gets the answer for a route that does not exist there. It
// reaches the firewall of its own guests, and the names of the provider's
// objects, which the rules of its guests may use. What it may do there with the
// right vm.firewall is in tenant.go.
package firewall

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

type object = map[string]any

const (
	view   = "node.view"
	manage = "node.manage"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const (
		root    = "/api/v1/firewall"
		aliases = root + "/aliases/{connectionId}"
		sets    = root + "/ipsets/{connectionId}"
		groups  = root + "/groups/{connectionId}"
		cluster = root + "/cluster/{connectionId}"
		node    = root + "/nodes/{connectionId}/{node}"
		guest   = root + "/vms/{connectionId}/{node}/{vmType}/{vmid}"
	)
	type routes = map[string]api.Route
	row := func(kind, param string) *audit.Route {
		return &audit.Route{Category: "firewall", ResourceType: kind, ResourceParam: param}
	}
	ofGuest := &audit.Route{Category: "firewall", ResourceType: "guest", ResourceParam: "vmid", ResourceTypeParam: "vmType"}
	w := watchOf(k)

	k.Path(root, routes{"GET": {Do: status}})
	k.Path(aliases, routes{
		"GET":  {Do: names(listAliases, "name"), Token: "fw-aliases-list"},
		"POST": {Do: provider(manage, addAlias), Token: "fw-alias-create", Audit: row("alias", "connectionId")},
	})
	k.Path(aliases+"/{name}", routes{
		"PUT":    {Do: provider(manage, changeAlias, aliasName), Token: "fw-alias-update", Audit: row("alias", "name")},
		"DELETE": {Do: provider(manage, remove(aliasPath, done), aliasName), Token: "fw-alias-delete", Audit: row("alias", "name")},
	})
	k.Path(sets, routes{
		"GET":  {Do: names(listSets, "name"), Token: "fw-ipsets-list"},
		"POST": {Do: provider(manage, addNamed("/cluster/firewall/ipset", "name")), Token: "fw-ipset-create", Audit: row("ipset", "connectionId")},
	})
	k.Path(sets+"/{ipsetName}", routes{
		"PUT":    {Do: provider(manage, commentSet, setName), Audit: row("ipset", "ipsetName")},
		"DELETE": {Do: provider(manage, remove(setPath, done), setName), Token: "fw-ipset-delete", Audit: row("ipset", "ipsetName")},
	})
	k.Path(sets+"/{ipsetName}/entries", routes{
		"POST": {Do: provider(manage, addEntry, setName), Token: "fw-ipset-entry-create", Audit: row("ipset", "ipsetName")},
	})
	k.Path(sets+"/{ipsetName}/entries/{cidr}", routes{
		"DELETE": {Do: provider(manage, remove(entryPath, done), escapedEntry, setName, entryAddress), Token: "fw-ipset-entry-delete", Audit: row("entry", "cidr")},
	})
	k.Path(groups, routes{
		"GET":  {Do: names(listGroups, "group"), Token: "fw-groups-list"},
		"POST": {Do: provider(manage, addNamed("/cluster/firewall/groups", "group")), Token: "fw-group-create", Audit: row("group", "connectionId")},
	})
	k.Path(groups+"/{groupName}", routes{
		"DELETE": {Do: provider(manage, remove(groupPath, done), groupName), Token: "fw-group-delete", Audit: row("group", "groupName")},
	})
	k.Path(groups+"/{groupName}/rules", routes{
		"POST": {Do: provider(manage, addRule(groupPath), groupName), Token: "fw-group-rule-create", Audit: row("group", "groupName")},
	})
	k.Path(groups+"/{groupName}/rules/{pos}", routes{
		"PUT":    {Do: provider(manage, changeRule(groupPath, done), groupName, position), Token: "fw-group-rule-update", Audit: row("rule", "pos")},
		"DELETE": {Do: provider(manage, removeRule(groupPath, done), groupName, position), Token: "fw-group-rule-delete", Audit: row("rule", "pos")},
	})

	k.Path(cluster, routes{
		"GET":  {Do: provider(view, level(clusterPath)), Token: "fw-cluster-get"},
		"PUT":  {Do: provider(manage, setOptions(clusterPath)), Token: "fw-cluster-options-update", Audit: row("cluster", "connectionId")},
		"POST": {Do: provider(manage, addRule(rulesOf(clusterPath))), Token: "fw-cluster-rule-add", Audit: row("cluster", "connectionId")},
	})
	k.Path(cluster+"/rules", routes{
		"POST": {Do: provider(manage, addRule(rulesOf(clusterPath))), Token: "fw-cluster-rule-create", Audit: row("cluster", "connectionId")},
	})
	k.Path(cluster+"/rules/{pos}", routes{
		"PUT":    {Do: provider(manage, changeRule(rulesOf(clusterPath), updated), position), Token: "fw-cluster-rule-update", Audit: row("rule", "pos")},
		"DELETE": {Do: provider(manage, removeRule(rulesOf(clusterPath), deleted), position), Token: "fw-cluster-rule-delete", Audit: row("rule", "pos")},
	})
	k.Path(node, routes{
		"GET":  {Do: provider(view, level(nodePath), nodeName), Token: "fw-node-get"},
		"PUT":  {Do: provider(manage, setOptions(nodePath), nodeName), Token: "fw-node-options-update", Audit: row("node", "node")},
		"POST": {Do: provider(manage, addRule(rulesOf(nodePath)), nodeName), Token: "fw-node-rule-add", Audit: row("node", "node")},
	})
	k.Path(node+"/rules", routes{
		"POST": {Do: provider(manage, addRule(rulesOf(nodePath)), nodeName), Token: "fw-node-rule-create", Audit: row("node", "node")},
	})
	k.Path(node+"/rules/{pos}", routes{
		"PUT":    {Do: provider(manage, changeRule(rulesOf(nodePath), updated), nodeName, position), Token: "fw-node-rule-update", Audit: row("rule", "pos")},
		"DELETE": {Do: provider(manage, removeRule(rulesOf(nodePath), deleted), nodeName, position), Token: "fw-node-rule-delete", Audit: row("rule", "pos")},
	})

	k.Path(guest, routes{
		"GET":  {Do: orTheirs(view, level(guestPath), level(guestPath)), Token: "fw-vm-get"},
		"PUT":  {Do: orTheirs(manage, w.after(w.options, setGuestOptions), w.after(w.options, setTheirOptions)), Token: "fw-vm-options-update", Audit: ofGuest},
		"POST": {Do: orTheirs(manage, w.after(w.rules, addRule(rulesOf(guestPath))), w.after(w.rules, addTheirRule)), Token: "fw-vm-rule-create", Audit: ofGuest},
	})
	k.Path(guest+"/rules/{pos}", routes{
		"PUT":    {Do: atPosition(orTheirs(manage, w.after(w.rules, keepOurs(changeRule(rulesOf(guestPath), updated))), w.after(w.rules, changeTheirRule), position)), Token: "fw-vm-rule-update", Audit: row("rule", "pos")},
		"DELETE": {Do: atPosition(orTheirs(manage, w.after(w.rules, keepOurs(removeRule(rulesOf(guestPath), deleted))), w.after(w.rules, removeTheirRule), position)), Token: "fw-vm-rule-delete", Audit: row("rule", "pos")},
	})
	k.Path(guest+"/nic-firewall", routes{"PUT": {Do: ofOwnGuest(manage, w.setCards), Token: "fw-vm-nic-firewall-update", Audit: ofGuest}})
	k.Path(guest+"/log", routes{"GET": {Do: ofOwnGuest(view, guestLog)}})

	l := &logs{gate: gateOf(k)}
	k.Path(root+"/logs/{connectionId}", routes{"GET": {Do: l.answer}})
	k.Path(root+"/coverage/{connectionId}", routes{"GET": {Do: provider(view, w.coverage)}})
	k.Path(root+"/group-usage/{connectionId}", routes{"GET": {Do: provider(view, w.usage)}})
	p := &publisher{watch: w, running: map[string]bool{}}
	k.Path(root+"/publish/{connectionId}", routes{"POST": {
		Do:    provider(manage, p.publish),
		Audit: &audit.Route{Category: "firewall", Action: "firewall.publish", ResourceType: "connection", ResourceParam: "connectionId"},
	}})
}

// request is a call about a connection the caller may use.
type request struct {
	*api.Call
	conn   proxmox.Connection
	digest string // of the rules that were looked at, when a change depends on them
}

func bad(message string) error { return api.Refuse(http.StatusBadRequest, message) }

// param is a part of the path with a form of its own.
type param struct {
	name  string
	valid func(string) bool
	text  string // the refusal
}

var (
	// Proxmox calls its objects this.
	objectForm  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	addressForm = regexp.MustCompile(`^[A-Za-z0-9:][A-Za-z0-9.:_/-]{0,127}$`)
	digits      = regexp.MustCompile(`^[0-9]+$`)

	position     = param{"pos", regexp.MustCompile(`^[0-9]{1,9}$`).MatchString, "Invalid rule position"}
	nodeName     = param{"node", isNode, "Invalid node name"}
	aliasName    = param{"name", objectForm.MatchString, "Invalid alias name"}
	setName      = param{"ipsetName", objectForm.MatchString, "Invalid IP set name"}
	groupName    = param{"groupName", objectForm.MatchString, "Invalid security group name"}
	entryAddress = param{"cidr", isAddress, "Invalid address"}
	// An address has no percent sign, so one that is left was escaped twice.
	escapedEntry = param{"cidr", func(s string) bool { return !strings.Contains(s, "%") }, "Malformed CIDR"}
)

func isNode(s string) bool {
	name, err := nodessh.NodeName(s)
	return err == nil && name == s
}

// isAddress accepts an address, a network, and the name of an alias with its
// scope, such as "dc/office".
func isAddress(s string) bool {
	if !addressForm.MatchString(s) {
		return false
	}
	for part := range strings.SplitSeq(s, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// onConnection checks the tenant, the permission and the path, in this order,
// and then loads the connection.
func onConnection(c *api.Call, id, permission string, do func(*request) error, params ...param) error {
	if err := c.Tenants.CheckConnection(c.Context(), c.Caller.Tenant, id); err != nil {
		return err
	}
	if err := c.Can(permission, authz.Connection(id)); err != nil {
		return err
	}
	return load(c, id, do, params...)
}

func load(c *api.Call, id string, do func(*request) error, params ...param) error {
	for _, p := range params {
		if !p.valid(c.Param(p.name)) {
			return bad(p.text)
		}
	}
	r := &request{Call: c}
	var err error
	if r.conn, err = c.PVE(id); err != nil {
		return err
	}
	return do(r)
}

// provider is for what belongs to the provider.
func provider(permission string, do func(*request) error, params ...param) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.NotIaaS(); err != nil {
			return err
		}
		return onConnection(c, c.Param("connectionId"), permission, do, params...)
	}
}

// names lists objects. A tenant of virtual datacenters gets only their names.
func names(list func(*request) ([]object, error), key string) func(*api.Call) error {
	return func(c *api.Call) error {
		infra, err := c.Infra()
		if err != nil {
			return err
		}
		return onConnection(c, c.Param("connectionId"), view, func(r *request) error {
			rows, err := list(r)
			if err != nil {
				return err
			}
			if _, masked := infra.Mask(); masked {
				return r.JSON(http.StatusOK, tenant.ViewFirewallNames(rows, key))
			}
			return r.JSON(http.StatusOK, rows)
		})
	}
}

// ofOwnGuest is for the firewall of one guest. The permission covers the whole
// connection, so a tenant of virtual datacenters is also checked for the guest.
func ofOwnGuest(permission string, do func(*request) error, params ...param) func(*api.Call) error {
	return func(c *api.Call) error {
		return onConnection(c, c.Param("connectionId"), permission, onGuest(do, params...))
	}
}

func onGuest(do func(*request) error, params ...param) func(*request) error {
	return func(r *request) error {
		if err := r.checkGuest(r.Param("vmType"), r.Param("node"), r.Param("vmid")); err != nil {
			return err
		}
		for _, p := range params {
			if !p.valid(r.Param(p.name)) {
				return bad(p.text)
			}
		}
		if !vmidForm.MatchString(r.Param("vmid")) {
			return api.Refuse(http.StatusInternalServerError, "Invalid vmid")
		}
		return do(r)
	}
}

// vmidForm is stricter than the check of the guest: Proxmox has no guest 0100.
var vmidForm = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)

func (r *request) checkGuest(kind, node, vmid string) error {
	return r.Tenants.CheckGuests(r.Context(), r.Clusters(), r.Caller.Tenant, tenant.GuestCheck{Connection: r.conn.ID, Type: kind, Node: node, VMIDs: []string{vmid}})
}

// atPosition refuses what is not a number before anything else.
func atPosition(do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if !digits.MatchString(c.Param("pos")) {
			return bad(position.text)
		}
		return do(c)
	}
}

func clusterPath(*request) string { return "/cluster/firewall" }

func nodePath(r *request) string { return "/nodes/" + proxmox.Escape(r.Param("node")) + "/firewall" }

func guestPath(r *request) string {
	return pathOf(r.Param("vmType"), r.Param("node"), r.Param("vmid")) + "/firewall"
}

// pathOf is where Proxmox keeps a guest.
func pathOf(kind, node, vmid string) string {
	return "/nodes/" + proxmox.Escape(node) + "/" + kind + "/" + proxmox.Escape(vmid)
}

func rulesOf(base func(*request) string) func(*request) string {
	return func(r *request) string { return base(r) + "/rules" }
}
