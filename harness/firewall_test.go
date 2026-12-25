package harness

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func init() {
	scenarios["firewall-objects"] = fwObjects()
	scenarios["firewall-groups"] = fwGroups()
	scenarios["firewall-rules"] = fwRules()
	scenarios["firewall-guests"] = fwGuests()
	scenarios["firewall-tenant"] = fwTenant()
	for name, routes := range map[string][]ndRoute{"objects": fwObjectRoutes, "rules": fwRuleRoutes, "guests": fwGuestRoutes, "views": fwViewRoutes} {
		scenarios["firewall-access-"+name] = fwAccess(routes)
	}
	scenarios["firewall-grant-node"], scenarios["firewall-grant-connection"] = fwGrant("node", "{{conn}}:pve1"), fwGrant("connection", "{{conn}}")
	scenarios["firewall-tokens"], licensed["firewall-tokens"] = fwTokens(), true
}

const (
	fwPath  = "/api/v1/firewall"
	fwGuest = fwPath + "/vms/{{conn}}/pve1/qemu/100"

	fwNoDatabase = "Node says that the route does not exist when it cannot look up the tenant. Go says that the server failed."
)

func fwLine(vmid int, chain string, at time.Time, rest string) string {
	return fmt.Sprintf("%d 6 %s %s %s", vmid, chain, at.Format("02/Jan/2006:15:04:05 -0700"), rest)
}

// fwLost is a step without the database.
func fwLost(name, path string) Step {
	return tnLost(name, "admin", path).tnBut("status", fwNoDatabase, "body.error", tnHidden)
}

// fwLog is a log as Proxmox gives it, numbered from 1.
func fwLog(lines ...string) PVEPage {
	rows := list{}
	for i, line := range lines {
		rows = append(rows, obj{"n": i + 1, "t": line})
	}
	return PVEPage{Total: len(rows), Data: rows}
}

var fwRuleList = list{
	obj{"pos": 0, "type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "22", "source": "+dc/admins", "log": "info", "comment": "ssh", "digest": "d1"},
	obj{"pos": 1, "type": "group", "action": "web", "enable": 1, "digest": "d1"},
	obj{"pos": 2, "type": "in", "action": "DROP", "enable": 0, "digest": "d1"},
}

// fwAnswers is a cluster with something at every level of the firewall. The
// security group "broken" and the IP set "broken" cannot be read.
var fwAnswers = func() func(testing.TB, *Side) {
	answers := map[string]any{
		"GET /cluster/firewall/options":         obj{"enable": 1, "policy_in": "DROP", "digest": "o1"},
		"PUT /cluster/firewall/options":         nil,
		"GET /cluster/firewall/rules":           fwRuleList,
		"GET /cluster/firewall/aliases":         list{obj{"name": "office", "cidr": "192.0.2.0/24", "comment": "HQ", "ipversion": 4, "digest": "a1"}, obj{"name": "vpn", "cidr": "198.51.100.7", "digest": "a1"}},
		"POST /cluster/firewall/aliases":        nil,
		"PUT /cluster/firewall/aliases/office":  nil,
		"GET /cluster/firewall/ipset":           list{obj{"name": "admins", "comment": "people", "digest": "s1"}, obj{"name": "broken", "digest": "s1"}},
		"GET /cluster/firewall/ipset/admins":    list{obj{"cidr": "10.0.0.0/24"}, obj{"cidr": "10.0.0.9", "nomatch": 1, "comment": "not this one"}},
		"GET /cluster/firewall/ipset/broken":    PVERefusal{500, "no such IPSet"},
		"POST /cluster/firewall/ipset":          nil,
		"POST /cluster/firewall/ipset/admins":   nil,
		"DELETE /cluster/firewall/ipset/admins": nil,
		"GET /cluster/firewall/groups":          list{obj{"group": "web", "comment": "sites", "digest": "g1"}, obj{"group": "broken", "digest": "g1"}},
		"GET /cluster/firewall/groups/web":      list{obj{"pos": 0, "type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "80,443", "log": "info"}, obj{"pos": 1, "type": "in", "action": "DROP", "enable": 1, "proto": "tcp", "dport": "8000:9000", "log": "info"}},
		"GET /cluster/firewall/groups/broken":   PVERefusal{500, "no such group"},
		"POST /cluster/firewall/groups":         nil,
		"DELETE /cluster/firewall/groups/web":   nil,
	}
	for _, at := range []string{"/cluster/firewall/rules", "/nodes/pve1/firewall/rules", "/nodes/pve1/qemu/100/firewall/rules", "/cluster/firewall/groups/web"} {
		answers["POST "+at], answers["PUT "+at+"/1"], answers["DELETE "+at+"/1"] = nil, nil, nil
	}
	for _, at := range []string{"/nodes/pve1", "/nodes/pve1/qemu/100", "/nodes/pve2/lxc/200"} {
		answers["GET "+at+"/firewall/options"] = obj{"enable": 1, "digest": "o2", "log_level_in": "nolog"}
		answers["GET "+at+"/firewall/rules"] = fwRuleList
		answers["PUT "+at+"/firewall/options"] = nil
	}
	answers["DELETE /cluster/firewall/aliases/office"] = nil
	answers["DELETE /cluster/firewall/ipset/admins/10.0.0.0/24"] = nil
	answers["PUT /nodes/pve1/qemu/100/config"] = nil
	answers["GET /nodes/pve2/lxc/200/firewall/options"] = obj{"enable": 0, "digest": "o3"}
	return csAnswers(answers)
}()

var (
	fwRule    = obj{"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "443", "comment": "web"}
	fwOptions = obj{"enable": 1, "policy_in": "DROP"}

	fwObjectRoutes = []ndRoute{
		{"GET", "/aliases/{{conn}}", nil}, {"POST", "/aliases/{{conn}}", obj{"name": "a", "cidr": "10.0.0.1"}}, {"PUT", "/aliases/{{conn}}/office", obj{"cidr": "10.0.0.1"}}, {"DELETE", "/aliases/{{conn}}/office", nil},
		{"GET", "/ipsets/{{conn}}", nil}, {"POST", "/ipsets/{{conn}}", obj{"name": "s"}}, {"PUT", "/ipsets/{{conn}}/admins", obj{"comment": "c"}}, {"DELETE", "/ipsets/{{conn}}/admins", nil},
		{"POST", "/ipsets/{{conn}}/admins/entries", obj{"cidr": "10.0.0.1"}}, {"DELETE", "/ipsets/{{conn}}/admins/entries/10.0.0.0%2F24", nil},
	}
	fwRuleRoutes = []ndRoute{
		{"GET", "/groups/{{conn}}", nil}, {"POST", "/groups/{{conn}}", obj{"group": "db"}}, {"DELETE", "/groups/{{conn}}/web", nil},
		{"POST", "/groups/{{conn}}/web/rules", fwRule}, {"PUT", "/groups/{{conn}}/web/rules/1", fwRule}, {"DELETE", "/groups/{{conn}}/web/rules/1", nil},
		{"GET", "/cluster/{{conn}}", nil}, {"PUT", "/cluster/{{conn}}", fwOptions}, {"POST", "/cluster/{{conn}}", fwRule},
		{"POST", "/cluster/{{conn}}/rules", fwRule}, {"PUT", "/cluster/{{conn}}/rules/1", fwRule}, {"DELETE", "/cluster/{{conn}}/rules/1", nil},
	}
	fwGuestRoutes = []ndRoute{
		{"GET", "/nodes/{{conn}}/pve1", nil}, {"PUT", "/nodes/{{conn}}/pve1", fwOptions}, {"POST", "/nodes/{{conn}}/pve1", fwRule},
		{"POST", "/nodes/{{conn}}/pve1/rules", fwRule}, {"PUT", "/nodes/{{conn}}/pve1/rules/1", fwRule}, {"DELETE", "/nodes/{{conn}}/pve1/rules/1", nil},
		{"GET", "/vms/{{conn}}/pve1/qemu/100", nil}, {"POST", "/vms/{{conn}}/pve1/qemu/100", fwRule}, {"PUT", "/vms/{{conn}}/pve1/qemu/100", fwOptions},
		{"PUT", "/vms/{{conn}}/pve1/qemu/100/nic-firewall", obj{"enable": true}}, {"PUT", "/vms/{{conn}}/pve1/qemu/100/rules/1", fwRule}, {"DELETE", "/vms/{{conn}}/pve1/qemu/100/rules/1", nil},
	}
	fwViewRoutes = []ndRoute{
		{"GET", "?connectionId={{conn}}", nil}, {"GET", "/coverage/{{conn}}", nil}, {"GET", "/group-usage/{{conn}}", nil},
		{"GET", "/logs/{{conn}}?scope=cluster", nil}, {"GET", "/logs/{{conn}}?scope=vm&node=pve1&vmType=qemu&vmid=100", nil}, {"GET", "/vms/{{conn}}/pve1/qemu/100/log", nil},
		{"POST", "/publish/{{conn}}", obj{"ops": list{obj{"kind": "options.set", "scope": obj{"kind": "cluster"}, "options": fwOptions}}}},
	}
)

// fwAccess sends each request from people who may not make it, and from a tenant
// with a vDC on the cluster.
func fwAccess(routes []ndRoute) []Step {
	steps := tnStage("nobody", "elsewhere", "acme", "other")
	first := len(steps)
	for _, r := range routes {
		for _, who := range []struct{ name, as string }{{"visitor", ""}, {"no permission", "nobody"}, {"on another connection", "elsewhere"}, {"vDC tenant", "acme"}, {"tenant without a vDC", "other"}} {
			steps = append(steps, tnSend(who.name+" "+r.method+" "+r.path, who.as, r.method, fwPath+r.path, r.body, 0))
		}
	}
	steps[first].Before = ndDo(fwAnswers, tnSQL(tnAcmeVDC...))
	return steps
}

// fwGrant sends every request from someone whose only grant is on one scope.
func fwGrant(kind, target string) []Step {
	steps := tnStage("elsewhere")
	first := len(steps)
	for _, r := range slices.Concat(fwObjectRoutes, fwRuleRoutes, fwGuestRoutes, fwViewRoutes) {
		steps = append(steps, tnSend(r.method+" "+r.path, "elsewhere", r.method, fwPath+r.path, r.body, 0))
	}
	steps[first].Before = ndDo(fwAnswers, tnSQL(`UPDATE rbac_user_roles SET scope_type = '`+kind+`', scope_target = '`+target+`' WHERE id = 'g2'`))
	return steps
}

func fwObjects() []Step {
	const (
		aliases = fwPath + "/aliases/{{conn}}"
		ipsets  = fwPath + "/ipsets/{{conn}}"
	)
	refuse := func(call string, status int, text string) func(testing.TB, *Side) {
		return csAnswers(map[string]any{call: PVERefusal{status, text}})
	}
	return append(tnStage(),
		tnGet("status without a connection", "admin", fwPath, 400).tnBefore(fwAnswers),
		tnGet("status of an odd connection", "admin", fwPath+"?connectionId=a/b", 400),
		tnGet("status of an unknown connection", "admin", fwPath+"?connectionId=nope", 404),
		tnGet("status", "admin", fwPath+"?connectionId={{conn}}", 200),
		tnGet("aliases", "admin", aliases, 200),
		tnSend("add an alias", "admin", "POST", aliases, obj{"name": "lab", "cidr": "10.1.0.0/16", "comment": "Lab & co"}, 201),
		tnSend("add an alias without a comment", "admin", "POST", aliases, obj{"name": "lab", "cidr": "10.1.0.0/16", "comment": ""}, 201),
		tnSend("add an alias without anything", "admin", "POST", aliases, obj{}, 201),
		tnSend("add an alias with odd values", "admin", "POST", aliases, obj{"name": nil, "cidr": 5, "comment": list{"a", "b"}}, 201),
		tnRaw("add an alias with broken JSON", "admin", "POST", aliases, `{"name":`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnRaw("add an alias with null", "admin", "POST", aliases, `null`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnSend("add an alias that exists", "admin", "POST", aliases, obj{"name": "office", "cidr": "10.1.0.0/16"}, 500).tnBefore(refuse("POST /cluster/firewall/aliases", 400, "alias 'office' already exists")),
		tnSend("add an alias to an unknown connection", "admin", "POST", fwPath+"/aliases/nope", obj{"name": "office", "cidr": "10.1.0.0/16"}, 404),
		tnSend("change an alias", "admin", "PUT", aliases+"/office", obj{"cidr": "10.2.0.0/16", "comment": "moved", "rename": "x", "digest": "a1"}, 200),
		tnSend("change an alias, no comment", "admin", "PUT", aliases+"/office", obj{"cidr": "10.2.0.0/16"}, 200),
		tnSend("change an alias with an odd name", "admin", "PUT", aliases+"/9office", obj{"cidr": "10.2.0.0/16"}, 400),
		tnSend("change an alias that is not there", "admin", "PUT", aliases+"/gone", obj{"cidr": "10.2.0.0/16"}, 500),
		tnSend("remove an alias", "admin", "DELETE", aliases+"/office", nil, 200),
		tnSend("remove an alias with an odd name", "admin", "DELETE", aliases+"/of%20fice", nil, 400),
		tnGet("IP sets", "admin", ipsets, 200),
		tnSend("add an IP set", "admin", "POST", ipsets, obj{"name": "guests", "comment": "all"}, 201),
		tnSend("add an IP set with null", "admin", "POST", ipsets, obj{"name": "guests", "comment": nil}, 201),
		tnSend("comment an IP set", "admin", "PUT", ipsets+"/admins", obj{"comment": "ours"}, 200),
		tnSend("clear the comment of an IP set", "admin", "PUT", ipsets+"/admins", obj{"comment": nil}, 200),
		tnRaw("comment an IP set with broken JSON", "admin", "PUT", ipsets+"/admins", `{`, 200),
		tnSend("comment an IP set with a number", "admin", "PUT", ipsets+"/admins", obj{"comment": 4}, 400),
		tnSend("comment an odd IP set", "admin", "PUT", ipsets+"/a.b", obj{"comment": "x"}, 400),
		tnSend("remove an IP set", "admin", "DELETE", ipsets+"/admins", nil, 200),
		tnSend("remove an odd IP set", "admin", "DELETE", ipsets+"/a.b", nil, 400),
		tnSend("remove an IP set in use", "admin", "DELETE", ipsets+"/admins", nil, 500).tnBefore(refuse("DELETE /cluster/firewall/ipset/admins", 500, "IPSet 'admins' is not empty")),
		tnSend("add an entry", "admin", "POST", ipsets+"/admins/entries", obj{"cidr": "10.0.0.0/8", "comment": "x", "nomatch": true}, 201),
		tnSend("add an entry with nomatch 0", "admin", "POST", ipsets+"/admins/entries", obj{"cidr": "dc/office", "nomatch": 0}, 201),
		tnSend("add an entry to an odd set", "admin", "POST", ipsets+"/a.b/entries", obj{"cidr": "10.0.0.0/8"}, 400),
		tnSend("remove an entry", "admin", "DELETE", ipsets+"/admins/entries/10.0.0.0%2F24", nil, 200),
		tnSend("remove an entry escaped twice", "admin", "DELETE", ipsets+"/admins/entries/10.0.0.0%252F24", nil, 400),
		tnSend("remove an odd entry", "admin", "DELETE", ipsets+"/admins/entries/10.0.0.0%20x", nil, 400),
		tnSend("remove an entry that climbs", "admin", "DELETE", ipsets+"/admins/entries/a%2F..%2F..", nil, 400),
		tnGet("aliases, Proxmox is down", "admin", aliases, 500).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		tnGet("IP sets, Proxmox is down", "admin", ipsets, 500),
		tnGet("status, Proxmox is down", "admin", fwPath+"?connectionId={{conn}}", 200),
		tnSend("add an alias, Proxmox is down", "admin", "POST", aliases, obj{"name": "lab", "cidr": "10.1.0.0/16"}, 500),
		tnSend("remove an entry, Proxmox is down", "admin", "DELETE", ipsets+"/admins/entries/10.0.0.0%2F24", nil, 500),
		tnGet("aliases, Proxmox is back with none", "admin", aliases, 200).tnBefore(ndDo(breakPVE(Healthy), csAnswers(map[string]any{"GET /cluster/firewall/aliases": nil, "GET /cluster/firewall/ipset": nil}))),
		tnGet("IP sets, none", "admin", ipsets, 200),
		fwLost("aliases, database lost", aliases),
		fwLost("status, database lost", fwPath+"?connectionId={{conn}}"),
	)
}

func fwGroups() []Step {
	const groups = fwPath + "/groups/{{conn}}"
	return append(append(tnStage(),
		tnGet("groups", "admin", groups, 200).tnBefore(fwAnswers),
		tnSend("add a group", "admin", "POST", groups, obj{"group": "db", "comment": "databases"}, 201),
		tnSend("add a group without a name", "admin", "POST", groups, obj{"name": "db"}, 201),
		tnRaw("add a group with broken JSON", "admin", "POST", groups, `[`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnSend("remove a group", "admin", "DELETE", groups+"/web", nil, 200),
		tnSend("remove an odd group", "admin", "DELETE", groups+"/-web", nil, 400),
		tnSend("remove a group in use", "admin", "DELETE", groups+"/web", nil, 500).tnBefore(csAnswers(map[string]any{"DELETE /cluster/firewall/groups/web": PVERefusal{500, "Security group 'web' is not empty"}})),
	), append(fwRuleSteps("group", groups+"/web/rules"),
		tnSend("add a rule to an odd group", "admin", "POST", groups+"/a.b/rules", fwRule, 400),
		tnSend("change a rule of an odd group", "admin", "PUT", groups+"/a.b/rules/x", fwRule, 400),
		tnSend("remove a rule of an odd group", "admin", "DELETE", groups+"/a.b/rules/1", nil, 400),
		tnGet("groups, Proxmox is down", "admin", groups, 500).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		tnSend("add a rule, Proxmox is down", "admin", "POST", groups+"/web/rules", fwRule, 500),
		fwLost("groups, database lost", groups).tnBefore(breakPVE(Healthy)),
	)...)
}

// fwRuleSteps change the rules at an address in every way.
func fwRuleSteps(of, path string) []Step {
	return []Step{
		tnSend("add a rule to a "+of, "admin", "POST", path, obj{"type": "in", "action": "DROP", "enable": 0, "source": "+dc/admins", "dest": "10.0.0.1", "proto": "tcp", "dport": "22", "sport": "1024:65535", "macro": "SSH", "group": "g", "iface": "net0", "log": "info", "comment": "no", "pos": 3, "digest": "d1", "icmp-type": "any"}, 201),
		tnSend("add an empty rule to a "+of, "admin", "POST", path, obj{}, 201),
		tnSend("add an odd rule to a "+of, "admin", "POST", path, obj{"type": nil, "action": 1, "enable": nil, "source": "", "log": false, "pos": 0, "comment": 0}, 201),
		tnSend("add a rule to a "+of+" with texts", "admin", "POST", path, obj{"type": "in", "action": "ACCEPT", "enable": "0", "pos": "2"}, 201),
		tnRaw("add a rule to a "+of+" with broken JSON", "admin", "POST", path, `{"type"`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnSend("change a rule of a "+of, "admin", "PUT", path+"/1", obj{"type": "out", "action": "REJECT", "enable": 0, "source": "", "dest": "10.0.0.2", "log": "nolog", "comment": "", "group": "g", "digest": "d1"}, 200).cnAlso("proxmox.0.body.digest", fwSeen),
		tnSend("move a rule of a "+of, "admin", "PUT", path+"/1", obj{"moveto": 0}, 200),
		tnSend("change nothing of a rule of a "+of, "admin", "PUT", path+"/1", obj{"type": "", "enable": nil, "moveto": nil, "macro": nil}, 200),
		tnRaw("change a rule of a "+of+" with null", "admin", "PUT", path+"/1", `null`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnSend("change a rule of a "+of+" at an odd place", "admin", "PUT", path+"/-1", obj{"enable": 1}, 400),
		tnSend("change a rule of a "+of+" too far", "admin", "PUT", path+"/1234567890", obj{"enable": 1}, 400),
		tnSend("change a rule of a "+of+" that is not there", "admin", "PUT", path+"/7", obj{"enable": 1}, 500),
		tnSend("remove a rule of a "+of, "admin", "DELETE", path+"/1", nil, 200),
		tnSend("remove a rule of a "+of+" at an odd place", "admin", "DELETE", path+"/1a", nil, 400),
		tnSend("remove a rule of a "+of+" that is not there", "admin", "DELETE", path+"/7?digest=d1", nil, 500).cnAlso("proxmox.0.query.digest", fwSeen, "body.error", fwSeen, "database.audit_logs.added.0.error_message", fwSeen),
	}
}

// fwLevel reads and changes the options and rules of a cluster, node or guest.
func fwLevel(of, path string) []Step {
	return []Step{
		tnGet("options of a "+of, "admin", path, 200),
		tnGet("options of a "+of+", by name", "admin", path+"?type=options", 200),
		tnGet("rules of a "+of, "admin", path+"?type=rules", 200),
		tnGet("something else of a "+of, "admin", path+"?type=../options", 400),
		tnSend("set options of a "+of, "admin", "PUT", path, obj{"enable": 1, "policy_in": "DROP", "policy_out": "ACCEPT", "log_level_in": "info", "log_level_out": "nolog", "ebtables": 1, "digest": "o1"}, 200),
		tnSend("set empty options of a "+of, "admin", "PUT", path, obj{"enable": 0, "policy_in": "", "policy_out": nil}, 200),
		tnSend("set odd options of a "+of, "admin", "PUT", path, obj{"enable": "1", "policy_in": 5}, 200),
		tnSend("set no options of a "+of, "admin", "PUT", path, obj{}, 200),
		tnRaw("set options of a "+of+" with broken JSON", "admin", "PUT", path, `nope`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
	}
}

// fwSeen: Rules have only a position. Node dropped the digest, so when somebody
// else had moved the rules, it changed or removed another one than the user saw.
const fwSeen = "Go passes the digest of the list the user saw to Proxmox, which then refuses when the list has changed"

func fwRules() []Step {
	const (
		cluster = fwPath + "/cluster/{{conn}}"
		node    = fwPath + "/nodes/{{conn}}/pve1"
	)
	steps := append(tnStage(), fwLevel("cluster", cluster)...)
	steps[len(tnStage())].Before = fwAnswers
	steps = append(steps, tnSend("add a rule at the other address of a cluster", "admin", "POST", cluster, fwRule, 201))
	steps = append(steps, fwRuleSteps("cluster", cluster+"/rules")...)
	steps = append(steps, fwLevel("node", node)...)
	steps = append(steps,
		tnSend("add a rule at the other address of a node", "admin", "POST", node, fwRule, 201),
		tnSend("add a rule to a node", "admin", "POST", node+"/rules", fwRule, 201),
		tnSend("change a rule of a node", "admin", "PUT", node+"/rules/1", obj{"comment": "", "moveto": 3}, 200),
		tnSend("change a rule of a node at an odd place", "admin", "PUT", node+"/rules/x", obj{}, 400),
		tnSend("remove a rule of a node", "admin", "DELETE", node+"/rules/1", nil, 200),
	)
	for _, r := range []ndRoute{{"GET", "", nil}, {"PUT", "", fwOptions}, {"POST", "", fwRule}, {"POST", "/rules", fwRule}, {"PUT", "/rules/1", fwRule}, {"DELETE", "/rules/1", nil}} {
		steps = append(steps, tnSend("an odd node: "+r.method+" "+r.path, "admin", r.method, fwPath+"/nodes/{{conn}}/pve1%20x"+r.path, r.body, 400))
	}
	return append(steps,
		tnGet("options, none set", "admin", cluster, 200).tnBefore(csAnswers(map[string]any{"GET /cluster/firewall/options": nil, "GET /cluster/firewall/rules": nil})),
		tnGet("rules, none", "admin", cluster+"?type=rules", 200),
		tnGet("a node that is not there", "admin", fwPath+"/nodes/{{conn}}/pve9", 500),
		tnGet("a cluster that is down", "admin", cluster, 500).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		tnSend("set options of a cluster that is down", "admin", "PUT", cluster, fwOptions, 500),
		fwLost("a cluster, database lost", cluster).tnBefore(breakPVE(Healthy)),
	)
}

func fwGuests() []Step {
	const nics = fwGuest + "/nic-firewall"
	config := func(nets obj) func(testing.TB, *Side) {
		return csAnswers(map[string]any{"GET /nodes/pve1/qemu/100/config": nets})
	}
	steps := append(tnStage(), fwLevel("guest", fwGuest)...)
	steps[len(tnStage())].Before = fwAnswers
	steps = append(steps, tnSend("add a rule to a guest", "admin", "POST", fwGuest, fwRule, 201))
	for _, s := range fwRuleSteps("guest", fwGuest+"/rules") {
		if s.Method != "POST" {
			steps = append(steps, s)
		}
	}
	return append(steps,
		tnSend("turn the cards on", "admin", "PUT", nics, obj{"enable": true}, 200).tnBefore(config(obj{"net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0", "net1": "bridge=vmbr1,firewall=0,virtio=BC:24:11:00:00:02,tag=5,firewall=1", "net31": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:03,link_down", "net32": "virtio=x", "net2": 5, "netx": "a=b"})),
		tnSend("turn the cards off", "admin", "PUT", nics, obj{"enable": 0}, 200),
		tnSend("turn the cards without saying how", "admin", "PUT", nics, obj{}, 200),
		tnRaw("turn the cards with null", "admin", "PUT", nics, `null`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnSend("turn the cards of a guest without any", "admin", "PUT", nics, obj{"enable": true}, 200).tnBefore(config(obj{"name": "web"})),
		tnSend("turn the cards of a guest without a configuration", "admin", "PUT", nics, obj{"enable": true}, 200).tnBefore(config(nil)),
		tnGet("an odd type", "admin", fwPath+"/vms/{{conn}}/pve1/kvm/100", 400),
		tnGet("an odd node", "admin", fwPath+"/vms/{{conn}}/pve1%20/qemu/100", 400),
		tnGet("an odd number", "admin", fwPath+"/vms/{{conn}}/pve1/qemu/1x", 400),
		tnGet("a number Proxmox does not have", "admin", fwPath+"/vms/{{conn}}/pve1/qemu/0100", 500),
		tnSend("change a rule of guest 0", "admin", "PUT", fwPath+"/vms/{{conn}}/pve1/qemu/0/rules/1", obj{"enable": 1}, 500),
		tnGet("a guest of an unknown connection", "admin", fwPath+"/vms/nope/pve1/qemu/100", 404),
		tnGet("the log", "admin", fwGuest+"/log", 200).tnBefore(csAnswers(map[string]any{"GET /nodes/pve1/qemu/100/firewall/log": PVEPage{45, list{obj{"n": 1, "t": "no content"}}}})),
		tnGet("the log with a limit and a time", "admin", fwGuest+"/log?limit=0x10&since=1700000000&until=1.5", 200),
		tnGet("the log with odd values", "admin", fwGuest+"/log?limit=abc&since=abc&until=0", 200),
		tnGet("the first page of the log", "admin", fwGuest+"/log?page=0", 200),
		tnGet("the second page of the log", "admin", fwGuest+"/log?page=1&size=30&total=45", 200),
		tnGet("a page past the log", "admin", fwGuest+"/log?page=9&total=45", 200),
		tnGet("a page of odd size", "admin", fwGuest+"/log?page=x&size=0&total=-1", 200),
		tnGet("a page that is too large", "admin", fwGuest+"/log?page=0&size=9999&total=5000", 200),
		tnGet("new lines of the log", "admin", fwGuest+"/log?page=0&after=44&size=100", 200),
		tnGet("no log", "admin", fwGuest+"/log", 200).tnBefore(csAnswers(map[string]any{"GET /nodes/pve1/qemu/100/firewall/log": nil})),
		tnGet("the log, Proxmox is down", "admin", fwGuest+"/log?page=0", 500).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		tnSend("turn the cards on, Proxmox is down", "admin", "PUT", nics, obj{"enable": true}, 500),
		tnLost("a guest, database lost", "admin", fwGuest).tnBefore(breakPVE(Healthy)).tnBut("body.error", tnHidden),
	)
}

// fwTenant is the firewall as a tenant of virtual datacenters has it: that of
// its own guests, and the names of the provider's objects.
func fwTenant() []Step {
	other := fwPath + "/vms/{{conn}}/pve2/lxc/200"
	steps := append(tnStage("acme", "other"),
		tnGet("names of aliases", "acme", fwPath+"/aliases/{{conn}}", 200).tnBefore(ndDo(fwAnswers, tnSQL(tnAcmeVDC...))),
		tnGet("names of IP sets", "acme", fwPath+"/ipsets/{{conn}}", 200),
		tnGet("names of groups", "acme", fwPath+"/groups/{{conn}}", 200),
		tnGet("names for a tenant without a vDC there", "other", fwPath+"/aliases/{{conn}}", 404),
		tnGet("own guest", "acme", fwGuest, 200),
		tnGet("rules of the own guest", "acme", fwGuest+"?type=rules", 200),
		tnSend("add a rule to the own guest", "acme", "POST", fwGuest, fwRule, 201),
		tnSend("set options of the own guest", "acme", "PUT", fwGuest, fwOptions, 200),
		tnSend("change a rule of the own guest", "acme", "PUT", fwGuest+"/rules/1", obj{"enable": 0}, 200),
		tnSend("remove a rule of the own guest", "acme", "DELETE", fwGuest+"/rules/1", nil, 200),
		tnSend("turn the cards of the own guest on", "acme", "PUT", fwGuest+"/nic-firewall", obj{"enable": true}, 200),
		tnGet("log of the own guest", "acme", fwGuest+"/log", 200).tnBefore(csAnswers(map[string]any{"GET /nodes/pve1/qemu/100/firewall/log": list{obj{"n": 1, "t": "no content"}}})),
		tnGet("own guest named on another node", "acme", fwPath+"/vms/{{conn}}/pve2/qemu/100", 403),
		tnGet("own guest named with a zero", "acme", fwPath+"/vms/{{conn}}/pve1/qemu/0100", 404),
	)
	for _, r := range []ndRoute{{"GET", "", nil}, {"POST", "", fwRule}, {"PUT", "", fwOptions}, {"PUT", "/nic-firewall", obj{"enable": false}}, {"PUT", "/rules/1", fwRule}, {"DELETE", "/rules/1", nil}, {"GET", "/log", nil}} {
		steps = append(steps, tnSend("guest of someone else: "+r.method+" "+r.path, "acme", r.method, other+r.path, r.body, 404))
	}
	for _, r := range []ndRoute{{"GET", "", nil}, {"DELETE", "/rules/1", nil}} {
		steps = append(steps, tnSend("from another tenant: "+r.method+" "+r.path, "other", r.method, fwGuest+r.path, r.body, 404))
	}
	return append(steps,
		tnGet("own guest that is not found", "acme", fwGuest, 500).tnBefore(csAnswers(map[string]any{"GET /nodes/pve1/qemu/100/firewall/options": PVERefusal{500, "node pve1 cannot find guest 100"}})),
		tnGet("own guest, Proxmox is down", "acme", fwGuest, 503).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		tnSend("remove a rule, Proxmox is down", "acme", "DELETE", fwGuest+"/rules/1", nil, 503),
	)
}

func fwTokens() []Step {
	var steps []Step
	for _, r := range slices.Concat(fwObjectRoutes, fwRuleRoutes, fwGuestRoutes) {
		if r.method == "PUT" && r.path == "/ipsets/{{conn}}/admins" {
			continue // below
		}
		steps = append(steps, tnSend("writer "+r.method+" "+r.path, "", r.method, fwPath+r.path, r.body, 0).tnWith("writer"))
	}
	steps[0].Before = ndDo(fwAnswers, tnTokens("writer: firewall:write", "narrow: firewall:write", "reader: nodes:read", "blind: vms:read"), tnSQL(tnSecondConnection))
	to := func(name, token, method, path string, body any, status int) Step {
		return tnSend(name, "", method, fwPath+path, body, status).tnWith(token)
	}
	steps = append(steps,
		to("the token of a connection writes there", "narrow", "PUT", "/cluster/{{conn}}/rules/1", fwRule, 200),
		to("the token of a connection writes elsewhere", "narrow", "PUT", "/cluster/c-two/rules/1", fwRule, 403),
		to("the token of a connection reads elsewhere", "narrow", "GET", "/vms/c-two/pve1/qemu/100", nil, 403),
		to("a reader reads aliases", "reader", "GET", "/aliases/{{conn}}", nil, 200),
		to("a reader reads a guest", "reader", "GET", "/vms/{{conn}}/pve1/qemu/100?type=rules", nil, 200),
		to("a reader writes", "reader", "DELETE", "/aliases/{{conn}}/office", nil, 403),
		to("a token for something else", "blind", "GET", "/aliases/{{conn}}", nil, 403),
		to("comment an IP set", "writer", "PUT", "/ipsets/{{conn}}/admins", obj{"comment": "x"}, 0),
		to("an odd rule", "writer", "PUT", "/cluster/{{conn}}/rules/x", fwRule, 400),
	)
	for _, r := range fwViewRoutes {
		steps = append(steps, to("not for tokens: "+r.method+" "+r.path, "writer", r.method, r.path, r.body, 0))
	}
	return append(tnStage(), steps...)
}
