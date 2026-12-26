package harness

import (
	"strings"
	"testing"
)

func init() {
	scenarios["sdn-reads"] = csSDNReads()
	scenarios["sdn-zones"] = csSDNZones()
	scenarios["sdn-vnets"] = csSDNVNets()
	scenarios["sdn-managed"] = csSDNManaged()
	scenarios["sdn-access-reads"], scenarios["sdn-access-writes"] = csSDNAccess()
	scenarios["sdn-tokens"], licensed["sdn-tokens"] = csSDNTokens(), true
}

const (
	csOwnFault = "Node answers as if Proxmox had failed. The fault is in the server itself, and Go says so."

	csConn = "/api/v1/connections/{{conn}}"
	csSDN  = csConn + "/sdn"

	csFirst = "Go looks at what waits before it applies, so it asks a cluster that is down for that and sends no apply. The answer is the same."

	csTask = "UPID:pve1:00001234:00ABCDEF:65000000:reloadnetworkall::root@pam!harness:"
	csPerl = " at /usr/share/perl5/PVE/API2/Network/SDN/Zones.pm line 247.\n"
)

// csAnswers makes Proxmox answer several calls.
func csAnswers(answers map[string]any) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		for call, data := range answers {
			s.PVE.Answer(call, data)
		}
	}
}

// csAccess sends each request from people who may not make it. The tenant acme
// has a vDC on the cluster.
func csAccess(path string, routes []ndRoute, tenant int) []Step {
	var steps []Step
	for _, r := range routes {
		step := func(who, as string, status int) Step {
			return tnSend(who+" "+r.method+" "+r.path, as, r.method, path+r.path, r.body, status)
		}
		steps = append(steps, step("visitor", "", 401), step("no permission", "nobody", 403), step("on another connection", "elsewhere", 403), step("vDC tenant", "acme", tenant))
	}
	return steps
}

// csSDNAnswers has zones and networks in every state, and some that belong to
// something ProxCenter manages once csManaged has run.
var csSDNAnswers = csAnswers(map[string]any{
	"GET /cluster/sdn/zones": list{
		obj{"zone": "z1", "type": "simple", "ipam": "pve", "nodes": "pve1", "mtu": 1400, "dhcp": "dnsmasq", "digest": "ab"},
		obj{"zone": "zvlan", "type": "vlan", "bridge": "vmbr0", "state": "changed", "pending": obj{"bridge": "vmbr1"}},
		obj{"zone": "zqinq", "type": "qinq", "bridge": "vmbr0", "tag": 5},
		obj{"zone": "zacme", "type": "vxlan", "peers": "10.0.0.1,10.0.0.2"},
		obj{"zone": "vl1", "type": "vlan", "bridge": "vmbr0"},
		obj{"zone": "evz", "type": "evpn", "controller": "ec1", "vrf-vxlan": 7000},
		obj{"zone": "znew", "state": "new", "pending": obj{"type": "vxlan", "peers": "10.0.0.1"}},
		obj{"zone": "zgone", "type": "simple", "state": "deleted"},
	},
	"GET /cluster/sdn/vnets": list{
		obj{"vnet": "vn1", "zone": "z1", "type": "vnet", "alias": "lab"},
		obj{"vnet": "vn2", "zone": "zvlan", "tag": 5, "type": "vnet"},
		obj{"vnet": "vnew", "state": "new", "pending": obj{"zone": "vl1", "tag": 6}},
		obj{"vnet": "aa000001", "zone": "zacme", "tag": 7},
		obj{"vnet": "up0", "zone": "zvlan", "tag": 8},
		obj{"vnet": "ev1", "zone": "evz", "tag": 9},
	},
	"GET /cluster/sdn/controllers":                         list{obj{"controller": "ec1", "type": "evpn", "asn": 65000, "peers": "10.0.0.1"}},
	"GET /cluster/sdn/dns":                                 list{obj{"dns": "pdns", "type": "powerdns", "url": "http://10.0.0.5"}},
	"GET /cluster/sdn/ipams":                               list{obj{"ipam": "pve", "type": "pve"}, obj{"type": "netbox"}},
	"GET /cluster/sdn/ipams/pve/status":                    list{obj{"vmid": 100, "ip": "10.1.0.5", "mac": "BC:24:11:00:00:01"}},
	"GET /cluster/sdn/fabrics":                             obj{"fabrics": list{obj{"fabric": "f1", "protocol": "openfabric"}, obj{"subdir": "fabric"}}, "nodes": list{obj{"node_id": "pve1"}}},
	"GET /cluster/sdn/vnets/vn1/firewall/rules":            list{obj{"pos": 0, "action": "ACCEPT", "type": "forward"}},
	"GET /cluster/sdn/vnets/aa000001/firewall/rules":       nil,
	"GET /cluster/sdn/vnets/vn1/subnets":                   csSubnets,
	"GET /cluster/sdn/vnets/vn1/subnets/z1-10.1.0.0-24":    obj{"subnet": "z1-10.1.0.0-24", "cidr": "10.1.0.0/24", "gateway": "10.1.0.1"},
	"GET /cluster/sdn/vnets/vn1/subnets/z1-10.2.0.0-24":    obj{"state": "new", "pending": obj{"cidr": "10.2.0.0/24"}},
	"GET /cluster/sdn/vnets/vn1":                           obj{"vnet": "vn1", "zone": "z1", "type": "vnet"},
	"GET /cluster/sdn/vnets/vn2":                           obj{"vnet": "vn2", "zone": "zvlan", "tag": 5},
	"GET /cluster/sdn/vnets/vnew":                          obj{"vnet": "vnew", "pending": obj{"zone": "vl1"}},
	"GET /cluster/sdn/vnets/up0":                           obj{"vnet": "up0", "zone": "zvlan", "tag": 8},
	"GET /cluster/sdn/vnets/ev1":                           obj{"vnet": "ev1", "zone": "evz", "tag": 9},
	"GET /cluster/sdn/vnets/bare":                          obj{"vnet": "bare"},
	"GET /cluster/sdn/zones/z1":                            obj{"zone": "z1", "type": "simple"},
	"GET /cluster/sdn/zones/zvlan":                         obj{"zone": "zvlan", "type": "vlan"},
	"GET /cluster/sdn/zones/zqinq":                         obj{"zone": "zqinq", "type": "qinq"},
	"GET /nodes/pve1/network":                              list{obj{"iface": "vmbr0", "type": "bridge", "bridge_vlan_aware": 1}, obj{"iface": "ovs0", "type": "OVSBridge"}, obj{"iface": "nic0", "type": "eth"}, obj{"type": "bridge"}},
	"GET /nodes/pve2/network":                              list{obj{"iface": "vmbr0", "type": "bridge"}, obj{"iface": "ovs0", "type": "bridge"}},
	"POST /cluster/sdn/zones":                              nil,
	"PUT /cluster/sdn/zones/z1":                            nil,
	"DELETE /cluster/sdn/zones/z1":                         nil,
	"PUT /cluster/sdn/zones/zvlan":                         nil,
	"POST /cluster/sdn/vnets":                              nil,
	"PUT /cluster/sdn/vnets/vn1":                           nil,
	"PUT /cluster/sdn/vnets/vn2":                           nil,
	"DELETE /cluster/sdn/vnets/vn1":                        nil,
	"PUT /cluster/sdn/vnets/up0":                           nil,
	"POST /cluster/sdn/vnets/vn1/subnets":                  nil,
	"POST /cluster/sdn/vnets/up0/subnets":                  nil,
	"PUT /cluster/sdn/vnets/vn1/subnets/z1-10.1.0.0-24":    nil,
	"PUT /cluster/sdn/vnets/vn1/subnets/z1-10.2.0.0-24":    nil,
	"DELETE /cluster/sdn/vnets/vn1/subnets/z1-10.1.0.0-24": nil,
	"PUT /cluster/sdn":                                     csTask,
})

var csSettled = ngSettled("GET /cluster/sdn/zones", "GET /cluster/sdn/vnets", "GET /cluster/sdn/vnets/vn1/subnets")

var csSubnets = list{
	obj{"id": "z1-10.1.0.0-24", "subnet": "z1-10.1.0.0-24", "cidr": "10.1.0.0/24", "gateway": "10.1.0.1", "snat": 1, "dhcp-range": list{"start-address=10.1.0.10,end-address=10.1.0.20", obj{"start-address": "10.1.0.30", "end-address": "10.1.0.40"}, "odd", obj{}}, "dnszoneprefix": "lab"},
	obj{"id": "z1-10.2.0.0-24", "state": "new", "pending": obj{"cidr": "10.2.0.0/24", "snat": "0", "gateway": "10.2.0.1"}},
	obj{"subnet": "z1-10.3.0.0-24", "cidr": "10.3.0.0/24", "state": "changed", "gateway": "10.3.0.1", "pending": obj{"gateway": "10.3.0.2", "dhcp-range": "none"}},
}

// csResources has the state of the zones on each node, as Proxmox VE 9 and 8
// list it.
var csResources = list{
	obj{"type": "network", "network-type": "zone", "network": "zacme", "node": "pve2", "status": "available"},
	obj{"type": "network", "network-type": "zone", "network": "z1", "node": "pve1", "status": "available"},
	obj{"type": "network", "network-type": "zone", "network": "localnetwork", "node": "pve1", "status": "available"},
	obj{"type": "network", "network-type": "fabric", "network": "f1", "node": "pve1", "status": "available"},
	obj{"type": "sdn", "sdn": "zvlan", "node": "pve2", "status": "pending"},
	obj{"type": "sdn", "sdn": "zacme", "node": "pve1", "status": "error"},
	obj{"type": "sdn", "sdn": "zvlan", "node": "pve1"},
	obj{"type": "sdn", "node": "pve1", "status": "ok"}, obj{"type": "sdn", "sdn": "z1"}, nil,
}

// csManaged makes ProxCenter the owner of the zones zacme, vl1 and evz and of
// the network aa000001, and gives the network up0 to the vDC of acme.
var csManaged = tnSQL(append(append([]string{}, tnAcmeVDC...),
	`DELETE FROM vdc_nodes WHERE id = 'vn2'`,
	`UPDATE vdcs SET sdn_zone_name = 'zacme' WHERE id = 'v-acme'`,
	`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, zone_name) VALUES ('n1', 'v-acme', 'aa000001', 'front', 7, 'vxlan', 'zacme')`,
	`INSERT INTO vdc_shared_bridges (id, vdc_id, bridge) VALUES ('sb1', 'v-acme', 'up0'), ('sb2', 'v-acme', 'aa000001')`,
	`INSERT INTO sdn_vlan_zones (id, connection_id, bridge, zone_name) VALUES ('sz', '{{conn}}', 'vmbr0', 'vl1')`,
	`INSERT INTO sdn_evpn_zones (id, name, zone_name, vrf_vxlan, vni_start, vni_end) VALUES ('ez', 'Shared', 'evz', 7000, 7001, 7009)`,
	`INSERT INTO sdn_evpn_zone_members (id, zone_id, connection_id, controller) VALUES ('em', 'ez', '{{conn}}', 'ec1')`)...)

func csSDNReads() []Step {
	get := func(name, as, path string, status int) Step { return tnGet(name, as, csSDN+path, status) }
	refuse := func(call string, status int, message string) func(testing.TB, *Side) {
		return tnAnswer(call, PVERefusal{status, message})
	}
	steps := append(tnStage("acme", "other"),
		get("zones", "admin", "/zones", 200).tnBefore(csSDNAnswers),
		get("networks", "admin", "/vnets", 200),
		get("controllers", "admin", "/controllers", 200),
		get("name servers", "admin", "/dns", 200),
		get("address managers", "admin", "/ipams", 200),
		get("addresses", "admin", "/ipams/pve/status", 200),
		get("addresses of an unknown manager", "admin", "/ipams/none/status", 502),
		get("fabrics", "admin", "/fabrics", 200),
		get("fabrics as a list", "admin", "/fabrics", 200).tnBefore(tnAnswer("GET /cluster/sdn/fabrics", list{obj{"subdir": "fabric"}, obj{"fabric": "f2"}, nil})),
		get("fabrics of an older Proxmox", "admin", "/fabrics", 200).tnBefore(refuse("GET /cluster/sdn/fabrics", 404, "no such path")),
		get("fabrics refused", "admin", "/fabrics", 502).tnBefore(refuse("GET /cluster/sdn/fabrics", 403, "Permission check failed")),
		get("status", "admin", "/status", 200).tnBefore(tnAnswer("GET /cluster/resources", csResources)),
		get("rules of a network", "admin", "/vnets/vn1/firewall/rules", 200),
		get("rules of an unknown network", "admin", "/vnets/nope/firewall/rules", 502),
		get("subnets", "admin", "/vnets/vn1/subnets", 200),
		get("subnets of a wrong name", "admin", "/vnets/Not-good/subnets", 400),
		get("subnets of an unknown network", "admin", "/vnets/nope/subnets", 400),
		get("choices for a zone", "admin", "/zone-options", 200),
		get("choices without the network of a node", "admin", "/zone-options", 200).tnBefore(ndDo(tnSilent("GET /nodes/pve2/network", "GET /cluster/status"), tnAnswer("GET /nodes", list{pveNode("pve2"), pveNode("pve1"), obj{"node": "pve10", "status": "offline"}, obj{}}))),
		tnGet("zones of an unknown connection", "admin", "/api/v1/connections/nope/sdn/zones", 502),
		tnGet("subnets on an unknown connection", "admin", "/api/v1/connections/nope/sdn/vnets/vn1/subnets", 502),
		get("zones as a tenant without a vDC", "other", "/zones", 502),

		get("zones as a tenant", "acme", "/zones", 200).tnBefore(csManaged),
		get("networks as a tenant", "acme", "/vnets", 200),
		get("controllers as a tenant", "acme", "/controllers", 200),
		get("name servers as a tenant", "acme", "/dns", 200),
		get("address managers as a tenant", "acme", "/ipams", 200),
		get("addresses as a tenant", "acme", "/ipams/pve/status", 200),
		get("fabrics as a tenant", "acme", "/fabrics", 200),
		get("status as a tenant", "acme", "/status", 200),
		get("rules of the own network", "acme", "/vnets/aa000001/firewall/rules", 200),
		get("rules of another network as a tenant", "acme", "/vnets/vn1/firewall/rules", 404),
		get("subnets as a tenant", "acme", "/vnets/aa000001/subnets", 403),
		get("choices for a zone as a tenant", "acme", "/zone-options", 403),
		tnGet("zones of the own cluster", "other", "/api/v1/connections/c-msp/sdn/zones", 200).tnBefore(tnSQL(ndMSP...)),
		tnGet("subnets on the own cluster", "other", "/api/v1/connections/c-msp/sdn/vnets/vn1/subnets", 200),

		get("nothing to show", "admin", "/zones", 200).tnBefore(csAnswers(map[string]any{"GET /cluster/sdn/zones": nil, "GET /cluster/sdn/vnets": nil, "GET /cluster/sdn/controllers": nil, "GET /cluster/sdn/dns": nil, "GET /cluster/sdn/ipams": nil,
			"GET /cluster/sdn/ipams/pve/status": nil, "GET /cluster/sdn/fabrics": nil, "GET /cluster/sdn/vnets/vn1/subnets": nil, "GET /version": obj{"release": "8.4"}, "GET /cluster/resources": nil})),
		get("no networks", "admin", "/vnets", 200), get("no controllers", "admin", "/controllers", 200), get("no name servers", "admin", "/dns", 200), get("no address managers", "admin", "/ipams", 200),
		get("no fabrics", "admin", "/fabrics", 200), get("no subnets", "admin", "/vnets/vn1/subnets", 200), get("status of nothing", "admin", "/status", 200),
		get("zones while Proxmox is down", "admin", "/zones", 502).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		get("status while Proxmox is down", "admin", "/status", 200),
		get("choices while Proxmox is down", "admin", "/zone-options", 502),
		get("addresses while Proxmox is down", "admin", "/ipams/pve/status", 502),
		tnLost("networks without a database", "admin", csSDN+"/vnets").tnBut("status", csOwnFault, "body.error", tnHidden),
		tnLost("subnets without a database", "admin", csSDN+"/vnets/vn1/subnets").tnBut("status", csOwnFault, "body.error", tnHidden),
	)
	return steps
}

func csSDNZones() []Step {
	const path = csSDN + "/zones"
	post := func(name string, body any, status int) Step { return tnSend(name, "admin", "POST", path, body, status) }
	put := func(name, zone string, body any, status int) Step {
		return tnSend(name, "admin", "PUT", path+"/"+zone, body, status)
	}
	remove := func(name, zone string, status int) Step {
		return tnSend(name, "admin", "DELETE", path+"/"+zone, nil, status)
	}
	return append(tnStage(),
		post("add a simple zone", obj{"zone": " lab1 ", "type": "simple", "nodes": list{"pve1", " pve2", "pve1", ""}, "mtu": "1400", "ipam": " pve ", "dhcp": true}, 201).tnBefore(csSDNAnswers),
		post("add a plain zone", obj{"zone": "lab2", "type": "simple", "nodes": "", "mtu": nil, "dhcp": "dnsmasq "}, 201),
		post("add a VLAN zone", obj{"zone": "lab3", "type": "vlan", "bridge": " vmbr0 ", "nodes": "pve1; pve2"}, 201),
		post("add a VXLAN zone", obj{"zone": "lab4", "type": "vxlan", "peers": "10.0.0.1, 10.0.0.2 fd00::1 10.0.0.1", "mtu": 1450}, 201),
		post("an EVPN zone", obj{"zone": "lab5", "type": "evpn"}, 400),
		post("a zone without a type", obj{"zone": "lab5"}, 400),
		post("a wrong name", obj{"zone": "Lab-5", "type": "simple"}, 400),
		post("no name", obj{"type": "simple"}, 400),
		post("a wrong node", obj{"zone": "lab5", "type": "simple", "nodes": list{"pve1", "no node"}}, 400),
		post("a wrong MTU", obj{"zone": "lab5", "type": "simple", "mtu": 100}, 400),
		post("an MTU that is a text", obj{"zone": "lab5", "type": "simple", "mtu": "much"}, 400),
		post("a wrong address manager", obj{"zone": "lab5", "type": "simple", "ipam": "a b"}, 400),
		post("DHCP without an address manager", obj{"zone": "lab5", "type": "simple", "dhcp": true}, 400),
		post("DHCP on a VLAN zone", obj{"zone": "lab5", "type": "vlan", "bridge": "vmbr0", "dhcp": true}, 400),
		post("no bridge", obj{"zone": "lab5", "type": "vlan"}, 400),
		post("no peers", obj{"zone": "lab5", "type": "vxlan", "peers": list{}}, 400),
		post("a wrong peer", obj{"zone": "lab5", "type": "vxlan", "peers": list{"10.0.0.300"}}, 400),
		post("a list", list{obj{"zone": "lab5"}}, 400),
		tnRaw("broken JSON", "admin", "POST", path, "{", 400),
		tnRaw("null", "admin", "POST", path, "null", 400),
		post("a zone Proxmox refuses", obj{"zone": "z1", "type": "simple"}, 400).tnBefore(tnAnswer("POST /cluster/sdn/zones", PVERefusal{500, "create sdn zone object failed: sdn zone object ID 'z1' already defined" + csPerl})),
		post("a zone Proxmox does not find", obj{"zone": "z1", "type": "simple"}, 404).tnBefore(tnAnswer("POST /cluster/sdn/zones", PVERefusal{404, "no such file"})),
		post("a node that does not answer", obj{"zone": "z1", "type": "simple"}, 502).tnBefore(tnAnswer("POST /cluster/sdn/zones", PVERefusal{595, "No route to host"})),
		put("change a simple zone", "z1", obj{"mtu": "", "nodes": nil, "ipam": "pve"}, 200),
		put("change everything", "z1", obj{"mtu": 9000, "nodes": list{"pve1"}, "ipam": "pve", "dhcp": "dnsmasq", "type": "vxlan"}, 200),
		put("change a VLAN zone", "zvlan", obj{"bridge": "vmbr1"}, 200),
		put("change a VLAN zone without a bridge", "zvlan", obj{"mtu": 1400}, 400),
		put("change a zone of another type", "zqinq", obj{}, 400),
		put("change an unknown zone", "zz", obj{}, 400),
		put("change a wrong name", "Not-good", obj{}, 400),
		tnRaw("change with broken JSON", "admin", "PUT", path+"/z1", "{", 400),
		remove("delete a zone", "z1", 200),
		remove("delete a wrong name", "a%2F..%2Fb", 400),
		remove("delete a zone in use", "zvlan", 400).tnBefore(tnAnswer("DELETE /cluster/sdn/zones/zvlan", PVERefusal{500, "delete sdn zone object failed: zone zvlan is used by vnet vn2" + csPerl})),
		tnSend("add on an unknown connection", "admin", "POST", "/api/v1/connections/nope/sdn/zones", obj{"zone": "lab5", "type": "simple"}, 502),
		looked(tnSend("apply", "admin", "POST", csSDN+"/apply", nil, 200).tnBefore(csSettled)),
		tnSend("apply on an unknown connection", "admin", "POST", "/api/v1/connections/nope/sdn/apply", nil, 502),
		looked(tnSend("apply that Proxmox refuses", "admin", "POST", csSDN+"/apply", nil, 502).tnBefore(tnAnswer("PUT /cluster/sdn", PVERefusal{500, "cfs-lock 'domain-sdn' error: got lock request timeout\n"}))),
		post("add while Proxmox is down", obj{"zone": "lab6", "type": "simple"}, 502).tnBefore(breakPVE(Down)),
		remove("delete while Proxmox is down", "z1", 502),
		tnSend("apply while Proxmox is down", "admin", "POST", csSDN+"/apply", nil, 502).tnBut("proxmox", csFirst),
	)
}

func csSDNVNets() []Step {
	const path = csSDN + "/vnets"
	post := func(name string, body any, status int) Step { return tnSend(name, "admin", "POST", path, body, status) }
	put := func(name, vnet string, body any, status int) Step {
		return tnSend(name, "admin", "PUT", path+"/"+vnet, body, status)
	}
	subnet := func(name, method, id string, body any, status int) Step {
		return tnSend(name, "admin", method, path+"/vn1/subnets"+id, body, status)
	}
	const known = "/z1-10.1.0.0-24"
	return append(tnStage(),
		post("add a network", obj{"vnet": " web ", "zone": " z1 ", "alias": " Front (1) "}, 201).tnBefore(csSDNAnswers),
		post("add a VLAN network", obj{"vnet": "lan", "zone": "zvlan", "tag": "12", "vlanaware": "1"}, 201),
		post("add a network to a staged zone", obj{"vnet": "vx1", "zone": "znew", "tag": 5000}, 201),
		post("a network of a zone to be removed", obj{"vnet": "web", "zone": "zgone"}, 400),
		post("a network of an unknown zone", obj{"vnet": "web", "zone": "none"}, 400),
		post("a network without a zone", obj{"vnet": "web"}, 400),
		post("a wrong name", obj{"vnet": "Web", "zone": "z1"}, 400),
		post("a wrong alias", obj{"vnet": "web", "zone": "z1", "alias": "a\"b"}, 400),
		post("no tag", obj{"vnet": "web", "zone": "zvlan"}, 400),
		post("a wrong VLAN tag", obj{"vnet": "web", "zone": "zvlan", "tag": 5000}, 400),
		post("a wrong VNI", obj{"vnet": "web", "zone": "znew", "tag": 1.5}, 400),
		post("a tag on a simple zone", obj{"vnet": "web", "zone": "z1", "tag": 5}, 400),
		post("VLANs on an EVPN zone", obj{"vnet": "web", "zone": "evz", "tag": 5, "vlanaware": true}, 400),
		tnRaw("broken JSON", "admin", "POST", path, "{", 400),
		put("change a network", "vn1", obj{"alias": ""}, 200),
		put("change a VLAN network", "vn2", obj{"alias": "lan", "tag": 6, "vlanaware": 1}, 200),
		put("change without a tag", "vn2", obj{"alias": "lan"}, 400),
		put("change a network without a zone", "bare", obj{}, 400),
		put("change an unknown network", "nope", obj{}, 400),
		put("change a wrong name", "Not-good", obj{}, 400),
		tnRaw("change with broken JSON", "admin", "PUT", path+"/vn1", "[]", 400),
		subnet("add a subnet", "POST", "", obj{"cidr": " 10.9.0.77/24 ", "gateway": " 10.9.0.1", "snat": 1, "dhcpRanges": list{obj{"start": "10.9.0.10", "end": "10.9.0.20"}, " 10.9.0.30 - 10.9.0.40", "", obj{}}, "dnszoneprefix": "lab.example"}, 201),
		subnet("add a plain subnet", "POST", "", obj{"cidr": "FD00:0:0::5/64", "dhcpRanges": "fd00::1-fd00::9;"}, 201),
		subnet("a wrong CIDR", "POST", "", obj{"cidr": "10.9.0.0/33"}, 400),
		subnet("no CIDR", "POST", "", obj{}, 400),
		subnet("a gateway outside the subnet", "POST", "", obj{"cidr": "10.9.0.0/24", "gateway": "10.8.0.1"}, 400),
		subnet("SNAT without a gateway", "POST", "", obj{"cidr": "10.9.0.0/24", "snat": true}, 400),
		subnet("a wrong range", "POST", "", obj{"cidr": "10.9.0.0/24", "dhcpRanges": "10.9.0.1"}, 400),
		subnet("a range outside the subnet", "POST", "", obj{"cidr": "10.9.0.0/24", "dhcpRanges": list{"10.9.0.1-10.9.1.5"}}, 400),
		subnet("a wrong DNS prefix", "POST", "", obj{"cidr": "10.9.0.0/24", "dnszoneprefix": "a..b"}, 400),
		subnet("add with broken JSON", "POST", "", 5, 400),
		subnet("change a subnet", "PUT", known, obj{"gateway": "10.1.0.2", "dhcpRanges": list{"10.1.0.5-10.1.0.6"}}, 200),
		subnet("clear a subnet", "PUT", known, obj{"cidr": "10.5.0.0/16"}, 200),
		subnet("change a staged subnet", "PUT", "/z1-10.2.0.0-24", obj{"gateway": "10.2.0.9", "snat": "1", "dnszoneprefix": "x"}, 200),
		subnet("change with a gateway outside", "PUT", known, obj{"gateway": "10.2.0.9"}, 400),
		subnet("change a wrong name", "PUT", "/nope", obj{}, 400),
		subnet("change an unknown subnet", "PUT", "/z1-10.4.0.0-24", obj{}, 400),
		subnet("delete a subnet", "DELETE", known, nil, 200),
		subnet("delete a wrong name", "DELETE", "/z1", nil, 400),
		subnet("delete a subnet in use", "DELETE", "/z1-10.2.0.0-24", nil, 400).tnBefore(tnAnswer("DELETE /cluster/sdn/vnets/vn1/subnets/z1-10.2.0.0-24", PVERefusal{500, "cannot delete subnet '10.2.0.0/24', not empty" + csPerl})),
		tnSend("delete a network", "admin", "DELETE", path+"/vn1", nil, 200),
		tnSend("delete an unknown network", "admin", "DELETE", path+"/nope", nil, 400),
		tnSend("change on an unknown connection", "admin", "PUT", "/api/v1/connections/nope/sdn/vnets/vn1", obj{}, 502),
		post("add while Proxmox is down", obj{"vnet": "web", "zone": "z1"}, 502).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		put("change while Proxmox is down", "vn1", obj{}, 502),
		subnet("delete a subnet while Proxmox is down", "DELETE", known, nil, 502),
	)
}

// csSDNManaged is about what the tab of the cluster may not touch.
func csSDNManaged() []Step {
	send := func(name, method, path string, body any, status int) Step {
		return tnSend(name, "admin", method, csSDN+path, body, status)
	}
	steps := append(tnStage(),
		send("zones", "GET", "/zones", nil, 200).tnBefore(ndDo(csSDNAnswers, csManaged)),
		send("networks", "GET", "/vnets", nil, 200),
		send("add a managed zone", "POST", "/zones", obj{"zone": "zacme", "type": "simple"}, 409),
		send("change the zone of a vDC", "PUT", "/zones/zacme", obj{}, 409),
		send("delete the zone of a VLAN pool", "DELETE", "/zones/vl1", nil, 409),
		send("delete a shared EVPN zone", "DELETE", "/zones/evz", nil, 409),
		send("add a managed network", "POST", "/vnets", obj{"vnet": "aa000001", "zone": "z1"}, 409),
		send("add a network named as an uplink", "POST", "/vnets", obj{"vnet": "up0", "zone": "z1"}, 409),
		send("add a network to a managed zone", "POST", "/vnets", obj{"vnet": "web", "zone": "evz", "tag": 5}, 409),
		send("change a managed network", "PUT", "/vnets/aa000001", obj{}, 409),
		send("change an uplink", "PUT", "/vnets/up0", obj{"tag": 8}, 200),
		send("delete an uplink", "DELETE", "/vnets/up0", nil, 409),
		send("delete a network of a managed zone", "DELETE", "/vnets/ev1", nil, 409),
		send("change a staged network of a managed zone", "PUT", "/vnets/vnew", obj{}, 409),
		send("add a subnet to a managed network", "POST", "/vnets/aa000001/subnets", obj{"cidr": "10.0.0.0/24"}, 409),
		send("add a subnet to an uplink", "POST", "/vnets/up0/subnets", obj{"cidr": "10.0.0.0/24"}, 201),
		send("change a subnet of a managed zone", "PUT", "/vnets/ev1/subnets/evz-10.0.0.0-24", obj{}, 409),
		send("delete a subnet of a managed network", "DELETE", "/vnets/aa000001/subnets/zacme-10.0.0.0-24", nil, 409),
	)
	return steps
}

func csSDNAccess() (reads, writes []Step) {
	zone, vnet, subnet := obj{"zone": "lab", "type": "simple"}, obj{"vnet": "web", "zone": "z1"}, obj{"cidr": "10.0.0.0/24"}
	reads, writes = tnStage("nobody", "elsewhere", "acme"), tnStage("nobody", "elsewhere", "acme")
	first := len(reads)
	reads = append(reads, csAccess(csSDN, []ndRoute{
		{"GET", "/controllers", nil}, {"GET", "/dns", nil}, {"GET", "/fabrics", nil}, {"GET", "/ipams", nil}, {"GET", "/ipams/pve/status", nil}, {"GET", "/status", nil}, {"GET", "/vnets", nil}, {"GET", "/zones", nil},
	}, 200)...)
	reads = append(reads, csAccess(csSDN, []ndRoute{{"GET", "/vnets/vn1/subnets", nil}, {"GET", "/zone-options", nil}}, 403)...)
	reads = append(reads, csAccess(csSDN, []ndRoute{{"GET", "/vnets/vn1/firewall/rules", nil}}, 404)...)
	writes = append(writes, csAccess(csSDN, []ndRoute{
		{"POST", "/apply", nil}, {"POST", "/zones", zone}, {"PUT", "/zones/z1", zone}, {"DELETE", "/zones/z1", nil}, {"POST", "/vnets", vnet}, {"PUT", "/vnets/vn1", vnet}, {"DELETE", "/vnets/vn1", nil},
		{"POST", "/vnets/vn1/subnets", subnet}, {"PUT", "/vnets/vn1/subnets/z1-10.1.0.0-24", subnet}, {"DELETE", "/vnets/vn1/subnets/z1-10.1.0.0-24", nil},
	}, 403)...)
	reads[first].Before, writes[first].Before = ndDo(csSDNAnswers, csManaged), ndDo(csSDNAnswers, csManaged)
	return reads, writes
}

func csSDNTokens() []Step {
	send := func(name, token, method, path string, status int) Step {
		return tnSend(name, "", method, path, nil, status).tnWith(token)
	}
	const apply = csSDN + "/apply"
	return append(tnStage(),
		looked(send("apply", "writer", "POST", apply, 200).tnBefore(ndDo(csSDNAnswers, csSettled, tnTokens("writer: network:write", "narrow: network:write", "reader: vdcs:read"), tnSQL(tnSecondConnection)))),
		looked(send("apply on the connection of the token", "narrow", "POST", apply, 200)),
		send("apply where the token does not reach", "narrow", "POST", strings.ReplaceAll(apply, "{{conn}}", "c-two"), 403),
		send("apply with a token that reads", "reader", "POST", apply, 403),
		send("apply on an unknown connection", "writer", "POST", strings.ReplaceAll(apply, "{{conn}}", "nope"), 403),
		send("read zones", "writer", "GET", csSDN+"/zones", 401),
		send("add a zone", "writer", "POST", csSDN+"/zones", 401),
	)
}
