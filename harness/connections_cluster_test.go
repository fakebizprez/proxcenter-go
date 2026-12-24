package harness

import (
	"strings"
	"testing"
	"time"
)

func init() {
	time.Local = time.UTC // for every scenario, because Node runs in UTC here
	for name, steps := range map[string][]Step{
		"cluster-reads": clusterReads(), "cluster-pools": clusterPools(), "cluster-networks": clusterNetworks(),
		"cluster-guests": clusterGuests(), "cluster-metrics": clusterMetrics(), "cluster-replication": clusterReplication(), "cluster-restore": clusterRestore(),
	} {
		scenarios[name], licensed[name] = steps, true
	}
}

// cnPort is for an answer with the port of the cluster.
func (s Step) cnPort() Step {
	const why = "The stand-in for Proxmox gets another port each time."
	return s.tnBut("body.data.port", why, "body.data.targetEndpointFormat", why)
}

func clusterReads() []Step {
	steps := cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia")
	var refusals []Step
	for _, path := range []string{"version", "fingerprint", "firewall/aliases", "firewall/groups", "firewall/ipset", "firewall/options", "firewall/rules"} {
		refusals = append(refusals, cnRefused(path, "GET", cnConn+"/"+path, nil)...)
		refusals = append(refusals, tnGet(path+" as a tenant with a vDC", "acme", cnConn+"/"+path, 404))
	}
	refusals[0].Before = tnSQL(tnAcmeVDC...)
	const ceph = cnConn + "/detect-ceph"
	return cnJoin(steps, refusals,
		tnGet("version", "scoped", cnConn+"/version", 200),
		tnGet("version as another tenant", "mia", cnConn+"/version", 500),
		tnGet("version of an unknown one", "admin", cnConns+"/nope/version", 500),
		tnGet("firewall as a viewer of connections", "viewer", cnConn+"/firewall/rules", 403),
		tnGet("fingerprint of one that shows none", "viewer", cnConn+"/fingerprint", 200).cnPort(),
		tnGet("fingerprint from the list of nodes", "admin", cnConn+"/fingerprint", 200).tnBefore(cnPVE("GET /cluster/config/nodes", list{obj{"name": "pve1"}, obj{"name": "pve2", "pve_fp": "BB:CC"}})).cnPort(),
		tnGet("fingerprint from the nodes of a join", "admin", cnConn+"/fingerprint", 200).tnBefore(cnPVE("GET /cluster/config/join", obj{"nodelist": list{obj{"name": "pve1", "pve_fp": "AA:BB"}}})).cnPort(),
		tnGet("fingerprint from a join", "admin", cnConn+"/fingerprint", 200).tnBefore(cnPVE("GET /cluster/config/join", obj{"fingerprint": "CC:DD", "nodelist": list{obj{"name": "pve1", "pve_fp": "AA:BB"}}})).cnPort(),
		tnGet("fingerprint of one that is off", "admin", cnConns+"/c-two/fingerprint", 200).tnBefore(tnSQL(tnSecondConnection, `UPDATE "Connection" SET "baseUrl" = 'https://127.0.0.1:1' WHERE id = 'c-two'`)),
		tnGet("aliases that cannot be read", "admin", cnConn+"/firewall/aliases", 500),
		tnGet("aliases", "admin", cnConn+"/firewall/aliases", 200).tnBefore(cnPVE("GET /cluster/firewall/aliases", list{obj{"name": "office", "cidr": "10.0.0.0/8"}}, "GET /cluster/firewall/groups", nil,
			"GET /cluster/firewall/ipset", obj{"odd": 1}, "GET /cluster/firewall/options", nil, "GET /cluster/firewall/rules", list{obj{"pos": 0, "type": "in", "action": "DROP"}})),
		tnGet("groups", "admin", cnConn+"/firewall/groups", 200),
		tnGet("IP sets", "admin", cnConn+"/firewall/ipset", 200),
		tnGet("options", "admin", cnConn+"/firewall/options", 200),
		tnGet("options that are set", "scoped", cnConn+"/firewall/options", 200).tnBefore(cnPVE("GET /cluster/firewall/options", obj{"enable": 1})),
		tnGet("rules", "admin", cnConn+"/firewall/rules", 200),
		cnRefused("look for Ceph", "POST", ceph, nil),
		tnSend("look for Ceph as a viewer", "viewer", "POST", ceph, nil, 403),
		tnSend("look for Ceph as a tenant with a vDC", "acme", "POST", ceph, nil, 404),
		tnSend("look for Ceph as another tenant", "mia", "POST", ceph, nil, 404),
		tnSend("look for Ceph and find none", "scoped", "POST", ceph, nil, 200),
		tnSend("look for Ceph and find it", "admin", "POST", ceph, nil, 200).tnBefore(cnPVE("GET /nodes/pve1/ceph/status", obj{"health": obj{}})),
		tnSend("look for Ceph while Proxmox is down", "admin", "POST", ceph, nil, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("version while Proxmox is down", "admin", cnConn+"/version", 500),
		tnGet("fingerprint while Proxmox is down", "admin", cnConn+"/fingerprint", 200).cnPort(),
		tnLost("the database is lost", "admin", cnConn+"/version").tnBut("status", cnUnchecked, "body", "Follows from the status."),
	)
}

func clusterPools() []Step {
	const path, odd = cnConn + "/pools", cnConns + "/{{oddly}}/pools"
	steps := cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia")
	send := func(name, as, method string, body any, status int) Step {
		return tnSend(name, as, method, path, body, status)
	}
	pool := obj{"poolid": "apps"}
	refusal := func(status int, body string) cnAnswer { return cnAnswer{status, body, ""} }
	return cnJoin(steps,
		cnAddOdd(map[string]cnAnswer{
			"POST /pools": refusal(400, `{"message": "create pool failed: pool 'apps' already exists\n", "data": null}`), "PUT /pools": refusal(501, `{"message": "Method 'PUT /pools' not implemented"}`), "DELETE /pools": refusal(501, ``),
			"PUT /pools/apps": refusal(200, `{"data": null}`), "DELETE /pools/apps": refusal(500, `{"message": "delete pool failed", "errors": {"poolid": "pool 'apps' is not empty"}}`), "DELETE /pools/old": refusal(200, `{"data": null}`),
			"GET /pools": refusal(200, `{"data": [{"poolid": "apps"}, {"poolid": "gone"}]}`), "GET /pools?poolid=apps": refusal(400, `{"errors": {"poolid": "property is not defined in schema"}}`), "GET /pools?poolid=gone": refusal(500, `broken`),
			"GET /pools/apps": refusal(200, `{"data": {"members": [{"type": "qemu", "vmid": 100, "node": "pve1"}]}}`),
		}),
		tnGet("list that cannot be read", "admin", path, 500).tnBefore(cnAll(tnSQL(append(append([]string{}, tnAcmeVDC...), `INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-own', 'globex', '{{conn}}', 'Theirs', 'theirs', 'vdc-theirs')`)...), tnTokens("reader: nodes:read", "writer: pools:write", "narrow: nodes:read", "stranger: tenants:read"))),
		tnGet("list", "admin", path, 200).tnBefore(cnPVE("GET /pools", list{
			obj{"poolid": "apps", "comment": "Our apps", "members": list{
				obj{"type": "qemu", "vmid": 100, "node": "pve1", "name": "web", "status": "running", "template": 1}, obj{"type": "lxc", "vmid": "20", "node": "pve2"}, obj{"type": "storage", "storage": "nfs", "node": "pve1", "plugintype": "nfs", "shared": 1},
				obj{"type": "storage", "storage": "local", "node": "pve1"}, obj{"type": "storage", "storage": "nfs", "node": "pve2"}, obj{"type": "odd"}}},
			obj{"poolid": "infra"}, obj{"poolid": "vdc-theirs", "comment": ""}, obj{"poolid": "apps/nested"}})),
		cnRefused("list", "GET", path, nil),
		tnGet("list with a grant on it", "scoped", path, 200),
		tnGet("list as another tenant", "mia", path, 500),
		tnGet("list as a tenant with a vDC", "acme", path, 200),
		tnGet("list with a grant on a pool", "member", path, 403).tnBut("status", cnCache, "body", cnCache, "proxmox", cnCache),
		tnGet("members", "admin", path+"?poolid=apps", 200),
		tnGet("members as a tenant with a vDC", "acme", path+"?poolid=apps", 200),
		tnGet("members of the pool of another tenant", "acme", path+"?poolid=infra", 404),
		tnGet("members of an unknown pool", "admin", path+"?poolid=nope", 404),
		tnGet("members of a bad pool", "admin", path+"?poolid=a/../b", 404),
		tnGet("members on an old Proxmox", "admin", odd+"?poolid=apps", 200),
		tnGet("members that cannot be read", "admin", odd+"?poolid=gone", 500),
		tnGet("list with a token", "", path, 200).tnWith("reader"),
		tnGet("list with a token for one connection", "", path, 200).tnWith("narrow"),
		tnGet("list with a token for another connection", "", odd, 403).tnWith("narrow"),
		tnGet("list with a token for something else", "", path, 403).tnWith("stranger"),

		send("create", "admin", "POST", obj{"poolid": "new", "comment": " A comment "}, 201).tnBefore(cnPVE("POST /pools", nil, "PUT /pools", nil, "DELETE /pools", nil)),
		send("create without a comment", "scoped", "POST", obj{"poolid": "a/b/c", "comment": 5}, 201),
		send("create with a bad name", "admin", "POST", obj{"poolid": "9lives"}, 400),
		send("create without a name", "admin", "POST", obj{}, 400),
		tnRaw("create with broken JSON", "admin", "POST", path, `{`, 400),
		send("create without the permission", "viewer", "POST", pool, 403),
		send("create as a tenant with a vDC", "acme", "POST", pool, 404),
		tnSend("create one that is there", "admin", "POST", odd, pool, 400),
		send("create with a token", "", "POST", obj{"poolid": "token"}, 201).tnWith("writer"),
		send("create with a token that only reads", "", "POST", obj{"poolid": "token"}, 403).tnWith("reader"),
		send("change the comment", "admin", "PUT", obj{"poolid": "apps", "comment": ""}, 200),
		send("change nothing", "admin", "PUT", pool, 400),
		send("add members", "admin", "PUT", obj{"poolid": "infra", "vms": list{100, "200", 100}, "storage": list{"nfs"}}, 200),
		send("remove members", "admin", "PUT", obj{"poolid": "infra", "vms": list{100}, "delete": true, "allowMove": true}, 200),
		send("move members out of a vDC", "admin", "PUT", obj{"poolid": "infra", "vms": list{100}, "allowMove": true}, 409),
		send("move members", "admin", "PUT", obj{"poolid": "infra", "vms": list{200}, "allowMove": true}, 200),
		send("add members to the pool of a vDC", "admin", "PUT", obj{"poolid": "apps", "vms": list{200}}, 409),
		send("add members to a pool named after a vDC", "admin", "PUT", obj{"poolid": "vdc-old", "vms": list{200}}, 409),
		send("add no members", "admin", "PUT", obj{"poolid": "infra", "vms": list{}}, 400),
		send("add a bad guest", "admin", "PUT", obj{"poolid": "infra", "vms": list{"1"}}, 400),
		send("add a bad storage", "admin", "PUT", obj{"poolid": "infra", "storage": list{"9"}}, 400),
		send("add members that are no list", "admin", "PUT", obj{"poolid": "infra", "vms": "100"}, 400),
		send("change without the permission", "viewer", "PUT", obj{"poolid": "apps", "comment": "x"}, 403),
		tnSend("change on an old Proxmox", "admin", "PUT", odd, obj{"poolid": "apps", "comment": "x"}, 200),
		tnSend("delete", "admin", "DELETE", path+"?poolid=infra", nil, 200),
		tnSend("delete the pool of a vDC", "admin", "DELETE", path+"?poolid=apps", nil, 409),
		tnSend("delete nothing", "admin", "DELETE", path, nil, 400),
		tnSend("delete without the permission", "viewer", "DELETE", path+"?poolid=infra", nil, 403),
		tnSend("delete on an old Proxmox", "admin", "DELETE", odd+"?poolid=old", nil, 200),
		tnSend("delete one that is not empty", "admin", "DELETE", odd+"?poolid=apps", nil, 500),
		send("create while Proxmox is down", "admin", "POST", pool, 500).tnBefore(breakPVE(Down)),
	)
}

// cnNetworks is the network of a cluster with one of everything.
var cnNetworks = cnPVE(
	"GET /nodes/pve1/network", list{
		obj{"iface": "vmbr0", "type": "bridge", "bridge_ports": "bond0", "active": 1, "autostart": 1, "bridge_vlan_aware": 1, "bridge_vids": "2-100 200;x 5000", "cidr": "10.0.0.1/24", "mtu": "9000", "comments": " Main \n"},
		obj{"iface": "vmbr10", "type": "bridge", "bridge_ports": "bond0.10"}, obj{"iface": "bond0.10", "type": "vlan", "active": 1, "vlan-raw-device": "bond0"}, obj{"iface": "bond1.10", "type": "vlan"},
		obj{"iface": "named", "type": "vlan", "vlan-id": "20", "vlan-raw-device": "vmbr0", "cidr": "10.0.20.1/24"}, obj{"iface": "vmbr20", "type": "bridge", "bridge_ports": "named eno9.20"}, obj{"iface": "vmbr1", "type": "bridge", "bridge_ports": "none"},
		obj{"iface": "vmbr2", "type": "OVSBridge", "ovs_ports": "eno3 eno4.30"}, obj{"iface": "vmbr2.40", "type": "vlan", "address": "10.0.40.1"}, obj{"iface": "eno1", "type": "eth"}, obj{"iface": "aa000001", "type": "bridge"}, obj{"iface": "eno5.9999", "type": "vlan"}},
	"GET /cluster/sdn/vnets", list{obj{"vnet": "aa000001", "alias": "Front", "zone": "acme01", "tag": 5001}, obj{"vnet": "zz000002", "zone": "vlans", "tag": "200"}, obj{"vnet": "bare", "alias": "bare", "zone": "gone"}},
	"GET /cluster/sdn/zones", list{obj{"zone": "acme01", "type": "vxlan", "peers": "10.0.0.1, 10.0.0.2,"}, obj{"zone": "vlans", "type": "vlan", "bridge": "vmbr0"}},
	"GET /nodes/pve1/qemu/100/config", obj{"net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=100,firewall=1,rate=10.5", "net1": "e1000=BC:24:11:00:00:02,bridge=vmbr10", "net2": "virtio,bridge=vmbr20,macaddr=BC:24:11:00:00:03,firewall=0", "net3": "model=x", "netx": "y", "scsi0": "z"},
	"GET /nodes/pve2/lxc/200/config", obj{"net0": "name=eth0,bridge=aa000001,hwaddr=BC:24:11:00:00:04,ip=dhcp"},
)

func clusterNetworks() []Step {
	const path, choices, place = cnConn + "/networks", cnConn + "/network-choices?node=pve1", cnConn + "/vdc-placement"
	steps := cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "acme-else", "mia")
	rich := append(append([]string{}, tnAcmeVDC...),
		`UPDATE vdcs SET sdn_zone_name = 'acme01' WHERE id = 'v-acme'`,
		`INSERT INTO vdc_shared_bridges (id, vdc_id, bridge, label) VALUES ('vb1', 'v-acme', 'vmbr1', 'Uplink')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, bridge, zone_name, created_at) VALUES ('n1', 'v-acme', 'aa000001', 'Front', 5001, 'vxlan', NULL, NULL, '2026-02-01'), ('n2', 'v-acme', 'zz000002', NULL, 200, 'vlan', 'vmbr0', 'vlans', '2026-01-01')`,
		`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni) VALUES ('tn1', 'acme', 'wide', 'zz000002', 7001)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway, dns_servers) VALUES ('sn1', 'n1', '10.0.0.0/24', '10.0.0.1', '1.1.1.1, 9.9.9.9,'), ('sn2', 'n2', '10.0.1.0/24', '10.0.1.1', NULL)`,
		`INSERT INTO vdc_subnets (id, tenant_network_id, cidr, gateway) VALUES ('sn3', 'tn1', '10.0.1.0/24', '10.0.1.1')`,
		`INSERT INTO tenant_network_members (id, tenant_network_id, vdc_id, vnet_id) VALUES ('tm1', 'tn1', 'v-acme', 'n2')`,
		`INSERT INTO vdc_vlan_pools (id, vdc_id, bridge, range_start, range_end) VALUES ('vp1', 'v-acme', 'vmbr1', 300, 310), ('vp2', 'v-acme', 'vmbr1', 100, 100), ('vp3', 'v-acme', 'vmbr0', 50, 60)`)
	stores := func(rows ...any) func(testing.TB, *Side) {
		nodes := list{obj{"type": "node", "node": "pve1", "status": "online", "cpu": 0.5, "maxcpu": 16, "mem": 60, "maxmem": 100}, obj{"type": "node", "node": "pve2", "status": "online", "cpu": 0.1, "maxcpu": 16, "mem": 10, "maxmem": 100},
			obj{"type": "node", "node": "pve3", "status": "online"}}
		return cnPVE("GET /cluster/resources", append(nodes, rows...))
	}
	store := func(node, name, kind string) obj {
		return obj{"type": "storage", "node": node, "storage": name, "plugintype": kind, "status": "available"}
	}
	return cnJoin(steps,
		cnRefused("networks", "GET", path, nil),
		tnGet("networks of a bare cluster", "admin", path, 200).tnBefore(tnSQL(rich...)),
		tnGet("networks", "admin", path, 200).tnBefore(cnNetworks),
		tnGet("networks with a grant on it", "scoped", path, 200),
		tnGet("networks as a viewer of connections", "viewer", path, 403),
		tnGet("networks with a grant on a pool", "member", path, 403),
		tnGet("networks as another tenant", "mia", path, 500),
		tnGet("networks as a tenant with a vDC", "acme", path, 200),

		cnRefused("choices", "GET", choices, nil),
		tnGet("choices without a node", "admin", cnConn+"/network-choices", 400),
		tnGet("choices", "admin", choices, 200),
		tnGet("choices as a viewer", "viewer", choices, 200),
		tnGet("choices with a grant on it", "scoped", choices, 200),
		tnGet("choices with a grant on a pool", "member", choices, 403).tnBut("status", cnCache, "body", cnCache, "proxmox", cnCache),
		tnGet("choices as another tenant", "mia", choices, 404),
		tnGet("choices as a tenant with a vDC", "acme", choices, 200),
		tnGet("choices for a vDC", "admin", choices+"&targetVdcId=v-acme", 200),
		tnGet("choices for an unknown vDC", "admin", choices+"&targetVdcId=nope", 404),
		tnGet("choices for a vDC as a viewer", "viewer", choices+"&targetVdcId=v-acme", 403),
		tnGet("choices for a vDC as a tenant", "acme", choices+"&targetVdcId=v-acme", 403),
		tnGet("choices for a vDC elsewhere", "admin", choices+"&targetVdcId=v-far", 400).tnBefore(tnSQL(tnSecondConnection, `INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-far', 'acme', 'c-two', 'Far', 'far', 'far')`)),
		tnGet("choices of an unknown connection", "admin", cnConns+"/nope/network-choices?node=pve1", 404),
		tnGet("choices of a node that cannot be read", "admin", cnConn+"/network-choices?node=pve2", 500),

		tnGet("place as a visitor", "", place, 401),
		tnGet("place as the provider", "admin", place, 403),
		tnGet("place as a tenant with its own clusters", "mia", place, 403),
		tnGet("place with a grant on another connection", "acme-else", place, 200).tnBefore(stores()).tnBut("status", tnRule1, "body", "Follows from the status.", "proxmox", "Follows from the status."),
		tnGet("place on the free node", "acme", place, 200),
		tnGet("place on an unknown connection", "acme", cnConns+"/nope/vdc-placement", 404),
		tnGet("place where the storage is", "acme", place, 200).tnBefore(cnAll(tnSQL(`UPDATE vdcs SET primary_storage = 'local-lvm' WHERE id = 'v-acme'`), stores(store("pve1", "local-lvm", "lvmthin")))),
		tnGet("place where no storage is", "acme", place, 503).tnBefore(stores()),
		tnGet("place inside the zone", "acme", place, 200).tnBefore(cnAll(tnSQL(`UPDATE vdcs SET primary_storage = NULL WHERE id = 'v-acme'`), cnPVE("GET /cluster/sdn/zones/acme01", obj{"type": "vxlan", "peers": "10.0.0.1"},
			"GET /cluster/status", list{obj{"type": "node", "name": "pve1", "ip": "10.0.0.1"}, obj{"type": "node", "name": "pve2", "ip": "10.0.0.2"}}))),
		tnGet("place while Proxmox is down", "acme", place, 503).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("networks while Proxmox is down", "admin", path, 500),
	)
}

func clusterGuests() []Step {
	const path, snaps, tags = cnConn + "/resources", cnConn + "/snapshots", cnConn + "/tag-access"
	steps := cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia")
	option := func(options obj) func(testing.TB, *Side) { return cnPVE("GET /cluster/options", options) }
	return cnJoin(steps,
		tnGet("guests as a visitor", "", path, 401).tnBefore(tnSQL(tnAcmeVDC...)),
		tnGet("guests without the permission", "nobody", path, 403),
		tnGet("guests", "admin", path, 200),
		tnGet("guests with their disks", "admin", path, 200),
		tnGet("guests with a grant on another connection", "elsewhere", path, 200),
		tnGet("guests with a grant on it", "scoped", path, 200),
		tnGet("guests with a grant on a pool", "member", path, 200),
		tnGet("guests as another tenant", "mia", path, 500),
		tnGet("guests as a tenant with a vDC", "acme", path, 200),
		tnGet("guests in odd forms", "admin", path, 200).tnBefore(cnPVE("GET /cluster/resources", list{
			obj{"type": "qemu", "id": "qemu/300", "node": "pve1", "status": "unknown", "tags": list{"a", "b"}, "template": true}, obj{"type": "lxc", "vmid": 301, "node": "pve9", "tags": " x, y;;z ", "pool": "", "maxdisk": 5}, obj{"type": "node", "node": "pve1", "status": "online"}})),
		tnGet("guests while Proxmox is down", "admin", path, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),

		cnRefused("snapshots", "GET", snaps, nil),
		tnGet("snapshots with a grant on a pool", "member", snaps, 403),
		tnGet("snapshots", "scoped", snaps, 200).tnBefore(cnAll(breakPVE(Healthy), cnPVE(
			"GET /cluster/resources", list{obj{"type": "qemu", "vmid": 100, "name": "web", "node": "pve1", "status": "running", "tags": "prod;web", "pool": "apps"}, obj{"type": "lxc", "vmid": 200, "node": "pve2", "tags": "infra,Prod"}, obj{"type": "qemu", "vmid": 201, "node": "pve2"}, obj{"type": "node", "node": "pve1"}},
			"GET /nodes/pve1/qemu/100/snapshot", list{obj{"name": "before", "snaptime": 100, "description": "Old", "vmstate": 1}, obj{"name": "after", "snaptime": 300, "parent": "before"}, obj{"name": "current", "parent": "after"}},
			"GET /nodes/pve2/lxc/200/snapshot", list{obj{"name": "one", "snaptime": 200}, obj{"name": "undated"}}))),
		tnGet("snapshots of a node", "admin", snaps+"?node=pve2", 200),
		tnGet("snapshots as a tenant with a vDC", "acme", snaps, 200),
		tnGet("snapshots as another tenant", "mia", snaps, 500),

		tnGet("tags as a visitor", "", tags, 401),
		tnGet("tags without the permission", "nobody", tags, 403),
		tnGet("tags that cannot be read", "admin", tags, 500),
		tnGet("tags", "admin", tags, 200).tnBefore(option(obj{})),
		tnGet("tags of a pool", "member", tags, 200),
		tnGet("tags with a grant on another connection", "elsewhere", tags, 200),
		tnGet("tags as a tenant with a vDC", "acme", tags, 200),
		tnGet("tags from a list", "admin", tags, 200).tnBefore(option(obj{"user-tag-access": obj{"user-allow": "list", "user-allow-list": "One two;Three"}, "registered-tags": list{"Prod", "secret"}, "tag-style": obj{"case-sensitive": 1}})),
		tnGet("tags from a list for a pool", "member", tags, 200),
		tnGet("tags that exist", "member", tags, 200).tnBefore(option(obj{"user-tag-access": "user-allow=existing,user-allow-list=One;two", "registered-tags": "prod;Two", "tag-style": "shape=full,case-sensitive=0"})),
		tnGet("no tags", "member", tags, 200).tnBefore(option(obj{"user-tag-access": "user-allow=none,user-allow-list=one", "registered-tags": "prod"})),
		tnGet("tags of an odd mode", "member", tags, 200).tnBefore(option(obj{"user-tag-access": "user-allow=odd"})),
		tnGet("tags as another tenant", "mia", tags, 500),
	)
}

func clusterMetrics() []Step {
	const path, batch = cnConn + "/rrd?path=", cnConn + "/rrd/batch"
	const node, guest = "/nodes/pve1", "/nodes/pve1/qemu/100"
	steps := cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia")
	post := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", batch, body, status) }
	many := list{}
	for range 51 {
		many = append(many, node)
	}
	rows := func(times ...any) list {
		out := list{}
		for _, at := range times {
			out = append(out, obj{"time": at, "cpu": 0.1})
		}
		return out
	}
	return cnJoin(steps,
		cnRefused("graph", "GET", path+node, nil),
		tnGet("graph", "admin", path+node, 200).tnBefore(cnAll(tnSQL(tnAcmeVDC...), cnPVE(
			"GET /nodes/pve1/rrddata", rows(1000, 1060, 1120, "1240", nil), "GET /nodes/pve1/qemu/100/rrddata", rows(500), "GET /nodes/pve2/lxc/200/rrddata", nil, "GET /nodes/pve1/storage/local/rrddata", rows()))),
		tnGet("graph of a week", "admin", path+node+"&timeframe=week", 200),
		tnGet("graph of an odd time", "admin", path+node+"&timeframe=decade", 200),
		tnGet("graph of a window", "admin", path+node+"&from=1001&to=1200.5", 200).tnBut("body.meta.from", "The clock moves between two runs.", "body.meta.to", "The clock moves between two runs."),
		tnGet("graph of a window the wrong way round", "admin", path+node+"&from=1200&to=1001", 200),
		tnGet("graph of a guest", "member", path+guest, 403).tnBut("status", cnCache, "body", cnCache, "proxmox", cnCache),
		tnGet("graph of a guest with a grant on it", "scoped", path+guest, 200),
		tnGet("graph of a guest as a viewer of connections", "viewer", path+guest, 403),
		tnGet("graph without points", "admin", path+"/nodes/pve2/lxc/200", 200),
		tnGet("graph of a storage", "admin", path+node+"/storage/local&timeframe=month", 200),
		tnGet("graph of no path", "admin", cnConn+"/rrd", 400),
		tnGet("graph of a path elsewhere", "admin", path+"/cluster", 400),
		tnGet("graph of a longer path", "admin", path+guest+"/config", 400),
		tnGet("graph of an odd path", "admin", path+node+"/disks/x", 400),
		tnGet("graph of an unknown node", "admin", path+"/nodes/pve9", 500),
		tnGet("graph of a node as a tenant with a vDC", "acme", path+node, 404),
		tnGet("graph of a guest as a tenant with a vDC", "acme", path+guest, 200),
		tnGet("graph of a guest that moved as a tenant with a vDC", "acme", path+"/nodes/pve2/qemu/100", 500),
		tnGet("graph of the guest of another as a tenant with a vDC", "acme", path+"/nodes/pve2/lxc/200", 404),
		tnGet("graph as another tenant", "mia", path+node, 500),

		post("graphs as a visitor", "", obj{"paths": list{node}}, 401),
		post("graphs without the permission", "nobody", obj{"paths": list{node}}, 200),
		post("graphs with a grant on another connection", "elsewhere", obj{"paths": list{node}}, 200),
		post("graphs", "admin", obj{"paths": list{node, guest, "/nodes/pve9", "/nodes/pve2/lxc/200", "/cluster", node + "/x/y"}, "timeframe": "day"}, 200),
		post("graphs of a window", "admin", obj{"paths": list{node, guest}, "from": 1001, "to": 1200}, 200).tnBut("body.meta.from", "The clock moves between two runs.", "body.meta.to", "The clock moves between two runs."),
		post("graphs with a grant on a pool", "member", obj{"paths": list{node, guest}}, 200).tnBut("body.data./nodes/pve1/qemu/100", cnCache, "body.meta", cnCache, "proxmox", cnCache),
		post("graphs as a tenant with a vDC", "acme", obj{"paths": list{node, guest, "/nodes/pve2/lxc/200"}}, 200),
		post("no graphs", "admin", obj{}, 200),
		post("too many graphs", "admin", obj{"paths": many}, 400),
		tnRaw("graphs with broken JSON", "admin", "POST", batch, `{`, 500).tnBut("body.error", tnHidden),
		post("graphs as another tenant", "mia", obj{"paths": list{node}}, 500),
		tnGet("graph while Proxmox is down", "admin", path+node, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		post("graphs while Proxmox is down", "admin", obj{"paths": list{node}}, 200),
	)
}

func clusterReplication() []Step {
	const guests, storages = cnConn + "/replicable-vms", cnConn + "/replication-storages"
	steps := cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia")
	config := func(more obj) obj { return more }
	return cnJoin(steps,
		cnRefused("guests", "GET", guests+"?engine=rbd", nil),
		cnRefused("storages", "GET", storages, nil),
		tnGet("guests as a tenant with a vDC", "acme", guests+"?engine=rbd", 404).tnBefore(tnSQL(tnAcmeVDC...)),
		tnGet("storages as a tenant with a vDC", "acme", storages, 404),
		tnGet("guests with a grant on a pool", "member", guests+"?engine=rbd", 403),
		tnGet("guests as another tenant", "mia", guests+"?engine=rbd", 500),
		tnGet("guests without an engine", "admin", guests, 400),
		tnGet("storages that cannot be read", "admin", storages, 500),
		tnGet("storages", "viewer", storages, 200).tnBefore(cnPVE(
			"GET /storage", list{obj{"storage": "ceph", "type": "rbd", "content": "images,rootdir", "pool": "vms"}, obj{"storage": "ceph2", "type": "rbd", "content": "images"}, obj{"storage": "off", "type": "rbd", "content": "images", "disable": 1}, obj{"storage": "iso", "type": "rbd", "content": "iso"},
				obj{"storage": "tank", "type": "zfspool", "content": "images", "pool": "rpool/data", "nodes": "pve1,pve2"}, obj{"storage": "tank2", "type": "zfspool", "content": "rootdir,images"}, obj{"storage": "local", "type": "dir"}},
			"GET /cluster/resources", list{obj{"type": "storage", "storage": "tank", "node": "pve1", "plugintype": "zfspool", "status": "available", "maxdisk": 1099511627776, "disk": 1610612736}, obj{"type": "storage", "storage": "tank", "node": "pve3", "plugintype": "zfspool"},
				obj{"type": "storage", "storage": "tank2", "node": "pve2", "plugintype": "zfspool", "status": "unknown"},
				obj{"type": "qemu", "vmid": 100, "node": "pve1"}, obj{"type": "qemu", "vmid": 101, "node": "pve1"}, obj{"type": "qemu", "vmid": 102, "node": "pve1", "template": 1}, obj{"type": "qemu", "vmid": 103, "node": "pve1"}, obj{"type": "qemu", "vmid": 104, "node": "pve1"},
				obj{"type": "lxc", "vmid": 200, "node": "pve2"}, obj{"type": "lxc", "vmid": 201, "node": "pve2"}, obj{"type": "lxc", "vmid": 202, "node": "pve2"}, obj{"type": "lxc", "vmid": 203, "node": "pve2"}, obj{"type": "lxc", "vmid": 204, "node": "pve2"}},
			"GET /nodes/pve1/qemu/100/config", config(obj{"scsi0": "ceph:vm-100-disk-0,size=32G", "virtio1": "ceph2:vm-100-disk-1,size=528M", "ide2": "local:iso/x.iso,media=cdrom", "scsi3": "ceph:x,replicate=0,size=1T", "scsihw": "x"}),
			"GET /nodes/pve1/qemu/101/config", config(obj{"scsi0": "ceph:a,size=1G", "scsi1": "local:b,size=1G", "scsi2": "/dev/sda"}),
			"GET /nodes/pve1/qemu/103/config", config(obj{"scsi0": "tank:a,size=1G"}),
			"GET /nodes/pve2/lxc/200/config", config(obj{"rootfs": "ceph:a,size=8G", "mp0": "volume=ceph:b,size=2G,backup=0", "mp1": "ceph:c,size=1G"}),
			"GET /nodes/pve2/lxc/201/config", config(obj{"rootfs": "ceph:a,size=8G", "mp0": "/srv,mp=/srv"}),
			"GET /nodes/pve2/lxc/202/config", config(obj{"rootfs": "ceph:a,size=8G", "mp0": "local:b,size=1G", "dev0": "/dev/net"}),
			"GET /nodes/pve2/lxc/203/config", config(obj{"rootfs": "ceph:a,size=8G", "mp0": "local:b,size=1G"}),
			"GET /nodes/pve2/lxc/204/config", config(obj{"rootfs": "local:a,size=8G", "mp0": "/dev/sdb"}))),
		tnGet("guests on Ceph", "scoped", guests+"?engine=rbd", 200),
		tnGet("guests on ZFS", "admin", guests+"?engine=zfs", 200),
		tnGet("guests on an unknown engine", "admin", guests+"?engine=lvm", 400),
		tnGet("guests without such a storage", "admin", guests+"?engine=zfs", 200).tnBefore(cnPVE("GET /storage", list{})),
		tnGet("storages while Proxmox is down", "admin", storages, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
	)
}

func clusterRestore() []Step {
	const list1, odd = cnConn + "/file-restore", cnConns + "/{{oddly}}/file-restore"
	const vzdump = "storage=local&volume=backup/vzdump-qemu-100.vma.zst"
	const tenantVolume = "storage=pbs-acme&volume=backup/vm/100/2026-01-15T10:00:00Z"
	steps := cnStage("nobody", "elsewhere", "viewer", "scoped", "acme", "mia")
	with := func(s Step, locale string) Step {
		s.Header = map[string]string{"Cookie": "NEXT_LOCALE=" + locale}
		return s
	}
	file := func(volume, path string) string {
		return "/nodes/pve1/storage/local/file-restore/download?volume=" + volume + "&filepath=" + path
	}
	const v = "local%3Abackup%2Fvzdump-qemu-100.vma.zst"
	entries := `{"data": [{"text": "readme.txt", "type": "f", "size": 1536, "mtime": 1768471200, "leaf": 1}, {"text": "etc", "type": "d", "mtime": 1768435200, "leaf": 0}, {"filepath": "L3Zhci9sb2c=", "type": "v", "leaf": 0}, {"filepath": "short", "type": "l", "size": 0}, {"filename": "hard", "type": "h", "size": 1048576, "mtime": 1768500600}, {"text": "Zebra", "type": "d"}]}`
	big := strings.Repeat("0123456789", 60000)
	steps = cnJoin(steps,
		cnAddOdd(map[string]cnAnswer{
			"GET /cluster/resources":                               {200, `{"data": [{"type": "storage", "storage": "local", "node": "pve2", "status": "available"}, {"type": "storage", "storage": "local", "node": "pve1", "status": "available"}, {"type": "node", "node": "pve1", "status": "online"}, {"type": "node", "node": "pve2", "status": "offline"}]}`, ""},
			"GET /nodes/pve1/storage/local/file-restore/list":      {200, entries, ""},
			"GET /nodes/pve1/storage/broken/file-restore/list":     {400, `{"message": "no", "errors": {"volume": "unable to parse volume ID"}}`, ""},
			"GET /nodes/pve1/storage/busy/file-restore/list":       {500, `{"data": null}`, ""},
			"GET /nodes/pve1/storage/plain/file-restore/list":      {596, `plain text`, "text/plain"},
			"GET /nodes/pve1/storage/plain/file-restore/download":  {500, `plain text`, "text/plain"},
			"GET /nodes/pve1/storage/broken/file-restore/download": {400, `{"message": "no such file"}`, ""},
			"GET " + file(v, "L2V0Yy9ob3N0cyB4LnR4dA%3D%3D"):       {200, "hosts\n", "text/plain"},
			"GET " + file(v, "L2V0Yw%3D%3D"):                       {200, "archive", "application/octet-stream"},
			"GET " + file(v, "L2EucG5n"):                           {200, "png bytes", "application/octet-stream"},
			"GET " + file(v, "L2JpZy5sb2c%3D"):                     {200, big, "application/octet-stream"},
			"GET " + file(v, "L2JpZy5qcGc%3D"):                     {200, big, "application/octet-stream"},
			"GET " + file(v, "L2Jpbi50eHQ%3D"):                     {200, "a\x00b", "application/octet-stream"},
			"GET " + file(v, "L3Jvb3QvLnByb2ZpbGU%3D"):             {200, "PATH=x", "application/octet-stream"},
		}),
		tnGet("the server does not answer the list", "admin", list1+"?"+vzdump, 501).tnBefore(tnSQL(append(append([]string{}, tnAcmeVDC...),
			`INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") SELECT 'c-pbs', 'backups', 'pbs', 'https://x', true, "apiTokenEnc", now() FROM "Connection" WHERE id = '{{conn}}'`,
			`INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ('vs2', 'v-acme', 'pbs-acme'), ('vs3', 'v-acme', 'pbs-loose')`,
			`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('b1', 'v-acme', 'c-pbs', 'main', 'tenant-a')`,
			`INSERT INTO vdc_pbs_pve_storages (id, vdc_pbs_namespace_id, pve_connection_id, pve_storage_name) VALUES ('bs1', 'b1', '{{conn}}', 'pbs-acme')`)...)))
	for _, path := range []string{"", "/download", "/preview"} {
		what := "list" + path
		q := "?" + vzdump + "&filepath=/a.txt"
		steps = cnJoin(steps, cnRefused(what, "GET", list1+path+q, nil),
			tnGet(what+" as a viewer of connections", "viewer", list1+path+q, 403),
			tnGet(what+" as another tenant", "mia", list1+path+q, 403),
			tnGet(what+" of a volume on another storage as a tenant", "acme", list1+path+"?storage=pbs-acme&volume=local:backup/vm/100/2026-01-15T10:00:00Z&filepath=/a.txt", 403),
			tnGet(what+" as a tenant", "acme", list1+path+"?"+tenantVolume+"&filepath=/a.txt", 501),
			tnGet(what+" without a volume", "admin", list1+path+"?storage=local&filepath=/a.txt", 400))
	}
	return cnJoin(steps,
		tnGet("list of an archive as a tenant", "acme", list1+"?storage=pbs-acme&volume=backup/vzdump-qemu-100.vma.zst", 403),
		tnGet("list of a storage that is not theirs", "acme", list1+"?storage=local&volume=backup/vm/100/2026-01-15T10:00:00Z", 403),
		tnGet("list of a storage without a namespace", "acme", list1+"?storage=pbs-loose&volume=backup/vm/100/2026-01-15T10:00:00Z", 403),
		tnGet("list the files", "admin", odd+"?"+vzdump, 200),
		with(tnGet("list the files in French", "admin", odd+"?"+vzdump+"&filepath=/etc", 200), "fr"),
		tnGet("list with a refusal", "admin", odd+"?storage=broken&volume=x:y", 400),
		tnGet("list with a failure", "admin", odd+"?storage=busy&volume=x:y", 500),
		tnGet("list with a plain failure", "admin", odd+"?storage=plain&volume=x:y", 596),
		tnGet("download", "admin", odd+"/download?"+vzdump+"&filepath=/etc/hosts%20x.txt", 200),
		tnGet("download a folder", "admin", odd+"/download?"+vzdump+"&filepath=/etc&directory=1", 200),
		tnGet("download with a refusal", "admin", odd+"/download?storage=broken&volume=x&filepath=/etc", 400),
		tnGet("download with a plain failure", "admin", odd+"/download?storage=plain&volume=x&filepath=/etc", 500),
		tnGet("preview a picture", "admin", odd+"/preview?"+vzdump+"&filepath=/a.png", 200),
		tnGet("preview a large text", "admin", odd+"/preview?"+vzdump+"&filepath=/big.log", 200).tnBut("body.data.content", cnPacket, "body.data.size", cnPacket),
		tnGet("preview a large picture", "admin", odd+"/preview?"+vzdump+"&filepath=/big.jpg", 413).tnBut("body.size", cnPacket),
		tnGet("preview what is not text", "admin", odd+"/preview?"+vzdump+"&filepath=/bin.txt", 400),
		tnGet("preview a hidden file", "admin", odd+"/preview?"+vzdump+"&filepath=/root/.profile", 200),
		tnGet("preview an unknown kind", "admin", odd+"/preview?"+vzdump+"&filepath=/a.exe", 400),
		tnGet("preview a failure", "admin", odd+"/preview?storage=plain&volume=x&filepath=/a.txt", 500),
		tnGet("list while Proxmox is down", "admin", list1+"?"+vzdump, 500).tnBefore(breakPVE(Down)),
	)
}

const cnPacket = "Node cuts a large file where a network packet ends, which differs from run to run."
