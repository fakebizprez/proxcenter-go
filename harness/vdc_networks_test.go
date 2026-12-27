package harness

import (
	"strings"
	"testing"
)

func init() {
	scenarios["vdc-networks"] = oursNames(vdcNetworks(), nil, "add a network", "add a network without a firewall", "add a network where zones are known", "add a VLAN network", "add a VLAN network with a tag")
	scenarios["vdc-network-changes"] = oursNames(vdcNetworkChanges(), []string{"change a network", "the provider changes a network", "the provider turns the firewall on", "the name servers of a network without a subnet", "a network of the provider", "change nothing", "delete a network in use", "delete a network of the provider", "delete a network", "Proxmox does not delete a network"}, "choose a VNI", "skip the VNIs of others")
	scenarios["vdc-network-addresses"] = vdcNetworkAddresses()
	scenarios["vdc-network-tokens"], licensed["vdc-network-tokens"] = vdcNetworkTokens(), true
	scenarios["vdc-evpn-networks"] = oursNames(vdcEVPNNetworks(), []string{"carry on two vDCs", "change the name servers of a shared network", "carry on one vDC", "carry on no vDC", "carry on a vDC outside the zone", "carry on a vDC of another tenant", "the guests of a vDC still use the network", "delete a shared network in use", "delete a shared network from one vDC", "delete a shared network from its last vDC"}, "add a network", "add a network with a subnet")
}

const tnApplyTask = "UPID:pve1:00001234:00ABCDEF:65000000:reloadnetworkall::root@pam!proxcenter:"

// tnNetVDC puts v-acme on the connection with the fixed id, because the names
// of networks and zones are made from the ids of the vDC and the connection.
var tnNetVDC = tnBoth(tnSQL(append(append([]string{}, tnAcmeVDC...), tnSecondConnection,
	`UPDATE vdcs SET connection_id = 'c-two', sdn_zone_name = 'zacme' WHERE id = 'v-acme'`,
	`INSERT INTO vdc_vlan_pools (id, vdc_id, bridge, range_start, range_end) VALUES ('vp1', 'v-acme', 'vmbr0', 210, 211), ('vp0', 'v-acme', 'vmbr0', 100, 101)`)...),
	func(_ testing.TB, s *Side) {
		s.PVE.Answer("GET /cluster/sdn/vnets", list{})
		s.PVE.Answer("GET /cluster/sdn/zones", list{obj{"zone": "z1", "type": "vxlan"}})
		s.PVE.Answer("GET /nodes/pve2/lxc/200/config", obj{"net0": "name=eth0,bridge=vmbr0"})
		s.PVE.Answer("POST /cluster/sdn/zones", nil)
		s.PVE.Answer("POST /cluster/sdn/vnets", nil)
		s.PVE.Answer("PUT /cluster/sdn", tnApplyTask)
		s.PVE.Answer("GET /nodes/pve1/tasks/"+tnApplyTask+"/status", obj{"status": "stopped", "exitstatus": "OK"})
	})

// tnSilent makes Proxmox fail a call that it answered so far.
func tnSilent(calls ...string) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		s.PVE.mu.Lock()
		defer s.PVE.mu.Unlock()
		for _, call := range calls {
			delete(s.PVE.answers, call)
		}
	}
}

// tnFirewall lets Proxmox accept the firewall option of networks.
func tnFirewall(names ...string) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		for _, n := range names {
			s.PVE.Answer("PUT /cluster/sdn/vnets/"+n+"/firewall/options", nil)
			s.PVE.Answer("GET /cluster/sdn/vnets/"+n+"/subnets", list{obj{"subnet": "zacme-10.0.0.0-24"}, obj{"cidr": "10.1.0.0/24"}, obj{}})
			s.PVE.Answer("DELETE /cluster/sdn/vnets/"+n, nil)
		}
	}
}

func tnAnswer(call string, data any) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) { s.PVE.Answer(call, data) }
}

func vdcNetworks() []Step {
	const path = "/api/v1/vdcs/v-acme/vnets"
	post := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", path, body, status) }
	subnet := func(cidr, gateway string) obj { return obj{"cidr": cidr, "gateway": gateway} }
	return append(tnStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("list none", "acme", path, 200).tnBefore(tnBoth(tnNetVDC, tnFirewall("unused"))),
		looked(post("the cluster has no network firewall", "acme", obj{"displayName": "front", "firewall": false}, 500)),
		looked(post("add a network", "acme", obj{"displayName": " back ", "description": " For servers ", "firewall": false, "subnet": obj{"cidr": " 10.42.0.0/24 ", "gateway": "10.42.0.1", "dnsServers": "1.1.1.1, 9.9.9.9,"}}, 201).
			tnBefore(func(_ testing.TB, s *Side) {
				for _, n := range []string{"back", "plain", "tagged", "tagged-2", "odd", "auto", "chosen", "ranged"} {
					tnFirewall(tnNetworkName("v-acme:"+n))(nil, s)
				}
			})),
		looked(post("add a network without a firewall", "admin", obj{"pveName": "plain", "firewall": false, "externalAddressing": true, "subnet": obj{"cidr": "10.43.0.0/16", "gateway": "10.43.255.254", "dnsServers": list{" 1.1.1.1 ", "", 5}}}, 201).
			tnBefore(tnBoth(tnAnswer("GET /cluster/sdn/vnets", list{obj{"vnet": "old", "zone": "z1", "tag": 10007}, obj{"vnet": "lan", "zone": "vl1", "tag": 20000}, obj{"vnet": "notag", "zone": "z1"}}),
				tnAnswer("GET /cluster/sdn/zones", list{obj{"zone": "z1", "type": "vxlan"}, obj{"zone": "vl1", "type": "vxlan"}})))),
		looked(post("add a network where zones are known", "acme", obj{"displayName": "auto", "subnet": obj{}}, 201).tnBefore(tnAnswer("GET /cluster/sdn/zones",
			list{obj{"zone": "z1", "type": "vxlan"}, obj{"zone": "ev", "type": "evpn", "vrf-vxlan": 20001}, obj{"zone": "vl1", "type": "vlan", "bridge": "vmbr0"}}))),
		looked(post("add a VLAN network", "acme", obj{"displayName": "tagged", "type": "vlan", "bridge": " vmbr0 "}, 201).tnBefore(tnAnswer("GET /cluster/sdn/vnets", list{obj{"vnet": "lan", "zone": "vl1", "tag": 100}}))),
		looked(post("add a VLAN network with a tag", "acme", obj{"displayName": "tagged-2", "type": "vlan", "bridge": "vmbr0", "vlanTag": "210"}, 201)),
		post("a VLAN tag in use", "acme", obj{"displayName": "odd", "type": "vlan", "bridge": "vmbr0", "vlanTag": 210}, 409),
		post("a VLAN tag outside the pools", "acme", obj{"displayName": "odd", "type": "vlan", "bridge": "vmbr0", "vlanTag": 300}, 400),
		post("a VLAN tag that is none", "acme", obj{"displayName": "odd", "type": "vlan", "bridge": "vmbr0", "vlanTag": 5000}, 400),
		post("a bridge without a pool", "acme", obj{"displayName": "odd", "type": "vlan", "bridge": "vmbr9"}, 400),
		post("a VLAN network without a bridge", "acme", obj{"displayName": "odd", "type": "vlan"}, 400),
		post("a VLAN network with a VNI", "acme", obj{"displayName": "odd", "type": "vlan", "bridge": "vmbr0", "vni": 5}, 400),
		post("no free VLAN tag", "acme", obj{"displayName": "odd", "type": "vlan", "bridge": "vmbr0"}, 409).tnBefore(tnAnswer("GET /cluster/sdn/vnets", list{obj{"vnet": "lan", "zone": "vl1", "tag": 100}, obj{"vnet": "lan2", "zone": "vl1", "tag": 211}})),
		post("a VNI while the provider gave no range", "acme", obj{"displayName": "odd", "vni": 5005}, 400).tnBefore(tnSQL(`UPDATE vdcs SET vxlan_transport_mode = 'cluster'`)),
		post("a VNI that is none", "acme", obj{"displayName": "odd", "vni": "many"}, 400),
		post("a name in use", "acme", obj{"displayName": "back"}, 409),
		post("a name that is none", "acme", obj{"displayName": "Not good"}, 400),
		post("no name", "acme", obj{"displayName": " "}, 400),
		tnRaw("unreadable JSON", "acme", "POST", path, "{", 400),
		post("a subnet that is none", "acme", obj{"displayName": "odd", "subnet": "10.0.0.0/8"}, 400),
		post("half a subnet", "acme", obj{"displayName": "odd", "subnet": obj{"cidr": "10.0.0.0/8"}}, 400),
		post("a wrong CIDR", "acme", obj{"displayName": "odd", "subnet": subnet("10.0.0.0/33", "10.0.0.1")}, 400),
		post("a gateway outside the subnet", "acme", obj{"displayName": "odd", "subnet": subnet("10.0.0.0/24", "10.0.0.255")}, 400),
		post("a visitor adds", "", obj{"displayName": "odd"}, 401),
		post("without the permission", "nobody", obj{"displayName": "odd"}, 403),
		post("as another tenant", "other", obj{"displayName": "odd"}, 404),
		tnSend("an unknown vDC", "admin", "POST", "/api/v1/vdcs/nope/vnets", obj{"displayName": "odd"}, 404),
		tnGet("list", "acme", path, 200),
		tnGet("list as the provider", "admin", path, 200),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list with a grant on another connection", "elsewhere", path, 200).tnBut("status", tnRule1, "body", tnRule1),
		tnGet("list as another tenant", "other", path, 404),
		tnGet("list of an unknown vDC", "admin", "/api/v1/vdcs/nope/vnets", 200),
		post("with a grant on another connection", "acme-else", obj{"displayName": "a-name"}, 201).tnBefore(tnFirewall(tnNetworkName("v-acme:a-name"))).
			tnBut("status", tnRule1, "body", tnRule1, "database", tnRule1, "proxmox", tnRule1),
		tnLost("list without a database", "admin", path).tnBut("body.error", tnHidden),
	)
}

func vdcNetworkChanges() []Step {
	const path = "/api/v1/vdcs/v-acme/vnets"
	post := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", path, body, status) }
	put := func(name, as, ref string, body any, status int) Step {
		return tnSend(name, as, "PUT", path+"/"+ref, body, status)
	}
	remove := func(name, as, ref string, status int) Step {
		return tnSend(name, as, "DELETE", path+"/"+ref, nil, status)
	}
	fixtures := tnSQL(
		`UPDATE vdcs SET vni_range_start = 5000, vni_range_end = 5002 WHERE id = 'v-acme'`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, vni_range_start, vni_range_end) VALUES ('v-next', 'globex', 'c-two', 'Next', 'next', 'next', 10000, 10001)`,
		`INSERT INTO sdn_evpn_zones (id, name, zone_name, vrf_vxlan, vni_start, vni_end) VALUES ('ez', 'Shared', 'evz', 5000, 10003, 10009)`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, description, vxlan_tag, type, zone_name, firewall, created_by) VALUES
			('n1', 'v-acme', 'aa000001', 'front', 'web', 5001, 'vxlan', 'zacme', true, 'someone'), ('n2', 'v-acme', 'aa000002', NULL, NULL, 10002, 'vxlan', NULL, false, NULL),
			('n3', 'v-acme', 'aa000003', 'stretched', NULL, 10010, 'vxlan', 'zacme', true, NULL), ('n4', 'v-acme', 'aa000004', 'aa000002', NULL, 10011, 'vxlan', 'zacme', true, NULL)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway, dns_servers) VALUES ('sn1', 'n1', '10.0.0.0/24', '10.0.0.1', '1.1.1.1, 9.9.9.9'), ('sn3', 'n3', '10.0.3.0/24', '10.0.3.1', NULL)`,
		`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni) VALUES ('tn1', 'acme', 'stretched', 'aa000003', 10010)`,
		`INSERT INTO vdc_subnets (id, tenant_network_id, cidr, gateway) VALUES ('sn4', 'tn1', '10.0.3.0/24', '10.0.3.1')`,
		`INSERT INTO tenant_network_members (id, tenant_network_id, vdc_id, vnet_id) VALUES ('tm1', 'tn1', 'v-acme', 'n3')`)
	config := func(vmid, bridge string) func(testing.TB, *Side) {
		return func(_ testing.TB, s *Side) {
			s.PVE.Answer("GET /nodes/pve1/qemu/"+vmid+"/config", obj{"net0": "virtio=BC:24:11:00:00:01,bridge=" + bridge + ",firewall=1", "net1": "virtio=BC:24:11:00:00:02,bridge=vmbr0", "net2": "bridge=" + bridge, "netx": "bridge=" + bridge})
		}
	}
	return append(tnStage("nobody", "acme", "acme-else", "other"),
		tnGet("read a network", "acme", path+"/front", 200).tnBefore(tnBoth(tnNetVDC, tnBoth(fixtures, tnFirewall("aa000001", "aa000002", "aa000004", tnNetworkName("v-acme:chosen"), tnNetworkName("v-acme:ranged"))))),
		tnGet("read a network by its id", "admin", path+"/n1", 200),
		tnGet("a name wins over a Proxmox name", "acme", path+"/aa000002", 200),
		tnGet("read a member of a tenant network", "acme", path+"/stretched", 200),
		tnGet("read an unknown network", "acme", path+"/nope", 404),
		tnGet("read as a visitor", "", path+"/front", 401),
		tnGet("read without the permission", "nobody", path+"/front", 403),
		tnGet("read with a grant on another connection", "acme-else", path+"/front", 200).tnBut("status", tnRule1, "body", tnRule1),
		tnGet("read as another tenant", "other", path+"/front", 404),
		looked(post("choose a VNI", "acme", obj{"displayName": "chosen", "vni": " 5002 "}, 201)),
		post("a VNI of the own network", "acme", obj{"displayName": "odd", "vni": 5001}, 409),
		post("a VNI of an EVPN zone", "acme", obj{"displayName": "odd", "vni": 5000}, 409),
		post("a VNI outside the range", "acme", obj{"displayName": "odd", "vni": 6000}, 400),
		post("no free VNI in the range", "acme", obj{"displayName": "odd"}, 409),
		looked(post("skip the VNIs of others", "acme", obj{"displayName": "ranged"}, 201).tnBefore(tnSQL(`UPDATE vdcs SET vni_range_start = NULL, vni_range_end = NULL WHERE id = 'v-acme'`, `DELETE FROM vdc_vnets WHERE id = 'n4'`))),
		post("the quota is reached", "acme", obj{"displayName": "odd"}, 409).tnBefore(tnSQL(`INSERT INTO vdc_quotas (id, vdc_id, max_vnets) VALUES ('vq', 'v-acme', 4)`)),
		post("the platform needs a subnet", "acme", obj{"displayName": "odd"}, 400).tnBefore(tnSQL(`UPDATE vdcs SET edge_model = 'platform' WHERE id = 'v-acme'`, `DELETE FROM vdc_quotas`)),
		post("no zone", "acme", obj{"displayName": "odd"}, 400).tnBefore(tnSQL(`UPDATE vdcs SET edge_model = 'tenant', sdn_zone_name = NULL WHERE id = 'v-acme'`)),
		put("change a network", "acme", "front", obj{"description": " New ", "firewall": false, "subnet": obj{"dnsServers": list{" 8.8.8.8 ", "", 4}}}, 200),
		looked(put("the provider changes a network", "admin", "n1", obj{"firewall": false, "subnet": obj{"dnsServers": ""}}, 200)),
		looked(put("the provider turns the firewall on", "admin", "aa000002", obj{"firewall": true}, 200)),
		put("the name servers of a network without a subnet", "acme", "aa000002", obj{"description": "x", "subnet": obj{"dnsServers": "1.1.1.1"}}, 400),
		put("a network of the provider", "acme", "stretched", obj{"description": "x"}, 403),
		put("change nothing", "acme", "front", obj{"description": 5}, 200),
		put("change an unknown network", "acme", "nope", obj{"description": "x"}, 404),
		put("change as a visitor", "", "front", obj{"description": "x"}, 401),
		put("change without the permission", "nobody", "front", obj{"description": "x"}, 403),
		put("change with a grant on another connection", "acme-else", "front", obj{"description": "New"}, 200).tnBut("status", tnRule1, "body", tnRule1, "database", tnRule1),
		put("change as another tenant", "other", "front", obj{"description": "x"}, 404),
		remove("delete a network in use", "acme", "front", 409).tnBefore(config("100", "aa000001")),
		remove("delete a network of the provider", "acme", "stretched", 403),
		remove("delete an unknown network", "acme", "nope", 404),
		remove("delete as a visitor", "", "front", 401),
		remove("delete without the permission", "nobody", "front", 403),
		remove("delete as another tenant", "other", "front", 404),
		remove("delete with a grant on another connection", "acme-else", "aa000002", 200).tnBefore(tnBoth(config("100", "vmbr1"), breakPVE(Healthy))).tnBut("status", tnRule1, "body", tnRule1, "database", tnRule1, "proxmox", tnRule1),
		looked(remove("delete a network", "acme", "front", 200)),
		remove("Proxmox does not delete a network", "acme", "ranged", 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnLost("read without a database", "admin", path+"/ranged").tnBut("body.error", tnHidden),
		put("a disabled vDC", "acme", "ranged", obj{"description": "x"}, 404).tnBefore(tnBoth(breakPVE(Healthy), tnSQL(`UPDATE vdcs SET enabled = false WHERE id = 'v-acme'`))),
	)
}

func vdcNetworkAddresses() []Step {
	const path = "/api/v1/vdcs/v-acme/vnets"
	const next = "/ipam/next-free"
	const random = "The suggested MAC address is random. A unit test checks its form."
	const once = "Node keeps the addresses it found in Proxmox for a minute. Go reads them each time."
	return append(tnStage("nobody", "acme", "acme-else", "other"),
		tnGet("addresses", "acme", path+"/front/ipam", 200).tnBefore(tnBoth(tnNetVDC, tnBoth(tnSQL(
			`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, zone_name) VALUES ('n1', 'v-acme', 'aa000001', 'front', 5001, 'vxlan', 'zacme'), ('n2', 'v-acme', 'aa000002', 'flat', 5002, 'vxlan', 'zacme'),
				('n3', 'v-acme', 'aa000003', 'stretched', 5003, 'vxlan', 'zacme'), ('n4', 'v-acme', 'aa000004', 'tiny', 5004, 'vxlan', 'zacme'), ('n5', 'v-acme', 'aa000005', 'broken', 5005, 'vxlan', 'zacme')`,
			`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni) VALUES ('tn1', 'acme', 'stretched', 'aa000003', 5003)`,
			`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway, dns_servers) VALUES ('sn1', 'n1', '200.0.0.0/24', '200.0.0.2', '1.1.1.1, ,9.9.9.9'), ('sn3', 'n3', '10.0.3.0/24', '10.0.3.1', NULL), ('sn4', 'n4', '10.0.4.0/31', '10.0.4.0', NULL), ('sn5', 'n5', 'odd', 'odd', NULL)`,
			`INSERT INTO vdc_subnets (id, tenant_network_id, cidr, gateway) VALUES ('sn6', 'tn1', '10.0.3.0/24', '10.0.3.1')`,
			`INSERT INTO tenant_network_members (id, tenant_network_id, vdc_id, vnet_id) VALUES ('tm1', 'tn1', 'v-acme', 'n3')`,
			`INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid, hostname) VALUES
				('i2', 'v-acme', 'sn1', 'n1', 'c-two', '200.0.0.9', 3355443209, 'BC:24:11:00:00:02', NULL, NULL), ('i1', 'v-acme', 'sn1', 'n1', 'c-two', '200.0.0.1', 3355443201, 'BC:24:11:00:00:01', 100, 'web'),
				('i3', 'v-acme', 'sn1', 'n1', 'c-two', '200.0.0.4', 3355443204, 'BC:24:11:00:00:04', 999, 'gone'), ('i4', 'v-acme', 'sn6', 'n3', 'c-two', '10.0.3.2', 167772930, 'BC:24:11:00:00:03', 200, NULL),
				('i5', 'v-acme', 'sn4', 'n4', 'c-two', '10.0.4.1', 167773185, 'BC:24:11:00:00:05', 100, NULL)`),
			func(_ testing.TB, s *Side) {
				s.PVE.Answer("GET /pools/apps", obj{"poolid": "apps", "members": list{obj{"type": "qemu", "vmid": 100, "node": "pve1"}, obj{"type": "qemu", "vmid": "101", "node": "pve1"}, obj{"type": "lxc", "vmid": 200, "node": "pve2"}, obj{"type": "qemu", "vmid": 102}, obj{"type": "storage", "storage": "x"}}})
				s.PVE.Answer("GET /nodes/pve1/qemu/101/config", obj{})
				s.PVE.Answer("GET /nodes/pve1/qemu/100/config", obj{"net0": "virtio=bc:24:11:00:00:01,bridge=aa000001", "ipconfig0": "ip=200.0.0.3/24,gw=200.0.0.2", "net1": "virtio,bridge=aa000001", "ipconfig1": "ip=dhcp", "net2": "virtio,bridge=vmbr0", "ipconfig2": "ip=200.0.0.5/24", "net3": "model=virtio,bridge = aa000001", "ipconfig3": "gw=1.1.1.1, ip = 200.0.0.6"})
			}))),
		tnGet("the next free address", "acme", path+"/front"+next, 200).tnBut("body.data.suggestedMac", random),
		tnGet("the next free address again", "admin", path+"/n1"+next, 200).tnBut("body.data.suggestedMac", random, "proxmox", once),
		tnGet("addresses of a tenant network", "acme", path+"/stretched/ipam", 200).tnBut("body.data.allocations.0.vm",
			"The guest with this number is not in the pool of the vDC, so it can belong to another tenant. Node shows its name, node and state."),
		tnGet("the next free address of a tenant network", "acme", path+"/stretched"+next, 200).tnBut("body.data.suggestedMac", random),
		tnGet("addresses of two hosts", "acme", path+"/tiny/ipam", 200),
		tnGet("no free address", "acme", path+"/tiny"+next, 409),
		tnGet("addresses of a damaged subnet", "acme", path+"/broken/ipam", 200),
		tnGet("the next free address of a damaged subnet", "acme", path+"/broken"+next, 500),
		tnGet("addresses without a subnet", "acme", path+"/flat/ipam", 404),
		tnGet("the next free address without a subnet", "acme", path+"/flat"+next, 404),
		tnGet("addresses of an unknown network", "acme", path+"/nope/ipam", 404),
		tnGet("addresses as a visitor", "", path+"/front/ipam", 401),
		tnGet("the next free address as a visitor", "", path+"/front"+next, 401),
		tnGet("addresses without the permission", "nobody", path+"/front/ipam", 403),
		tnGet("the next free address without the permission", "nobody", path+"/front"+next, 403),
		tnGet("addresses with a grant on another connection", "acme-else", path+"/front/ipam", 200).tnBut("status", tnRule1, "body", tnRule1, "proxmox", tnRule1),
		tnGet("the next free address with a grant on another connection", "acme-else", path+"/tiny"+next, 409).tnBut("status", tnRule1, "body", tnRule1),
		tnGet("addresses as another tenant", "other", path+"/front/ipam", 404),
		tnGet("the next free address as another tenant", "other", path+"/front"+next, 404),
		tnGet("the next free address for a tenant", "admin", path+"/front"+next+"?targetVdcId=v-acme", 200).tnBut("body.data.suggestedMac", random, "proxmox", once),
		tnGet("the next free address for another vDC", "admin", path+"/front"+next+"?targetVdcId=v-other", 404).tnBefore(tnSQL(`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-other', 'globex', 'c-two', 'Other', 'other', 'other')`)),
		tnGet("the next free address for an unknown vDC", "admin", path+"/front"+next+"?targetVdcId=nope", 404),
		tnGet("a tenant asks for a vDC of a tenant", "acme", path+"/front"+next+"?targetVdcId=v-acme", 403),
		tnGet("addresses while Proxmox is down", "acme", path+"/front/ipam", 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated, "body.data.guestsUnread", ivMissing),
		tnLost("addresses without a database", "admin", path+"/front/ipam").tnBut("body.error", tnHidden),
		tnLost("the next free address without a database", "admin", path+"/front"+next).tnBut("body.error", tnHidden),
	)
}

func vdcNetworkTokens() []Step {
	const path = "/api/v1/vdcs/v-acme/vnets"
	send := func(name, token, method, path string, body any, status int) Step {
		return tnSend(name, "", method, path, body, status).tnWith(token)
	}
	return append(tnStage(),
		looked(send("add a network", "writer", "POST", path, obj{"displayName": "back", "firewall": false}, 201).tnBefore(tnBoth(tnNetVDC, tnBoth(tnTokens("writer: network:write", "narrow: network:write", "reader: ipam:read", "stranger: tenants:read"),
			tnBoth(tnFirewall(tnNetworkName("v-acme:back")), tnSQL(`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v-near', 'globex', '{{conn}}', 'Near', 'near', 'near', 'znear')`)))))),
		send("add a network where the token does not reach", "narrow", "POST", path, obj{"displayName": "odd"}, 403),
		send("add a network with a token that reads", "reader", "POST", path, obj{"displayName": "odd"}, 403),
		send("add a network to an unknown vDC", "writer", "POST", "/api/v1/vdcs/nope/vnets", obj{"displayName": "odd"}, 404),
		send("add a network for the vDC in the connection of the token", "narrow", "POST", "/api/v1/vdcs/v-near/vnets", obj{"displayName": "odd!"}, 400),
		send("list", "reader", "GET", path, nil, 200),
		send("list where the token does not reach", "narrow", "GET", path, nil, 403),
		send("list with a token for something else", "stranger", "GET", path, nil, 403),
		send("read a network", "reader", "GET", path+"/back", nil, 200),
		send("change a network", "writer", "PUT", path+"/back", obj{"description": "By a script"}, 200),
		send("change a network where the token does not reach", "narrow", "PUT", path+"/back", obj{"description": "x"}, 403),
		send("addresses of a network without a subnet", "reader", "GET", path+"/back/ipam", nil, 404),
		send("the next free address of a network without a subnet", "reader", "GET", path+"/back/ipam/next-free", nil, 404),
		send("the next free address where the token does not reach", "narrow", "GET", path+"/back/ipam/next-free", nil, 403),
		send("a token targets a vDC", "reader", "GET", path+"/back/ipam/next-free?targetVdcId=v-acme", nil, 403),
		send("shared networks", "writer", "GET", "/api/v1/vdcs/v-acme/evpn-networks", nil, 200),
		send("shared networks where the token does not reach", "narrow", "GET", "/api/v1/vdcs/v-acme/evpn-networks", nil, 403),
		send("shared networks of an unknown vDC", "writer", "GET", "/api/v1/vdcs/nope/evpn-networks", nil, 404),
		send("change a shared network", "writer", "PUT", "/api/v1/vdcs/v-acme/evpn-networks/nope", obj{"vdcIds": list{}}, 404),
		send("delete a network where the token does not reach", "narrow", "DELETE", path+"/back", nil, 403),
		looked(send("delete a network", "writer", "DELETE", path+"/back", nil, 200)),
	)
}

func vdcEVPNNetworks() []Step {
	const path, vnets = "/api/v1/vdcs/v-acme/evpn-networks", "/api/v1/vdcs/v-acme/vnets"
	post := func(name, as string, body obj, status int) Step {
		body["type"] = "evpn"
		return tnSend(name, as, "POST", vnets, body, status)
	}
	put := func(name, as, id string, body any, status int) Step {
		return tnSend(name, as, "PUT", path+"/"+id, body, status)
	}
	const made = "The name is made from the random id of the network, which the body gives after it."
	subnet := obj{"cidr": "10.7.0.0/24", "gateway": "10.7.0.1", "dnsServers": "1.1.1.1"}
	fixtures := tnSQL(strings.ReplaceAll(tnSecondConnection, "c-two", "c-three"),
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-near', 'acme', '{{conn}}', 'Near', 'near', 'near'), ('v-alone', 'acme', 'c-three', 'Alone', 'alone', 'alone'), ('v-other', 'globex', 'c-two', 'Other', 'other', 'other')`)
	zone := tnSQL(
		`INSERT INTO sdn_evpn_zones (id, name, zone_name, vrf_vxlan, vni_start, vni_end, mtu) VALUES ('ez', 'Shared', 'evz', 7000, 7000, 7004, 1400)`,
		`UPDATE vdcs SET evpn_zone_id = 'ez' WHERE id IN ('v-acme', 'v-near', 'v-other')`,
		`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni, evpn_zone_id, created_by) VALUES ('tn1', 'acme', 'shared', 'aa000001', 7001, 'ez', 'someone')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, zone_name) VALUES ('n1', 'v-acme', 'aa000001', 'shared', 7001, 'vxlan', 'evz')`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('sn1', 'n1', '10.0.3.0/24', '10.0.3.1')`,
		`INSERT INTO vdc_subnets (id, tenant_network_id, cidr, gateway) VALUES ('sn2', 'tn1', '10.0.3.0/24', '10.0.3.1')`,
		`INSERT INTO tenant_network_members (id, tenant_network_id, vdc_id, vnet_id) VALUES ('tm1', 'tn1', 'v-acme', 'n1')`)
	return append(tnStage("nobody", "acme", "acme-else", "other"),
		tnGet("no shared zone", "acme", path, 200).tnBefore(tnBoth(tnNetVDC, fixtures)),
		post("add without a shared zone", "acme", obj{"displayName": "wide"}, 400),
		tnGet("a shared zone", "acme", path, 200).tnBefore(tnBoth(zone, tnAnswer("GET /cluster/sdn/vnets", list{obj{"vnet": "old", "zone": "z1", "tag": 7002}}))),
		looked(post("add a network", "acme", obj{"displayName": "wide", "description": "All"}, 201).tnBut("body.data.pveName", made)),
		looked(post("add a network with a subnet", "acme", obj{"displayName": "local", "subnet": subnet, "vdcIds": list{5}}, 201).tnBut("body.data.pveName", made)),
		tnGet("list", "acme", vnets, 200),
		tnGet("shared networks", "admin", path, 200),
		tnGet("shared networks of an unknown vDC", "admin", "/api/v1/vdcs/nope/evpn-networks", 200),
		tnGet("shared networks as a visitor", "", path, 401),
		tnGet("shared networks without the permission", "nobody", path, 403),
		tnGet("shared networks as another tenant", "other", path, 404),
		tnGet("shared networks with a grant on another connection", "acme-else", path, 200).tnBut("status", tnRule1, "body", tnRule1),
		post("add with a VNI", "acme", obj{"displayName": "odd", "vni": 7003}, 400),
		post("add with a wrong name", "acme", obj{"displayName": "Not good"}, 400),
		post("add a name in use", "acme", obj{"displayName": "shared"}, 409),
		post("add with a wrong subnet", "acme", obj{"displayName": "odd", "subnet": obj{"cidr": "x", "gateway": "y"}}, 400),
		post("add to a vDC outside the zone", "acme", obj{"displayName": "odd", "vdcIds": list{"v-alone"}}, 400),
		post("add to a vDC of another tenant", "acme", obj{"displayName": "odd", "vdcIds": list{"v-other"}}, 404),
		post("add over the quota", "acme", obj{"displayName": "odd"}, 409).tnBefore(tnSQL(`INSERT INTO vdc_quotas (id, vdc_id, max_vnets) VALUES ('vq', 'v-near', 1)`)),
		post("add with no free VNI", "acme", obj{"displayName": "odd", "vdcIds": list{}}, 409).tnBefore(tnSQL(`UPDATE sdn_evpn_zones SET vni_end = 7002`)),
		post("the platform needs a subnet", "acme", obj{"displayName": "odd"}, 400).tnBefore(tnSQL(`UPDATE sdn_evpn_zones SET vni_end = 7009`, `DELETE FROM vdc_quotas`, `UPDATE vdcs SET edge_model = 'platform' WHERE id = 'v-near'`)),
		looked(put("carry on two vDCs", "acme", "tn1", obj{"vdcIds": list{"v-near", "v-acme", 5, "v-near"}}, 200).tnBefore(tnFirewall("aa000001"))),
		tnSend("change the name servers of a shared network", "acme", "PUT", vnets+"/shared", obj{"description": "Here", "subnet": obj{"dnsServers": "9.9.9.9"}}, 200),
		tnSend("change the name servers with a grant on one of the connections", "acme-else", "PUT", vnets+"/shared", obj{"subnet": obj{"dnsServers": "9.9.9.9"}}, 200).tnBefore(tnSQL(`UPDATE rbac_user_roles SET scope_target = 'c-two' WHERE id = 'g4'`)).
			tnBut("status", tnRule1, "body", tnRule1, "database", tnRule1),
		looked(put("carry on one vDC", "acme", "tn1", obj{"vdcIds": list{"v-near"}}, 200)),
		put("carry on no vDC", "acme", "tn1", obj{"vdcIds": list{}}, 400),
		put("carry on a vDC outside the zone", "acme", "tn1", obj{"vdcIds": list{"v-near", "v-alone"}}, 400),
		put("carry on a vDC of another tenant", "acme", "tn1", obj{"vdcIds": list{"v-near", "v-other"}}, 404),
		put("carry an unknown network", "acme", "nope", obj{"vdcIds": list{"v-near"}}, 404),
		put("carry without a list", "acme", "tn1", obj{"vdcIds": "v-near"}, 400),
		put("carry as a visitor", "", "tn1", obj{"vdcIds": list{}}, 401),
		put("carry without the permission", "nobody", "tn1", obj{"vdcIds": list{}}, 403),
		put("carry as another tenant", "other", "tn1", obj{"vdcIds": list{}}, 404),
		put("carry with a grant on another connection", "acme-else", "tn1", obj{"vdcIds": list{"v-near"}}, 200).tnBefore(tnSQL(`UPDATE rbac_user_roles SET scope_target = 'not-used' WHERE id = 'g4'`)).tnBut("status", tnRule1, "body", tnRule1, "database", tnRule1),
		looked(put("the guests of a vDC still use the network", "acme", "tn1", obj{"vdcIds": list{"v-acme"}}, 409).tnBefore(tnAnswer("GET /nodes/pve1/qemu/100/config", obj{"net0": "virtio,bridge=aa000001"}))),
		tnSend("delete a shared network in use", "acme", "DELETE", "/api/v1/vdcs/v-near/vnets/shared", nil, 409),
		looked(tnSend("delete a shared network from one vDC", "acme", "DELETE", vnets+"/shared", nil, 200).tnBefore(tnAnswer("GET /nodes/pve1/qemu/100/config", obj{"net0": "virtio,bridge=vmbr0"}))),
		looked(tnSend("delete a shared network from its last vDC", "acme", "DELETE", "/api/v1/vdcs/v-near/vnets/shared", nil, 200)),
		post("Proxmox is down", "acme", obj{"displayName": "late", "subnet": subnet, "vdcIds": list{"v-near"}}, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated, "status", secNoAnswer, "body", secFollows, "database", secFollows),
		tnLost("shared networks without a database", "admin", path).tnBut("body.error", tnHidden),
	)
}
