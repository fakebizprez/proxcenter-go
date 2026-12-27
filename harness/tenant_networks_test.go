package harness

import (
	"strings"
	"testing"
)

func init() {
	scenarios["tenant-networks"] = tenantNetworks()
	scenarios["tenant-network-members"] = tenantNetworkMembers()
}

func tenantNetworks() []Step {
	const path = "/api/v1/admin/tenant-networks"
	post := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", path, body, status) }
	put := func(name, as, id string, body any, status int) Step {
		return tnSend(name, as, "PUT", path+"/"+id, body, status)
	}
	subnet := obj{"cidr": " 10.7.0.0/24 ", "gateway": "10.7.0.1", "dnsServers": list{" 1.1.1.1", "", 9}}
	network := func(name string, more ...any) obj {
		o := obj{"tenantId": "acme", "name": name, "subnet": subnet}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return o
	}
	fixtures := tnSQL(
		`INSERT INTO sdn_evpn_zones (id, name, zone_name, vrf_vxlan, vni_start, vni_end) VALUES ('ez', 'Shared', 'evz', 10004, 10005, 10009)`,
		`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni, description, mtu, created_by) VALUES ('tn1', 'acme', 'carried', 'aa000001', 10000, 'Old', 1400, 'someone')`,
		`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni) VALUES ('tn2', 'globex', 'bare', 'aa000002', 10001)`,
		`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni, evpn_zone_id) VALUES ('tn3', 'acme', 'of-the-tenant', 'aa000003', 10006, 'ez')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, zone_name) VALUES ('n1', 'v-acme', 'aa000001', 'carried', 10000, 'vxlan', 'zacme'), ('n2', 'v-acme', 'aa000009', NULL, 10002, 'vxlan', NULL)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('sn1', 'n1', '10.0.3.0/24', '10.0.3.1')`,
		`INSERT INTO vdc_subnets (id, tenant_network_id, cidr, gateway) VALUES ('sn2', 'tn1', '10.0.3.0/24', '10.0.3.1')`,
		`INSERT INTO tenant_network_members (id, tenant_network_id, vdc_id, vnet_id) VALUES ('tm1', 'tn1', 'v-acme', 'n1')`)
	return append(tnStage("nobody", "elsewhere", "acme"),
		tnGet("list none", "admin", path, 200).tnBefore(tnNetVDC),
		tnGet("list", "admin", path, 200).tnBefore(fixtures),
		tnGet("list of one tenant", "admin", path+"?tenantId=globex", 200),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list with a grant on another connection", "elsewhere", path, 403),
		tnGet("list as a tenant", "acme", path, 403),
		post("add", "admin", network(" office ", "description", " All sites "), 201).tnBefore(tnAnswer("GET /cluster/sdn/vnets", list{obj{"vnet": "old", "zone": "z1", "tag": 10003}, obj{"vnet": "lan", "zone": "vl1", "tag": 10010}, obj{"vnet": "x"}})).tnSave("new", "data.id"),
		tnGet("read what was added", "admin", path+"/{{new}}", 200),
		post("add with a VNI", "admin", network("chosen", "vni", "20000", "mtu", 1400), 201).tnSave("chosen", "data.id"),
		post("a VNI of a network", "admin", network("odd", "vni", 10001), 409),
		post("a VNI of a vDC", "admin", network("odd", "vni", 10002), 409),
		post("a VNI of a cluster", "admin", network("odd", "vni", 10003), 409),
		post("a VNI of an EVPN zone", "admin", network("odd", "vni", 10004), 409),
		post("a VNI kept for an EVPN zone", "admin", network("odd", "vni", 10007), 409),
		post("a VNI that is none", "admin", network("odd", "vni", 0), 400),
		post("an MTU that is none", "admin", network("odd", "mtu", 9001), 400),
		post("a name in use", "admin", network("carried"), 409),
		post("a name that is none", "admin", network("Not good"), 400),
		post("no name", "admin", obj{"tenantId": "acme"}, 400),
		post("no subnet", "admin", obj{"tenantId": "acme", "name": "odd"}, 400),
		post("a wrong subnet", "admin", network("odd", "subnet", obj{"cidr": "10.0.0.0", "gateway": "10.0.0.1"}), 400),
		post("a wrong gateway", "admin", network("odd", "subnet", obj{"cidr": "10.0.0.0/24", "gateway": "10.0.1.1"}), 400),
		post("the provider owns none", "admin", network("odd", "tenantId", "default"), 400),
		post("an unknown tenant", "admin", network("odd", "tenantId", "nope"), 400),
		tnRaw("unreadable JSON", "admin", "POST", path, "{", 500).tnBut("body.error", tnHidden, "database.audit_logs", tnHidden),
		post("add as a visitor", "", network("odd"), 401),
		post("add without the permission", "nobody", network("odd"), 403),
		post("add as a tenant", "acme", network("odd"), 403),
		tnGet("read", "admin", path+"/tn1", 200),
		tnGet("read an unknown network", "admin", path+"/nope", 404),
		tnGet("read as a visitor", "", path+"/tn1", 401),
		tnGet("read without the permission", "nobody", path+"/tn1", 403),
		tnGet("read as a tenant", "acme", path+"/tn1", 403),
		put("change", "admin", "tn1", obj{"name": "renamed", "description": "  ", "mtu": "1400", "subnet": obj{"dnsServers": list{"9.9.9.9"}}}, 200),
		put("change nothing", "admin", "tn2", obj{}, 200),
		put("change the MTU", "admin", "tn2", obj{"mtu": 1300, "description": nil}, 200),
		put("change the MTU of a carried network", "admin", "tn1", obj{"mtu": nil}, 409),
		put("change to a name in use", "admin", "tn1", obj{"name": "chosen"}, 409),
		put("change to a wrong name", "admin", "tn1", obj{"name": ""}, 400),
		put("change an unknown network", "admin", "nope", obj{}, 404),
		put("change without the permission", "nobody", "tn1", obj{}, 403),
		put("change as a tenant", "acme", "tn1", obj{}, 403),
		put("change as a visitor", "", "tn1", obj{}, 401),
		tnSend("delete a carried network", "admin", "DELETE", path+"/tn1", nil, 409),
		tnSend("delete an unknown network", "admin", "DELETE", path+"/nope", nil, 404),
		tnSend("delete without the permission", "nobody", "DELETE", path+"/tn2", nil, 403),
		tnSend("delete as a tenant", "acme", "DELETE", path+"/tn2", nil, 403),
		tnSend("delete as a visitor", "", "DELETE", path+"/tn2", nil, 401),
		tnSend("delete", "admin", "DELETE", path+"/{{new}}", nil, 200),
		tnLost("the database is lost", "admin", path).tnBut("body", tnHidden, "headers", "The answer of Node is empty."),
	)
}

func tenantNetworkMembers() []Step {
	const path = "/api/v1/admin/tenant-networks/tn1"
	add := func(name, as, vdc string, status int) Step {
		return tnSend(name, as, "POST", path+"/members", obj{"vdcId": vdc}, status)
	}
	remove := func(name, as, vdc string, status int) Step {
		return tnSend(name, as, "DELETE", path+"/members?vdcId="+vdc, nil, status)
	}
	post := func(name, as, action string, status int) Step {
		return tnSend(name, as, "POST", path+"/"+action, nil, status)
	}
	third := strings.ReplaceAll(tnSecondConnection, "c-two", "c-three")
	fixtures := tnSQL(third,
		`UPDATE "Connection" t SET "sshEnabled" = true, "sshPort" = {{ssh port}}, "sshUser" = 'root', "sshAuthMethod" = 'password', "sshPassEnc" = c."sshPassEnc" FROM "Connection" c WHERE c.id = '{{conn}}' AND t.id IN ('c-three', 'c-two')`,
		`UPDATE vdcs SET vxlan_transport_mode = 'peers', vxlan_peers = '{10.9.0.1,10.9.0.2}' WHERE id = 'v-acme'`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name, vxlan_transport_mode, transport_vlan_id, transport_device, transport_cidr, transport_node_addresses) VALUES
			('v-near', 'acme', 'c-three', 'Near', 'near', 'near', 'znear', 'transport', 50, 'bond0', '10.8.0.0/24', '{"pve2": "10.8.0.2", "pve1": "10.8.0.1"}')`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v-far', 'acme', '{{conn}}', 'Far', 'far', 'far', 'zfar'), ('v-other', 'globex', '{{conn}}', 'Other', 'other', 'other', 'zother')`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('vn3', 'v-near', 'pve1'), ('vn4', 'v-far', 'pve1')`,
		`INSERT INTO vdc_quotas (id, vdc_id, max_vnets) VALUES ('vq', 'v-far', 0)`,
		`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni) VALUES ('tn1', 'acme', 'wide', 'aa000001', 7001), ('tn2', 'acme', 'bare', 'aa000002', 7002)`,
		`INSERT INTO vdc_subnets (id, tenant_network_id, cidr, gateway, dns_servers) VALUES ('sn1', 'tn1', '10.0.3.0/24', '10.0.3.1', '1.1.1.1')`)
	steps := tnStage("nobody", "elsewhere", "acme")
	for i := range steps {
		if steps[i].Name == "add a connection" {
			c := steps[i].JSON.(obj)
			c["sshEnabled"], c["sshUser"], c["sshAuthMethod"], c["sshPassword"] = true, "root", "password", SSHPassword
		}
	}
	const pingNear = `for p in '10.9.0.1' '10.9.0.2'; do if ping -c 1 -W 1 -q "$p" >/dev/null 2>&1; then echo "$p ok"; else echo "$p ko"; fi; done`
	return append(steps,
		add("Proxmox does not list its networks", "admin", "v-acme", 500).tnBefore(tnBoth(tnBoth(tnNetVDC, fixtures), tnSilent("GET /cluster/sdn/vnets"))),
		looked(add("add a vDC whose zone is missing", "admin", "v-acme", 201).tnBefore(tnBoth(tnAnswer("GET /cluster/sdn/vnets", list{obj{"vnet": "old", "zone": "z1", "tag": 5}}), tnFirewall("aa000001")))),
		looked(add("add a vDC", "admin", "v-near", 201).tnBefore(func(_ testing.TB, s *Side) {
			tnFirewall(tnNetworkName("tn1:c-three#1"))(nil, s)
			s.PVE.Answer("GET /cluster/sdn/vnets", list{obj{"vnet": "aa000001", "zone": "z1", "tag": 5}})
			s.PVE.Answer("GET /cluster/sdn/zones/zacme", obj{"type": "vxlan", "peers": "10.9.0.1,10.9.0.2"})
			s.PVE.Answer("PUT /cluster/sdn/zones/zacme", nil)
			s.PVE.Answer("GET /cluster/sdn/zones/znear", obj{"type": "vxlan", "peers": "10.8.0.1", "mtu": 1400, "pending": obj{"peers": "10.8.0.1, 10.8.0.2,10.9.0.1,10.9.0.2", "mtu": "deleted"}})
		})),
		add("add a vDC again", "admin", "v-near", 409),
		add("add a vDC of another tenant", "admin", "v-other", 400),
		add("add an unknown vDC", "admin", "nope", 404),
		add("add a vDC over its quota", "admin", "v-far", 400),
		add("add a disabled vDC", "admin", "v-far", 400).tnBefore(tnSQL(`UPDATE vdcs SET enabled = false WHERE id = 'v-far'`, `DELETE FROM vdc_quotas`)),
		add("add a vDC without a zone", "admin", "v-far", 400).tnBefore(tnSQL(`UPDATE vdcs SET enabled = true, sdn_zone_name = NULL WHERE id = 'v-far'`)),
		add("add a vDC with another MTU", "admin", "v-far", 400).tnBefore(tnSQL(`UPDATE vdcs SET sdn_zone_name = 'zfar', vxlan_mtu = 1400 WHERE id = 'v-far'`)),
		add("add a vDC that has the name", "admin", "v-far", 409).tnBefore(tnSQL(`UPDATE vdcs SET vxlan_mtu = NULL WHERE id = 'v-far'`,
			`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type) VALUES ('n9', 'v-far', 'aa000009', 'wide', 9, 'vlan')`)),
		add("add without a vDC", "admin", "", 400),
		tnSend("add to a network without a subnet", "admin", "POST", "/api/v1/admin/tenant-networks/tn2/members", obj{"vdcId": "v-acme"}, 400),
		tnSend("add to an unknown network", "admin", "POST", "/api/v1/admin/tenant-networks/nope/members", obj{"vdcId": "v-acme"}, 404),
		add("add as a visitor", "", "v-far", 401),
		add("add without the permission", "nobody", "v-far", 403),
		add("add as a tenant", "acme", "v-far", 403),
		looked(post("sync", "admin", "sync", 200)),
		post("sync when a zone is as it should be", "admin", "sync", 200).tnBefore(tnAnswer("GET /cluster/sdn/zones/zacme", obj{"type": "vxlan", "peers": "10.8.0.2 10.8.0.1;10.9.0.1,10.9.0.2", "mtu": ""})),
		tnSend("sync an unknown network", "admin", "POST", "/api/v1/admin/tenant-networks/nope/sync", nil, 404),
		post("sync as a visitor", "", "sync", 401),
		post("sync without the permission", "nobody", "sync", 403),
		post("sync as a tenant", "acme", "sync", 403),
		post("test the way", "admin", "reachability", 200).tnBefore(func(_ testing.TB, s *Side) {
			s.SSH.Answer(pingNear, "noise\n10.9.0.1 ok\n10.9.0.2 ko\n10.1.1.1 ok\n")
		}),
		post("test the way without SSH", "admin", "reachability", 200).tnBefore(tnSQL(`UPDATE "Connection" SET "sshEnabled" = false WHERE id = 'c-two'`)),
		post("test the way with a wrong password", "admin", "reachability", 200).tnBefore(tnSQL(`UPDATE "Connection" SET "sshPassEnc" = NULL WHERE id = 'c-three'`)),
		tnSend("test the way of a network without vDCs", "admin", "POST", "/api/v1/admin/tenant-networks/tn2/reachability", nil, 400),
		tnSend("test the way of an unknown network", "admin", "POST", "/api/v1/admin/tenant-networks/nope/reachability", nil, 404),
		post("test the way as a visitor", "", "reachability", 401),
		post("test the way without the permission", "nobody", "reachability", 403),
		post("test the way as a tenant", "acme", "reachability", 403),
		remove("remove a vDC in use", "admin", "v-acme", 409).tnBefore(tnAnswer("GET /nodes/pve1/qemu/100/config", obj{"net0": "virtio,bridge=aa000001"})),
		remove("remove a vDC that carries nothing", "admin", "v-far", 400),
		remove("remove without a vDC", "admin", "", 400),
		remove("remove as a visitor", "", "v-acme", 401),
		remove("remove without the permission", "nobody", "v-acme", 403),
		remove("remove as a tenant", "acme", "v-acme", 403),
		remove("remove while Proxmox is down", "admin", "v-acme", 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		looked(remove("remove a vDC", "admin", "v-acme", 200).tnBefore(tnBoth(breakPVE(Healthy), tnAnswer("GET /nodes/pve1/qemu/100/config", obj{"net0": "virtio,bridge=vmbr0"})))),
	)
}
