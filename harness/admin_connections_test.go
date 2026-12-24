package harness

import "strings"

const (
	admConns = "/api/v1/admin/connections"
	admConn  = admConns + "/{{conn}}"
	admPBS   = "/api/v1/admin/pbs-connections"

	admNoTenant = "Node asks only for a super admin. Go also asks for the provider tenant."
	admLookup   = "Node takes a lookup that failed for an empty one. Go says that it failed."
	admSilent   = "Node calls a guest unchanged when Proxmox refused to show or change it. Go calls it an error."
	admReach    = "Go says which address it could not reach."
	admFollows  = "Follows from the difference before."
	admNoAnswer = "Node goes on when a cluster does not answer. Go refuses, because nobody knows what is there."
)

func init() {
	scenarios["admin-connections"] = admConnections()
	scenarios["admin-green-config"] = admGreenConfig()
	scenarios["admin-pbs-connections"] = admPBSConnections()
	scenarios["admin-storage-policies"], licensed["admin-storage-policies"] = admStoragePolicies(), true
	scenarios["admin-policy-disks"] = admPolicyDisks()
}

// admRefused are the callers a route of the provider refuses.
func admRefused(what, method, path string, body any) []Step {
	return append(cnRefused(what, method, path, body), tnSend(what+" as another tenant", "acme", method, path, body, 403))
}

// admWords marks an error whose text differs, in the answer and in the audit log.
func (s Step) admWords() Step {
	return s.cnAlso("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden)
}

// admWith adds fields to a copy of an object.
func admWith(base obj, pairs ...any) obj {
	out := obj{}
	for k, v := range base {
		out[k] = v
	}
	for i := 0; i < len(pairs); i += 2 {
		if pairs[i+1] == nil {
			delete(out, pairs[i].(string))
			continue
		}
		out[pairs[i].(string)] = pairs[i+1]
	}
	return out
}

func admConnections() []Step {
	const resources, bridges, addresses = admConn + "/available-resources", admConn + "/provider-bridges", admConn + "/node-addresses"
	storage := cnPVE("GET /storage", list{
		obj{"storage": "local", "type": "dir", "content": "iso,vztmpl,backup"},
		obj{"storage": "ceph", "type": "rbd", "content": "images, rootdir", "shared": 1, "nodes": "pve1,pve2"},
		obj{"storage": "nfs", "type": "nfs", "content": "images", "shared": 1},
		obj{"storage": "isos", "type": "nfs", "content": "iso", "shared": 1},
		obj{"storage": "off", "type": "nfs", "content": "images", "shared": 1, "enabled": 0},
		obj{"storage": "pbs-acme", "type": "pbs", "content": "images", "shared": 1},
	}, "GET /pools", list{obj{"poolid": "apps"}, obj{"poolid": "other", "comment": "x"}},
		"GET /cluster/resources", list{obj{"type": "storage", "storage": "ceph", "node": "pve1", "disk": 10, "maxdisk": 100}, obj{"type": "storage", "storage": "ceph", "node": "pve2", "disk": 11, "maxdisk": 100}, obj{"type": "storage", "storage": "nfs", "node": "pve1"}, obj{"type": "node", "node": "pve1"}})
	network := cnPVE(
		"GET /cluster/sdn/zones", list{obj{"zone": "zacme", "type": "vxlan"}, obj{"zone": "vlans", "type": "vlan", "bridge": "vmbr2"}},
		"GET /cluster/sdn/vnets", list{obj{"vnet": "v1acme", "zone": "zacme", "tag": 10}, obj{"vnet": "shared", "zone": "vlans", "tag": 20, "alias": "Shared"}, obj{"vnet": "listed", "zone": "vlans"}, obj{"vnet": "bare", "tag": "7"}, obj{"zone": "vlans"}},
		"GET /nodes/pve1/network", list{
			obj{"iface": "vmbr1", "type": "bridge", "active": 1, "comments": "Up\n", "bridge_vlan_aware": 1, "cidr": "10.0.0.1/24", "address": "10.0.0.1", "mtu": "9000"}, obj{"iface": "vmbr0", "type": "OVSBridge", "address6": "fd00::1", "cidr6": "fd00::1/64"}, obj{"iface": "vmbr2", "type": "bridge"}, obj{"iface": "shared", "type": "bridge"},
			obj{"iface": "eno1", "type": "eth", "mtu": 1500}, obj{"iface": "eno1.5", "type": "vlan", "cidr": "10.5.0.1/24"}, obj{"type": "eth"}},
		"GET /nodes/pve2/network", list{obj{"iface": "vmbr1", "type": "bridge"}, obj{"iface": "vmbr3", "type": "bridge", "bridge_vlan_aware": 1}, obj{"iface": "eno1", "type": "eth"}},
	)
	return cnJoin(tnStage("nobody", "elsewhere", "acme"),
		admRefused("list", "GET", admConns, nil),
		tnGet("list", "admin", admConns, 200).tnBefore(cnAll(tnSQL(tnAcmeVDC...), tnSQL(
			tnSecondConnection,
			`UPDATE "Connection" SET "createdAt" = CASE id WHEN 'c-two' THEN timestamp '2025-01-01' ELSE timestamp '2025-01-02' END`,
			`INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", tenant_id, fingerprint, "createdAt", "updatedAt") SELECT 'c-pbs', 'Backups', 'pbs', 'https://pbs.test:8007', "apiTokenEnc", 'default', 'AA:BB', '2025-01-03', now() FROM "Connection" WHERE id = 'c-two'`,
			`UPDATE vdcs SET sdn_zone_name = 'zacme' WHERE id = 'v-acme'`,
			`INSERT INTO vdc_vnets (id, vdc_id, display_name, pve_name, vxlan_tag, created_at) VALUES ('n1', 'v-acme', 'listed', 'listed', 9, now())`,
			`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace, mode, created_at) VALUES ('b1', 'v-acme', 'c-pbs', 'main', 'a/b', 'manual', now())`,
			`INSERT INTO vdc_pbs_pve_storages (id, vdc_pbs_namespace_id, pve_connection_id, pve_storage_name, created_at) VALUES ('s1', 'b1', '{{conn}}', 'pbs-acme', now())`))),
		tnGet("list one type", "admin", admConns+"?type=pbs", 200),
		tnGet("list an unknown type", "admin", admConns+"?type=nope", 200),
		tnGet("list every type", "admin", admConns+"?type=", 200),

		admRefused("resources", "GET", resources, nil),
		tnGet("resources", "admin", resources, 200).tnBefore(storage),
		tnGet("resources for the vDC that has the storage", "admin", resources+"?vdcId=v-acme", 200),
		tnGet("resources of an unknown cluster", "admin", admConns+"/nope/available-resources", 404),
		tnGet("resources when little is known", "admin", resources, 200).tnBefore(cnPVE("GET /cluster/resources", PVERefusal{500, "no"}, "GET /pools", PVERefusal{500, "no"})),
		tnGet("resources when the storages are not known", "admin", resources, 500).tnBefore(cnPVE("GET /storage", PVERefusal{500, "no storages"})),

		admRefused("bridges", "GET", bridges, nil),
		tnGet("bridges", "admin", bridges, 200).tnBefore(network),
		tnGet("bridges for VLAN pools", "admin", bridges+"?scope=vlan-pool", 200),
		tnGet("bridges of an unknown cluster", "admin", admConns+"/nope/provider-bridges", 404),
		tnGet("bridges when a node does not answer", "admin", bridges, 200).tnBefore(tnAnswer("GET /nodes/pve2/network", PVERefusal{500, "no route"})),
		tnGet("bridges when the networks are not known", "admin", bridges, 200).tnBefore(tnAnswer("GET /cluster/sdn/zones", PVERefusal{500, "no"})),

		admRefused("addresses", "GET", addresses, nil),
		tnGet("addresses when a node does not answer", "admin", addresses, 200),
		tnGet("addresses", "admin", addresses, 200).tnBefore(network),
		tnGet("addresses when a node is off", "admin", addresses, 200).tnBefore(cnPVE("GET /nodes", list{obj{"node": "pve2", "status": "offline"}, obj{"node": "pve1", "status": "Online"}, obj{"status": "online"}}, "GET /cluster/status", PVERefusal{500, "no"})),
		tnGet("addresses of an unknown cluster", "admin", admConns+"/nope/node-addresses", 404),

		tnGet("resources while Proxmox is down", "admin", resources, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("bridges while Proxmox is down", "admin", bridges, 500),
		tnGet("addresses while Proxmox is down", "admin", addresses, 502),
		tnLost("list without a database", "admin", admConns).tnBut("body.error", tnHidden),
		tnLost("resources without a database", "admin", resources).tnBut("body.error", tnHidden),
	)
}

func admGreenConfig() []Step {
	const cluster, node = admConn + "/green-config", admConn + "/nodes/pve1/green-config"
	values := obj{"datacenterId": "dc", "tdpPerCoreW": 12.5, "wattsPerGbRam": 0, "overheadPerNodeW": 40}
	return cnJoin(tnStage("nobody", "elsewhere", "acme"),
		admRefused("read", "GET", cluster, nil),
		tnGet("read nothing", "admin", cluster, 200).tnBefore(tnSQL(
			`INSERT INTO datacenters (id, name, created_at, updated_at) VALUES ('dc', 'Paris', now(), now())`)),
		admRefused("save", "PUT", cluster, obj{"datacenterId": "nope"}),
		tnSend("save", "admin", "PUT", cluster, values, 200),
		tnSend("save a node", "admin", "PUT", node, values, 200),
		tnSend("save a node that is gone", "admin", "PUT", admConn+"/nodes/old/green-config", obj{"tdpPerCoreW": 3}, 200),
		tnGet("read", "admin", cluster, 200),
		tnSend("save nothing", "admin", "PUT", cluster, obj{}, 200),
		tnRaw("save broken JSON", "admin", "PUT", cluster, `{`, 200),
		tnRaw("save null", "admin", "PUT", cluster, `null`, 500).admWords(),
		tnSend("save for every node", "admin", "PUT", cluster, admWith(values, "applyToAllNodes", true), 200),
		tnSend("save for every node, not quite", "admin", "PUT", cluster, admWith(values, "applyToAllNodes", "true"), 200),
		tnSend("save an unknown datacenter", "admin", "PUT", cluster, obj{"datacenterId": "nope"}, 500).admWords(),
		tnSend("save a text for a number", "admin", "PUT", cluster, obj{"tdpPerCoreW": "12"}, 500).admWords(),
		tnSend("save on an unknown cluster", "admin", "PUT", admConns+"/nope/green-config", obj{}, 500).admWords(),
		admRefused("save a node", "PUT", node, obj{"datacenterId": "nope"}),
		tnSend("save a node with a number for an id", "admin", "PUT", node, obj{"datacenterId": 5}, 500).admWords(),
		tnSend("save a node on an unknown cluster", "admin", "PUT", admConns+"/nope/nodes/pve1/green-config", obj{}, 500).admWords(),
		admRefused("delete a node", "DELETE", node, nil),
		tnSend("delete a node", "admin", "DELETE", node, nil, 204),
		tnSend("delete a node again", "admin", "DELETE", node, nil, 204),
		tnGet("read while Proxmox is down", "admin", cluster, 200).tnBefore(breakPVE(Down)),
		tnGet("read of an unknown cluster", "admin", admConns+"/nope/green-config", 200),
		tnLost("read without a database", "admin", cluster).tnBut("body.error", tnHidden),
	)
}

func admPBSConnections() []Step {
	const stores, capture = admPBS + "/{{backups}}/datastores", admPBS + "/{{backups}}/fingerprint"
	super := []string{
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('g9', 'acme', 'role_super_admin', 'global', 'acme', now())`,
	}
	refused := func(what, method, path string) []Step {
		return []Step{
			tnSend(what+" as a visitor", "", method, path, nil, 0),
			tnSend(what+" without the permission", "nobody", method, path, nil, 403),
			tnSend(what+" with every permission on one connection", "elsewhere", method, path, nil, 403),
		}
	}
	return cnJoin(tnStage("nobody", "elsewhere", "acme"),
		tnSend("add a backup server", "admin", "POST", "/api/v1/connections", obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}, 201).tnSave("backups", "data.id"),
		refused("stores", "GET", stores),
		tnGet("stores as a super admin of another tenant", "acme", stores, 502).tnBefore(tnSQL(super...)).tnBut("status", admNoTenant, "body", admFollows),
		tnGet("stores", "admin", stores, 200),
		tnGet("stores from the settings", "admin", stores, 200).tnBefore(cnPBS("GET /admin/datastore", list{})),
		tnGet("stores of odd names", "admin", stores, 200).tnBefore(cnPBS("GET /config/datastore", list{obj{"name": "b"}, obj{"name": ""}, obj{"x": 1}, obj{"store": "a", "name": "z"}})),
		tnGet("stores of a cluster", "admin", admPBS+"/{{conn}}/datastores", 502),
		tnGet("stores of an unknown server", "admin", admPBS+"/nope/datastores", 502),

		refused("fingerprint", "POST", capture),
		tnSend("fingerprint as a super admin of another tenant", "acme", "POST", capture, nil, 200).tnBut("status", admNoTenant, "body", admFollows, "database", admFollows),
		tnSend("fingerprint", "admin", "POST", capture, nil, 200).tnBefore(tnSQL(`UPDATE "Connection" SET fingerprint = 'AA' WHERE id = '{{backups}}'`)),
		tnSend("fingerprint of a cluster", "admin", "POST", admPBS+"/{{conn}}/fingerprint", nil, 404),
		tnSend("fingerprint of an unknown server", "admin", "POST", admPBS+"/nope/fingerprint", nil, 404),
		tnSend("fingerprint that was confirmed", "admin", "POST", capture, nil, 200).tnBefore(tnSQL(`UPDATE "Connection" SET tls_trust_kind = 'certificate', tls_trust_fingerprint = fingerprint, fingerprint = 'AA' WHERE id = '{{backups}}'`)),
		tnSend("fingerprint that changed", "admin", "POST", capture, nil, 409).tnBefore(tnSQL(`UPDATE "Connection" SET tls_trust_fingerprint = 'AA:BB' WHERE id = '{{backups}}'`)),
		tnSend("fingerprint without encryption", "admin", "POST", capture, nil, 502).tnBefore(tnSQL(`UPDATE "Connection" SET tls_trust_kind = NULL, tls_trust_fingerprint = NULL, "baseUrl" = 'http://127.0.0.1:1' WHERE id = '{{backups}}'`)),
		tnSend("fingerprint of a server that is off", "admin", "POST", capture, nil, 502).tnBefore(tnSQL(`UPDATE "Connection" SET "baseUrl" = 'https://127.0.0.1:1' WHERE id = '{{backups}}'`)).tnBut("body.error", admReach, "database.audit_logs.added.0.error_message", admReach),
		tnGet("stores of a server that is off", "admin", stores, 200).tnBefore(tnBoth(tnSQL(`UPDATE "Connection" SET "baseUrl" = '{{pbs}}' WHERE id = '{{backups}}'`), cnBreakPBS(Down))).tnBut("status", admLookup, "body", admFollows),
		tnLost("stores without a database", "admin", stores).tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
	)
}

func admStoragePolicies() []Step {
	const path = admConn + "/storage-policies"
	policy := obj{"name": " Gold ", "description": "Fast", "storageId": " ceph ", "iopsRd": 1000, "iopsWr": 500, "mbpsRd": 200, "mbpsWr": nil}
	post := func(name string, body any, status int) Step { return tnSend(name, "admin", "POST", path, body, status) }
	put := func(name string, body any, status int) Step {
		return tnSend(name, "admin", "PUT", path+"/{{policy}}", body, status)
	}
	return cnJoin(tnStage("nobody", "elsewhere", "acme"),
		admRefused("list", "GET", path, nil),
		tnGet("list none", "admin", path, 200).tnBefore(cnPVE(
			"GET /storage/ceph", obj{"storage": "ceph", "shared": 1, "content": "images,rootdir"}, "GET /storage/nfs", obj{"storage": "nfs", "shared": 1, "content": "rootdir"},
			"GET /storage/local", obj{"storage": "local", "content": "images"}, "GET /storage/isos", obj{"storage": "isos", "shared": 1, "content": "iso"}, "GET /storage/bare", obj{"storage": "bare", "shared": 1})),
		admRefused("add", "POST", path, obj{}),
		post("add", policy, 201).tnSave("policy", "data.id"),
		post("add the same name", admWith(policy, "storageId", "nfs"), 409),
		post("add the same storage", admWith(policy, "name", "Other"), 409),
		post("add without a name", admWith(policy, "name", "  "), 400),
		post("add with a long name", admWith(policy, "name", strings.Repeat("x", 65)), 400),
		post("add with a number for a name", admWith(policy, "name", 5, "storageId", "nfs", "description", 7), 201),
		post("add without a storage", admWith(policy, "storageId", nil), 400),
		post("add with no limit at all", obj{"name": "Free", "storageId": "local"}, 400),
		post("add on a storage of ISO images", obj{"name": "Free", "storageId": "isos"}, 400),
		post("add on a storage without content", obj{"name": "Free", "storageId": "bare"}, 400),
		post("add on an unknown storage", obj{"name": "Free", "storageId": "nope"}, 400),
		post("add on an odd storage", obj{"name": "Free", "storageId": "a/../b"}, 400),
		post("add with a limit of zero", admWith(policy, "iopsRd", 0), 400),
		post("add with half a limit", admWith(policy, "mbpsWr", 1.5), 400),
		post("add with a text for a limit", admWith(policy, "iopsWr", "5"), 400),
		post("add with a huge limit", admWith(policy, "name", "Huge", "iopsWr", 3000000000), 500).admWords(),
		tnRaw("add broken JSON", "admin", "POST", path, `{`, 500).admWords(),
		tnRaw("add null", "admin", "POST", path, `null`, 400),
		tnSend("add on an unknown cluster", "admin", "POST", admConns+"/nope/storage-policies", policy, 500),
		tnGet("list", "admin", path, 200).tnBefore(tnBoth(tnSQL(tnAcmeVDC...), tnSQL(
			tnSecondConnection, `INSERT INTO vdc_storage_policies (id, vdc_id, policy_id) VALUES ('vp', 'v-acme', '{{policy}}')`))),
		tnGet("list of an unknown cluster", "admin", admConns+"/nope/storage-policies", 200),
		admRefused("change", "PUT", path+"/{{policy}}", obj{}),
		put("change", admWith(policy, "name", "Silver", "iopsRd", nil, "description", nil), 200),
		put("change the storage while it is used", admWith(policy, "storageId", "nfs"), 409),
		put("change to a bad limit", admWith(policy, "iopsRd", -1), 400),
		put("change to a name that is taken", admWith(policy, "name", "5"), 409),
		tnSend("change through another cluster", "admin", "PUT", admConns+"/c-two/storage-policies/{{policy}}", policy, 404),
		tnSend("change an unknown one", "admin", "PUT", path+"/nope", policy, 404),
		admRefused("delete", "DELETE", path+"/{{policy}}", nil),
		tnSend("delete one in use", "admin", "DELETE", path+"/{{policy}}", nil, 409),
		tnSend("delete through another cluster", "admin", "DELETE", admConns+"/c-two/storage-policies/{{policy}}", nil, 404),
		tnSend("delete an unknown one", "admin", "DELETE", path+"/nope", nil, 404),
		tnGet("list with a token", "", path, 200).tnWith("reader").tnBefore(tnBoth(tnSQL(`DELETE FROM vdc_storage_policies`), tnTokens("reader: vdcs:read", "writer: vdcs:policies", "narrow: vdcs:read vdcs:policies", "stranger: vms:read"))),
		tnGet("list with a token for this cluster", "", path, 200).tnWith("narrow"),
		tnGet("list of another cluster with a token for one", "", admConns+"/c-two/storage-policies", 0).tnWith("narrow"),
		tnGet("list with a token for something else", "", path, 403).tnWith("stranger"),
		tnSend("add with a token that reads", "", "POST", path, policy, 403).tnWith("reader"),
		tnSend("add with a token for one cluster", "", "POST", path, policy, 403).tnWith("narrow"),
		tnSend("change with a token", "", "PUT", path+"/{{policy}}", admWith(policy, "storageId", "ceph"), 200).tnWith("writer"),
		tnSend("delete with a token", "", "DELETE", path+"/{{policy}}", nil, 200).tnWith("writer"),
		tnSend("add with a token", "", "POST", path, policy, 201).tnWith("writer"),
		post("add while Proxmox is down", admWith(policy, "name", "Late"), 400).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnLost("list without a database", "admin", path).tnBut("body.error", tnHidden),
	)
}

func admPolicyDisks() []Step {
	const policy = admConn + "/storage-policies/p1"
	const apply, disks = policy + "/apply", policy + "/disks"
	guests := list{obj{"type": "qemu", "vmid": 100, "name": "web", "node": "pve1", "status": "running"}, obj{"type": "qemu", "vmid": 101, "node": "pve2"}, obj{"type": "qemu", "vmid": "102", "name": "off", "node": "pve1", "status": "stopped"}, obj{"type": "lxc", "vmid": 200, "node": "pve2"}, obj{"type": "storage", "storage": "x"}, obj{"type": "qemu", "vmid": "odd"}, obj{"type": "qemu", "vmid": 103, "name": "gone", "node": "pve2"}}
	fine := list{guests[0], guests[1], guests[3], obj{"type": "qemu", "vmid": 104, "name": "bare", "node": "pve1"}}
	return cnJoin(tnStage("nobody", "elsewhere", "acme"),
		tnGet("disks of an unused policy", "admin", disks, 200).tnBefore(tnBoth(tnSQL(tnAcmeVDC...), tnSQL(tnSecondConnection,
			`INSERT INTO storage_policies (id, connection_id, name, storage_id, iops_rd, mbps_wr, created_at, updated_at) VALUES ('p1', '{{conn}}', 'Gold', 'ceph', 1000, 50, now(), now()), ('p2', 'c-two', 'Else', 'ceph', NULL, NULL, now(), now())`))),
		tnSend("apply an unused policy", "admin", "POST", apply, nil, 200),
		admRefused("disks", "GET", disks, nil),
		admRefused("apply", "POST", apply, nil),
		tnGet("disks", "admin", disks, 200).tnBefore(tnBoth(tnSQL(`INSERT INTO vdc_storage_policies (id, vdc_id, policy_id) VALUES ('vp', 'v-acme', 'p1')`), cnPVE(
			"GET /pools/apps", obj{"poolid": "apps", "members": guests},
			"GET /nodes/pve1/qemu/100/config", obj{"name": "web", "digest": "0123456789abcdef0123456789abcdef01234567", "scsi0": "ceph:vm-100-disk-0,iops_rd=1000,mbps_wr=50,size=32G", "scsi1": "ceph:vm-100-disk-1,size=1G,iops_wr=7", "scsi2": "local:vm-100-disk-2,size=1G", "ide2": "none,media=cdrom", "efidisk0": "ceph:vm-100-disk-3,size=4M", "sata0": "ceph:vm-100-disk-4,odd", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0"},
			"GET /nodes/pve2/qemu/101/config", obj{"virtio0": "ceph:vm-101-disk-0,mbps_wr=50,iops_rd=1000,size=8G"},
			"GET /nodes/pve1/qemu/102/config", obj{"scsi0": "ceph:vm-102-disk-0,mbps_wr=x,size=8G"},
			"PUT /nodes/pve1/qemu/100/config", nil, "PUT /nodes/pve2/qemu/101/config", nil,
			"PUT /nodes/pve1/qemu/102/config", PVERefusal{500, "VM is locked (backup)"}))),
		tnSend("apply when guests refuse", "admin", "POST", apply, nil, 200).tnBut("body", admSilent, "database.audit_logs", admSilent),
		tnSend("apply", "admin", "POST", apply, nil, 200).tnBefore(cnPVE("GET /pools/apps", obj{"members": fine}, "GET /nodes/pve1/qemu/104/config", obj{"name": "bare"})),
		tnGet("disks through another cluster", "admin", admConns+"/c-two/storage-policies/p1/disks", 404),
		tnSend("apply through another cluster", "admin", "POST", admConns+"/c-two/storage-policies/p1/apply", nil, 404),
		tnGet("disks of an unknown policy", "admin", admConn+"/storage-policies/nope/disks", 404),
		tnGet("disks when the pool is not known", "admin", disks, 200).tnBefore(tnAnswer("GET /pools/apps", PVERefusal{500, "no such pool"})).tnBut("status", admNoAnswer, "body", admFollows),
		tnSend("apply when the pool is not known", "admin", "POST", apply, nil, 200).tnBut("status", admNoAnswer, "body", admFollows, "database", admFollows, "headers", admFollows),
		tnLost("disks without a database", "admin", disks).tnBut("body.error", tnHidden),
	)
}
