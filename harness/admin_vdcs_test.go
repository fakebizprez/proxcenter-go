package harness

import "testing"

const (
	admVDCs = "/api/v1/admin/vdcs"
	admVDC  = admVDCs + "/v-acme"

	admFirst    = "Node looks at this after it changed Proxmox. Go checks everything first."
	admLeft     = "Node goes on when a step in Proxmox fails and forgets what is left there. Go stops, so that the deletion can be repeated."
	admUnknown  = "Node takes a check for guests that failed for an empty pool. Go refuses. See docs/security-fixes.md."
	admKeepPool = "Node also deletes a pool or zone that was there before. Go deletes only what it made."
	admBridge   = "Node lets the lower permission change shared bridges here. Go asks for admin.settings, as their own route does. See docs/security-fixes.md."
	admAskFirst = "Node takes the bindings away before it looks for guests. Go looks first."
	admReading  = "Node takes guests that are gone out of the pool. A GET changes nothing in Proxmox, see docs/security-fixes.md."
	admAtOnce   = "Node keeps the change and says that it failed. Go makes the change and the grants together, or neither."
	admUnassign = "Node takes a storage it cannot read for an empty one. Go refuses. See docs/security-fixes.md."
)

func init() {
	scenarios["admin-vdc-create"] = admVDCCreate()
	scenarios["admin-vdc-refusals"] = admVDCRefusals()
	scenarios["admin-vdc-change"] = admVDCChange()
	scenarios["admin-vdc-delete"] = admVDCDelete()
	scenarios["admin-vdc-transport"] = admVDCTransport()
	scenarios["admin-vdc-usage"] = admVDCUsage()
	scenarios["admin-vdc-tokens"], licensed["admin-vdc-tokens"] = admVDCTokens(), true
}

// admCluster lets a cluster take the pool, the zone and the networks of a vDC.
var admCluster = map[string]any{
	"POST /pools":             nil,
	"POST /cluster/sdn/zones": nil,
	"PUT /cluster/sdn":        csTask,
	"GET /nodes/pve1/tasks/" + csTask + "/status": obj{"status": "stopped", "exitstatus": "OK"},
	"GET /storage":                    list{obj{"storage": "isos", "content": "iso,vztmpl"}, obj{"storage": "nfs", "content": "images, iso"}, obj{"storage": "ceph", "content": "images"}},
	"GET /pools/apps":                 obj{"poolid": "apps", "members": list{}},
	"DELETE /pools/apps":              nil,
	"PUT /cluster/sdn/zones/zacme":    nil,
	"DELETE /cluster/sdn/zones/zacme": nil,
}

// admBase is what the vDC scenarios start from: a second cluster entry, a
// policy, an EVPN zone on the first cluster, and entries of the catalog.
var admBase = []string{
	tnNoSampler, tnSecondConnection,
	`INSERT INTO provider_connections (connection_id) VALUES ('{{conn}}') ON CONFLICT DO NOTHING`,
	`INSERT INTO storage_policies (id, connection_id, name, storage_id, iops_rd, created_at) VALUES ('p1', '{{conn}}', 'Gold', 'ceph', 1000, '2025-01-01'), ('p2', '{{conn}}', 'Silver', 'nfs', NULL, '2025-01-01'), ('p3', 'c-two', 'Else', 'ceph', NULL, '2025-01-01')`,
	`INSERT INTO sdn_evpn_zones (id, name, zone_name, vrf_vxlan, vni_start, vni_end) VALUES ('ez', 'Shared', 'evz', 7000, 7001, 7999), ('ey', 'Far', 'evy', 8000, 8001, 8999)`,
	`INSERT INTO sdn_evpn_zone_members (id, zone_id, connection_id, controller) VALUES ('em', 'ez', '{{conn}}', 'ec1'), ('en', 'ey', 'c-two', 'ec1')`,
	`INSERT INTO custom_images (id, tenant_id, slug, name, download_url, updated_at) VALUES ('i1', 'default', 'custom-one', 'One', 'https://a.example.test/a', now()), ('i2', 'globex', 'custom-two', 'Two', 'https://a.example.test/b', now())`,
	`INSERT INTO blueprints (id, name, image_slug, hardware, updated_at) VALUES ('bp1', 'Small', 'debian', '{}', now())`,
	`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('msp', 'msp', 'Owner', 'msp', now(), now())`,
	`INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", tenant_id, "updatedAt") SELECT 'c-msp', 'Owned', 'pve', "baseUrl", "apiTokenEnc", 'msp', now() FROM "Connection" WHERE id = '{{conn}}'`,
}

func admStage(users ...string) []Step {
	steps := tnStage(users...)
	last := &steps[len(steps)-1]
	last.Before = tnBoth(tnSQL(admBase...), csAnswers(admCluster))
	return steps
}

func admPost(name string, body any, status int) Step {
	return tnSend(name, "admin", "POST", admVDCs, body, status)
}

func admPut(name string, body any, status int) Step {
	return tnSend(name, "admin", "PUT", admVDC, body, status)
}

func admNew(pairs ...any) obj {
	return admWith(obj{"tenantId": "acme", "connectionId": "{{conn}}", "name": "Lab", "slug": "lab", "nodes": list{"pve1"}, "primaryStorage": "ceph"}, pairs...)
}

func admSegment(pairs ...any) obj {
	return admWith(obj{"mode": "transport", "vlanId": 4000, "device": "bond0", "cidr": "10.100.5.7/24", "nodeAddresses": obj{"pve1": "10.100.5.1", "pve2": "10.100.5.2", "pve3": ""}, "peers": "10.9.0.1, 10.9.0.2", "mtu": 8950}, pairs...)
}

func admVDCCreate() []Step {
	return cnJoin(admStage("nobody", "elsewhere", "acme"),
		admRefused("list", "GET", admVDCs, nil),
		tnGet("list none", "admin", admVDCs, 200),
		admRefused("create", "POST", admVDCs, obj{}),
		looked(admPost("create", admNew("nodes", nil), 201).tnSave("vdc", "data.id")),
		tnGet("read it", "admin", admVDCs+"/{{vdc}}", 200),
		admRefused("read", "GET", admVDCs+"/{{vdc}}", nil),
		tnGet("read an unknown one", "admin", admVDCs+"/nope", 404),
		looked(admPost("create with everything", admNew("tenantId", "globex", "name", "Big <one>", "slug", "big", "description", "All of it", "nodes", list{"pve1", "pve2"}, "primaryStorage", " nfs ", "sdnZoneName", " ZBig ",
			"quota", obj{"maxVcpus": 16, "maxRamMb": 32768, "maxStorageMb": nil, "maxVms": 10, "maxSnapshots": 0, "maxBackups": 5, "maxVnets": 3},
			"sharedBridges", list{obj{"bridge": "vmbr1", "label": "Uplink"}, obj{"bridge": "vmbr2"}},
			"vlanPools", list{obj{"bridge": "vmbr0", "rangeStart": 100, "rangeEnd": 110}, obj{"bridge": "vmbr0", "rangeStart": 200, "rangeEnd": 210}},
			"storagePolicies", list{obj{"policyId": "p1", "quotaMb": 102400}, obj{"policyId": "p2", "quotaMb": nil}},
			"computePolicy", obj{"cpuModelMode": "selected", "cpuAllowedModels": list{" host ", "host", "bad model", "x86-64-v3"}, "cpuDefaultModel": "host", "cpuAdvancedSettings": false},
			"allowBlankVms", true, "isoLibraries", list{"isos", obj{"storageId": "nfs", "allowUploads": true}, "", obj{"storageId": "isos", "allowUploads": true}},
			"catalogGrants", obj{"imageIds": list{"i1", "i1", 5, ""}, "blueprintIds": list{"bp1"}},
			"transport", admSegment("vniRangeStart", 5000, "vniRangeEnd", "5999"), "edgeModel", "platform", "evpnZoneId", "ez"), 201)),
		tnGet("list", "admin", admVDCs, 200),
		tnGet("list those of a tenant", "admin", admVDCs+"?tenantId=globex", 200),
		tnGet("list those of an unknown tenant", "admin", admVDCs+"?tenantId=nope", 200),
		admPost("create a second one there", admNew("slug", "two"), 409),
		admPost("create with a slug that is taken", admNew("connectionId", "c-two"), 409),
		looked(admPost("create with a dedicated transport", admNew("connectionId", "c-two", "slug", "peers", "transport", obj{"mode": "peers", "sharing": "dedicated", "vniRangeStart": 1, "vniRangeEnd": 5, "peers": list{"10.0.0.1", "FD00::1", " ", "10.0.0.1"}}), 201)),
		admPost("create in the shared zone alone", admNew("tenantId", "globex", "connectionId", "c-two", "slug", "shared", "ownVxlanZone", false, "evpnZoneId", "ey"), 201),
		looked(admPost("create where the pool is there already", admNew("tenantId", "more", "connectionId", "c-two", "slug", "pool"), 201).tnBefore(tnBoth(
			tnSQL(`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) SELECT v, v, v, 'iaas', now(), now() FROM (VALUES ('more'), ('most'), ('last')) t (v)`),
			cnPVE("POST /pools", PVERefusal{500, "create pool failed: pool 'vdc-more-pool' already exists"}, "POST /cluster/sdn/zones", PVERefusal{500, "sdn zone object ID 'zpool' already exists"})))),
		looked(admPost("create where the change is not applied", admNew("tenantId", "most", "connectionId", "c-two", "slug", "slow"), 201).tnBefore(csAnswers(map[string]any{"POST /pools": nil, "POST /cluster/sdn/zones": nil, "PUT /cluster/sdn": PVERefusal{500, "locked"}}))),
		looked(admPost("create where Proxmox refuses the pool", admNew("tenantId", "last", "slug", "last"), 500).tnBefore(tnAnswer("POST /pools", PVERefusal{403, "Permission check failed"}))),
		looked(admPost("create where Proxmox refuses the zone", admNew("tenantId", "last", "slug", "last"), 500).tnBefore(cnPVE("POST /pools", nil, "DELETE /pools/vdc-last-last", nil, "POST /cluster/sdn/zones", PVERefusal{400, "invalid format"}))),
		looked(admPost("create where the nodes are not known", admNew("tenantId", "last", "slug", "last"), 500).tnBefore(tnAnswer("GET /cluster/status", PVERefusal{500, "no"}))),
		looked(admPost("create on a cluster without addresses", admNew("tenantId", "last", "slug", "last"), 500).tnBefore(tnAnswer("GET /cluster/status", list{obj{"type": "cluster", "name": "lab"}}))),
		looked(admPost("create with a bridge twice", admNew("tenantId", "last", "slug", "last", "transport", obj{"mode": "peers", "peers": "10.0.0.1"}, "sharedBridges", list{obj{"bridge": "vmbr1"}, obj{"bridge": "vmbr1"}}), 409).
			tnBefore(cnPVE("POST /cluster/sdn/zones", nil, "DELETE /cluster/sdn/zones/zlast", nil))),
		admPost("create with a bridge twice where the pool is there already", admNew("tenantId", "last", "slug", "last", "transport", obj{"mode": "peers", "peers": "10.0.0.1"}, "sharedBridges", list{obj{"bridge": "vmbr1"}, obj{"bridge": "vmbr1"}}), 409).
			tnBefore(cnPVE("POST /pools", PVERefusal{500, "already exists"}, "POST /cluster/sdn/zones", PVERefusal{500, "already exists"})).tnBut("proxmox", admKeepPool),
		admPost("create while Proxmox is down", admNew("tenantId", "last", "slug", "last"), 500).tnBefore(breakPVE(Down)).tnBut("status", ngFirst, "body", ngFirst, "database.audit_logs", ngFirst, "proxmox", ngFirst),
		tnLost("list without a database", "admin", admVDCs).tnBut("body.error", tnHidden),
	)
}

func admVDCRefusals() []Step {
	bad := func(name string, status int, pairs ...any) Step { return admPost(name, admNew(pairs...), status) }
	segment := func(name string, pairs ...any) Step { return bad(name, 400, "transport", admSegment(pairs...)) }
	return cnJoin(admStage("nobody"),
		bad("create without a tenant", 400, "tenantId", nil),
		bad("create with an empty name", 400, "name", ""),
		bad("create with a bad slug", 400, "slug", "My lab"),
		bad("create without a storage", 400, "primaryStorage", "  "),
		tnRaw("create with broken JSON", "admin", "POST", admVDCs, `{`, 500).admWords(),
		tnRaw("create with null", "admin", "POST", admVDCs, `null`, 500).admWords(),
		bad("create without nodes on an unknown cluster", 502, "nodes", nil, "connectionId", "nope"),
		bad("create for the provider", 400, "tenantId", "default"),
		bad("create for an unknown tenant", 400, "tenantId", "nope"),
		bad("create on an unknown cluster", 400, "connectionId", "nope"),
		bad("create on the cluster of a tenant", 400, "connectionId", "c-msp"),
		bad("create with VLANs out of range", 400, "vlanPools", list{obj{"bridge": "vmbr0", "rangeStart": 0, "rangeEnd": 10}}),
		bad("create with VLANs without a bridge", 400, "vlanPools", list{obj{"rangeStart": 1, "rangeEnd": 10}}),
		bad("create with VLANs twice", 400, "vlanPools", list{obj{"bridge": "vmbr0", "rangeStart": 1, "rangeEnd": 10}, obj{"bridge": "vmbr0", "rangeStart": 10, "rangeEnd": 20}}),
		bad("create with an unknown ISO library", 400, "isoLibraries", list{"ceph"}),
		bad("create with a bad ISO library", 400, "isoLibraries", list{"a/b"}),
		bad("create with a policy of another cluster", 400, "storagePolicies", list{obj{"policyId": "p3", "quotaMb": nil}}),
		bad("create with a policy twice", 400, "storagePolicies", list{obj{"policyId": "p1", "quotaMb": nil}, obj{"policyId": "p1", "quotaMb": 5}}),
		bad("create with a quota of zero", 400, "storagePolicies", list{obj{"policyId": "p1", "quotaMb": 0}}),
		bad("create with an odd edge", 500, "edgeModel", "none"),
		bad("create in an unknown zone", 404, "evpnZoneId", "nope"),
		bad("create in a zone the cluster does not have", 400, "evpnZoneId", "ey"),
		bad("create without any zone", 400, "ownVxlanZone", false),
		bad("create with a bad zone name", 500, "sdnZoneName", "1zone").tnBefore(tnAnswer("DELETE /pools/vdc-acme-lab", nil)).tnBut("proxmox", admFirst),
		bad("create with a long zone name", 500, "sdnZoneName", "muchtoolong").tnBut("proxmox", admFirst),
		segment("a peer that is no address", "peers", "10.9.0.300"),
		segment("an MTU that is too small", "mtu", 1000),
		segment("a VNI out of range", "vniRangeStart", 0, "vniRangeEnd", 5),
		segment("half a range", "vniRangeStart", 5),
		segment("a range upside down", "vniRangeStart", 9, "vniRangeEnd", 5),
		segment("a VLAN out of range", "vlanId", 4095),
		segment("a bad device", "device", "bond 0"),
		segment("a bad segment", "cidr", "10.100.5.0"),
		segment("addresses as a list", "nodeAddresses", list{"10.100.5.1"}),
		segment("a bad node", "nodeAddresses", obj{"a b": "10.100.5.1"}),
		segment("a bad node address", "nodeAddresses", obj{"pve1": "x"}),
		segment("no VLAN", "vlanId", nil),
		segment("no device", "device", nil),
		segment("no segment", "cidr", nil),
		segment("a long name", "device", "enp193s0f0np0"),
		segment("no nodes", "nodeAddresses", obj{}),
		segment("an address outside", "nodeAddresses", obj{"pve1": "10.1.1.1"}),
		segment("an address twice", "peers", "10.100.5.1"),
		bad("a dedicated cluster network", 400, "transport", obj{"sharing": "dedicated"}),
		bad("no peers", 400, "transport", obj{"mode": "peers"}),
		bad("create with a range in a zone", 400, "transport", obj{"vniRangeStart": 6000, "vniRangeEnd": 7001}),
		bad("create with a range over a VRF", 400, "transport", obj{"vniRangeStart": 7000, "vniRangeEnd": 7000}),
		bad("create with an image of a tenant", 500, "catalogGrants", obj{"imageIds": list{"i2"}}).tnBut("database", admAtOnce, "proxmox", admFirst),
	)
}

// admTaken adds a vDC of globex on the cluster with a transport of its own.
const admTaken = `INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name, vxlan_transport_mode, vni_range_start, vni_range_end, vxlan_mtu, transport_vlan_id, transport_device, transport_cidr, transport_node_addresses)
	VALUES ('v-glob', 'globex', '{{conn}}', 'Taken', 'taken', 'taken', 'ztaken', 'transport', 5000, 5999, 8950, 4000, 'bond0', '10.100.5.0/24', '{"pve1": "10.100.5.1", "pve4": "10.100.5.4"}')`

func admVDCChange() []Step {
	quota := func(name string, body any, status int) Step { return admPut(name, obj{"quota": body}, status) }
	move := func(name string, status int, pairs ...any) Step {
		return admPut(name, obj{"transport": admSegment(pairs...)}, status)
	}
	return cnJoin(admStage("nobody", "elsewhere", "acme"),
		tnSend("change an unknown one", "admin", "PUT", admVDC, obj{"name": "x"}, 404),
		admRefused("change", "PUT", admVDC, obj{}),
		admPut("change nothing", obj{}, 200).tnBefore(tnSQL(append(append([]string{}, tnAcmeVDC...), admTaken,
			`UPDATE vdcs SET sdn_zone_name = 'zacme', created_at = '2025-01-01', updated_at = '2025-01-01', created_by = 'someone' WHERE id = 'v-acme'`,
			`INSERT INTO vdc_vlan_pools (id, vdc_id, bridge, range_start, range_end) VALUES ('pool-g', 'v-glob', 'vmbr0', 300, 310)`)...)),
		admPut("change everything", obj{"name": "New", "description": "Text", "enabled": false, "nodes": list{"pve2", "pve3"}, "primaryStorage": " nfs ", "sharedBridges": list{obj{"bridge": "vmbr1", "label": "Up"}, obj{"bridge": "vmbr2"}},
			"vlanPools": list{obj{"bridge": "vmbr0", "rangeStart": 100, "rangeEnd": 110}}, "storagePolicies": list{obj{"policyId": "p1", "quotaMb": 5}, obj{"policyId": "p2", "quotaMb": nil}},
			"computePolicy": obj{"cpuModelMode": "selected", "cpuAllowedModels": list{"host"}, "cpuDefaultModel": " host "}, "allowBlankVms": true, "isoLibraries": list{"isos"}, "edgeModel": "platform",
			"catalogGrants": obj{"imageIds": list{"i1"}, "blueprintIds": list{"bp1"}}, "quota": obj{"maxVms": 5}, "evpnZoneId": "ez"}, 200),
		admPut("change a part of the policy", obj{"computePolicy": obj{"cpuAdvancedSettings": false}, "catalogGrants": obj{"imageIds": list{}}, "description": nil, "enabled": true}, 200),
		admPut("change to what is no value", obj{"allowBlankVms": "yes", "edgeModel": 5, "primaryStorage": "", "isoLibraries": "x", "transport": "x", "catalogGrants": 5, "computePolicy": nil, "quota": nil, "nodes": nil, "sharedBridges": nil, "vlanPools": nil, "storagePolicies": nil}, 200),
		quota("change the quota", obj{"maxVcpus": 4, "maxVnets": 2}, 200),
		quota("change the quota to a text", obj{"maxVcpus": "4"}, 500).tnBut("database.audit_logs.added.0.id", tnHidden).admWords(),
		admPut("change the name to nothing", obj{"name": nil}, 500).admWords(),
		admPut("change to a bridge twice", obj{"sharedBridges": list{obj{"bridge": "a"}, obj{"bridge": "a"}}}, 409),
		tnRaw("change with broken JSON", "admin", "PUT", admVDC, `{`, 500).admWords(),
		admPut("change to an odd edge", obj{"edgeModel": "none"}, 500),
		admPut("empty the lists", obj{"nodes": list{"pve1"}, "sharedBridges": list{}, "vlanPools": list{}, "isoLibraries": list{}}, 200),

		admPut("drop a policy that is unused", obj{"storagePolicies": list{obj{"policyId": "p1", "quotaMb": 5}}}, 200).tnBefore(cnPVE("GET /nodes/pve1/storage/nfs/content", list{obj{"content": "iso", "volid": "nfs:iso/a.iso"}},
			"GET /nodes/pve1/storage/ceph/content", list{obj{"content": "images", "vmid": 100}, obj{"content": "rootdir", "vmid": "200"}, obj{"content": "images", "vmid": 300}, obj{"content": "images", "vmid": 100}}, "GET /pools/apps", obj{"members": list{obj{"type": "qemu", "vmid": 100}, obj{"type": "lxc", "vmid": 200}}})),
		admPut("drop a policy in use", obj{"storagePolicies": list{}}, 409),
		admPut("drop a policy whose storage cannot be read", obj{"storagePolicies": list{}}, 200).tnBefore(tnAnswer("GET /nodes/pve1/storage/ceph/content", PVERefusal{500, "no route"})).tnBut("status", admUnassign, "body", admFollows, "database", admFollows),
		admPut("add a policy of another cluster", obj{"storagePolicies": list{obj{"policyId": "p3", "quotaMb": nil}}}, 400).tnBefore(tnSQL(`DELETE FROM vdc_storage_policies WHERE vdc_id = 'v-acme'`)),
		admPut("add an unknown ISO library", obj{"isoLibraries": list{"nope"}}, 400),
		admPut("add VLANs of another vDC", obj{"vlanPools": list{obj{"bridge": "vmbr0", "rangeStart": 290, "rangeEnd": 300}}}, 400),
		admPut("leave a VLAN network out", obj{"vlanPools": list{obj{"bridge": "vmbr0", "rangeStart": 100, "rangeEnd": 104}}}, 409).tnBefore(tnSQL(
			`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, bridge) VALUES ('n1', 'v-acme', 'aa000001', 'Front', 105, 'vlan', 'vmbr0')`)),
		admPut("grant an unknown image", obj{"name": "Granted", "catalogGrants": obj{"imageIds": list{"nope"}}}, 500).tnBut("database", admAtOnce),
		admPut("grant an unknown blueprint", obj{"catalogGrants": obj{"blueprintIds": list{"nope", "bp1"}}}, 500).tnBefore(tnSQL(`UPDATE vdcs SET name = 'Granted' WHERE id = 'v-acme'`)).tnBut("database", admAtOnce),

		move("move to a segment another vDC describes otherwise", 409, "cidr", "10.100.5.0/25"),
		move("move to a segment with another MTU", 409, "mtu", nil),
		move("move to a segment with another address", 409, "nodeAddresses", obj{"pve1": "10.100.5.9"}),
		move("move to a segment with an address that is used", 409, "nodeAddresses", obj{"pve2": "10.100.5.4"}),
		move("move to a segment on another interface", 409, "vlanId", 4001),
		move("move to a segment for itself", 409, "sharing", "dedicated"),
		admPut("take the range of another vDC", obj{"transport": obj{"vniRangeStart": 5999, "vniRangeEnd": 6000}}, 409),
		looked(move("move to a shared segment", 200)),
		move("move to the same segment", 200),
		looked(admPut("change the MTU alone", obj{"transport": obj{"mode": "cluster", "mtu": 1400}}, 200)),
		looked(admPut("change to what Proxmox refuses", obj{"transport": obj{"mode": "peers", "peers": list{"10.0.0.1"}}}, 502).tnBefore(tnAnswer("PUT /cluster/sdn/zones/zacme", PVERefusal{400, "invalid peers"}))),
		looked(admPut("change where it is not applied", obj{"transport": obj{"mode": "peers", "peers": list{"10.0.0.1"}}}, 200).tnBefore(cnPVE("PUT /cluster/sdn/zones/zacme", nil, "PUT /cluster/sdn", PVERefusal{500, "locked"}))),
		admPut("attach to an unknown zone", obj{"evpnZoneId": "nope"}, 404),
		admPut("attach to a zone the cluster does not have", obj{"evpnZoneId": "ey"}, 400),
		admPut("detach while it has networks", obj{"evpnZoneId": nil}, 409).tnBefore(tnSQL(
			`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni, evpn_zone_id) VALUES ('t1', 'acme', 'wide', 'aa000002', 7002, 'ez')`,
			`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type) VALUES ('n2', 'v-acme', 'aa000002', 'wide', 7002, 'vxlan')`,
			`INSERT INTO tenant_network_members (id, tenant_network_id, vdc_id, vnet_id) VALUES ('m1', 't1', 'v-acme', 'n2')`)),
		admPut("detach", obj{"evpnZoneId": ""}, 200).tnBefore(tnSQL(`DELETE FROM tenant_networks`)),
		admPut("detach without a zone of its own", obj{"evpnZoneId": nil}, 400).tnBefore(tnSQL(`UPDATE vdcs SET evpn_zone_id = 'ez', sdn_zone_name = NULL WHERE id = 'v-acme'`)),
		admPut("change while Proxmox is down", obj{"isoLibraries": list{"isos"}}, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
	)
}

func admVDCDelete() []Step {
	drop := func(name string, status int) Step { return tnSend(name, "admin", "DELETE", admVDC, nil, status) }
	// again puts the vDC back, with a network and with rights in it.
	again := tnSQL(append(append([]string{`DELETE FROM vdcs WHERE id = 'v-acme'`}, tnAcmeVDC...),
		`UPDATE vdcs SET sdn_zone_name = 'zacme' WHERE id = 'v-acme'`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type) VALUES ('n1', 'v-acme', 'aa000001', 'Front', 5001, 'vxlan')`)...)
	network := cnPVE("GET /cluster/sdn/vnets/aa000001/subnets", list{obj{"subnet": "zacme-10.0.0.0-24"}}, "DELETE /cluster/sdn/vnets/aa000001/subnets/zacme-10.0.0.0-24", nil, "DELETE /cluster/sdn/vnets/aa000001", nil)
	members := func(m ...any) func(testing.TB, *Side) {
		return tnAnswer("GET /pools/apps", obj{"members": append(list{}, m...)})
	}
	return cnJoin(admStage("nobody", "elsewhere", "acme"),
		drop("delete an unknown one", 404),
		admRefused("delete", "DELETE", admVDC, nil),
		looked(drop("delete one with guests", 409).tnBefore(cnAll(again, network, members(obj{"type": "qemu", "vmid": 100}, obj{"type": "lxc", "vmid": 200}, obj{"type": "storage", "storage": "x"})))),
		looked(drop("delete one with a guest that is gone", 200).tnBefore(tnBoth(tnSQL(
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES
				('x1', 'acme-else', 'r_all', 'connection', '{{conn}}', 'acme', now()), ('x2', 'acme-else', 'r_all', 'node', '{{conn}}:pve1', 'acme', now()), ('x3', 'acme-else', 'r_all', 'node', '{{conn}}:pve9', 'acme', now()),
				('x4', 'acme-else', 'r_all', 'vm', '{{conn}}:pve9:qemu:100', 'acme', now()), ('x5', 'acme-else', 'r_all', 'pool', 'apps', 'acme', now()), ('x6', 'acme-else', 'r_all', 'pool', 'other', 'acme', now()),
				('x7', 'other', 'r_all', 'connection', '{{conn}}', 'globex', now())`),
			cnPVE("GET /pools/apps", obj{"members": list{obj{"type": "qemu", "vmid": 999}}}, "PUT /pools/apps", nil)))),
		looked(drop("delete one whose pool is gone", 200).tnBefore(tnBoth(again, cnPVE("GET /pools/apps", PVERefusal{500, "pool 'apps' does not exist"}, "DELETE /pools/apps", PVERefusal{500, "pool 'apps' does not exist"},
			"DELETE /cluster/sdn/zones/zacme", PVERefusal{404, "zone not found"}, "DELETE /cluster/sdn/vnets/aa000001", PVERefusal{500, "sdn vnet object 'aa000001' does not exist"})))),
		drop("delete one whose pool cannot be read", 200).tnBefore(tnBoth(again, tnAnswer("GET /pools/apps", PVERefusal{500, "got no lock"}))).tnBut("status", admUnknown, "body", admFollows, "database", admFollows, "proxmox", admFollows),
		looked(drop("delete one whose guests cannot be read", 409).tnBefore(tnBoth(again, cnPVE("GET /pools/apps", obj{"members": list{obj{"type": "qemu", "vmid": 999}}}, "GET /cluster/resources", PVERefusal{500, "no"})))),
		drop("delete one whose network stays", 200).tnBefore(cnAll(again, members(), cnPVE("DELETE /cluster/sdn/vnets/aa000001", PVERefusal{500, "locked"}, "DELETE /cluster/sdn/zones/zacme", nil, "DELETE /pools/apps", nil))).tnBut("status", admLeft, "body", admFollows, "database", admFollows, "proxmox", admFollows),
		drop("delete one whose zone stays", 200).tnBefore(tnBoth(again, cnPVE("DELETE /cluster/sdn/vnets/aa000001", nil, "DELETE /cluster/sdn/zones/zacme", PVERefusal{500, "zone is used by vnet other"}))).tnBut("status", admLeft, "body", admFollows, "database", admFollows, "proxmox", admFollows),
		looked(drop("delete one whose pool stays", 200).tnBefore(tnBoth(again, cnPVE("DELETE /cluster/sdn/zones/zacme", nil, "DELETE /pools/apps", PVERefusal{500, "pool 'apps' is not empty"}))).tnBut("status", admLeft, "body", admFollows, "database", admFollows)),
		looked(drop("delete one where it is not applied", 200).tnBefore(tnBoth(again, cnPVE("DELETE /pools/apps", nil, "PUT /cluster/sdn", PVERefusal{500, "locked"})))),
		looked(drop("delete one of an EVPN zone", 200).tnBefore(cnAll(again, tnAnswer("PUT /cluster/sdn", csTask), tnSQL(
			`UPDATE vdcs SET sdn_zone_name = NULL, evpn_zone_id = 'ez' WHERE id = 'v-acme'`,
			`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name, vxlan_transport_mode, vxlan_peers) VALUES ('v-far', 'acme', 'c-two', 'Far', 'far', 'far', 'zfar', 'peers', '{10.7.0.1}')`,
			`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type) VALUES ('n2', 'v-acme', 'aa000002', 'wide', 7002, 'vxlan'), ('n3', 'v-acme', 'aa000003', 'kept', 6002, 'vxlan'), ('n4', 'v-far', 'aa000003', 'kept', 6002, 'vxlan')`,
			`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni, evpn_zone_id) VALUES ('t1', 'acme', 'wide', 'aa000002', 7002, 'ez'), ('t2', 'acme', 'kept', 'aa000003', 6002, NULL)`,
			`INSERT INTO tenant_network_members (id, tenant_network_id, vdc_id, vnet_id) VALUES ('m1', 't1', 'v-acme', 'n2'), ('m2', 't2', 'v-acme', 'n3'), ('m3', 't2', 'v-far', 'n4')`),
			cnPVE("GET /cluster/sdn/vnets/aa000002/subnets", nil, "GET /cluster/sdn/vnets/aa000003/subnets", nil, "DELETE /cluster/sdn/vnets/aa000002", nil, "DELETE /cluster/sdn/vnets/aa000003", nil,
				"GET /cluster/sdn/zones/zfar", obj{"type": "vxlan", "peers": "10.7.0.1,127.0.0.1"}, "PUT /cluster/sdn/zones/zfar", nil)))),
		drop("delete while Proxmox is down", 200).tnBefore(tnBoth(again, breakPVE(Down))).tnBut("status", admUnknown, "body", admFollows, "database", admFollows, "proxmox", admFollows),
		tnSend("delete without a database", "admin", "DELETE", admVDC, nil, 0).admGone(),
	)
}

// admGone sends a step without a database.
func (s Step) admGone() Step {
	s.NoDatabase = true
	return s.cnAlso("body.error", tnHidden)
}

func admVDCTransport() []Step {
	const zone, provision, bridges = admVDC + "/zone", admVDC + "/transport/provision", admVDC + "/shared-bridges"
	live := func(pairs ...any) func(testing.TB, *Side) {
		return tnAnswer("GET /cluster/sdn/zones/zacme", admWith(obj{"zone": "zacme", "type": "vxlan", "peers": "10.100.5.1,10.100.5.2", "mtu": 8950}, pairs...))
	}
	get := func(name, path string, status int) Step { return tnGet(name, "admin", path, status) }
	post := func(name, path string, status int) Step { return tnSend(name, "admin", "POST", path, nil, status) }
	put := func(name string, body any, status int) Step {
		return tnSend(name, "admin", "PUT", bridges, body, status)
	}
	return cnJoin(admStage("nobody", "elsewhere", "acme"),
		get("the zone of an unknown one", zone, 404),
		post("sync an unknown one", zone, 404),
		get("the interfaces of an unknown one", provision, 404),
		post("provision an unknown one", provision, 404),
		put("the bridges of an unknown one", obj{"bridges": list{}}, 404),
		admRefused("zone", "GET", zone, nil), admRefused("sync", "POST", zone, nil),
		admRefused("interfaces", "GET", provision, nil), admRefused("provision", "POST", provision, nil),
		admRefused("bridges", "GET", bridges, nil), admRefused("change the bridges", "PUT", bridges, obj{}),

		get("a vDC without a zone", zone, 200).tnBefore(tnSQL(tnAcmeVDC...)),
		post("sync a vDC without a zone", zone, 400),
		get("the interfaces of a cluster network", provision, 200),
		post("provision a cluster network", provision, 400),
		get("the zone of a cluster network", zone, 200).tnBefore(tnBoth(tnSQL(`UPDATE vdcs SET sdn_zone_name = 'zacme' WHERE id = 'v-acme'`), live("peers", list{" 127.0.0.1", ""}, "mtu", ""))),

		get("the zone", zone, 200).tnBefore(tnBoth(live(), tnSQL(`UPDATE vdcs SET vxlan_transport_mode = 'transport', vxlan_mtu = 8950, transport_vlan_id = 4000, transport_device = 'bond0', transport_cidr = '10.100.5.0/24', transport_node_addresses = '{"pve1": "10.100.5.1", "pve2": "10.100.5.2"}' WHERE id = 'v-acme'`))),
		post("sync what is right", zone, 200),
		get("a zone with changes to come", zone, 200).tnBefore(live("state", "changed", "peers", "10.1.1.1", "pending", obj{"peers": "10.100.5.2 10.100.5.1", "mtu": "8950"})),
		looked(post("sync what is only not applied", zone, 200)),
		get("a zone that loses its values", zone, 200).tnBefore(live("state", "changed", "pending", obj{"peers": "deleted", "mtu": "deleted"})),
		looked(post("sync what differs", zone, 200).tnBefore(live("mtu", 1450))),
		looked(post("sync what Proxmox refuses", zone, 502).tnBefore(tnAnswer("PUT /cluster/sdn/zones/zacme", PVERefusal{500, "no"}))),
		get("a zone that is gone", zone, 200).tnBefore(tnAnswer("GET /cluster/sdn/zones/zacme", PVERefusal{500, "sdn 'zacme' does not exist"})),
		looked(post("sync a zone that is gone", zone, 200)),
		looked(post("sync where it is not applied", zone, 502).tnBefore(tnAnswer("PUT /cluster/sdn", PVERefusal{500, "locked"}))),
		get("a zone that cannot be read", zone, 502).tnBefore(tnAnswer("GET /cluster/sdn/zones/zacme", PVERefusal{500, "no quorum"})),

		get("interfaces", provision, 200).tnBefore(cnPVE("PUT /cluster/sdn", csTask, "GET /nodes/pve1/network", list{obj{"iface": "bond0"}}, "GET /nodes/pve2/network", list{obj{"iface": "bond0.4000", "cidr": "10.100.5.2/24", "mtu": "9000"}})),
		looked(post("provision", provision, 200).tnBefore(cnPVE("POST /nodes/pve1/network", nil, "PUT /nodes/pve1/network", nil))),
		get("interfaces that differ", provision, 200).tnBefore(cnPVE("GET /nodes/pve1/network", list{obj{"iface": "bond0.4000", "cidr": "10.100.5.1/24"}}, "GET /nodes/pve2/network", PVERefusal{595, "no route"})),
		ngNotSent(looked(post("provision what differs", provision, 200).tnBefore(cnPVE("PUT /nodes/pve1/network/bond0.4000", nil)).tnBut("body.notApplied", "Go says that the change is not applied."))), // pve2 still gives no route
		post("provision what is right", provision, 200).tnBefore(cnPVE("GET /nodes/pve1/network", list{obj{"iface": "bond0.4000", "cidr": "10.100.5.1/24", "mtu": 9000}}, "GET /nodes/pve2/network", list{obj{"iface": "bond0.4000", "cidr": "10.100.5.2/24", "mtu": 9000}})),
		post("provision where the node refuses", provision, 200).tnBefore(cnPVE("GET /nodes/pve1/network", list{}, "POST /nodes/pve1/network", PVERefusal{400, "bad"})),

		get("no bridges", bridges, 200),
		put("change the bridges", obj{"bridges": list{obj{"bridge": " vmbr2 ", "label": " Up "}, obj{"bridge": "vmbr1"}, obj{"bridge": "vmbr1", "label": "again"}, obj{"bridge": ""}, obj{"x": 1}, "vmbr3"}}, 200),
		get("bridges", bridges, 200),
		tnRaw("change the bridges with broken JSON", "admin", "PUT", bridges, `{`, 200),
		get("the zone while Proxmox is down", zone, 502).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
	)
}

func admVDCUsage() []Step {
	const usage, history = admVDC + "/usage", admVDC + "/usage/history"
	member := func(kind string, vmid int, node string) obj {
		return obj{"type": kind, "vmid": vmid, "node": node, "maxcpu": 2, "maxmem": 2147483648, "maxdisk": 1073741824}
	}
	window := "?from=2025-01-01T00:00:00Z&to=2025-01-03T00:00:00Z"
	return cnJoin(admStage("nobody", "elsewhere", "acme"),
		tnGet("the use of an unknown one", "admin", usage, 404),
		tnGet("the history of an unknown one", "admin", history, 404),
		admRefused("use", "GET", usage, nil), admRefused("history", "GET", history, nil),
		tnGet("use", "admin", usage, 200).tnBefore(tnBoth(tnSQL(append(append([]string{}, tnAcmeVDC...), `UPDATE vdcs SET primary_storage = 'ceph' WHERE id = 'v-acme'`, `INSERT INTO vdc_quotas (id, vdc_id, max_vcpus, max_vms) VALUES ('q', 'v-acme', 16, 5)`)...), cnPVE(
			"GET /pools/apps", obj{"members": list{member("qemu", 100, "pve1"), member("lxc", 200, "pve2"), obj{"type": "storage"}}},
			"GET /nodes/pve2/lxc/200/config", obj{"rootfs": "ceph:subvol-200-disk-0,size=8G"},
			"GET /nodes/pve1/storage/ceph/content", list{obj{"volid": "ceph:vm-100-disk-0", "vmid": 100, "content": "images", "size": 34359738368}},
			"GET /nodes/pve1/qemu/100/snapshot", list{obj{"name": "before"}, obj{"name": "current"}}, "GET /nodes/pve2/lxc/200/snapshot", list{obj{"name": "current"}}))),
		tnGet("use that is known", "admin", usage, 200),
		tnGet("use again with a guest that is gone", "admin", usage+"?refresh=true", 200).tnBefore(cnPVE("PUT /pools/apps", nil, "GET /pools/apps", obj{"members": list{member("qemu", 999, "pve1")}})).tnBut("proxmox", admReading),
		tnGet("no history", "admin", history+window, 200),
		tnGet("history", "admin", history+window, 200).tnBefore(tnSQL(`INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_snapshots, used_backups) VALUES
			('h1', 'v-acme', 'Acme lab', 'acme', 'Acme', '{{conn}}', 'apps', '2025-01-01 01:00', 2, 1024, 100, 1, 0, 0), ('h2', 'v-acme', 'Acme lab', 'acme', 'Acme', '{{conn}}', 'apps', '2025-01-02 01:00', 4, 2048, 200, 2, 1, 0), ('h3', 'v-gone', 'Gone', 'acme', 'Acme', '{{conn}}', 'gone', '2025-01-02 01:00', 4, 2048, 200, 2, 1, 0)`)),
		tnGet("history as a table", "admin", history+window+"&format=csv", 200),
		tnGet("history of one that is gone", "admin", admVDCs+"/v-gone/usage/history"+window, 200),
		tnGet("history of a bad time", "admin", history+"?from=x", 400),
		tnGet("use while Proxmox is down", "admin", usage+"?refresh=true", 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated, "database.vdc_usage_cache", tnAway),
	)
}

func admVDCTokens() []Step {
	change := func(name, token, method, path string, body any, status int) Step {
		return tnSend(name, "", method, path, body, status).tnWith(token)
	}
	bridges := obj{"name": "Bridged", "sharedBridges": list{obj{"bridge": "vmbr1"}}}
	return cnJoin(admStage("nobody", "elsewhere", "acme"),
		change("list", "reader", "GET", admVDCs, nil, 200).tnBefore(tnBoth(tnTokens("reader: vdcs:read", "writer: vdcs:manage", "remover: vdcs:delete", "narrow: vdcs:write", "stranger: vms:read"),
			tnSQL(append(append([]string{}, tnAcmeVDC...), `INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-far', 'acme', 'c-two', 'Far', 'far', 'far')`)...))),
		change("list for one cluster", "narrow", "GET", admVDCs, nil, 200),
		change("list for something else", "stranger", "GET", admVDCs, nil, 403),
		change("read", "reader", "GET", admVDC, nil, 200),
		change("read for one cluster", "narrow", "GET", admVDC, nil, 200),
		change("read of another cluster", "narrow", "GET", admVDCs+"/v-far", nil, 404),
		change("create to read", "reader", "POST", admVDCs, admNew(), 403),
		change("create for one cluster", "narrow", "POST", admVDCs, admNew(), 403),
		looked(change("create", "writer", "POST", admVDCs, admNew("tenantId", "globex", "slug", "made"), 201)),
		change("create with bridges", "writer", "POST", admVDCs, admNew("tenantId", "globex", "connectionId", "c-two", "slug", "bridged", "sharedBridges", list{obj{"bridge": "vmbr1"}}), 201).tnBut("status", admBridge, "body", admFollows, "database", admFollows, "proxmox", admFollows),
		change("change", "writer", "PUT", admVDC, obj{"name": "Named"}, 200),
		change("change without nodes", "writer", "POST", admVDCs, admNew("nodes", nil, "slug", "BAD"), 400),
		change("change bridges", "writer", "PUT", admVDC, bridges, 200).tnBut("status", admBridge, "body", admFollows, "database", admFollows),
		tnSend("change bridges with the lower permission", "elsewhere", "PUT", admVDC, bridges, 200).tnBefore(secMay("elsewhere", "default", "admin.settings.vdcs")).tnBut("status", admBridge, "body", admFollows, "database", admFollows),
		tnSend("change with the lower permission", "elsewhere", "PUT", admVDC, obj{"name": "Lower"}, 200).tnBefore(tnSQL(`DELETE FROM vdc_shared_bridges`, `UPDATE vdcs SET name = 'Named' WHERE id = 'v-acme'`)),
		tnSend("keep the bridges with the lower permission", "elsewhere", "PUT", admVDC, admWith(bridges, "sharedBridges", list{}), 200),
		change("delete to change", "writer", "DELETE", admVDC, nil, 403),
		change("delete for one cluster", "narrow", "DELETE", admVDC, nil, 403),
		change("delete", "remover", "DELETE", admVDC, nil, 200),
		change("the zone with a token", "writer", "GET", admVDCs+"/v-far/zone", nil, 0),
	)
}
