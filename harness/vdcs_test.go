package harness

import "testing"

func init() {
	scenarios["vdcs"], licensed["vdcs"] = vdcList(), true
	scenarios["vdc-usage-history"] = vdcUsageHistory()
	scenarios["showback"], licensed["showback"] = showback(), true
	scenarios["showback-settings"], licensed["showback-settings"] = showbackSettings(), true
}

// tnRichVDC gives v-acme one of everything a vDC can have.
var tnRichVDC = []string{
	`UPDATE vdcs SET description = 'For tests', primary_storage = 'local-lvm', sdn_zone_name = 'acme01', cpu_model_mode = 'selected', cpu_allowed_models = '{host,x86-64-v3,"bad model"}', cpu_default_model = 'host',
		cpu_advanced_settings = false, allow_blank_vms = true, vxlan_transport_mode = 'peers', vxlan_peers = '{10.9.0.1,10.9.0.2}', vxlan_mtu = 1400, vni_range_start = 5000, vni_range_end = 5999, edge_model = 'platform', created_by = 'someone' WHERE id = 'v-acme'`,
	`INSERT INTO vdc_quotas (id, vdc_id, max_vcpus, max_ram_mb, max_vms) VALUES ('vq', 'v-acme', 16, 32768, 10)`,
	`INSERT INTO vdc_shared_bridges (id, vdc_id, bridge, label) VALUES ('vb2', 'v-acme', 'vmbr2', NULL), ('vb1', 'v-acme', 'vmbr1', 'Uplink')`,
	`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, description, vxlan_tag, type, bridge, zone_name, firewall, created_by) VALUES
		('n2', 'v-acme', 'zz000002', NULL, NULL, 200, 'vlan', 'vmbr0', NULL, false, NULL), ('n1', 'v-acme', 'aa000001', 'Front', 'web', 5001, 'vxlan', NULL, 'acme01', true, 'someone')`,
	`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway, dns_servers) VALUES ('sn1', 'n1', '10.0.0.0/24', '10.0.0.1', '1.1.1.1, 9.9.9.9')`,
	`INSERT INTO vdc_vlan_pools (id, vdc_id, bridge, range_start, range_end) VALUES ('vp1', 'v-acme', 'vmbr0', 200, 210), ('vp0', 'v-acme', 'vmbr0', 100, 110)`,
	`INSERT INTO storage_policies (id, connection_id, name, storage_id, iops_rd) VALUES ('sp1', '{{conn}}', 'Fast', 'nvme', 5000)`,
	`INSERT INTO vdc_storage_policies (id, vdc_id, policy_id, quota_mb) VALUES ('vsp1', 'v-acme', 'sp1', 102400)`,
	`INSERT INTO vdc_iso_libraries (id, vdc_id, storage_id, allow_uploads) VALUES ('vi2', 'v-acme', 'nfs-iso', true), ('vi1', 'v-acme', 'local', false)`,
	`INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ('vs2', 'v-acme', 'pbs:b1')`,
	`INSERT INTO blueprints (id, name, image_slug, hardware, updated_at) VALUES ('bp1', 'Small', 'debian', '{}', now())`,
	`INSERT INTO catalog_grants (id, blueprint_id, vdc_id) VALUES ('cg1', 'bp1', 'v-acme')`,
	`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('b1', 'v-acme', '{{pbs conn}}', 'main', 'tenant-a'), ('b2', 'v-acme', '{{pbs conn}}', 'gone', '')`,
	`INSERT INTO vdc_pbs_pve_storages (id, vdc_pbs_namespace_id, pve_connection_id, pve_storage_name) VALUES ('bs1', 'b1', '{{conn}}', 'pbs-acme')`,
}

// tnNoSampler turns off the job of Node that writes a usage sample every few
// minutes, which would otherwise happen during any step.
const tnNoSampler = `INSERT INTO settings (key, tenant_id, value) VALUES ('vdc.usageHistory', 'default', '{"enabled": false}'); ` + tnHoldSampler

// tnHoldSampler takes the lease of that job. The setting alone does not stop it:
// it still deletes old samples, and starts again when a step damages the setting.
const tnHoldSampler = `INSERT INTO scheduler_leases (name, holder, expires_at) VALUES ('vdc-usage-sampler', 'harness', '2100-01-01')
	ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at`

// tnAway explains the usage of a vDC whose pool could not be read.
const tnAway = "Node writes that such a vDC uses nothing. Go keeps the figures of before with their time, or none, so nobody reads a zero that was never counted."

// tnStale makes every kept usage figure old, so that it is read again.
var tnStale = tnSQL(`UPDATE vdc_usage_cache SET last_synced_at = now() - interval '1 day'`)

func vdcList() []Step {
	const path = "/api/v1/vdcs"
	steps := tnStage("nobody", "elsewhere", "acme", "acme-else", "other")
	steps[1].Before = tnBoth(steps[1].Before, tnSQL(tnNoSampler))
	steps = append(steps, Step{Name: "add a backup server", As: "admin", Method: "POST", Path: "/api/v1/connections", Status: 201, Save: map[string]string{"pbs conn": "data.id"},
		JSON: obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}})
	member := func(kind string, vmid int, node string, cores, memory, disk any) obj {
		return obj{"type": kind, "vmid": vmid, "node": node, "maxcpu": cores, "maxmem": memory, "maxdisk": disk}
	}
	guests := func(extra ...any) func(testing.TB, *Side) {
		return func(_ testing.TB, s *Side) {
			s.PVE.Answer("GET /pools/apps", obj{"poolid": "apps", "members": append(list{member("qemu", 100, "pve1", 4, 4294967296, 34359738368), member("lxc", 200, "pve2", 1, 536870912, 8589934592), obj{"type": "storage", "storage": "local"}}, extra...)})
			s.PVE.Answer("GET /nodes/pve1/qemu/100/config", obj{"scsi0": "local-lvm:vm-100-disk-0,size=32G", "virtio1": "nvme:vm-100-disk-1,size=1.5T", "efidisk0": "local-lvm:vm-100-disk-2,efitype=4m,size=528K",
				"ide2": "local:iso/debian.iso,media=cdrom,size=600M", "ide0": "none,media=cdrom", "sata0": "local-lvm:cloudinit,media=cdrom,size=4M", "scsihw": "virtio-scsi-pci", "unused0": "local-lvm:vm-100-disk-9", "unused1": "local-lvm:vm-100-disk-8"})
			s.PVE.Answer("GET /nodes/pve1/storage/local-lvm/content/local-lvm:vm-100-disk-9", obj{"size": 1073741824})
			s.PVE.Answer("GET /nodes/pve1/qemu/100/snapshot", list{obj{"name": "current"}, obj{"name": "before"}, obj{"name": "after"}})
			s.PVE.Answer("GET /nodes/pve1/storage/local-lvm/content", list{obj{"content": "images", "vmid": 100, "size": 34359738368}, obj{"content": "rootdir", "vmid": "200", "size": 8589934592}, obj{"content": "images", "vmid": 300, "size": 5}, obj{"content": "iso", "size": 5}})
		}
	}
	return append(steps,
		tnGet("list none", "acme", path, 200),
		tnGet("list and count", "acme", path, 200).tnBefore(tnBoth(guests(), tnSQL(append(append([]string{}, tnAcmeVDC...), tnRichVDC...)...))),
		tnGet("list again without counting", "acme", path, 200),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list as the provider", "admin", path, 200),
		tnGet("list with a grant on another connection", "acme-else", path, 200),
		tnGet("list with a grant on a node", "acme-else", path, 200).tnBefore(tnSQL(`UPDATE rbac_user_roles SET scope_type = 'node', scope_target = '{{conn}}:pve2' WHERE id = 'g4'`)),
		tnGet("list as another tenant", "other", path, 200),
		tnGet("list with a token", "", path, 200).tnWith("reader").tnBefore(tnTokens("reader: vdcs:read", "narrow: vdcs:read", "stranger: tenants:read")),
		tnGet("list with a token of the provider for one connection", "", path, 200).tnWith("narrow").tnBefore(tnSQL(tnSecondConnection,
			`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, enabled) VALUES ('v-own', 'default', '{{conn}}', 'Own', 'own', 'own', false), ('v-own2', 'default', 'c-two', 'Own 2', 'own-2', 'own', true)`)).tnBut("body.data.0.usage", tnAway, "database.vdc_usage_cache", tnAway),
		tnGet("list with a token of the provider", "", path, 200).tnWith("reader").tnBut("body.data.0.usage", tnAway, "body.data.1.usage", tnAway, "database.vdc_usage_cache", tnAway),
		tnGet("list with a token for something else", "", path, 403).tnWith("stranger"),
		tnGet("a vDC of a tenant", "admin", path+"?targetVdcId=v-acme", 200).tnBefore(tnStale),
		tnGet("an unknown vDC of a tenant", "admin", path+"?targetVdcId=nope", 404),
		tnGet("a vDC of the provider", "admin", path+"?targetVdcId=v-own2", 404),
		tnGet("a vDC of a tenant as that tenant", "acme", path+"?targetVdcId=v-acme", 403),
		tnGet("a vDC of a tenant without the permission", "elsewhere", path+"?targetVdcId=v-acme", 403),
		tnGet("a vDC of a tenant with a token", "", path+"?targetVdcId=v-acme", 403).tnWith("reader"),
		tnGet("a guest that is gone stays in the pool", "acme", path, 200).tnBefore(tnBoth(tnStale, guests(member("qemu", 999, "pve1", 8, 1, 1)))).
			tnBut("proxmox", "Node takes the guest out of the pool. A GET changes nothing in Proxmox, see docs/security-fixes.md."),
		tnGet("the cluster has no guests", "acme", path, 200).tnBefore(tnBoth(tnStale, func(_ testing.TB, s *Side) { s.PVE.Answer("GET /pools/apps", obj{"poolid": "apps"}) })),
		tnGet("Proxmox is down", "acme", path, 200).tnBefore(tnBoth(tnStale, breakPVE(Down))).tnBut("proxmox", tnRepeated, "database.vdc_usage_cache", tnAway),
		tnGet("a disabled vDC", "acme", path, 200).tnBefore(tnBoth(breakPVE(Healthy), tnSQL(`UPDATE vdcs SET enabled = false, cpu_model_mode = 'other', vxlan_transport_mode = 'other' WHERE id = 'v-acme'`))),
		tnGet("a disabled vDC of a tenant", "admin", path+"?targetVdcId=v-acme", 404),
		tnLost("the database is lost", "acme", path).tnBut("body.error", tnHidden),
	)
}

// tnSamples writes usage samples. The first lies on the last day of a month.
var tnSamples = []string{
	`INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_snapshots, used_backups, used_storage_by_storage, interval_minutes) VALUES
		('s1', 'v-acme', 'Acme "lab"', 'acme', 'Acme', '{{conn}}', 'apps', '2026-01-31 23:30', 4, 4096, 10240, 2, 1, 0, '{"nvme": 2048, "local-lvm": 8192}', 60),
		('s2', 'v-acme', 'Acme "lab"', 'acme', 'Acme', '{{conn}}', 'apps', '2026-02-01 00:30', 6, 8192, 20480, 3, 1, 2, '{"nvme": 4096, "odd": "x"}', 60),
		('s3', 'v-acme', 'Acme "lab"', 'acme', 'Acme', '{{conn}}', 'apps', '2026-02-01 00:45', 5, 6144, 20480, 3, 2, 2, NULL, 60),
		('s4', 'v-acme', 'Acme "lab"', 'acme', 'Acme', '{{conn}}', 'apps', '2026-02-02 12:00', 2, 2048, 1024, 1, 0, 0, '[]', NULL),
		('s5', 'v-gone', '=Gone', 'acme', 'Acme', 'c-gone', 'gone', '2026-02-01 10:00', 1, 1024, 1024, 1, 0, 0, '{}', 30),
		('s6', 'v-gone', '=Gone', 'acme', 'Acme', 'c-gone', 'gone', '2026-02-01 10:30', 1, 1024, 1024, 1, 0, 0, '{}', 30),
		('s7', 'v-theirs', 'Theirs', 'globex', 'Globex', '{{conn}}', 'theirs', '2026-02-03 10:00', 8, 1024, 1024, 1, 0, 0, '{"nvme": 1024}', 30)`,
}

func vdcUsageHistory() []Step {
	const path, gone, deleted = "/api/v1/vdcs/v-acme/usage/history", "/api/v1/vdcs/v-gone/usage/history", "/api/v1/admin/vdc-usage-history/deleted"
	const winter = "?from=2026-01-31&to=2026-02-05T00:00:00Z"
	grant := func(kind, target string) func(testing.TB, *Side) {
		return tnSQL(`UPDATE rbac_user_roles SET scope_type = '` + kind + `', scope_target = '` + target + `' WHERE id = 'g4'`)
	}
	steps := tnStage("nobody", "elsewhere", "acme", "acme-else", "other")
	steps[1].Before = tnBoth(steps[1].Before, tnSQL(tnNoSampler))
	return append(steps,
		tnGet("history of an unknown vDC", "acme", path, 404),
		tnGet("history without samples", "acme", path, 200).tnBefore(tnSQL(tnAcmeVDC...)),
		tnGet("history by the sample", "acme", path+winter+"&bucket=sample", 200).tnBefore(tnSQL(tnSamples...)),
		tnGet("history as it comes", "acme", path+winter, 200),
		tnGet("history by the day", "acme", path+winter+"&bucket=day", 200),
		tnGet("history by the month", "acme", path+"?from=2026-01-01&to=2026-06-01", 200),
		tnGet("history by the month over a year", "acme", path+"?from=2025-06-01&to=2026-06-01", 200),
		tnGet("history as CSV", "acme", path+winter+"&bucket=month&format=csv", 200),
		tnGet("history with a date it cannot read", "acme", path+"?from=yesterday", 400),
		tnGet("history the wrong way round", "acme", path+"?from=2026-02-05&to=2026-02-01", 400),
		tnGet("history over eleven years", "acme", path+"?from=2015-01-01&to=2026-02-01", 400),
		tnGet("history by the week", "acme", path+winter+"&bucket=week", 400),
		tnGet("history by the sample over a year", "acme", path+"?from=2025-02-01&to=2026-02-01&bucket=sample", 400),
		tnGet("history as XML", "acme", path+winter+"&format=xml", 400),
		tnGet("history as a visitor", "", path+winter, 401),
		tnGet("history without the permission", "nobody", path+winter, 403),
		tnGet("history as the provider", "admin", path+winter, 403),
		tnGet("history as another tenant", "other", path+winter, 403),
		tnGet("history with a grant on another connection", "acme-else", path+winter, 403),
		tnGet("history with a grant on the pool", "acme-else", path+winter, 200).tnBefore(grant("pool", "apps")),
		tnGet("history of a deleted vDC", "acme", gone+winter, 200),
		tnGet("history of a deleted vDC as CSV", "acme", gone+winter+"&format=csv&bucket=hour", 200),
		tnGet("history of a deleted vDC without a grant on it", "acme-else", gone+winter, 403),
		tnGet("history of a deleted vDC of another tenant", "other", gone+winter, 403),
		tnGet("other settings", "acme", path+winter+"&bucket=month", 200).tnBefore(tnSQL(`UPDATE settings SET value = '{"enabled": false, "retentionDays": 30, "intervalMinutes": 5}' WHERE key = 'vdc.usageHistory'`)),
		tnGet("damaged settings", "acme", path+winter+"&bucket=month", 200).tnBefore(tnSQL(`UPDATE settings SET value = '{"enabled": false, "retentionDays": 30.5}' WHERE key = 'vdc.usageHistory'`)),
		tnGet("deleted vDCs", "admin", deleted, 200),
		tnGet("deleted vDCs as a visitor", "", deleted, 401),
		tnGet("deleted vDCs without the permission", "nobody", deleted, 403),
		tnGet("deleted vDCs with a grant on another connection", "elsewhere", deleted, 403),
		tnGet("deleted vDCs as another tenant", "acme", deleted, 403),
		tnLost("history without a database", "acme", path).tnBut("body.error", tnHidden),
		tnLost("deleted vDCs without a database", "admin", deleted).tnBut("body.error", tnHidden),
	)
}

const tnPrices = `INSERT INTO settings (key, tenant_id, value) VALUES ('vdc.showback', 'default', '{"currency": "USD", "providerName": "Lab; IT", "rates": {"vcpuHour": 0.02, "ramGibHour": 0.005, "storageGibMonth": 0.1, "vmHour": null},
	"storageRates": [{"storageId": "nvme", "gibMonth": 0.3}], "vdcRates": [{"vdcId": "v-acme", "vcpuHour": 0.01, "ramGibHour": null, "storageGibMonth": 0.2, "vmHour": 0.001}]}')`

func showback() []Step {
	const path, export = "/api/v1/admin/showback", "/api/v1/admin/showback/export"
	const only = `DELETE FROM rbac_role_permissions WHERE role_id = 'r_little'`
	steps := tnStage("nobody", "elsewhere", "acme")
	steps[1].Before = tnBoth(steps[1].Before, tnSQL(tnNoSampler))
	return append(steps,
		tnGet("report without prices", "admin", path+"?month=2026-02", 200).tnBefore(tnBoth(tnTokens("reader: reports:read", "narrow: reports:read", "stranger: tenants:read", "fresh: reports:read"), tnSQL(append(append([]string{}, tnAcmeVDC...), tnSamples...)...))),
		tnGet("report of a month", "admin", path+"?month=2026-02", 200).tnBefore(tnSQL(tnPrices)),
		tnGet("report of the month before", "admin", path+"?month=2026-01", 200),
		tnGet("report of a day", "admin", path+"?date=2026-02-01", 200),
		tnGet("report of a day without usage", "admin", path+"?date=2025-02-01", 200),
		tnGet("report of a month and a day", "admin", path+"?date=2026-02-01&month=2026-02", 400),
		tnGet("report of a day that is none", "admin", path+"?date=2026-02-30", 400),
		tnGet("report of a month that is none", "admin", path+"?month=2026-13", 400),
		tnGet("report as a visitor", "", path, 401),
		tnGet("report without the permission", "nobody", path, 403),
		tnGet("report with a grant on another connection", "elsewhere", path+"?month=2026-02", 403),
		tnGet("report with half the permission", "nobody", path+"?month=2026-02", 403).tnBefore(tnSQL(only, `INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_little', id FROM rbac_permissions WHERE name = 'reports.view'`)),
		tnGet("report with both permissions", "nobody", path+"?month=2026-02", 200).tnBefore(tnSQL(`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_little', id FROM rbac_permissions WHERE name = 'admin.settings.view'`)),
		tnGet("report as another tenant", "acme", path, 403),
		tnGet("report with a token", "", path+"?month=2026-02", 200).tnWith("reader"),
		tnGet("report with a token for one connection", "", path+"?month=2026-02", 200).tnWith("narrow"),
		tnGet("report with a token for something else", "", path+"?month=2026-02", 403).tnWith("stranger"),
		tnGet("FOCUS export", "admin", export+"?month=2026-02", 200).tnBefore(tnSQL(`UPDATE vdc_usage_history SET connection_id = 'c-fixed' WHERE connection_id = '{{conn}}'`)),
		tnGet("FOCUS export by the hour", "admin", export+"?date=2026-02-01&granularity=hour&format=focus", 200),
		tnGet("plain export", "admin", export+"?month=2026-02&format=csv&granularity=day", 200),
		tnGet("export of a month by the hour", "admin", export+"?month=2026-02&granularity=hour", 400),
		tnGet("export by the week", "admin", export+"?granularity=week", 400),
		tnGet("export as XML", "admin", export+"?format=xml", 400),
		tnGet("export of a day that is none", "admin", export+"?date=1", 400),
		tnGet("export with a token", "", export+"?date=2026-02-03&format=csv", 200).tnWith("narrow").tnBefore(tnSQL(`UPDATE vdc_usage_history SET connection_id = '{{conn}}' WHERE connection_id = 'c-fixed'`)),
		tnGet("export without the permission", "elsewhere", export, 403),
		tnGet("export as another tenant", "acme", export, 403),
		tnGet("export as a visitor", "", export, 401),
		tnGet("the token's maker lost the permission", "", path+"?month=2026-02", 403).tnWith("fresh").tnBefore(tnSQL(
			`UPDATE api_tokens SET created_by_user_id = 'elsewhere' WHERE id = 'fresh'`)),
		tnLost("the database is lost", "admin", path).tnBut("body", tnHidden, "headers", "The answer of Node is empty."),
	)
}

func showbackSettings() []Step {
	const path = "/api/v1/admin/showback/settings"
	put := func(name, as string, body any, status int) Step { return tnSend(name, as, "PUT", path, body, status) }
	steps := tnStage("nobody", "elsewhere", "acme")
	steps[1].Before = tnBoth(steps[1].Before, tnSQL(tnNoSampler))
	return append(steps,
		tnGet("read the first time", "admin", path, 200),
		tnGet("read with vDCs", "admin", path, 200).tnBefore(tnSQL(append(append([]string{}, tnAcmeVDC...),
			`UPDATE vdcs SET primary_storage = 'zfs'`, `INSERT INTO storage_policies (id, connection_id, name, storage_id) VALUES ('sp1', '{{conn}}', 'Fast', 'nvme')`, `INSERT INTO vdc_storage_policies (id, vdc_id, policy_id) VALUES ('vsp1', 'v-acme', 'sp1')`)...)),
		put("save", "admin", obj{"currency": "CHF", "providerName": "  Lab  ", "rates": obj{"vcpuHour": 0.5, "vmHour": 0}, "storageRates": list{obj{"storageId": "a", "gibMonth": 1}, obj{"storageId": "b", "gibMonth": 2}, obj{"storageId": "a", "gibMonth": 3, "more": 1}},
			"vdcRates": list{obj{"vdcId": "v-acme", "vcpuHour": 0.25}}, "unknown": true}, 200),
		tnGet("read what was saved", "admin", path, 200),
		put("save nothing", "admin", obj{}, 200),
		put("save with everything wrong", "admin", obj{"currency": "XXX", "providerName": "  ", "rates": obj{"vcpuHour": -1, "ramGibHour": "x", "vmHour": 2000000}, "storageRates": list{obj{"storageId": "", "gibMonth": nil}, obj{}}, "vdcRates": "none"}, 400),
		put("save another kind of value", "admin", list{}, 400),
		put("save rates of another kind", "admin", obj{"rates": nil, "currency": 5, "providerName": 5, "vdcRates": list{5}}, 400),
		tnRaw("save broken JSON", "admin", "PUT", path, `{`, 400),
		tnRaw("save null", "admin", "PUT", path, `null`, 400),
		tnGet("read damaged settings", "admin", path, 200).tnBefore(tnSQL(`UPDATE settings SET value = '{"currency": "XXX"}' WHERE key = 'vdc.showback'`)),
		tnGet("read as a visitor", "", path, 401),
		tnGet("read without the permission", "nobody", path, 403),
		tnGet("read with a grant on another connection", "elsewhere", path, 403),
		tnGet("read as another tenant", "acme", path, 403),
		put("save as a visitor", "", obj{}, 401),
		put("save without the permission", "nobody", obj{}, 403),
		put("save with a grant on another connection", "elsewhere", obj{}, 403),
		put("save as another tenant", "acme", obj{}, 403),
	)
}
