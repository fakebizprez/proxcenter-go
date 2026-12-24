package harness

import (
	"testing"
	"time"
)

func init() {
	for name, steps := range map[string][]Step{"ai-tools": aiTools(), "ai-tools-storage": aiToolsStorage(), "ai-tools-upkeep": aiToolsUpkeep(), "ai-tools-rights": aiToolsRights()} {
		scenarios[name], licensed[name] = steps, true
	}
}

// aiAlone leaves the provider only the cluster "lab".
var aiAlone = tnSQL(`DELETE FROM "Connection" WHERE id = 'c-mia'`)

// aiReadings answers with a history whose times lie in the year 2099, so that
// none is ever too old.
func aiReadings(paths ...string) func(testing.TB, *Side) {
	var pairs []any
	for _, path := range paths {
		pairs = append(pairs, "GET "+path+"/rrddata", guRRD(200, func(i int) obj {
			f := float64(i)
			o := obj{"cpu": 0.05 + f/1000, "mem": 1e9 + f*1e6, "maxmem": 4e9, "memused": 2e10 + f*1e8, "memtotal": 6e10, "netin": 125000 * f, "netout": 5000 * f, "diskread": 1e6 * f, "diskwrite": 2.5e5 * f, "used": 9.1e11 - f*1e8, "total": 1e12}
			switch i % 50 {
			case 7:
				return obj{}
			case 8:
				return obj{"cpu": nil, "netin": 5}
			case 9:
				o["memtotal"], o["maxmem"], o["total"] = 0, 0, 0
			}
			return o
		}))
	}
	return guAnswers(pairs...)
}

// aiMore answers what the tools read beyond the inventory.
var aiMore = guAll(aiReadings("/nodes/pve1", "/nodes/pve1/qemu/100", "/nodes/pve2/lxc/200", "/nodes/pve2/storage/ceph", "/nodes/pve1/storage/ceph", "/nodes/pve1/storage/nfs", "/nodes/pve1/storage/local"), guAnswers(
	"GET /cluster/backup", list{
		obj{"id": "b1", "enabled": 1, "vmid": "100,900", "storage": "local"}, obj{"id": "b2", "enabled": 0, "vmid": "101"}, obj{"id": "b3", "all": 1, "exclude": "200", "node": "pve1"},
	},
	"GET /cluster/ha/status/current", list{
		obj{"id": "quorum", "type": "quorum", "status": "OK", "quorate": 1}, obj{"id": "master", "type": "master", "node": "pve1", "status": "pve1 (active)"}, obj{"id": "lrm:pve1", "type": "lrm", "node": "pve1", "status": "pve1 (active, now)"},
		obj{"id": "lrm:pve9", "type": "lrm", "node": "pve9", "status": "?"}, obj{"id": "lrm:pve2", "type": "lrm", "node": "pve2", "status": nil},
		obj{"id": "service:vm:100", "type": "service", "sid": "vm:100", "state": "started", "node": "pve1"}, obj{"id": "service:ct:200", "type": "service", "sid": "ct:200", "state": "error", "node": "pve2"},
		obj{"id": "service:vm:101", "type": "service", "sid": "vm:101", "state": "fence", "node": "pve9"}, obj{"id": "service:vm:555", "type": "service", "sid": "vm:555", "state": "error", "node": "pve1"},
	},
	"GET /nodes/pve1/apt/update", list{
		obj{"Package": "pve-manager", "OldVersion": "9.1.2", "Version": "9.1.3", "Origin": "Proxmox"}, obj{"Package": "openssl", "OldVersion": "3.0", "Version": "3.1", "Origin": "Debian-Security"}, obj{"Package": "vim", "Version": "9"}, obj{"Package": "qemu-server", "Version": "9.0"},
	},
	"GET /nodes/pve2/apt/update", PVERefusal{500, "no"},
	"GET /nodes/pve1/subscription", obj{"status": "active", "level": "c", "nextduedate": "2030-01-02", "key": "pve4c-0123456789"}, "GET /nodes/pve2/subscription", obj{"status": "notfound"},
	"GET /nodes/pve1/certificates/info", list{obj{"filename": "pve-root-ca.pem", "notafter": 4102444800}, obj{"filename": "pve-ssl.pem", "notafter": 4070908800}, obj{"filename": "x"}}, "GET /nodes/pve2/certificates/info", list{},
	"GET /nodes/pve1/disks/list", list{
		obj{"devpath": "/dev/sda", "model": "S4510", "vendor": "ATA", "serial": "X1", "size": 480103981056, "type": "ssd", "health": "PASSED", "wearout": 98, "used": "BIOS boot", "osdid": -1, "rpm": 0}, obj{"devpath": "/dev/sdb", "size": "4000787030016", "type": "hdd", "health": "FAILED", "osdid": "3", "rpm": 7200},
		obj{"devpath": "/dev/sdc", "health": "UNKNOWN", "wearout": "N/A"},
	},
	"GET /nodes/pve2/disks/list", PVERefusal{500, "no such thing"},
))

var aiLedger = tnSQL(
	`INSERT INTO migration_jobs (id, tenant_id, source_connection_id, source_vm_id, source_vm_name, source_host, target_connection_id, target_node, target_storage, target_vmid, status, current_step, progress, bytes_transferred, total_bytes, transfer_speed, error, started_at, completed_at, created_at, updated_at) VALUES
		('j1', 'default', 'c-esx', 'vm-1', 'old web', 'esx1', '{{conn}}', 'pve1', 'local-lvm', 300, 'completed', NULL, 100, 10737418240, 10737418240, '110 MB/s', NULL, '2026-01-01 10:00', '2026-01-01 11:00', '2026-01-01 10:00', now()),
		('j2', 'default', 'c-esx', 'vm-2', NULL, NULL, '{{conn}}', 'pve2', 'ceph', NULL, 'failed', 'disk 1', 40, 1, NULL, NULL, 'The disk is gone', '2026-01-02 10:00', NULL, '2026-01-02 10:00', now()),
		('j3', 'default', 'c-esx', 'vm-3', 'late', 'esx1', '{{conn}}', 'pve9', 'ceph', NULL, 'cancelled', NULL, 0, NULL, NULL, NULL, '', NULL, NULL, '2026-01-03 10:00', now()),
		('j4', 'mia', 'c-esx', 'vm-4', 'of Mia', 'esx1', 'c-mia', 'pve1', 'ceph', NULL, 'failed', NULL, 0, NULL, NULL, NULL, 'x', NULL, NULL, '2026-01-04 10:00', now())`,
	`INSERT INTO health_score_history (id, tenant_id, date, score, cpu_pct, ram_pct, storage_pct, created_at) VALUES ('s1', 'default', '2099-01-01', 90, 10.55, 20.25, 30, now()), ('s2', 'default', '2099-01-02', 70, NULL, 21, 41.26, now()),
		('s3', 'default', '2099-01-03', 80, 12, 22, 42, now()), ('s4', 'default', '2001-01-03', 1, 12, 22, 42, now()), ('s5', 'mia', '2099-01-03', 5, 12, 22, NULL, now())`,
	`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, enabled) VALUES ('v-own', 'default', '{{conn}}', 'Own', 'own', 'apps', true)`,
	`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('vn5', 'v-own', 'pve1')`,
	`INSERT INTO vdc_quotas (id, vdc_id, max_vcpus, max_ram_mb, max_storage_mb, max_vms, max_snapshots, max_backups) VALUES ('q5', 'v-own', 8, 10000, 0, 0, 3, NULL)`,
	`INSERT INTO vdc_usage_cache (id, vdc_id, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_snapshots, used_backups, last_synced_at) VALUES ('u5', 'v-own', 10, 4096, 20000, 2, 1, 4, '2026-01-02 03:04:05')`,
)

// aiReady is everything the tools may be asked about.
var aiReady = guAll(aiInfra, aiMore, aiLedger)

// aiAnew changes the clusters, and makes both sides read them again.
func aiAnew(name string, changes ...func(testing.TB, *Side)) Step {
	return tnGet(name, "admin", "/api/v1/inventory?refresh=true", 200).tnBefore(guAll(changes...))
}

func aiTools() []Step {
	call := func(name string, more ...any) aiCall {
		o := obj{}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return aiCall{name, o}
	}
	return cnJoin(cnStage(),
		aiCalls("hosts and guests", "admin", "What is there in lab on pve1?", call("list_hosts", "cluster", "lab"), call("list_guests", "status", "running", "limit", 1), call("list_guests", "node", "pve1", "pool", "APPS", "tag", "web"), call("list_guests", "ha", "managed")).aiAlso(guAll(aiReady, aiAlone)).tnBut(onlyReads, ivGrowth),
		aiCalls("guests that are nowhere", "admin", "What is on pve9 in the pool none?", call("list_guests", "node", "pve9"), call("list_guests", "pool", "none"), call("list_guests", "ha", "unmanaged", "status", "stopped")),
		aiCalls("the biggest guests", "admin", "Which guests are the biggest?", call("rank_guest_hardware"), call("rank_guest_hardware", "metric", "disk", "limit", 2), call("rank_guest_hardware", "metric", "memory_usage", "status", "running"), call("rank_guest_hardware", "metric", "size")),
		aiCalls("capacity", "admin", "Is there room?", call("get_capacity"), call("get_capacity", "vm_memory_gb", 8), call("get_capacity", "vm_memory_gb", "0.1"), call("get_capacity", "cluster", "lab", "vm_memory_gb", "much")),
		aiCalls("a move", "admin", "Can web move to pve2?", call("simulate_migration", "guest", "web", "target", "pve2"), call("simulate_migration", "guest", "100", "count", 40), call("simulate_migration", "guest", "WEB", "target", "pve1"), call("simulate_migration", "guest", "web", "target", "pve9")),
		aiCalls("a move of nothing", "admin", "Move it", call("simulate_migration"), call("simulate_migration", "guest", "nobody"), call("simulate_migration", "guest", "dns", "target", "pve3")),
		aiCalls("alerts", "admin", "Which alerts are there on pve1 in lab?", call("list_alerts"), call("list_alerts", "severity", "crit", "status", "all"), call("list_alerts", "node", "pve1"), call("list_alerts", "cluster", "lab", "status", "acknowledged", "limit", 1)),
		aiCalls("alerts that are none", "admin", "Which alerts are there on pve9?", call("list_alerts", "severity", "critical"), call("list_alerts", "status", "old"), call("list_alerts", "node", "pve9"), call("list_alerts", "status", "resolved")),
		aiCalls("the hardware of a guest", "admin", "What hardware has web?", call("get_guest_hardware", "guest", "web"), call("get_guest_hardware", "guest", "200"), call("get_guest_hardware", "guest", "db"), call("get_guest_hardware", "guest", "golden")).aiAlso(guAnswers(
			"GET /nodes/pve1/qemu/100/config", obj{"name": "web", "cores": 4, "sockets": "2", "memory": "4096", "balloon": 1024, "cpu": "host", "numa": 1, "bios": "ovmf", "ostype": "l26", "machine": "q35", "agent": "enabled=1,fstrim_cloned_disks=1", "scsi0": "local-lvm:vm-100-disk-0,size=32G", "scsi10": "ceph:vm-100-disk-1,size=1.5T",
				"scsi2": "ceph:vm-100-disk-2,size=512M", "ide2": "local:iso/x.iso,media=cdrom,size=5M", "efidisk0": "local-lvm:vm-100-disk-3,size=4096K", "sata0": "none", "net0": "virtio=bc:24:11:00:00:01,bridge=vmbr0,tag=12,mtu=1400", "net10": "e1000=AA:BB:CC:00:00:01,bridge=vmbr1", "net2": "model=x"},
			"GET /nodes/pve1/qemu/100/agent/get-fsinfo", obj{"result": list{obj{"name": "sda1", "mountpoint": "/", "type": "ext4", "total-bytes": 10737418240, "used-bytes": 5368709120}, obj{"name": "sda1", "mountpoint": "/x", "type": "ext4", "total-bytes": 10737418240, "used-bytes": 5368709120},
				obj{"name": "tmp", "type": "tmpfs", "total-bytes": 1, "used-bytes": 1}, obj{"mountpoint": "/mnt", "type": "xfs", "total-bytes": "2147483648", "used-bytes": 0}, obj{"name": "odd", "type": "vfat"}}},
			"GET /nodes/pve2/lxc/200/config", obj{"hostname": "dns", "cores": 1, "memory": 512, "rootfs": "local:200/x.raw,size=4G", "mp0": "/srv,mp=/srv", "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:09,ip=dhcp"},
			"GET /nodes/pve2/qemu/101/config", obj{"name": "db", "memory": "", "agent": "0"})),
		aiCalls("the hardware of a guest that is not told", "admin", "What hardware has web?", call("get_guest_hardware"), call("get_guest_hardware", "guest", "nobody"), call("get_guest_hardware", "guest", "web"), call("get_guest_hardware", "guest", "w")).aiAlso(guAnswers("GET /nodes/pve1/qemu/100/config", PVERefusal{500, "no"})),
		aiCalls("the hardware of a host", "admin", "What hardware have pve1, pve2 and pve3?", call("get_node_hardware", "node", "pve1"), call("get_node_hardware", "node", "PVE2", "cluster", "lab"), call("get_node_hardware", "node", "pve9"), call("get_node_hardware")).aiAlso(guAnswers(
			"GET /nodes/pve1/status", obj{"memory": obj{"used": 5e9, "total": 1e10}, "loadavg": list{"0.61", "0.55", "x"}, "rootfs": obj{"used": 3e9, "total": 4e9}, "cpuinfo": obj{"cpus": 32, "sockets": 2, "cores": 8, "model": "EPYC", "mhz": "2400.5"}, "pveversion": "pve-manager/9.1.2/abc", "kversion": "Linux 6.17", "uptime": 100},
			"GET /nodes/pve1/network", list{obj{"iface": "eno1", "type": "eth", "active": 1}, obj{"iface": "vmbr0", "type": "bridge", "active": true, "address": "10.0.0.1", "cidr": "10.0.0.1/24", "gateway": "10.0.0.254", "bridge_ports": "bond0", "mtu": 1500}, obj{"iface": "bond0", "type": "bond", "bond_mode": "802.3ad", "slaves": "eno1 eno2"}, obj{"iface": "vlan5", "vlan-id": 5}})),
		aiAnew("another cluster", tnSQL(ivMia)),
		aiCalls("a name in two clusters", "admin", "What hardware has web?", call("get_guest_hardware", "guest", "web"), call("get_node_hardware", "node", "pve1"), call("simulate_migration", "guest", "web", "target", "pve2"), call("get_capacity")),
		aiCalls("a name in two clusters, one of them named", "admin", "Which hosts has theirs, and what about web?", call("get_node_hardware", "node", "pve1", "cluster", "theirs"), call("list_hosts", "cluster", "theirs"), call("list_alerts", "cluster", "theirs")),
		aiAnew("many guests", aiAlone, func(t testing.TB, s *Side) {
			var all list
			for i := range 120 {
				all = append(all, guGuest("qemu", 1000+i, "pve1", "", "", "name", "g"+string(rune('a'+i%26))))
			}
			guAnswers("GET /cluster/resources", all)(t, s)
		}),
		aiCalls("a long list", "admin", "List every guest", call("list_guests")),
	)
}

func aiToolsStorage() []Step {
	call := func(name, key string, value any, more ...any) aiCall {
		o := obj{}
		if key != "" {
			o[key] = value
		}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return aiCall{name, o}
	}
	history, forecast, storage, status, osds := "get_metrics_history", "forecast_capacity", "rank_storage", "get_ceph_status", "list_ceph_osds"
	ceph := func(t testing.TB, s *Side) {
		for call, data := range csCephAnswers {
			if call != "GET /nodes" && call != "GET /nodes/pve1/status" && call != "GET /nodes/pve2/status" {
				s.PVE.Answer(call, data)
			}
		}
	}
	return cnJoin(cnStage(),
		aiCalls("storages", "admin", "Which storages are the biggest?", call(storage, "", nil), call(storage, "metric", "free", "limit", 2), call(storage, "metric", "used_pct"), call(storage, "content", "images")).aiAlso(guAll(aiReady, aiAlone, cpRecordedOn("2026-12-24"))).tnBut(onlyReads, ivGrowth),
		aiCalls("storages of a kind", "admin", "Which storages of lab are the biggest?", call(storage, "content", "all"), call(storage, "content", "iso", "cluster", "lab"), call(storage, "content", "wine"), call(storage, "metric", "speed")),
		aiAnew("another cluster", tnSQL(ivMia)),
		aiCalls("storages of two clusters", "admin", "Which storages are the biggest?", call(storage, "", nil)).aiAlso(guAnswers("GET /storage", PVERefusal{500, "no"})),
		aiAnew("one cluster again", aiAlone),
		aiCalls("history of a host", "admin", "Show me pve1", call(history, "node", "pve1"), call(history, "node", "pve1", "metric", "memory", "timeframe", "week"), call(history, "node", "pve1", "metric", "network", "timeframe", "year"), call(history, "node", "pve1", "metric", "disk_io")),
		aiCalls("history of a guest", "admin", "Show me web and dns", call(history, "guest", "web", "metric", "disk_io"), call(history, "guest", "web", "metric", "memory", "timeframe", "hour"), call(history, "guest", "dns", "metric", "network"), call(history, "guest", "db")),
		aiCalls("history of nothing", "admin", "Show me pve1 and web", call(history, "", nil), call(history, "guest", "web", "node", "pve1"), call(history, "node", "pve1", "metric", "heat"), call(history, "guest", "golden", "timeframe", "decade")),
		aiCalls("too much history", "admin", "Show me pve1", call(history, "node", "pve1", "timeframe", "hour"), call(history, "node", "pve1", "timeframe", "day"), call(history, "node", "pve1", "timeframe", "week"), call(history, "node", "pve1", "timeframe", "month"),
			call(history, "node", "pve1", "timeframe", "year"), call(history, "guest", "web"), call(history, "guest", "dns"), call(history, "guest", "dns", "timeframe", "week")),
		aiCalls("what fills up", "admin", "When is ceph full, and pve1?", call(forecast, "storage", "ceph", "node", "pve2"), call(forecast, "storage", "local"), call(forecast, "storage", "local", "node", "pve1"), call(forecast, "node", "pve1")),
		aiCalls("what fills up and is not there", "admin", "When is x full?", call(forecast, "", nil), call(forecast, "storage", "x"), call(forecast, "storage", "nfs", "node", "pve2"), call(forecast, "node", "pve9")),
		aiCalls("a storage that shrinks and one above the line", "admin", "When is nfs full, and pve1?", call(forecast, "storage", "nfs"), call(forecast, "node", "pve1")).aiAlso(guAnswers(
			"GET /nodes/pve1/rrddata", guRRD(300, func(i int) obj { return obj{"memused": 95 + i%3, "memtotal": 100} }),
			"GET /nodes/pve1/storage/nfs/rrddata", guRRD(300, func(i int) obj { return obj{"used": 900 - i, "total": 1000} }))),
		aiCalls("a storage that grows", "admin", "When is nfs full?", call(forecast, "storage", "nfs")).aiAlso(guAll(aiSoon(200, 280), guAnswers("GET /nodes/pve1/storage/nfs/rrddata", guRRD(480, func(i int) obj { return obj{"used": 640000 + 26*(i-479), "total": 1000000} })))),
		aiCalls("ceph", "admin", "How is Ceph?", call(status, "", nil), call(status, "focus", "improvements"), call(status, "focus", "capacity"), call(status, "focus", "devices")).aiAlso(ceph),
		aiCalls("the disks of ceph", "admin", "How are the OSDs?", call(osds, "", nil), call(osds, "groupBy", "device_class", "sortBy", "usage"), call(osds, "groupBy", "none", "sortBy", "id", "limit", 2), call(osds, "groupBy", "latency", "sortBy", "size")),
		aiCalls("ceph of a named cluster", "admin", "How is Ceph in lab?", call(status, "cluster", "lab"), call(status, "cluster", "paris"), call(status, "focus", "speed")),
		aiAnew("another cluster with ceph", tnSQL(ivMia)),
		aiCalls("ceph of two clusters", "admin", "How is Ceph?", call(status, "", nil), call(status, "focus", "devices"), call(osds, "", nil), call(status, "focus", "capacity")),
		aiAnew("one cluster with ceph", aiAlone),
		aiCalls("a node without a monitor", "admin", "How is Ceph?", call(status, "", nil)).aiAlso(guAnswers("GET /nodes/pve1/ceph/status", PVERefusal{500, csNoMon}, "GET /nodes/pve1/ceph/osd", PVERefusal{500, "no"})),
		aiCalls("no node with ceph", "admin", "How is Ceph?", call(status, "", nil), call(osds, "", nil)).aiAlso(guAnswers("GET /nodes/pve2/ceph/status", PVERefusal{500, csNoMon})),
		aiCalls("a ceph that fails", "admin", "How is Ceph?", call(status, "", nil)).aiAlso(guAnswers("GET /nodes/pve1/ceph/status", PVERefusal{500, "timeout"}, "GET /nodes/pve2/ceph/status", PVERefusal{500, "timeout"})),
		aiCalls("the cluster is down", "admin", "How is Ceph on pve1?", call(status, "", nil), call(storage, "", nil), call(history, "node", "pve1"), call(forecast, "node", "pve1")).aiAlso(breakPVE(Unauthorized)),
	)
}

// aiSoon names the days so many days from now.
func aiSoon(days ...int) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		for _, n := range days {
			for near := -1; near <= 1; near++ {
				s.mask.hide(time.Now().UTC().AddDate(0, 0, n+near).Format(time.DateOnly), "<a day soon>")
			}
		}
	}
}

func aiToolsUpkeep() []Step {
	call := func(name string, more ...any) aiCall {
		o := obj{}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return aiCall{name, o}
	}
	return cnJoin(cnStage(),
		aiCalls("upkeep", "admin", "How is lab?", call("get_backup_coverage"), call("get_ha_status"), call("get_host_maintenance"), call("get_backup_coverage", "limit", 1, "cluster", "lab")).aiAlso(guAll(aiReady, aiAlone, aiCertificates)).tnBut(onlyReads, ivGrowth),
		aiCalls("upkeep of one host", "admin", "How are pve1, pve3 and pve9 in lab?", call("get_host_maintenance", "node", "pve1"), call("get_host_maintenance", "node", "pve3"), call("get_host_maintenance", "node", "pve9"), call("get_ha_status", "cluster", "lab")),
		aiCalls("guests left out of the backups", "admin", "What is not backed up?", call("get_backup_coverage")).aiAlso(guAll(tnSQL(`INSERT INTO settings (key, tenant_id, value) VALUES ('alert_thresholds', 'default', '{"backup_coverage_exclude_tag": "infra"}') ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`), guAnswers("GET /cluster/backup", list{}))),
		aiCalls("upkeep that is not told", "admin", "How is it?", call("get_backup_coverage"), call("get_ha_status"), call("get_host_maintenance", "node", "pve2")).aiAlso(guAnswers("GET /cluster/backup", PVERefusal{500, "no"}, "GET /cluster/ha/status/current", PVERefusal{500, "no"})),
		aiCalls("records", "admin", "What was done?", call("list_migrations"), call("list_migrations", "state", "failed"), call("list_migrations", "state", "running", "limit", 1), call("list_migrations", "state", "late")),
		aiCalls("quotas and health", "admin", "What is left?", call("get_vdc_quotas"), call("get_health_trend"), call("get_health_trend", "days", 2)),
		aiCalls("graphics cards", "admin", "Which GPUs are there in lab?", call("get_gpus"), call("get_gpus", "model", "rtx", "cluster", "lab"), call("get_gpus", "free_only", true), call("get_gpus", "pressure_only", true)).aiAlso(tnGPUs).tnBut(onlyReads, aiCards),
		aiCalls("the closed service", "admin", "What did lab do?", call("list_tasks"), call("list_changes"), call("get_drs_status"), call("get_site_recovery_status", "cluster", "lab")).aiAlso(ivCluster),
		aiCalls("the closed service, about something", "admin", "What did web on pve1 do?", call("list_tasks", "guest", "web", "status", "all", "family", "backup"), call("list_tasks", "node", "pve9"), call("list_changes", "guest", "nobody"), call("list_changes", "node", "pve1")),
		aiCalls("the closed service, asked wrongly", "admin", "What did it do?", call("list_tasks", "status", "odd"), call("list_tasks", "family", "odd"), call("get_cve_exposure"), call("get_cve_exposure")),
	)
}

// aiCertificates leaves out the days that are left.
func aiCertificates(_ testing.TB, s *Side) { s.mask.measured["certificateExpiresInDays"] = true }

const (
	aiCards  = "Node keeps what it read about the cards of a cluster for a minute. Go reads it each time."
	aiCeph   = "Node tells anyone who sees a node about the Ceph of its cluster. Go needs connection.view on the cluster, as the pages about Ceph do."
	aiMoves  = "Node lists the migrations to every node the caller sees. Go lists those to nodes where the caller has vm.migrate."
	aiVDCs   = "Node does not know this kind of grant, and then shows every vDC. See docs/security-fixes.md."
	aiMounts = "Node shows a shared storage to anyone with a grant on a node of the cluster. In Go the node must have it, as on the pages about storages."
)

func aiToolsRights() []Step {
	call := func(name string, more ...any) aiCall {
		o := obj{}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return aiCall{name, o}
	}
	look := []aiCall{call("get_guest_hardware", "guest", "web"), call("get_node_hardware", "node", "pve2"), call("rank_storage"), call("get_metrics_history", "node", "pve2"), call("get_metrics_history", "guest", "web"), call("forecast_capacity", "storage", "ceph"), call("forecast_capacity", "node", "pve1")}
	keep := []aiCall{call("get_ceph_status"), call("list_ceph_osds", "limit", 1), call("get_backup_coverage"), call("get_ha_status"), call("get_host_maintenance"), call("list_migrations"), call("get_vdc_quotas"), call("get_health_trend")}
	last := []aiCall{call("get_gpus"), call("list_tasks"), call("list_changes"), call("get_drs_status"), call("get_site_recovery_status"), call("get_cve_exposure"), call("get_capacity"), call("simulate_migration", "guest", "web")}
	const status, osds, moves, vdcs = "model.1.body.messages.2.content", "model.1.body.messages.3.content", "model.1.body.messages.7.content", "model.1.body.messages.8.content"
	see := func(who, as string, first ...func(testing.TB, *Side)) []Step {
		const words = "How are web and pve2?"
		return []Step{aiCalls(who+", looking", as, words, look...).aiAlso(guAll(first...)), aiCalls(who+", caring", as, words, keep...), aiCalls(who+", asking", as, words, last...)}
	}
	return cnJoin(cnStage("elsewhere", "viewer", "scoped", "member", "mia"),
		aiAnew("the inventory", aiReady, aiAlone, aiCertificates, cpRecordedOn("2026-12-24")).tnBut(onlyReads, ivGrowth),
		see("with a grant on another connection", "elsewhere"),
		see("with connection.view alone", "viewer"),
		aiLimited(see("with a grant on the connection", "scoped"), nil),
		aiLimited(see("with a grant on a node", "scoped", ivScope("node", "{{conn}}:pve2")), []string{"body.charts.0.rows.2", aiMounts, "model.1.body.messages.4.content", aiMounts}, onlyReads, aiCeph, status, aiCeph, osds, aiCeph),
		aiLimited(see("with a grant on a guest", "scoped", ivScope("vm", "{{conn}}:pve1:qemu:100")), nil, onlyReads, aiCeph, status, aiCeph, osds, aiCeph, moves, aiMoves),
		aiLimited(see("with a grant on a storage", "scoped", ivScope("storage", "{{conn}}:ceph")), nil, vdcs, aiVDCs),
		aiLimited(see("with a grant on a pool", "member"), nil, onlyReads, aiCeph, status, aiCeph, osds, aiCeph, moves, aiMoves),
		see("as an MSP tenant", "mia", tnSQL(ivMia)),
	)
}

// aiLimited marks what differs for someone whose rights reach a part of a
// cluster: when they look, and when they care.
func aiLimited(steps []Step, look []string, care ...string) []Step {
	if len(look) > 0 {
		steps[0] = steps[0].tnBut(look...)
	}
	if len(care) > 0 {
		steps[1] = steps[1].tnBut(care...)
	}
	steps[2] = steps[2].tnBut(onlyReads, aiCards)
	return steps
}
