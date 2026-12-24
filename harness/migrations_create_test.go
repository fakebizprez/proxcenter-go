package harness

import "testing"

func init() {
	scenarios["migrations-create"], licensed["migrations-create"] = mkCreateSteps(), true
	scenarios["migrations-create-refused"], licensed["migrations-create-refused"] = mkRefusedSteps(), true
}

// mkStage adds to mcStage: mia owns the cluster "miacluster" at the stand-in of
// {{conn}}. The limits of both clusters are reached and the pump is held, so
// that Node starts no job of a batch that a step makes.
func mkStage() []Step {
	const batch = `INSERT INTO migration_batches (id, tenant_id, created_by, source_connection_id, target_connection_id, concurrency, status, created_at, updated_at)
		VALUES ('still', 'default', '{{admin id}}', 'vcsource01', '{{conn}}', 2, 'paused', now() AT TIME ZONE 'UTC' - interval '1 minutes', now() AT TIME ZONE 'UTC'),
			('over', 'default', '{{admin id}}', 'vcsource01', '{{conn}}', 2, 'completed', now() AT TIME ZONE 'UTC' - interval '2 minutes', now() AT TIME ZONE 'UTC'),
			('empty', 'default', '{{admin id}}', 'vcsource01', '{{conn}}', 2, 'paused', now() AT TIME ZONE 'UTC' - interval '3 minutes', now() AT TIME ZONE 'UTC')`
	more := []func(testing.TB, *Side){
		tnSQL(mgHoldPump, batch,
			`INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", tenant_id, "migrationMaxParallel", "createdAt", "updatedAt")
				SELECT 'miacluster', 'miacluster', type, "baseUrl", "insecureTLS", "apiTokenEnc", 'mia', 1, now(), now() FROM "Connection" WHERE id = '{{conn}}'`),
		mgJob("busy1", "transferring", "source_connection_id", "'elsewhere1'"), mgJob("busy2", "transferring", "source_connection_id", "'elsewhere1'"), mgJob("busy3", "transferring", "source_connection_id", "'elsewhere1'"),
		mgJob("busy4", "transferring", "source_connection_id", "'elsewhere1'"), mgJob("busy5", "delta_sync", "source_connection_id", "'vcsource01'", "source_vm_id", "'vm-7'"), mgJob("busy6", "queued", "source_connection_id", "'xensource1'", "source_vm_id", "'u-9'", "started_at", "NULL"),
		mgJob("busy7", "failed", "source_connection_id", "'vcsource01'", "source_vm_id", "'vm-1'"), mgJob("busy8", "transferring", "source_connection_id", "'miasource1'", "target_connection_id", "'miacluster'", "tenant_id", "'mia'"),
		mgJob("s1", "queued", "batch_id", "'still'", "batch_order", "0", "source_connection_id", "'vcsource01'", "started_at", "NULL"),
	}
	return mcStage(append(more, mcAnyOrder)...)
}

func mkVM(id, node string, more ...any) obj {
	return mcWith(obj{"sourceVmId": id, "sourceVmName": "name of " + id, "targetNode": node, "diskBytes": 5e9}, more...)
}

func mkBody(more ...any) obj {
	return mcWith(obj{"sourceConnectionId": "vcsource01", "targetConnectionId": "{{conn}}", "targetStorage": "ceph", "networkBridge": "vmbr0", "vms": list{mkVM("vm-1", "pve1")}}, more...)
}

func mkCreateSteps() []Step {
	const still = mgBatch + "/still/resume"
	create := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", mgBatch, body, status)
	}
	day := obj{"from": "08:00", "to": "18:30", "tz": "Europe/Paris", "offHoursMbps": 0}
	mia := mkBody("sourceConnectionId", "miasource1", "targetConnectionId", "miacluster")
	return cnJoin(mkStage(),
		mcRefusals("create", mgBatch, mkBody()),
		create("create with a grant on one node of the cluster", "scoped", mkBody(), 403),
		create("create on a node without a grant", "scoped", mkBody("vms", list{mkVM("vm-1", "pve2")}), 403),
		create("create through an adapter without the right to manage the source", "viewer", mkBody("migrationType", "warm", "copyVmk", "vmk0"), 403),
		create("create between the connections of another tenant", "admin", mia, 404),
		create("create on too little room", "admin", mkBody("targetStorage", "local-lvm", "vms", list{mkVM("vm-1", "pve2")}), 400),
		create("create on a storage that is not there", "admin", mkBody("targetStorage", "nope"), 400),
		create("create a warm batch on a node that does not reach the source", "admin", mkBody("migrationType", "warm", "sourceConnectionId", "named00001"), 400).tnBefore(mcShell(mcNode(false))),
		create("create a warm batch on a node that lacks the library", "admin", mkBody("migrationType", "warm"), 400),
		create("create a warm batch from a pool on a node that lacks the tools", "admin", mkBody("migrationType", "warm", "sourceConnectionId", "xensource1", "vms", list{mkVM("u-1", "pve1"), mkVM("u-2", "pve3")}), 400),
		create("create a warm batch from a host that is too old", "admin", mkBody("migrationType", "warm", "sourceConnectionId", "v5source01"), 400).tnBefore(mcShell(mcNode(true))),
		create("create a batch with a machine that moves already", "admin", mkBody("vms", list{mkVM("vm-1", "pve1"), mkVM("vm-7", "pve1")}), 409),
		create("create a batch with a machine that waits already", "admin", mkBody("sourceConnectionId", "xensource1", "vms", list{mkVM("u-9", "pve1")}), 409),

		create("create", "viewer", mkBody("concurrency", 5, "vms", list{mkVM("vm-1", "pve1", "vcenterDatacenter", "DC 1", "vcenterCluster", "C", "vcenterHost", "esx1.lab"), mkVM("vm-2", "pve2", "sourceVmName", nil)}, "convertGuest", false, "nfcConcurrency", "3",
			"tempStorage", "/mnt/pve/big", "v2vRoot", " /dev/system/root ", "vlanTag", "12", "startAfterMigration", "true", "convertDisksToQcow2", "yes", "cpuType", "custom-odd.1", "targetVmid", nil, "copyRateLimit", obj{"mbps": 5}, "macPolicy", "regenerate",
			"hardware", obj{"cores": "4", "sockets": 1, "memoryMB": "", "efiPreEnrolledKeys": false}, "diskOptions", obj{"ssd": true, "discard": false, "iothread": nil}, "nics", list{obj{"index": 1, "bridge": " vmbr1 ", "vlanTag": "7", "model": "e1000", "macMode": "regenerate"}, obj{"index": "0", "bridge": "vnet0", "macMode": "keep", "mac": ""}},
			"networkMap", list{obj{"source": "VM Network", "bridge": "vmbr2", "vlanTag": 9}, obj{"source": "<b>", "bridge": "vmbr3"}}), 200),
		create("create the same once more", "admin", mkBody(), 409),
		create("create a warm batch through an adapter that the node does not reach", "admin", mkBody("migrationType", "warm", "copyVmk", "vmk0", "vms", list{mkVM("vm-4", "pve1")}), 400),
		create("create a warm batch", "admin", mkBody("migrationType", "warm", "vms", list{mkVM("vm-4", "pve1", "diskBytes", "x")}, "copyVmk", "vmk1", "copyRateLimit", obj{"mbps": 40, "schedule": day, "extra": 1}, "zeroRateLimitMBps", "250", "downtimeBudgetSec", "90.5",
			"cutoverMode", "manual", "syncIntervalSec", "300", "vddkLibdir", "/opt/vddk", "transferMode", "v2v", "cpuType", "EPYC-Rome", "targetVmid", "4000", "networkBridge", nil), 200),
		create("create a warm batch from a pool", "admin", mkBody("migrationType", "warm", "sourceConnectionId", "xensource1", "vms", list{mkVM("u-1", "pve1"), mkVM("u-2", "pve1")}, "zeroRateLimitMBps", 0, "syncIntervalSec", 60), 200).tnBut("pool", mcXenLess),
		create("create with a VLAN as a tenant", "mia", mcWith(mia, "vlanTag", 5), 403).tnBefore(tnSQL(`UPDATE rbac_user_roles SET role_id = 'r_move' WHERE user_id = 'mia'`)),
		create("create with the VLAN of a network as a tenant", "mia", mcWith(mia, "networkMap", list{obj{"source": "a", "bridge": "vmbr0", "vlanTag": 5}}), 403),
		create("create on a machine with the VLAN of a card as a tenant", "mia", mcWith(mia, "targetVmid", 500, "nics", list{obj{"index": 0, "bridge": "vmbr0", "vlanTag": 5}}), 403),
		create("create as a tenant", "mia", mia, 200),
		create("create with a VLAN as a tenant with the right", "mia", mcWith(mia, "vlanTag", 5, "vms", list{mkVM("vm-2", "pve1")}), 200).tnBefore(tnSQL(`UPDATE rbac_user_roles SET role_id = 'r_all' WHERE user_id = 'mia'`)),
		tnGet("the new batches", "admin", mgBatch+"?active=1", 200),

		mcRefusals("resume", still, nil)[:2],
		tnSend("resume with a grant on another connection", "elsewhere", "POST", still, nil, 404),
		tnSend("resume of another tenant", "mia", "POST", still, nil, 404),
		tnSend("resume with a grant on one node of the cluster", "scoped", "POST", still, nil, 404),
		tnSend("resume", "viewer", "POST", still, nil, 200),
		tnSend("resume once more", "admin", "POST", still, nil, 409),
		tnSend("resume a batch that is over", "admin", "POST", mgBatch+"/over/resume", nil, 409),
		tnSend("resume a batch that is gone", "admin", "POST", mgBatch+"/nope/resume", nil, 404),
		tnGet("the batch that was resumed", "admin", mgBatch+"/still", 200),
	)
}

func mkRefusedSteps() []Step {
	var steps []Step
	refuse := func(name string, status int, more ...any) {
		steps = append(steps, tnSend("create "+name, "admin", "POST", mgBatch, mkBody(more...), status))
	}
	card := func(more ...any) any { return list{mcWith(obj{"index": 0, "bridge": "vmbr0"}, more...)} }
	refuse("with no concurrency", 400, "concurrency", 0)
	refuse("with too much concurrency", 400, "concurrency", 6)
	refuse("with half a concurrency", 400, "concurrency", 1.5)
	refuse("without machines", 400, "vms", list{})
	refuse("with a machine that is null", 400, "vms", list{mkVM("vm-1", "pve1"), nil})
	refuse("with disks", 400, "disks", list{})
	refuse("with the disks of a machine", 400, "vms", list{mkVM("vm-1", "pve1", "disks", 5)})
	refuse("with an address", 400, "nics", card("mac", "BC:24:11:12:34:56"))
	refuse("with a machine twice", 400, "vms", list{mkVM("vm-1", "pve1"), mkVM("vm-1", "pve2")})
	refuse("without a storage", 400, "targetStorage", nil)
	refuse("without the node of the second machine", 400, "vms", list{mkVM("vm-1", "pve1"), mkVM("vm-2", "")})
	refuse("of an odd machine", 400, "vms", list{mkVM("<vm>", "pve1")})
	refuse("on an odd storage", 400, "targetStorage", "a;b")
	refuse("with an odd folder", 400, "tempStorage", "/tmp/$(id)")
	refuse("with an odd id", 400, "targetVmid", 99)
	refuse("with an odd VLAN", 400, "vlanTag", 4095)
	refuse("with an odd processor", 400, "cpuType", "host,flags=+x")
	refuse("with hardware that is a list", 400, "hardware", list{})
	refuse("with too many sockets", 400, "hardware", obj{"sockets": 5})
	refuse("with an odd choice of keys", 400, "hardware", obj{"efiPreEnrolledKeys": 1})
	refuse("with a card that is a text", 400, "nics", list{"a"})
	refuse("with a card at an odd place", 400, "nics", card("index", 32))
	refuse("with a card twice", 400, "nics", list{obj{"index": 1, "bridge": "vmbr0"}, obj{"index": "1", "bridge": "vmbr0"}})
	refuse("with a card on an odd bridge", 400, "nics", card("bridge", "vmbr0,tag=5"))
	refuse("with a card on an odd VLAN", 400, "nics", card("vlanTag", "x"))
	refuse("with an odd model", 400, "nics", card("model", "ne2k"))
	refuse("with an odd choice of address", 400, "nics", card("macMode", "odd"))
	refuse("with an odd policy", 400, "macPolicy", "custom")
	refuse("with odd options", 400, "diskOptions", obj{"ssd": 1})
	refuse("with options that are a text", 400, "diskOptions", "ssd")
	refuse("with an odd network", 400, "networkMap", card("source", " "))
	refuse("with an odd time", 400, "downtimeBudgetSec", 29)
	refuse("with an odd zeroing rate", 400, "zeroRateLimitMBps", -1)
	refuse("with an odd rate", 400, "copyRateLimit", obj{"mbps": "5"})
	refuse("with an odd adapter", 400, "copyVmk", "eth0")
	refuse("with an odd cutover", 400, "cutoverMode", "later")
	refuse("with an odd interval", 400, "syncIntervalSec", 59)
	refuse("with an odd root", 400, "v2vRoot", "/dev/a b")
	refuse("with too many downloads", 400, "nfcConcurrency", 9)
	refuse("from a source that is a cluster", 404, "sourceConnectionId", "{{conn}}")
	refuse("on a cluster that is a source", 404, "targetConnectionId", "esxsource1")
	refuse("with hardware from a pool", 400, "sourceConnectionId", "xensource1", "hardware", obj{"cores": 2})
	refuse("of running machines of a pool", 400, "sourceConnectionId", "xensource1", "migrationType", "live")
	refuse("of a pool behind an orchestra", 400, "sourceConnectionId", "xosource01", "migrationType", "warm")
	refuse("of warm machines of another platform", 400, "sourceConnectionId", "hvsource01", "migrationType", "warm")
	refuse("with an odd conversion", 400, "convertGuest", "false")
	refuse("with a conversion from another platform", 400, "sourceConnectionId", "hvsource01", "convertGuest", true)
	stage := mkStage()
	last := &stage[len(stage)-1]
	last.Before = cnAll(last.Before, hySource("xosource01", "xcpng", "", "{{pool}}", true), hySource("hvsource01", "hyperv", "", "https://127.0.0.1:1", true))
	return cnJoin(stage, tnRaw("create with a body that is not JSON", "admin", "POST", mgBatch, "{", 400), tnRaw("create with a number", "admin", "POST", mgBatch, "5", 400), tnRaw("create with a list", "admin", "POST", mgBatch, "[]", 400), steps)
}
