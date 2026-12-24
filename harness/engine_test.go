package harness

import (
	"os"
	"testing"
	"time"
)

func init() {
	scenarios["migrations-start"] = enStarts()
}

// enStage adds to mgStage: ProxCenter reaches the nodes of {{conn}} and the
// source vsource001 over SSH.
func enStage(more ...func(testing.TB, *Side)) []Step {
	steps := append(mgStage(), cnSSHOn())
	return append(steps, tnGet("the target", "admin", cnConn, 200).tnBefore(cnAll(append([]func(testing.TB, *Side){
		// Node counts the uses of each key from time to time.
		tnSQL(`CREATE FUNCTION en_nothing() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END'`, `CREATE TRIGGER en_quiet BEFORE INSERT OR UPDATE ON encryption_key_usage FOR EACH ROW EXECUTE FUNCTION en_nothing()`),
		tnSQL(cnSSHPort, `DELETE FROM "ManagedHost"`, `UPDATE "Connection" SET "sshEnabled" = true, "sshPassEnc" = (SELECT "sshPassEnc" FROM "Connection" WHERE id = '{{conn}}'), "sshPort" = {{ssh port}} WHERE id = 'vsource001'`),
		func(t testing.TB, s *Side) {
			machine, err := os.Hostname() // the owner of a job
			if err != nil {
				t.Fatal(err)
			}
			s.mask.hide(machine, "<machine>")
			s.mask.hide("[127.0.0.1]:"+s.variables["ssh port"], "[<ssh host>]", "-p "+s.variables["ssh port"]+" ", "-p <ssh port> ")
		},
	}, more...)...)))
}

// enQuiet is how long nothing may happen before a migration counts as over. It
// is longer than the time between two looks at a program that runs.
const enQuiet = 4 * time.Second

// enOver waits until no migration runs any more and what it cleans up is done.
func enOver(quiet time.Duration) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		last, since := "", time.Now()
		for end := time.Now().Add(4 * time.Minute); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			var running int
			var lines string
			if err := s.DB.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE status NOT IN ('queued', 'completed', 'failed', 'cancelled') AND logs IS NOT NULL), coalesce(sum(jsonb_array_length(CASE jsonb_typeof(logs) WHEN 'array' THEN logs ELSE '[]' END)), 0)::text FROM migration_jobs`).Scan(&running, &lines); err != nil {
				t.Fatal(err)
			}
			now := lines + "/" + s.busy()
			if now != last || running > 0 {
				last, since = now, time.Now()
			}
			if time.Since(since) > quiet {
				return
			}
		}
		t.Errorf("%s: a migration does not end", s.Name)
	}
}

// enWait makes a step wait for the migration it starts. A migration takes so long
// that the session of the user would count as used again in one step or another.
func (s Step) enWait(quiet time.Duration) Step {
	before := s.Before
	s.Wait = enOver(quiet)
	s.Before = func(t testing.TB, side *Side) {
		if before != nil {
			before(t, side)
		}
		tnSQL(enSeen)(t, side)
	}
	return s
}

const enSeen = `UPDATE sessions SET last_seen_at = now() AT TIME ZONE 'UTC'`

// enBody asks for a migration of a machine of vsource001. more are names and
// values that replace the usual ones; nil leaves one out.
func enBody(vm string, more ...any) obj {
	o := obj{"sourceConnectionId": "vsource001", "sourceVmId": vm, "sourceVmName": "name of " + vm, "targetConnectionId": "{{conn}}", "targetNode": "pve1", "targetStorage": "local-lvm", "networkBridge": "vmbr0", "migrationType": "cold", "transferMode": "https"}
	for i := 0; i < len(more); i += 2 {
		if more[i+1] == nil {
			delete(o, more[i].(string))
		} else {
			o[more[i].(string)] = more[i+1]
		}
	}
	return o
}

// enPost starts a migration.
func enPost(name, as string, body any, status int) Step {
	return tnSend(name, as, "POST", mgAt, body, status)
}

// enUnreached marks a migration that ends because its source does not answer.
func (s Step) enUnreached() Step {
	const why = "Go words why a source cannot be reached, and leaves the answer of the network to its log."
	return s.tnBut("database.migration_jobs.added.0.error", why, "database.migration_jobs.added.0.logs.2.msg", why)
}

const enSoon = 1500 * time.Millisecond

// enStarts proves who may start, retry and cancel a migration, and with what.
// The source cannot be reached, so each migration fails at once.
func enStarts() []Step {
	bad := func(name string, more ...any) Step { return enPost(name, "admin", enBody("vm-9", more...), 400) }
	disk := func(more ...any) list {
		o := obj{"index": 1}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return list{o}
	}
	card := func(more ...any) list {
		o := obj{"index": 0, "bridge": "vmbr1"}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return list{o}
	}
	retry := func(id string) string { return mgOne(id, "/retry") }
	cancel := func(id string) string { return mgOne(id, "/cancel") }
	const cold = `'{"migrationType": "cold", "sourceType": "vmware", "convertGuest": false, "networkBridge": "vmbr0", "sourceConnectionId": "vsource001", "sourceVmId": "vm-old", "targetConnectionId": "{{conn}}", "targetNode": "pve1", "targetStorage": "local-lvm", "copyVmk": "vmk0"}'`
	jobs := []func(testing.TB, *Side){
		mgJob("busy", "transferring", "config", cold), mgJob("away", "transferring", "config", cold, "target_node", "'pve2'"), mgJob("old", "failed", "config", cold), mgJob("empty", "failed"), mgJob("done", "completed", "config", cold), mgJob("waits", "queued", "config", cold),
		mgJob("stopped", "cancelled", "config", cold), mgJob("asked", "delta_sync", "config", mgWarm), mgJob("again", "failed", "config", cold, "source_vm_id", "'vm-busy'"),
		func(t testing.TB, s *Side) {
			s.SSH.Answer("grep -H \"^net\" /etc/pve/nodes/*/qemu-server/*.conf /etc/pve/nodes/*/lxc/*.conf 2>/dev/null || true", "/etc/pve/nodes/pve1/qemu-server/100.conf:net0: virtio=BC:24:11:00:00:01,bridge=vmbr0\n/etc/pve/nodes/pve2/lxc/200.conf:net0: name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:02\n")
		},
	}
	return cnJoin(enStage(jobs...),
		enPost("start as a visitor", "", enBody("vm-1"), 401),
		enPost("start without the permission", "nobody", enBody("vm-1"), 403),
		enPost("start with a grant on another connection", "elsewhere", enBody("vm-1"), 403),
		enPost("start to a node outside the grant", "scoped", enBody("vm-1", "targetNode", "pve2"), 403),
		enPost("start as another tenant", "mia", enBody("vm-1"), 404),
		enPost("start as a tenant with a virtual datacenter", "acme", enBody("vm-1"), 404),
		tnRaw("start without JSON", "admin", "POST", mgAt, "{", 400),
		bad("start without a target", "targetConnectionId", nil),
		bad("start with an odd machine", "sourceVmId", "a b"),
		bad("start to an odd storage", "targetStorage", "a;b"),
		bad("start through an odd folder", "tempStorage", "/a b"),
		bad("start with a low number", "targetVmid", 99),
		bad("start with an odd tag", "vlanTag", 4095),
		bad("start with an odd processor", "cpuType", "fast"),
		bad("start with disks that are no list", "disks", obj{}),
		bad("start with an odd disk", "disks", list{"x"}),
		bad("start with an odd number of a disk", "disks", disk("index", 64)),
		bad("start with a disk twice", "disks", list{obj{"index": 1, "ssd": true}, obj{"index": 1}}),
		bad("start with an odd exclusion", "disks", disk("exclude", "yes")),
		bad("start without the boot disk", "disks", disk("index", 0, "exclude", true)),
		bad("start with an odd storage of a disk", "disks", disk("targetStorage", "a;b")),
		bad("start with an odd bus", "disks", disk("bus", "ide")),
		bad("start with an odd switch of a disk", "disks", disk("ssd", "on")),
		bad("start a cold migration with a bus", "disks", disk("bus", "sata")),
		bad("start with an address nobody asked to use", "nics", card("mac", "BC:24:11:00:00:09")),
		bad("start with an address of a group", "nics", card("macMode", "custom", "mac", "01:24:11:00:00:09")),
		bad("start with an address twice", "nics", list{obj{"index": 0, "bridge": "vmbr1", "macMode": "custom", "mac": "bc-24-11-00-00-09"}, obj{"index": 1, "bridge": "vmbr1", "macMode": "custom", "mac": "BC:24:11:00:00:09"}}),
		enPost("start with an address that is taken", "admin", enBody("vm-9", "nics", card("macMode", "custom", "mac", "bc:24:11:00:00:02")), 409),
		enPost("start from a cluster", "admin", enBody("vm-9", "sourceConnectionId", "{{conn}}"), 404),
		enPost("start to a source", "admin", enBody("vm-9", "targetConnectionId", "vsource001"), 404),
		enPost("start a machine that moves", "admin", enBody("vm-busy"), 409),
		enPost("start", "scoped", enBody("vm-1", "convertGuest", false), 200).enWait(enSoon).enUnreached(),
		enPost("start with every choice", "admin", enBody("vm-2", "targetVmid", "4242", "vlanTag", "12", "startAfterMigration", "true", "convertDisksToQcow2", true, "cpuType", "host", "hardware", obj{"cores": 2, "memoryMB": "4096", "efiPreEnrolledKeys": false},
			"nics", card("macMode", "custom", "mac", "bc-24-11-00-00-09", "model", "e1000", "vlanTag", 5), "disks", list{obj{"index": 2, "exclude": true}, obj{"index": 0, "targetStorage": "other", "ssd": true, "bus": "auto"}, obj{"index": 3}}, "networkMap", list{obj{"source": "DMZ", "bridge": "vmbr3"}},
			"macPolicy", "regenerate", "diskOptions", obj{"discard": false}, "tempStorage", "/mnt/big", "downtimeBudgetSec", 60, "copyVmk", "vmk1", "v2vRoot", " /dev/sda1 ", "nfcConcurrency", "3", "sourceVmName", nil), 200).enWait(enSoon).enUnreached(),
		mgNotTheirs("cancel", "POST", cancel("busy"), nil),
		tnSend("cancel a job to another node", "scoped", "POST", cancel("away"), nil, 404),
		tnSend("cancel", "scoped", "POST", cancel("busy"), nil, 200),
		tnSend("cancel once more", "admin", "POST", cancel("busy"), nil, 400),
		tnSend("cancel a job that waits", "admin", "POST", cancel("waits"), nil, 200),
		tnSend("cancel with its target", "admin", "POST", cancel("asked"), obj{"removeTarget": true}, 200),
		tnSend("cancel a job that is gone", "admin", "POST", cancel("nope"), nil, 404),
		mgNotTheirs("retry", "POST", retry("old"), nil),
		tnSend("retry a job that completed", "admin", "POST", retry("done"), nil, 400),
		tnSend("retry a job without a config", "admin", "POST", retry("empty"), nil, 400),
		tnSend("retry", "admin", "POST", retry("old"), nil, 200).enWait(enSoon).enUnreached(),
		tnSend("retry a job that was cancelled", "scoped", "POST", retry("stopped"), nil, 200).enWait(enSoon).enUnreached(),
	)
}
