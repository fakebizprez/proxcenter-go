package harness

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

func init() {
	scenarios["engine-warm-esxi"] = enWarmDirect()
	scenarios["engine-warm-vcenter"] = enWarmVCenter()
	scenarios["engine-warm-checksum"] = enWarmChecksum()
	scenarios["engine-warm-refused"] = enWarmRefused()
	scenarios["engine-warm-undo"] = enWarmUndoes()
	scenarios["engine-warm-manual"] = enWarmManual()
	scenarios["engine-warm-test"] = enWarmTests()
	scenarios["engine-warm-stops"] = enWarmStops()
	scenarios["engine-warm-decisions"] = enWarmDecisions()
}

// enStatic is what a Windows says of its network, for the address of the first
// card and another.
var enStatic = []string{
	"guest.net", `<val xsi:type="ArrayOfGuestNicInfo"><GuestNicInfo><macAddress>00:50:56:AA:BB:01</macAddress><connected>true</connected><deviceConfigId>4000</deviceConfigId><dnsConfig><dhcp>false</dhcp><ipAddress>10.0.0.53</ipAddress></dnsConfig><ipConfig><ipAddress><ipAddress>fe80::1</ipAddress><prefixLength>64</prefixLength><origin>linklayer</origin></ipAddress><ipAddress><ipAddress>10.0.0.9</ipAddress><prefixLength>24</prefixLength><origin>manual</origin></ipAddress><ipAddress><ipAddress>10.0.0.10</ipAddress><prefixLength>24</prefixLength><origin>manual</origin></ipAddress><dhcp><ipv4><enable>false</enable></ipv4></dhcp></ipConfig></GuestNicInfo></val>`,
	"guest.ipStack", `<val xsi:type="ArrayOfGuestStackInfo"><GuestStackInfo><dnsConfig><dhcp>false</dhcp><ipAddress>10.0.0.54</ipAddress></dnsConfig><ipRouteConfig><ipRoute><network>0.0.0.0</network><prefixLength>0</prefixLength><gateway><ipAddress>10.0.0.1</ipAddress><device>0</device></gateway></ipRoute></ipRouteConfig></GuestStackInfo></val>`,
}

var (
	enWarmWinProps = append(append([]string{}, enWinProps...), enStatic...)
	enWarmTPM      = strings.Replace(enWarmProps(enTwo)["config.hardware.device"], "</val>", `<VirtualDevice xsi:type="VirtualTPM"><key>11000</key></VirtualDevice></val>`, 1)
)

func enWarmWin(more func(*enLab)) func(*enLab) {
	return func(l *enLab) {
		l.warm.log = enWarmWindows
		if more != nil {
			more(l)
		}
	}
}

func enShell(pairs ...any) func(*enLab) {
	return func(l *enLab) {
		l.shell = map[string]SSHReply{}
		for i := 0; i < len(pairs); i += 2 {
			l.shell[pairs[i].(string)] = pairs[i+1].(SSHReply)
		}
	}
}

func enWarmDirect() []Step {
	l := newENLab()
	return enRules(append(append(enWarmRules(), enWarmMerge(), enWarmLines(enWarmZeros)), enEnded()), enWarmAt(l, "esxi"),
		enWarmRun(l, "a Linux", enTwo, nil, []any{"startAfterMigration", true, "vlanTag", 7}, nil),
		enWarmRun(l, "a Windows with UEFI and a TPM", enTwo, append([]string{"config.changeTrackingEnabled", "false", "config.hardware.device", enWarmTPM}, enWarmWinProps...), []any{"targetStorage", "san", "convertDisksToQcow2", true}, enWarmWin(nil)),
		enWarmRun(l, "a Windows that cannot be converted", enTwo, append([]string{"config.changeTrackingEnabled", "false"}, enWarmWinProps...), []any{"hardware", obj{"scsihw": "virtio-scsi-pci"}, "nics", list{obj{"index": 0, "bridge": "vmbr0", "model": "virtio"}}, "disks", list{obj{"index": 0, "bus": "scsi"}}}, func(l *enLab) {
			l.warm.log = `{"message":"virt-v2v-in-place: error: inspection could not detect the source guest","type":"error"}` + "\n"
			l.exits["/exit"] = "1"
			l.shell = map[string]SSHReply{"inspect-probe.txt' 2>/dev/null || true": {Output: "mount /dev/sda1 error bad\nend\n"}}
		}),
		enWarmRun(l, "a Linux that nobody converts", enOne, []string{"guest.toolsStatus", "toolsNotInstalled", "guest.toolsRunningStatus", "guestToolsNotRunning", "summary.guest.toolsRunningStatus", "guestToolsNotRunning"}, []any{"convertGuest", false}, func(l *enLab) {
			l.faults["ShutdownGuest"] = hyFault("The operation cannot complete because VMware Tools is not running in this virtual machine.", "ToolsUnavailable")
			l.warm.changed = "nothing"
		}),
	)
}

func enWarmVCenter() []Step {
	l := newENLab()
	return enRules(append(append(enWarmRules(), enWarmMerge(), enWarmLines(enWarmZeros)), enEnded()), enWarmAt(l, "vc"),
		enWarmRun(l, "a Linux through the tagged adapter", enOne, nil, nil, nil),
		enWarmRun(l, "through another adapter", enOne, []string{"runtime.consolidationNeeded", "true"}, []any{"copyVmk", "vmk0", "disks", list{obj{"index": 0, "ssd": true, "targetStorage": "san"}}}, enShell("zero-error", SSHReply{Output: "blkdiscard-refused: BLKZEROOUT not supported\nzero-mode: stream\n67108864 bytes copied, 0.900 s\n"})),
		enWarmRun(l, "a Windows whose drivers are unknown", enOne, enWarmWinProps, []any{"macPolicy", "regenerate"}, enWarmWin(func(l *enLab) {
			l.shell = map[string]SSHReply{"test -x /usr/bin/virt-v2v-in-place": {Output: strings.Replace(enWarmReady, "virtio-win\n", "", 1)}}
		})),
	)
}

func enWarmChecksum() []Step {
	l := newENLab()
	return enRules(append(append(enWarmRules(), enWarmLines(enWarmZeros), enWarmLines(enWarmScans)), enEnded()), enWarmAt(l, "esxi"),
		enWarmRun(l, "a machine with a snapshot", enTwo, []string{"snapshot", `<val xsi:type="VirtualMachineSnapshotInfo"><rootSnapshotList><snapshot type="VirtualMachineSnapshot">snapshot-8</snapshot><name>mine</name></rootSnapshotList></val>`}, nil, nil),
		enWarmRun(l, "an old machine", enOne, []string{"config.version", "vmx-04"}, []any{"targetStorage", "san"}, nil),
		enWarmRun(l, "without room to convert", enOne, []string{"config.version", "vmx-04"}, nil, enShell("for d in /var/tmp /tmp", SSHReply{Output: "v2v-space=/var/tmp,1048576,/\nv2v-space=/tmp,8589934592,/tmp\n"})),
		enWarmRun(l, "blocks that cannot be read", enOne, []string{"config.version", "vmx-04"}, nil, enShell(": scan='/dev/nbd0'", SSHReply{Error: "gone", Code: 1}, "tail -n 40", SSHReply{Output: "nbdkit: vddk[1]: error: VixDiskLib_Read: Unknown error\n"})).
			enWith(&Rewrite{Place: "database.migration_jobs.added.logs", Match: regexp.MustCompile(`"progress":(10|21)`), With: `"progress":"<scan>"`, Why: enWarmCounted}).
			tnBut("database.migration_jobs.added.0.progress", enWarmCounted),
	)
}

const enWarmCounted = "Node takes the error message of a scan for progress of 0%. Go counts only the hashes, here those of the target."

// enWarmRefused ends before anything was made.
func enWarmRefused() []Step {
	l := newENLab()
	shell := func(name string, pairs ...any) Step { return enWarmRun(l, name, enOne, nil, nil, enShell(pairs...)) }
	return cnJoin(enWarmAt(l, "vc"),
		enWarmRun(l, "a machine that is gone", enOne, nil, []any{"sourceVmId", "vm-gone"}, nil),
		enWarmRun(l, "to file storage", enTwo, nil, []any{"disks", list{obj{"index": 1, "targetStorage": "files"}}}, nil),
		enWarmRun(l, "no room", enOne, nil, nil, func(l *enLab) { l.refuse = map[string]any{"GET /storage/local-lvm/status": obj{"avail": 1000}} }),
		shell("a node that cannot be asked", `echo "nbdkit=$(`, SSHReply{Error: "down", Code: 1}),
		shell("without the library", `echo "nbdkit=$(`, SSHReply{Output: strings.Replace(enVDDK, "nbdkit=/usr/bin/nbdkit", "nbdkit=MISSING", 1)}),
		shell("on an older Proxmox", `echo "nbdkit=$(`, SSHReply{Output: "nbdkit=MISSING\ndebian-major=12\n"}),
		shell("another library", `echo "nbdkit=$(`, SSHReply{Output: strings.Replace(enVDDK, "sha=d8", "sha=00", 1)}),
		shell("a host that the node cannot reach", "port-902=open", SSHReply{Output: "port-902=closed\nvcenter-resolve=ok\nvcenter-443=open\n"}),
		shell("a vCenter whose name is unknown", "vcenter-443=open", SSHReply{Output: "port-902=open\nvcenter-resolve=fail\nvcenter-443=closed\n"}),
		shell("a vCenter without a certificate", "openssl s_client", SSHReply{Output: "s_client-exit=1\nconnect: Connection refused\n"}),
		enWarmRun(l, "an adapter that is gone", enOne, nil, []any{"copyVmk", "vmk7"}, nil),
		enWarmRun(l, "an adapter without an address", enOne, nil, []any{"copyVmk", "vmk2"}, nil),
		enWarmRun(l, "an adapter that cannot be chosen", enOne, nil, []any{"copyVmk", "vmk0"}, func(l *enLab) {
			l.faults["DeselectVnicForNicType"] = hyFault("Permission to perform this operation was denied.", "NoPermission")
		}),
		enWarmRun(l, "changed block tracking that cannot be switched on", enOne, []string{"config.changeTrackingEnabled", "false"}, nil, func(l *enLab) {
			l.faults["ReconfigVM_Task"] = hyFault("The host is busy", "TaskInProgress")
		}),
	)
}

func enWarmUndoes() []Step {
	l := newENLab()
	off := []string{"config.changeTrackingEnabled", "false"}
	shell := func(name string, body []any, pairs ...any) Step {
		return enWarmRun(l, name, enOne, off, body, enShell(pairs...))
	}
	leftover := func(t testing.TB, s *Side) {
		tnSQL(`INSERT INTO migration_jobs (id, tenant_id, source_connection_id, source_vm_id, target_connection_id, target_node, target_storage, status, config, started_at, created_at, updated_at)
			SELECT v.id, 'default', 'vsource001', 'vm-' || v.id, '{{conn}}', 'pve1', 'local-lvm', v.status, '{}', now(), now(), now() FROM (VALUES ('over1', 'failed'), ('runs1', 'full_copy')) AS v(id, status)`)(t, s)
	}
	readers := shell("readers that were left", nil, "pgrep -a -f", SSHReply{Output: "11 nbdkit -f -r -U /tmp/proxcenter-vddk-over1-2000.sock --filter=rate vddk\n12 nbdkit -f -r -U /tmp/proxcenter-vddk-runs1-2000.sock vddk\n13 nbdkit -f -r -U /tmp/proxcenter-xapi-lost1-full-0.sock nbd\n14 nbdkit other\n"}, "pvesm alloc", SSHReply{Output: "no space left", Code: 1})
	before := readers.Before
	readers.Before = func(t testing.TB, s *Side) { leftover(t, s); before(t, s) }
	// The row of the other migration would keep the wait from ending.
	readers.Wait = func(t testing.TB, s *Side) {
		enUntilQuiet(t, s)
		tnSQL(`UPDATE migration_jobs SET status = 'failed' WHERE id = 'runs1'`)(t, s)
	}
	return enRules(append(append(enWarmRules(), enWarmMerge()), enEnded()), enWarmAt(l, "esxi"),
		readers.enWith(enKept()...),
		enWarmRun(l, "a machine that cannot be created", enOne, off, nil, func(l *enLab) {
			l.refuse = map[string]any{"POST /nodes/pve1/qemu": PVERefusal{500, "storage is full"}}
		}),
		shell("zeros that cannot be written", []any{"targetStorage", "san"}, "zero-error", SSHReply{Output: "zero-error: stopped at 0 of 5 bytes\n", Code: 1}),
		shell("a reader that does not start", nil, "nohup nbdkit", SSHReply{Output: "bash: no", Code: 1}),
		shell("a disk that vSphere does not open", nil, "modprobe nbd max_part=0", SSHReply{Output: "NBD_SERVER_REFUSED: E: server refused\n", Code: 1}, "tail -n 40", SSHReply{Output: "nbdkit: debug: x\nnbdkit: vddk[1]: error: VixDiskLib_Open: You do not have access rights to this file\n"}),
		shell("a copy that fails", nil, "set -e\ndd if=", SSHReply{Output: "dd: error reading '/dev/nbd0': Input/output error\n", Code: 1}, "tail -n 40", SSHReply{Output: "nbdkit: vddk[1]: error: VixDiskLib_Read: Unknown error\n"}),
		enWarmRun(l, "a snapshot that fails", enOne, off, nil, func(l *enLab) { l.faults["CreateSnapshot_Task"] = hyFault("The disk is full", "FileFault") }),
		enWarmRun(l, "changes that vSphere cannot tell", enOne, off, nil, func(l *enLab) {
			l.faults["QueryChangedDiskAreas"] = hyFault("Error caused by file /vmfs/volumes/x.vmdk", "FileFault")
		}),
		shell("a copy that differs", nil, "dd if='/dev/pve/vm-500-disk-0'", SSHReply{Output: enWrongHashes()}),
		enWarmRun(l, "an attachment that Proxmox refuses", enOne, off, nil, func(l *enLab) {
			l.refuse = map[string]any{"PUT /config": PVERefusal{500, "can't lock file"}}
		}),
		shell("a conversion that cannot be written back", nil, "/commit-exit'", SSHReply{Output: "failed 0\n"}, "/commit.log'", SSHReply{Output: "qemu-img: No space left on device\n"}),
	)
}

func enWrongHashes() (out string) {
	for i := range 10 {
		out += fmt.Sprintf("R%d %s\n", i, strings.Repeat("ab", 32))
	}
	return out
}

func enUntilQuiet(t testing.TB, s *Side) {
	last, since := "", time.Now()
	for end := time.Now().Add(time.Minute); time.Now().Before(end) && time.Since(since) < enQuiet; time.Sleep(50 * time.Millisecond) {
		if now := s.busy(); now != last {
			last, since = now, time.Now()
		}
	}
}

// enWarmDecisions has the operator decide what a migration does not decide.
func enWarmDecisions() []Step {
	l := newENLab()
	until := func(s Step, query string) Step {
		s.Save, s.Wait = map[string]string{"job": "data.jobId"}, enUntil(query)
		return s
	}
	busy := func(l *enLab) {
		l.faults["ShutdownGuest"] = hyFault("The attempted operation cannot be performed in the current state.", "InvalidState")
	}
	const waits = `current_step = 'awaiting_power_off'`
	return enRules(append(append(enWarmRules(), enWarmMerge()), enEnded()), enWarmAt(l, "esxi"),
		until(enWarmRun(l, "a downtime that no cutover meets", enOne, nil, []any{"downtimeBudgetSec", 30}, nil), `status = 'awaiting_cutover'`),
		enCutover("cut over all the same", obj{}),
		until(enWarmRun(l, "a guest that does not shut down", enOne, nil, nil, busy), waits),
		tnSend("power it off", "admin", "POST", mgOne("{{job}}", "/force-poweroff"), nil, 200).enWait(enQuiet),
		until(enWarmRun(l, "an old machine that does not shut down", enOne, []string{"config.version", "vmx-04"}, nil, busy), waits),
		// Node looks only now and then while it waits for the source.
		tnSend("cancel before the source is off", "admin", "POST", mgOne("{{job}}", "/cancel"), nil, 200).tnWaits(func(t testing.TB, s *Side) {
			enUntil(`logs::text LIKE '%Removed target VM%'`)(t, s)
			enUntilQuiet(t, s)
		}).enWith(enDrop("vsphere", `<urn:pathSet>config\.guestFullName</urn:pathSet>`, "After a cancellation Node looks for up to ten seconds more whether the source is off. Go stops at once.")),
	)
}

func enManual(l *enLab, name string, body []any, change func(*enLab)) Step {
	return enWarmRun(l, name, enOne, []string{"config.changeTrackingEnabled", "false"}, append([]any{"cutoverMode", "manual"}, body...), change).enHolds()
}

func enCutover(name string, body any) Step {
	return tnSend(name, "admin", "POST", mgOne("{{job}}", "/cutover"), body, 200).enWait(enQuiet)
}

func enWarmManual() []Step {
	l := newENLab()
	return enRules(append(append(enWarmRules(), enWarmMerge()), enEnded()), enWarmAt(l, "esxi"),
		enManual(l, "until the operator says so", nil, nil),
		enCutover("cut over at once", obj{"convertGuest": false}),
		enManual(l, "through another copy", nil, nil),
		tnGet("another copy", "admin", mgOne("{{job}}", ""), 200).tnBefore(enUntil(`current_step = 'delta_2' AND hold_idle_at IS NOT NULL`)),
		enCutover("cut over after a while", obj{}).tnBefore(func(testing.TB, *Side) { time.Sleep(32 * time.Second) }),
		enManual(l, "until there is no room", nil, nil),
		tnSend("cut over without room", "admin", "POST", mgOne("{{job}}", "/cutover"), obj{}, 200).tnBefore(l.changed(enShell("for d in /var/tmp /tmp", SSHReply{Output: "v2v-space=/var/tmp,1048576,/\nv2v-space=/tmp,8589934592,/tmp\n"}))).tnWaits(enUntil(`cutover_requested_at IS NULL AND current_step = 'delta_2' AND hold_idle_at IS NOT NULL`)),
		tnSend("cancel and remove the copy", "admin", "POST", mgOne("{{job}}", "/cancel"), obj{"removeTarget": true}, 200).tnBefore(l.changed(enShell())).enWait(enQuiet),
	)
}

// changed changes the lab between two steps of one migration.
func (l *enLab) changed(change func(*enLab)) func(testing.TB, *Side) {
	return func(testing.TB, *Side) {
		l.mu.Lock()
		defer l.mu.Unlock()
		change(l)
	}
}

func (s Step) tnWaits(wait func(testing.TB, *Side)) Step { s.Wait = wait; return s }

func enTestOf(name string, body any, until string) Step {
	return tnSend(name, "admin", "POST", mgOne("{{job}}", "/test"), body, 200).tnWaits(enUntil(until))
}

// enTestOver is true after the copy that follows a test.
const enTestOver = `coalesce(test_request, 'null') = 'null' AND test_state->>'phase' IN ('ended', 'failed') AND hold_idle_at IS NOT NULL AND logs->-1->>'msg' LIKE 'Delta pass %'`

// enOverlays explains the names of the overlays of a test, at these places.
func enOverlays(places ...string) (rules []*Rewrite) {
	for _, p := range places {
		rules = append(rules, &Rewrite{Place: p, Match: regexp.MustCompile(`-test-<cuid[^>]*>-`), With: "-test-", Why: "Go puts the job into the name. Two clusters that share a storage can take the same number, and Node then deletes the disk of the other test."})
	}
	return rules
}

const (
	enOverlaysNow    = "database.migration_jobs.added.test_state.overlays"
	enOverlaysBefore = "database.migration_jobs.removed.test_state.overlays"
)

func enWarmTests() []Step {
	l := newENLab()
	files := obj{"storage": "files", "bridge": "vmbr9", "vlanTag": 5, "maxSec": 3600}
	stop := func(name string) Step {
		return tnSend(name, "admin", "DELETE", mgOne("{{job}}", "/test"), nil, 200).tnWaits(enUntil(enTestOver))
	}
	const runs = `test_state->>'phase' = 'running' AND test_state->'overlayBytes' IS NOT NULL`
	return enRules(append(append(enWarmRules(), enWarmMerge()), enOverlays("ssh", "proxmox", enOverlaysNow, enOverlaysBefore)...), enWarmAt(l, "esxi"),
		enWarmRun(l, "a Windows that is tested", enTwo, enWarmWinProps, []any{"cutoverMode", "manual"}, enWarmWin(nil)).enHolds(),
		enTestOf("test it", files, runs).enWith(enWarmUnread()),
		stop("stop the test"),
		enTestOf("a test that cannot be converted", obj{"storage": "files", "maxSec": 7200}, runs).tnBefore(l.changed(func(l *enLab) {
			l.exits["/exit"] = "1"
		})),
		tnSend("cancel during the test", "admin", "POST", mgOne("{{job}}", "/cancel"), nil, 200).enWait(enQuiet).
			tnBut("database.migration_jobs.added.0.hold_idle_at", "Go clears the mark of a migration that waits when it ends. Node leaves it when that happens in a test."),
		enWarmRun(l, "a Linux that is tested", enOne, nil, []any{"cutoverMode", "manual", "convertGuest", false}, nil).enHolds(),
		enTestOf("a test without memory", files, enTestOver).tnBefore(l.changed(func(l *enLab) {
			l.refuse = map[string]any{"GET /nodes/pve1/status": obj{"memory": obj{"available": 1048576}}}
		})),
		enTestOf("a test that Proxmox refuses", files, enTestOver).tnBefore(l.changed(func(l *enLab) {
			l.refuse = map[string]any{"POST /status/start": PVERefusal{500, "no such bridge"}}
		})),
		enTestOf("a test without overlays", files, enTestOver).tnBefore(l.changed(func(l *enLab) {
			l.refuse = nil
			enShell("qemu-img create -q", SSHReply{Output: "no space", Code: 1})(l)
		})),
		enTestOf("a test without paths", files, enTestOver).tnBefore(l.changed(enShell("pvesm path 'files", SSHReply{Output: "no such storage", Code: 2}))),
		enTestOf("a test that goes on", files, runs).tnBefore(l.changed(enShell())),
		enCutover("cut over after the test", obj{}).tnBefore(func(t testing.TB, s *Side) {
			tnSQL(`UPDATE migration_jobs SET test_stop_requested_at = now() WHERE id = '{{job}}'`)(t, s)
			enUntil(enTestOver)(t, s)
		}),
	)
}

func enWarmUnread() *Rewrite {
	return enDrop("ssh", `^cat '[^']+-test/(netpin\.txt|online-disks\.exit)'`, "Node reads what became of the network names and disks of a test, and uses it nowhere.")
}

func enWarmStops() []Step {
	l := newENLab()
	stays := func(name string) Step {
		s := enWarmRun(l, name, enOne, []string{"config.changeTrackingEnabled", "false"}, nil, func(l *enLab) { l.warm.stays = 1 })
		s.Save, s.Wait = map[string]string{"job": "data.jobId"}, l.untilStays
		return s
	}
	restart := func(name string) Step {
		return tnGet(name, "admin", mgOne("{{job}}", ""), 200).enWait(enQuiet).tnBefore(func(t testing.TB, s *Side) {
			s.Restart(t)
			enOver(enQuiet)(t, s)
		})
	}
	return enRules(append(append(append(enWarmRules(), enWarmMerge()), enOverlays("ssh", "proxmox", enOverlaysNow, "body.data.testState.overlays")...), enEnded()), enWarmAt(l, "esxi"),
		stays("while a disk is copied"),
		tnSend("cancel the copy", "admin", "POST", mgOne("{{job}}", "/cancel"), nil, 200).enWait(enQuiet),
		enStays(l, enWarmRun(l, "while a guest is converted", enOne, nil, nil, func(l *enLab) { l.stays = "/exit" })),
		tnSend("cancel the conversion", "admin", "POST", mgOne("{{job}}", "/cancel"), nil, 200).enWait(enQuiet),
		stays("until the server stops"),
		restart("the server starts again"),
		tnSend("retry after the restart", "admin", "POST", mgOne("{{job}}", "/retry"), nil, 200).enWait(enQuiet).tnBefore(func(t testing.TB, s *Side) {
			l.machine("vm-10", enWarmProps(enOne))
			l.with(l.warmed(nil))(t, s)
		}),
		enManual(l, "a machine that is tested", nil, nil),
		enTestOf("until the server stops in a test", obj{"storage": "files", "maxSec": 3600}, `test_state->>'phase' = 'running' AND test_state->'overlayBytes' IS NOT NULL`).enWith(enWarmUnread()),
		restart("the server starts again after a test"),
	)
}
