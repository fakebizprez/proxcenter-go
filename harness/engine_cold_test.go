package harness

import (
	"regexp"
	"strings"
	"testing"
)

func init() {
	scenarios["engine-cold-https"] = enHTTPS()
	scenarios["engine-cold-undo"] = enUndoes()
	scenarios["engine-cold-stops"] = enStops()
	scenarios["engine-cold-sshfs"] = enSSHFS()
	scenarios["engine-cold-live"] = enLive()
	scenarios["engine-cold-boot"] = enBoot()
}

// enRun migrates the machine vm-10. machine has names and values of its
// properties, and body those of the request.
func enRun(l *enLab, name string, disks []string, machine []string, body []any, change func(*enLab)) Step {
	before := func(t testing.TB, s *Side) {
		l.machine("vm-10", enProps("web", disks, machine...))
		l.with(change)(t, s)
		tnSQL(enSeen)(t, s)
	}
	return enPost(name, "admin", enBody("vm-10", append([]any{"sourceVmName", "web"}, body...)...), 200).tnBefore(before).enWait(enQuiet)
}

// enStays makes a migration go on until a later step ends it.
func enStays(l *enLab, s Step) Step {
	s.Wait, s.Save = l.untilStays, map[string]string{"job": "data.jobId"}
	return s
}

// enSession is for a step in which Node ends the first of its two sessions.
func enSession() *Rewrite {
	return &Rewrite{Place: "vsphere", Match: regexp.MustCompile(`urn:Logout>`), Drop: true, Why: enTwice}
}

// enStopped cancels the migration that a former step saved.
func enStopped(name string, body any) Step {
	s := tnSend(name, "admin", "POST", mgOne("{{job}}", "/cancel"), body, 200).enWait(enQuiet)
	s.Rewrites = []*Rewrite{enStopsAtOnce()}
	return s
}

var (
	enOne = []string{"[ds1] web/web.vmdk"}
	enTwo = []string{"[ds1] web/web.vmdk", "[ds2] web/it&apos;s data.vmdk"}
	enOn  = []string{"runtime.powerState", enPower("poweredOn")}
)

const enHalts = "Go stops the new machine, which runs on the disks of the source, and can then remove it. Node leaves it running."

const enWindows = "windows2019srv_64Guest"

func enFiles(more ...any) []any { return append([]any{"targetStorage", "files"}, more...) }

func enHTTPS() []Step {
	l := newENLab()
	split := list{obj{"index": 1, "targetStorage": "files", "ssd": true}}
	return enRules(append(append(enSessions(), enReadsTwice()), enEnded(), enChecksFirst()), enCold(l),
		enRun(l, "to block and file storage", enTwo, enOn, []any{"disks", split, "startAfterMigration", true, "vlanTag", 7, "convertGuest", false}, nil),
		enRun(l, "a Windows with UEFI and a TPM", enOne, []string{"config.guestId", enWindows, "config.guestFullName", "Microsoft Windows Server 2019 (64-bit)", "config.firmware", "efi",
			"config.hardware.device", strings.Replace(enProps("", enOne)["config.hardware.device"], "</val>", `<VirtualDevice xsi:type="VirtualTPM"><key>11000</key></VirtualDevice></val>`, 1)}, []any{"convertGuest", false}, nil),
		enRun(l, "to qcow2 on shared block storage", enOne, nil, []any{"targetStorage", "san", "convertDisksToQcow2", true}, nil),
		enRun(l, "a start that Proxmox refuses", enOne, nil, []any{"startAfterMigration", true}, func(l *enLab) {
			l.refuse = map[string]any{"POST /status/start": PVERefusal{500, "no such bridge"}}
		}),
		enRun(l, "an attachment that Proxmox refuses", enOne, nil, nil, func(l *enLab) {
			l.refuse = map[string]any{"PUT /config": PVERefusal{500, "can't lock file"}}
		}),
	)
}

// enUndoes fails at each step that has something to undo.
func enUndoes() []Step {
	l := newENLab()
	shell := func(name string, body []any, part string, answer SSHReply) Step {
		return enRun(l, name, enOne, nil, body, func(l *enLab) { l.shell = map[string]SSHReply{part: answer} })
	}
	refused := func(name, call, message string) Step {
		return enRun(l, name, enOne, nil, nil, func(l *enLab) { l.refuse = map[string]any{call: PVERefusal{500, message}} })
	}
	return enRules(append(append(enSessions(), enReadsTwice()), enEnded(), enChecksFirst()), enCold(l),
		enRun(l, "a machine that is gone", enOne, nil, []any{"sourceVmId", "vm-gone"}, nil),
		enRun(l, "a machine that cannot be powered off", enOne, enOn, nil, func(l *enLab) {
			l.faults["PowerOffVM_Task"] = hyFault("The host is busy", "InvalidState")
		}).enWith(enDrop("ssh", `^(echo ok|which sshpass)`, enFirst), enDrop("proxmox", `"path":"/api2/json/nodes/pve1/storage/local-lvm/status"`, enFirst),
			enDrop("database.migration_jobs.added.logs", `"msg":"(Testing SSH to|SSH connectivity OK|sshpass available|Transfer mode: |Using /tmp as temp|Target storage )`, enFirst)),
		enRun(l, "a disk on vSAN", []string{"[vsanDatastore] web/web.vmdk"}, nil, nil, nil),
		shell("a node that does not answer", nil, "echo ok", SSHReply{Error: "down", Code: 1}),
		refused("no room", "GET /storage/local-lvm/status", "no such storage"),
		refused("a machine that cannot be created", "POST /nodes/pve1/qemu", "storage is full"),
		enRun(l, "a creation that fails", enOne, nil, nil, func(l *enLab) {
			l.refuse = map[string]any{"GET /tasks/" + enTask + "/status": obj{"status": "stopped", "exitstatus": "no space left"}}
		}).enWith(enRemovedItself()...),
		shell("a volume that cannot be made", nil, "pvesm alloc", SSHReply{Output: "no space left", Code: 1}).enWith(append(enKept(),
			enDrop("database.migration_jobs.added.logs", `"msg":"Freed orphan volume local-lvm:vm-500-disk-0"`, "It was not removed."))...),
		shell("a volume without a path", nil, "pvesm path", SSHReply{Output: "no such volume", Code: 1}),
		enRun(l, "a copy that fails", enOne, nil, nil, func(l *enLab) {
			l.exits["ctrl0"] = "22"
			l.shell = map[string]SSHReply{".stderr\" 2>/dev/null": {Output: "curl: (22) The requested URL returned error: 404"}}
		}),
		shell("a copy that differs", nil, "of='/dev/pve", SSHReply{}),
		enRun(l, "a copy that cannot be read", enOne, nil, nil, func(l *enLab) {
			l.shell = map[string]SSHReply{"dd if='/dev/pve/vm-500-disk-0'": {Output: "R0 ERR input/output error\n"}}
		}),
		enRun(l, "a download that fails", enOne, nil, enFiles(), func(l *enLab) { l.exits["disk0"] = "7" }),
		shell("a download that is an error page", enFiles(), ".stats\" 2>/dev/null", SSHReply{Output: `{"speed":1,"size":200,"time":1,"http_code":503}`}),
		shell("a conversion that fails", enFiles(), "CONVERT_OK", SSHReply{Output: "qemu-img: error while writing", Code: 1}),
		shell("an image that is damaged", enFiles(), "qemu-img check", SSHReply{Output: "{\"corruptions\": 3}\nQEMU_IMG_CHECK_RC=2\n"}),
		shell("an image on another file system", enFiles(), "ADOPT_OK", SSHReply{Code: 1}),
		shell("an import that fails", enFiles(), "ADOPT_OK", SSHReply{Code: 1}).tnBefore(func(t testing.TB, s *Side) {
			l.machine("vm-10", enProps("web", enOne))
			l.with(func(l *enLab) {
				l.shell = map[string]SSHReply{"ADOPT_OK": {Code: 1}, "qm disk import": {Output: "storage 'files' is full", Code: 1}}
			})(t, s)
		}),
	)
}

// enStops cancels migrations and restarts the server while a disk is copied.
func enStops() []Step {
	l := newENLab()
	stays := func(name, part string, body ...any) Step {
		return enStays(l, enRun(l, name, enOne, nil, body, func(l *enLab) { l.stays = part })).enWith(enSession())
	}
	return enRules(append(append(enSessions(), enReadsTwice()), enEnded()), enCold(l),
		stays("while a disk is streamed", "ctrl0"), enStopped("cancel the stream", nil),
		stays("while a disk is downloaded", "disk0", enFiles()...), enStopped("cancel the download", nil),
		stays("until the server stops", "ctrl0"),
		tnGet("the server starts again", "admin", mgOne("{{job}}", ""), 200).enWait(enQuiet).tnBefore(func(t testing.TB, s *Side) {
			s.Restart(t)
			enOver(enSoon)(t, s)
		}),
		tnSend("retry after the restart", "admin", "POST", mgOne("{{job}}", "/retry"), nil, 200).enWait(enQuiet).tnBefore(l.with(nil)),
	)
}

func enSSHFS() []Step {
	l := newENLab()
	over := func(more ...any) []any {
		return append([]any{"transferMode", "sshfs", "tempStorage", "/mnt/big"}, more...)
	}
	run := func(name string, disks []string, body []any, change func(*enLab)) Step {
		return enRun(l, name, disks, nil, over(body...), change)
	}
	with := func(part string, answer SSHReply) func(*enLab) {
		return func(l *enLab) { l.shell = map[string]SSHReply{part: answer} }
	}
	stays := enStays(l, run("while a disk is converted", enOne, enFiles(), func(l *enLab) { l.stays = "sshfs0" })).enWith(enSession())
	return enRules(append([]*Rewrite{enReadsTwice()}, enEnded()), enCold(l),
		run("to block and file storage over sshfs", enTwo, []any{"disks", list{obj{"index": 1, "targetStorage": "files"}}}, nil),
		run("from descriptors", enOne, nil, with("-flat.vmdk' && echo EXISTS", SSHReply{Output: "MISSING\n"})),
		run("without a file of the disk", enOne, nil, with("test -f ", SSHReply{Output: "MISSING\n"})),
		run("without a link of the datastore", enOne, nil, with("readlink -f", SSHReply{Code: 1})),
		run("a mount that fails", enOne, nil, with("sshfs -o ", SSHReply{Output: "read: Connection reset by peer", Code: 1})),
		run("a mount of an empty datastore", enOne, nil, with("ls \"", SSHReply{})),
		run("a host with another key", enOne, nil, with("IdentitiesOnly=yes", SSHReply{Output: "Host key verification failed.", Code: 255})),
		run("without sshfs", enOne, nil, with("which sshfs", SSHReply{Code: 1})),
		run("without sshpass", enOne, nil, with("which sshpass", SSHReply{Code: 1})),
		run("to a folder that cannot be written", enOne, nil, with("test -w", SSHReply{Output: "FAIL\n"})),
		run("a stream over sshfs that fails", enOne, nil, func(l *enLab) {
			l.exits["sshfsblk0"] = "1"
			l.shell = map[string]SSHReply{"grep -v '/100%'": {Output: "dd: error reading: Input/output error"}}
		}),
		run("a conversion over sshfs that fails", enOne, enFiles(), func(l *enLab) {
			l.exits["sshfs0"] = "1"
			l.shell = map[string]SSHReply{"grep -v '/100%'": {}}
		}),
		stays, enStopped("cancel the conversion", nil),
		run("without SSH to the host", enOne, nil, nil).tnBefore(func(t testing.TB, s *Side) {
			tnSQL(`UPDATE "Connection" SET "sshEnabled" = false WHERE id = 'vsource001'`)(t, s)
			l.machine("vm-10", enProps("web", enOne))
			l.with(nil)(t, s)
		}),
	)
}

func enLive() []Step {
	l := newENLab()
	run := func(name string, disks []string, body []any, change func(*enLab)) Step {
		return enRun(l, name, disks, enOn, append([]any{"migrationType", "live", "transferMode", "auto"}, body...), change)
	}
	stays := enStays(l, run("while a clone is streamed", enOne, nil, func(l *enLab) { l.stays = "ctrl0" }))
	return enRules(append(enOwnSnapshot(), enEnded()), enCold(l),
		run("live to block and file storage", enTwo, []any{"disks", list{obj{"index": 1, "targetStorage": "files"}}, "startAfterMigration", true}, nil),
		run("a snapshot that fails", enOne, nil, func(l *enLab) {
			l.faults["CreateSnapshot_Task"] = hyFault("The disk is independent", "SnapshotFault")
		}).enWith(enDrop("vsphere", `<urn:pathSet>snapshot</urn:pathSet></urn:propSet>`, "Go looks whether the failed attempt left a snapshot.")),
		run("a clone that fails", enOne, nil, func(l *enLab) {
			l.exits["clone0"] = "1"
			l.shell = map[string]SSHReply{"clone0.stderr\" 2>/dev/null": {Output: "Failed to lock the file"}}
		}),
		run("a clone that cannot be removed", enOne, nil, func(l *enLab) { l.exits["esxiclean"] = "1" }),
		run("a download of a clone that fails", enOne, enFiles(), func(l *enLab) { l.exits["disk0"] = "1" }),
		run("a machine that stays on after a live copy", enOne, nil, func(l *enLab) {
			l.faults["PowerOffVM_Task"] = hyFault("The host is busy", "InvalidState")
		}),
		stays, enStopped("cancel the live copy", nil),
	)
}

func enBoot() []Step {
	l := newENLab()
	run := func(name string, disks []string, machine []string, body []any, change func(*enLab)) Step {
		s := enRun(l, name, disks, machine, append([]any{"migrationType", "sshfs_boot"}, body...), change)
		s.Wait = enOver(10 * enSoon) // it waits eight seconds for the machine
		return s
	}
	stays := enStays(l, run("while the disks are mirrored", enOne, nil, nil, func(l *enLab) { l.stays = "sshfs-disk0" }))
	halted := []*Rewrite{
		enDrop("ssh", `^aa-enforce `, "Go puts AppArmor back after a failure too."),
		enDrop("proxmox", `/qemu/500/status/(stop|current)"`, enHalts),
	}
	const offline = "Nothing boots, so the disks are copied while the machine is off. Go then sets how it boots, as after any copy. Node leaves that out."
	copied := []*Rewrite{enDrop("proxmox", `"body":\{"boot":\["order=`, offline), enDrop("database.migration_jobs.added.logs", `"msg":"(Configuring VM \(boot order|VM configuration complete)`, offline)}
	return enRules(append([]*Rewrite{enDrop("ssh", `^test -f '\S+ 1 of [^']+>-ds2/`, "Go makes sure that the node sees every disk before a machine boots from them. Node looks at the first alone."),
		enDrop("ssh", `^\(set -C; : > '.*&& echo NEW$`, "Go never writes over an image that is there already. Node does not look."),
		{Place: "ssh", Match: regexp.MustCompile(`^echo 'info block(-jobs)?' \| qm monitor 500 2>&1$`), With: "<look at the disks>", Why: "Go makes sure at the end that each disk moved to its new place. Node looks whether its job is gone, which it also is after a failure."}}, enEnded(), enChecksFirst()), enCold(l),
		run("boot from the source", enTwo, enOn, []any{"disks", list{obj{"index": 1, "targetStorage": "files"}}}, nil),
		run("boot a machine with UEFI", enTwo, []string{"config.firmware", "efi"}, enFiles(), nil),
		run("boot through qemu-nbd", enOne, nil, nil, func(l *enLab) {
			l.shell = map[string]SSHReply{"timeout 10 qemu-img info": {Output: "Permission denied", Code: 1}}
		}).enWith(copied...),
		run("copy because nothing boots", enOne, nil, nil, func(l *enLab) {
			l.shell = map[string]SSHReply{"timeout 10 qemu-img info": {Output: "Permission denied", Code: 1}, "which qemu-nbd": {Code: 1}}
		}).enWith(copied...),
		run("a mirror that does not start", enOne, nil, nil, func(l *enLab) {
			l.shell = map[string]SSHReply{"echo 'drive_mirror": {Output: "Error: Could not open '/dev/pve/vm-500-disk-0'"}}
		}).enWith(halted...).cnAlso("database.migration_jobs.added.0.logs.39", enHalts),
		stays, tnSend("cancel the mirrors", "admin", "POST", mgOne("{{job}}", "/cancel"), nil, 200).enWait(10*enSoon).enWith(halted...).
			enWith(enDrop("ssh", `info block-jobs`, enAtOnce)).cnAlso("database.migration_jobs.added.0.logs.38", enHalts),
	)
}
