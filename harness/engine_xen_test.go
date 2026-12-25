package harness

import (
	"regexp"
	"testing"
)

func init() {
	scenarios["engine-xen-cold"] = enXen()
	scenarios["engine-xen-undo"] = enXenUndoes()
	scenarios["engine-xen-stops"] = enXenStops()
}

var enXenWindows = obj{"other_config": obj{"base_template_name": "Windows Server 2019 (64-bit)"}, "guest_metrics": "OpaqueRef:NULL"}

// What virt-win-reg finds in a Windows with the tools of Xen.
const enXenRegistry = `[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Services\xenbus]
[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Services\xenvbd]
[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\Class\{4d36e97d-e325-11ce-bfc1-08002be10318}]
"UpperFilters"=hex(7):58,00,45,00,4e,00,46,00,49,00,4c,00,54,00,00,00,00,00
[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\Class\{4d36e97e-e325-11ce-bfc1-08002be10318}]
"LowerFilters"=hex(7):58,00,45,00,4e,00,46,00,49,00,4c,00,54,00,00,00,70,00,00,00,00,00
XENPV-EXIT=0
`

func enXenShell(more ...any) func(*enPool) {
	return func(p *enPool) {
		p.vm = enXenWindows
		p.shell = map[string]SSHReply{"virt-win-reg --format": {Output: enXenRegistry}, "virt-win-reg --merge": {Output: "XENPV-MERGED\n"}}
		for i := 0; i < len(more); i += 2 {
			p.shell[more[i].(string)] = more[i+1].(SSHReply)
		}
	}
}

func enXen() []Step {
	p := newENPool()
	disks := func(n int, vm obj) func(*enPool) {
		return func(p *enPool) {
			if p.disks = n; vm != nil {
				p.vm = vm
			}
		}
	}
	return enRules(append(enXenRules(), enEnded()), p.steps(),
		p.from("a Linux of a pool", "xen", []any{"startAfterMigration", true, "vlanTag", 7}, disks(2, nil)),
		p.from("a Linux of a pool to file storage", "xen", enFiles("tempStorage", "/mnt/big/"), disks(2, obj{"HVM_boot_params": obj{"firmware": "uefi"}, "snapshots": list{"OpaqueRef:s1"}, "VTPMs": list{"OpaqueRef:t1"}})),
		p.from("a Windows of a pool", "xen", nil, func(p *enPool) { enXenShell()(p); p.disks = 2 }),
		p.from("a Windows of a pool to file storage", "xen", enFiles(), enXenShell()),
		p.from("a Windows that was not shut down", "xen", nil, enXenShell("virt-win-reg --merge", SSHReply{Output: "read-only file system", Code: 1}, "XENPV-NOROOT", SSHReply{Output: "XENPV-UNLOCK=hiberfile\nXENPV-PROBE=0\n"})),
		p.from("a Windows without tools", "xen", nil, enXenShell("virt-win-reg --format", SSHReply{Output: "XENPV-EXIT=0\n"})),
		p.from("a Windows that cannot be read", "xen", nil, enXenShell("virt-win-reg --format", SSHReply{Output: "XENPV-EXIT=1\n"})),
		p.from("to qcow2 on shared block storage", "xen", []any{"targetStorage", "san", "convertDisksToQcow2", true}, nil),
		p.from("a machine of Xen Orchestra", "xo", []any{"cpuType", "host", "macPolicy", "regenerate"}, disks(2, nil)),
		p.from("a machine of Xen Orchestra with UEFI", "xo", enFiles(), disks(1, obj{"boot": obj{"firmware": "uefi"}, "$snapshots": list{"s1"}})),
	)
}

func enXenUndoes() []Step {
	p := newENPool()
	shell := func(name string, body []any, part string, answer SSHReply) Step {
		return p.from(name, "xen", body, func(p *enPool) { p.shell = map[string]SSHReply{part: answer} })
	}
	refused := func(name, call, message string) Step {
		return p.from(name, "xen", nil, func(p *enPool) { p.refuse = map[string]any{call: PVERefusal{500, message}} })
	}
	return enRules(append(enXenRules(), enEnded()), p.steps(),
		p.from("a pool that refuses the password", "xen", nil, func(p *enPool) {
			p.broken["session.login_with_password"] = list{"SESSION_AUTHENTICATION_FAILED", "root", "Authentication failure"}
		}),
		p.from("a machine that is gone", "xen", []any{"sourceVmId", "u-none"}, nil),
		p.from("a machine that runs", "xen", nil, func(p *enPool) { p.power = "Running" }),
		p.from("a machine without disks", "xen", nil, func(p *enPool) { p.disks = 0 }),
		shell("a node that does not answer", nil, "echo ok", SSHReply{Error: "down", Code: 1}),
		p.from("no room on the storage", "xen", nil, func(p *enPool) { p.refuse = map[string]any{"GET /storage/local-lvm/status": obj{"avail": 1000}} }),
		refused("a machine that cannot be created", "POST /nodes/pve1/qemu", "storage is full"),
		p.from("a download that fails", "xen", nil, func(p *enPool) {
			p.exits["disk0"] = "22"
			p.shell = map[string]SSHReply{".stats' 2>/dev/null": {Output: "curl: (22) The requested URL returned error: 500\n" + `{"speed":10,"size":0,"time":1.5,"http_code":500}`}}
		}),
		p.from("a download that fills the folder", "xen", nil, func(p *enPool) {
			p.exits["disk0"] = "23"
			p.shell = map[string]SSHReply{"df -Pk": {Output: "40960\n"}}
		}),
		shell("a download of nothing", nil, ".vhd' 2>/dev/null || echo 0", SSHReply{Output: "0\n"}),
		shell("a download that does not start", nil, "nohup bash -c", SSHReply{Output: "bash: no", Code: 1}).enWith(enDrop("ssh", `^rm -f '[^']*\.vhd' .*\.curlrc'$`, "Go removes the file with the session of the pool also when curl did not start.")),
		shell("a volume that cannot be made", nil, "pvesm alloc", SSHReply{Output: "no space left", Code: 1}),
		shell("a conversion to a volume that fails", nil, "CONVERT_OK", SSHReply{Output: "qemu-img: error while writing", Code: 1}).enWith(enFreed()...),
		shell("a conversion to a file that fails", enFiles("tempStorage", "/mnt/big"), "CONVERT_OK", SSHReply{Output: "qemu-img: error while writing", Code: 1}),
		shell("an image on another file system", enFiles(), "ADOPT_OK", SSHReply{Code: 1}),
		p.from("an attachment that Proxmox refuses", "xen", nil, func(p *enPool) {
			p.refuse = map[string]any{"PUT /config": PVERefusal{500, "can't lock file"}}
		}).enWith(enFreed()...),
		p.from("a disk that Xen Orchestra does not have", "xo", nil, func(p *enPool) { p.disks = 1; p.broken["vms/u-web"] = list{} }),
	)
}

func enXenStops() []Step {
	p := newENPool()
	stays := func(name string) Step {
		s := p.from(name, "xen", nil, func(p *enPool) { p.stays = "disk0" })
		s.Wait, s.Save = p.untilStays, map[string]string{"job": "data.jobId"}
		return s
	}
	return enRules(append(enXenRules(), enEnded()), p.steps(),
		stays("while a disk is downloaded"),
		enStopped("cancel the download", nil).enWith(&Rewrite{Place: "database.migration_jobs.added.logs", Match: regexp.MustCompile(`"level":"error","msg":"Migration failed: Migration cancelled"`), With: `"level":"warn","msg":"Migration cancelled"`, Why: enCancelled}),
		stays("until the server stops"),
		tnGet("the server starts again", "admin", mgOne("{{job}}", ""), 200).enWait(enQuiet).tnBefore(func(t testing.TB, s *Side) {
			s.Restart(t)
			enOver(enSoon)(t, s)
		}),
		tnSend("retry after the restart", "admin", "POST", mgOne("{{job}}", "/retry"), nil, 200).enWait(enQuiet).tnBefore(p.with(nil)),
	)
}

const enXenSecret = "Go brings the password or session of the pool to the node as input, into a file of root. Node has it in the command, which every user of the node can read."

func enXenRules() []*Rewrite {
	return []*Rewrite{
		{Place: "ssh", Match: regexp.MustCompile(`(?s)^(rm -f [^;]*; )\(umask 077; printf '%s\\n' '(.*?)' > ('[^']*')\); (nohup )`), With: "umask 077; cat > $3\n<<\n$2\n" + Split + "$1$4", Why: enXenSecret},
	}
}
