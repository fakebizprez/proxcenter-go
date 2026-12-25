package harness

import (
	"testing"
	"time"
)

func init() {
	scenarios["engine-warm-xen"] = enWarmXen()
	scenarios["engine-warm-xen-undo"] = enWarmXenUndoes()
	scenarios["engine-warm-xen-stops"] = enWarmXenStops()
}

// warmly migrates the machine of the pool while it runs.
func (p *enPool) warmly(name, source string, body []any, change func(*enPool)) Step {
	s := p.from(name, source, append([]any{"migrationType", "warm"}, body...), nil)
	s.Before = func(t testing.TB, side *Side) {
		p.with(func(p *enPool) {
			p.enLab.warmed(nil)(p.enLab)
			p.power = "Running"
			if change != nil {
				change(p)
			}
		})(t, side)
		tnSQL(enSeen)(t, side)
	}
	return s
}

func (p *enPool) warmSteps() []Step {
	return enStage(p.proxmox, p.warmGuest, p.serve, hySource("xen", "xcpng", "xapi", "{{pool}}", true), hySource("xo", "xcpng", "", "{{pool}}/", true), func(_ testing.TB, s *Side) {
		s.SSH.ReplyWith(p.warmNode)
		s.SSH.Together(enScans)
		s.SSH.Decodes()
		enWarmMask(s)
	})
}

func enWarmXen() []Step {
	p := newENPool()
	windows := enXenShell()
	return enRules(append(append(enWarmXenRules(), enWarmLines(enWarmZeros)), enEnded()), p.warmSteps(),
		p.warmly("a Linux of a pool", "xen", []any{"startAfterMigration", true, "vlanTag", 7}, func(p *enPool) { p.disks = 2 }),
		p.warmly("a Windows of a pool", "xen", []any{"targetStorage", "san"}, func(p *enPool) {
			windows(p)
			p.disks, p.warm.log, p.cbt["OpaqueRef:0d0"] = 2, enWarmWindows, true
		}),
		p.warmly("a Windows that cannot be converted", "xen", nil, func(p *enPool) {
			windows(p)
			p.exits["/exit"], p.warm.log = "1", `{"message":"virt-v2v-in-place: error: no space left on device","type":"error"}`+"\n"
			p.warm.fills = true
			p.vm = obj{"other_config": obj{"base_template_name": "Windows Server 2019 (64-bit)"}, "guest_metrics": "OpaqueRef:NULL", "VTPMs": list{"OpaqueRef:t1"}, "HVM_boot_params": obj{"firmware": "uefi"}}
		}),
		p.warmly("a storage without changed block tracking", "xen", []any{"convertGuest", false}, func(p *enPool) { p.store = "iso"; p.disks = 2 }),
		p.warmly("changes that the pool cannot tell", "xen", nil, func(p *enPool) {
			p.broken["VDI.list_changed_blocks"] = list{"VDI_NO_CBT_METADATA", "OpaqueRef:a1d0"}
			p.used = 1
		}),
	)
}

func enWarmXenUndoes() []Step {
	p := newENPool()
	broken := func(name, method string, fault ...any) Step {
		return p.warmly(name, "xen", nil, func(p *enPool) { p.broken[method] = list(fault) })
	}
	shell := func(name string, pairs ...any) Step {
		return p.warmly(name, "xen", nil, func(p *enPool) { enShell(pairs...)(p.enLab) })
	}
	return enRules(append(enWarmXenRules(), enEnded()), p.warmSteps(),
		p.warmly("a machine without disks", "xen", nil, func(p *enPool) { p.disks = 0 }),
		p.warmly("to file storage", "xen", []any{"targetStorage", "files"}, nil),
		p.warmly("an old pool", "xen", nil, func(p *enPool) {
			p.hosts = obj{"software_version": obj{"product_brand": "XenServer", "product_version": "7.1.0"}}
		}),
		p.warmly("a pool without NBD", "xen", nil, func(p *enPool) { p.nets = list{} }),
		shell("a node without tools", "command -v nbdkit >/dev/null", SSHReply{Output: "nbdkit=ok\nnbdkit-nbd-plugin=missing\nnbd-client=ok\nnbdinfo=missing\nnbd-module=ok\n"}),
		broken("tracking that cannot be switched on", "VDI.enable_cbt", "SR_OPERATION_NOT_SUPPORTED", "OpaqueRef:sr1"),
		p.warmly("a machine that cannot be created", "xen", nil, func(p *enPool) {
			p.refuse = map[string]any{"POST /nodes/pve1/qemu": PVERefusal{500, "storage is full"}}
		}),
		broken("a snapshot that fails", "task Async.VM.snapshot", "SR_BACKEND_FAILURE_44", "", "There is insufficient space"),
		broken("no address for the blocks", "VDI.get_nbd_info", "VDI_INCOMPATIBLE_TYPE", "OpaqueRef:a1d0"),
		shell("a reader that cannot be attached", "modprobe nbd max_part=0", SSHReply{Output: "NBD_ALLOC_FAILED: E: busy\n", Code: 1}, "tail -n 40", SSHReply{Output: "nbdkit: error: session_id=OpaqueRef:session refused\n"}),
		shell("a copy that fails", "set -e\ndd if=", SSHReply{Output: "dd: error reading '/dev/nbd0': Input/output error\n", Code: 1}),
		p.warmly("a snapshot that stays", "xen", nil, func(p *enPool) {
			p.broken["VM.destroy"] = list{"OPERATION_NOT_ALLOWED", "busy"}
			enShell("set -e\ndd if=", SSHReply{Output: "dd: error\n", Code: 1})(p.enLab)
		}),
		p.warmly("an attachment that Proxmox refuses", "xen", nil, func(p *enPool) {
			p.refuse = map[string]any{"PUT /config": PVERefusal{500, "can't lock file"}}
		}),
	)
}

func enWarmXenStops() []Step {
	p := newENPool()
	stays := func(name string) Step {
		s := p.warmly(name, "xen", nil, func(p *enPool) { p.warm.stays = 1 })
		s.Save, s.Wait = map[string]string{"job": "data.jobId"}, p.untilStays
		return s
	}
	files := obj{"storage": "files", "maxSec": 3600}
	const runs = `test_state->>'phase' = 'running' AND test_state->'overlayBytes' IS NOT NULL`
	return enRules(append(append(enWarmXenRules(), enOverlays("ssh", "proxmox", enOverlaysNow, enOverlaysBefore)...), enEnded()), p.warmSteps(),
		stays("while a disk is copied"),
		tnSend("cancel the copy", "admin", "POST", mgOne("{{job}}", "/cancel"), nil, 200).enWait(enQuiet),
		p.warmly("a Windows that waits", "xen", []any{"cutoverMode", "manual"}, func(p *enPool) {
			enXenShell()(p)
			p.warm.log = enWarmWindows
		}).enHolds(),
		enTestOf("test it", files, runs),
		tnSend("stop the test", "admin", "DELETE", mgOne("{{job}}", "/test"), nil, 200).tnWaits(enUntil(enTestOver)),
		enCutover("cut over after the test", obj{}).tnBefore(func(testing.TB, *Side) { time.Sleep(32 * time.Second) }),
		stays("until the server stops"),
		tnGet("the server starts again", "admin", mgOne("{{job}}", ""), 200).enWait(enQuiet).tnBefore(func(t testing.TB, s *Side) {
			s.Restart(t)
			enOver(enQuiet)(t, s)
		}),
		tnSend("retry after the restart", "admin", "POST", mgOne("{{job}}", "/retry"), nil, 200).enWait(enQuiet).tnBefore(p.with(func(p *enPool) {
			p.enLab.warmed(nil)(p.enLab)
			p.power = "Running"
		})),
	)
}
