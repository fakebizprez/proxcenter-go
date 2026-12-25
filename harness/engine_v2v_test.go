package harness

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func init() {
	scenarios["engine-v2v-vcenter"] = enVCenter()
	scenarios["engine-v2v-live"] = enVCenterLive()
	scenarios["engine-v2v-undo"] = enVCenterUndoes()
	scenarios["engine-v2v-stops"] = enVCenterStops()
	scenarios["engine-v2v-roots"] = enRoots()
	scenarios["engine-v2v-esxi"] = enDirect()
	scenarios["engine-v2v-nutanix"] = enNutanix()
	scenarios["engine-v2v-hyperv"] = enHyperV()
}

// enV2V is what the lab knows of virt-v2v and its sources.
type enV2V struct {
	files    []string // that virt-v2v writes
	log, xml string
	free     string // number of the next free machine
	quiesced string
	exported int // disks in an export, that of the machine when 0
}

const (
	enLinuxLog = "[   0.0] Setting up the source: -i disk\n[   1.0] Opening the source\n[  10.0] Inspecting the source\n[  20.0] Converting Debian GNU/Linux 11 (debian11) to run on KVM\nvirt-v2v: This guest has virtio drivers installed.\n[  50.0] Copying disk 1/1\n[  90.0] Creating output metadata\n[  91.0] Finishing off\n"
	enWinLog   = "[   0.0] Setting up the source\n[  20.0] Converting Windows Server 2019 Standard (win2k19) to run on KVM\n[  50.0] Copying disk 1/2\n[  70.0] Copying disk 2/2\n[  91.0] Finishing off\n"
	enLinuxXML = `<?xml version='1.0' encoding='utf-8'?><domain type='kvm'><name>web.vmdk</name><memory unit='KiB'>1048576</memory><vcpu>1</vcpu><os><type arch='x86_64'>hvm</type></os><devices><disk type='file' device='disk'><source file='/x/web-sda'/></disk><interface type='network'><source network='default'/><model type='virtio'/></interface></devices></domain>`
	enWinXML   = `<domain type='kvm'><name>web</name><metadata><libosinfo:os id='http://microsoft.com/win/2k19'/></metadata><memory unit='MiB'>4096</memory><vcpu>2</vcpu><os firmware='efi'><type>hvm</type></os><devices><disk type='file' device='disk'><source file='/x/web-sda'/></disk><disk type='file' device='disk'><source file='/x/web-sdb'/></disk><interface type='bridge'><mac address='52:54:00:00:00:01'/><source bridge='br0'/><model type='e1000'/></interface></devices></domain>`
)

// lease answers for the exports of a vCenter. It is false for other calls.
func (l *enLab) lease(w http.ResponseWriter, r *http.Request, method, body string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	inner := ""
	switch {
	case method == "ExportVm" || method == "ExportSnapshot":
		l.leases++
		inner = fmt.Sprintf(`<%[1]sResponse><returnval type="HttpNfcLease">lease-%[2]d</returnval></%[1]sResponse>`, method, l.leases)
	case strings.HasPrefix(method, "HttpNfcLease"):
		inner = "<" + method + "Response/>"
	case strings.Contains(body, "<urn:type>HttpNfcLease</urn:type>"):
		urls := ""
		for i := range max(l.v2v.exported, 1) {
			urls += fmt.Sprintf(`<deviceUrl><key>/vm/%[1]d</key><importKey>/web/%[1]d</importKey><url>https://*/nfc/52-1/disk-%[1]d.vmdk</url><sslThumbprint></sslThumbprint><disk>true</disk><targetId>disk-%[1]d.vmdk</targetId><fileSize>%[2]d</fileSize></deviceUrl>`, i, (1-min(i, 1))*1048576)
		}
		urls += `<deviceUrl><key>/vm/nvram</key><url>https://*/nfc/52-1/web.nvram</url><disk>false</disk><targetId>web.nvram</targetId></deviceUrl>`
		inner = `<RetrievePropertiesExResponse><returnval><objects><obj type="HttpNfcLease">` + hyMatch(`<urn:obj type="HttpNfcLease">([^<]*)<`, body) + `</obj><propSet><name>info</name><val xsi:type="HttpNfcLeaseInfo">` + urls + `</val></propSet><propSet><name>state</name><val xsi:type="HttpNfcLeaseState">ready</val></propSet></objects></returnval></RetrievePropertiesExResponse>`
	case strings.Contains(body, "<urn:type>VirtualMachineSnapshot</urn:type>"):
		inner = `<RetrievePropertiesExResponse><returnval><objects><obj type="VirtualMachineSnapshot">snapshot-1</obj><propSet><name>config.quiesced</name><val xsi:type="xsd:boolean">` + l.v2v.quiesced + `</val></propSet></objects></returnval></RetrievePropertiesExResponse>`
	default:
		return false
	}
	l.add(obj{"method": r.Method, "path": r.URL.RequestURI(), "cookie": r.Header.Get("Cookie"), "action": r.Header.Get("SOAPAction"), "body": body})
	w.Header().Set("Content-Type", "text/xml")
	_, _ = io.WriteString(w, `<?xml version="1.0"?><soapenv:Envelope><soapenv:Body>`+inner+`</soapenv:Body></soapenv:Envelope>`)
	return true
}

var (
	enExit1 = regexp.MustCompile(`^cat '([^']+)' 2>/dev/null \|\| echo RUNNING$`)
	enDone  = regexp.MustCompile(`^test -f '([^']+)'\.complete && echo yes`)
	enList  = regexp.MustCompile(`^find '([^']+)' -(?:maxdepth 1 -type f -)?name "\*-sd`)
	enImage = regexp.MustCompile(`sdb|disk-001`)
)

// convert answers the commands that only a conversion has.
func (l *enLab) convert(command string) (string, bool) {
	if m := enExit1.FindStringSubmatch(command); m != nil {
		return l.look(m[1]), true
	}
	if m := enDone.FindStringSubmatch(command); m != nil {
		if l.look(m[1]) == "0\n" {
			return "yes\n", true
		}
		return "no\n", true
	}
	if m := enList.FindStringSubmatch(command); m != nil {
		out := ""
		for i, f := range l.v2v.files {
			if i == 0 || strings.Contains(command, "maxdepth") {
				out += m[1] + "/" + f + "\n"
			}
		}
		return out, true
	}
	has, starts := func(part string) bool { return strings.Contains(command, part) }, func(part string) bool { return strings.HasPrefix(command, part) }
	switch {
	case has("ntfs-3g/"), has("virt-v2v --help"):
		return "yes\n", true
	case starts("tail -c 4000 "), starts("cat ") && has("/v2v.log' 2>/dev/null"):
		return l.v2v.log, true
	case starts("cat ") && has("/*.xml"):
		return l.v2v.xml, true
	case starts("du -sb "):
		return "1048576\n", true
	case starts("which ") && has("&& echo ok"):
		return "/usr/bin/virt-customize\nok\n", !has("|| echo missing")
	case has("|| echo missing") && starts("which "):
		return "ok\n", true
	case has("ep-0=open"):
		return "ep-0-resolve=ok\nep-0=open\n", true
	case starts("perl "):
		size := 67108864
		if has("disk-1.vmdk") {
			size /= 2
		}
		return fmt.Sprintf("size=1048576 pos=1048576 position=%[1]d capacity=%[1]d eos=1\n", size), true
	case starts("stat -c '%s' "):
		return "1048576\n", true
	case starts("ls -1 "):
		return strings.Join(l.v2v.files, "\n") + "\n", true
	case has("guestfish --rw"):
		return "EFI_FALLBACK_FIXED:/x/web-sda:/dev/sda2\n", true
	case has("mountpoint -q"):
		return "not_mounted\n", true
	case starts("test -f ") && has("echo yes"):
		return "yes\n", true
	case has("echo KEYGEN_OK"):
		return "KEYGEN_OK\n", true
	case starts("cat ") && has("id_rsa.pub"):
		return "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC7/x+y proxcenter-v2v\n", true
	case has("echo DEPLOYED"):
		return "DEPLOYED\n", true
	case has("echo KEYOK"), has("echo 'KEYOK'"):
		return "KEYOK\n", true
	case has("REVOKED"):
		return "REVOKED\n", true
	case starts("ssh-agent "):
		return "SSH_AUTH_SOCK=/x; export SSH_AUTH_SOCK;\nSSH_AGENT_PID=4242; export SSH_AGENT_PID;\necho Agent pid 4242;\n", true
	case starts("cat ") && has("v2v-agent-"):
		return "4242", true
	case starts("qemu-img info --output=json") && has("-sd"), starts("qemu-img info --output=json") && has("/disk-00"):
		format, size := "qcow2", 67108864
		if !has("/mnt/files") {
			format = "raw"
		}
		if enImage.MatchString(command) {
			size /= 2
		}
		return fmt.Sprintf(`{"virtual-size": %d, "filename": "x", "format": "%s"}`, size, format), true
	}
	return "", false
}

// enVC has the lab at vsource001 as a vCenter.
func enVC(l *enLab, more ...func(testing.TB, *Side)) []Step {
	return enCold(l, append(more, tnSQL(`UPDATE "Connection" SET "baseUrl" = '{{vsphere}}/vc', sub_type = 'vcenter', "sshEnabled" = false WHERE id = 'vsource001'`))...)
}

var enWinProps = []string{"config.guestId", enWindows, "config.guestFullName", "Microsoft Windows Server 2019 (64-bit)", "config.firmware", "efi"}

func enWinLab(l *enLab) {
	l.v2v.files, l.v2v.log, l.v2v.xml, l.v2v.exported = []string{"web-sda", "web-sdb"}, enWinLog, enWinXML, 2
}

func enVCenter() []Step {
	l := newENLab()
	split := []any{"nfcConcurrency", 1, "disks", list{obj{"index": 1, "targetStorage": "files", "ssd": true}}}
	return enRules(append(slices.Concat(enExports("nutanix"), enSilent(enAdded), enNames()), enEnded()), enVC(l),
		enRun(l, "a Linux to block storage", enOne, nil, []any{"startAfterMigration", true, "vlanTag", 7}, nil),
		enRun(l, "a Linux to file storage", enOne, nil, enFiles("tempStorage", "/mnt/big"), nil),
		enRun(l, "a Windows with two disks on two storages", enTwo, enWinProps, split, enWinLab),
		enRun(l, "a Windows with two disks on file storage", enTwo, enWinProps, enFiles("nfcConcurrency", 1), enWinLab),
		enRun(l, "a Windows without the driver for SCSI", enTwo, enWinProps, []any{"nfcConcurrency", 1}, func(l *enLab) {
			enWinLab(l)
			l.shell = map[string]SSHReply{"virt-v2v --help": {Output: "no\n"}, "which virt-customize": {Code: 1}, "guestfish >/dev/null": {Output: "missing\n"}}
		}),
		enRun(l, "without conversion", enTwo, enWinProps, []any{"convertGuest", false, "nfcConcurrency", 1}, func(l *enLab) {
			l.v2v.files, l.v2v.exported = []string{"disk-000.raw", "disk-001.raw"}, 2
		}).enWith(enGone()),
		enRun(l, "without conversion to file storage", enOne, nil, enFiles("convertGuest", false), func(l *enLab) { l.v2v.files = []string{"disk-000.qcow2"} }).enWith(enGone()),
		enRun(l, "without a disk", enTwo, nil, []any{"nfcConcurrency", 1, "disks", list{obj{"index": 1, "exclude": true}}}, func(l *enLab) {
			l.v2v.files, l.v2v.exported = []string{"web-sda", "web-sdb"}, 2
		}),
		enRun(l, "without a description of the machine", enOne, nil, nil, func(l *enLab) { l.v2v.xml = "" }),
	)
}

func enVCenterLive() []Step {
	l := newENLab()
	live := []any{"migrationType", "live"}
	windows := append([]string{"runtime.powerState", enPower("poweredOn")}, enWinProps...)
	return enRules(slices.Concat(enExports("v2v-home", "nutanix"), enSilent(enAdded), enNames(), enRandom(), enOwnSnapshot()), enVC(l),
		enRun(l, "a Linux that runs", enOne, enOn, live, nil),
		enRun(l, "a Linux that is off", enOne, nil, live, nil),
		enRun(l, "a Windows that runs", enOne, windows, live, nil),
		enRun(l, "a Windows that did not hold still", enOne, windows, live, func(l *enLab) { l.v2v.quiesced = "false" }),
		enRun(l, "a Windows without tools", enOne, append([]string{"guest.toolsRunningStatus", "guestToolsNotRunning", "summary.guest.toolsRunningStatus", "guestToolsNotRunning"}, windows...), live, nil),
		enRun(l, "a snapshot that fails", enOne, enOn, live, func(l *enLab) { l.faults["CreateSnapshot_Task"] = hyFault("The datastore is full", "SnapshotFault") }).
			enWith(enDrop("vsphere", `<urn:pathSet>snapshot</urn:pathSet>`, "Go looks whether vSphere made the snapshot all the same, to remove it.")),
		enRun(l, "a conversion of a snapshot that fails", enOne, enOn, live, func(l *enLab) { l.exits["disk-0"] = "22" }),
		enRun(l, "a machine that stays on after a copy", enOne, enOn, live, func(l *enLab) { l.faults["PowerOffVM_Task"] = hyFault("The host is busy", "InvalidState") }).enWith(enGone()),
	)
}

func enVCenterUndoes() []Step {
	l := newENLab()
	shell := func(name string, body []any, part string, answer SSHReply) Step {
		return enRun(l, name, enOne, nil, body, func(l *enLab) { l.shell = map[string]SSHReply{part: answer} })
	}
	converts := func(name, log string) Step {
		return enRun(l, name, enOne, nil, nil, func(l *enLab) { l.v2v.log, l.exits["v2v.exit"] = log, "1" }).enWith(enGone())
	}
	return enRules(append(slices.Concat(enExports("v2v-home", "nutanix"), enSilent(enAdded), enNames()), enEnded()), enVC(l),
		shell("a node that does not answer", nil, "echo ok", SSHReply{Error: "down", Code: 1}),
		shell("without virt-v2v", nil, "which virt-v2v", SSHReply{Code: 1}),
		enRun(l, "an export that is refused", enOne, nil, nil, func(l *enLab) { l.faults["ExportVm"] = hyFault("The machine is on", "InvalidPowerState") }),
		shell("a host that the node cannot reach", nil, "ep-0=open", SSHReply{Output: "ep-0-resolve=ok\nep-0=closed\n"}),
		enRun(l, "a download that fails", enOne, nil, nil, func(l *enLab) {
			l.exits["disk-0"] = "22"
			l.shell = map[string]SSHReply{".ctrl.err' 2>/dev/null": {Output: "curl: (22) The requested URL returned error: 503"}}
		}),
		shell("a download that is too small", nil, "perl ", SSHReply{Output: "size=200 pos=200 position=0 capacity=0 eos=0\n"}),
		converts("a conversion that fails", "[   1.0] Opening the source\nvirt-v2v: error: libguestfs error: could not create appliance\n"),
		converts("a Windows that was not shut down", "[   1.0] Opening the source\nvirt-v2v: error: filesystem was mounted read-only. Windows Hibernation or Fast Restart\n"),
		converts("a machine with broken packages", "dpkg: unrecoverable fatal error, aborting:\n"),
		enRun(l, "a disk without a system", enOne, nil, nil, func(l *enLab) {
			l.v2v.log, l.exits["v2v.exit"] = "virt-v2v: error: No root device found in this operating system image.\n", "1"
			l.shell = map[string]SSHReply{"inspect-probe.done' 2>/dev/null": {Output: "done\n"}, "cat '": {}, "inspect-probe.txt' 2>/dev/null": {Output: "fs /dev/sda2\nroot /dev/sda2 Windows/etc/bin/\ndir /dev/sda2 /etc\ndir /dev/sda2 /bin\nfile /dev/sda2 /etc/hosts\npath /dev/sda2 /windows /Windows dir\nend\n"}, "v2v.log' 2>/dev/null": {Output: "virt-v2v: error: No root device found in this operating system image.\n"},
				"disk-0.vmdk.ctrl.exit' 2>/dev/null": {Output: "0\n"}, "v2v.exit' 2>/dev/null": {Output: "1\n"}}
		}).enWith(enGone()),
		enRun(l, "a conversion without disks", enOne, nil, nil, func(l *enLab) { l.v2v.files = nil }),
		enRun(l, "a machine that cannot be created", enOne, nil, nil, func(l *enLab) {
			l.refuse = map[string]any{"POST /nodes/pve1/qemu": PVERefusal{500, "storage is full"}}
		}),
		enRun(l, "a number that is taken", enOne, nil, []any{"targetVmid", 777}, func(l *enLab) {
			l.v2v.free = "777"
			l.refuse = map[string]any{"POST /nodes/pve1/qemu": PVERefusal{500, "unable to create VM 777 - VM 777 already exists on node 'pve1'"}}
		}),
		shell("a volume that cannot be made", nil, "pvesm alloc", SSHReply{Output: "no space left", Code: 1}),
		shell("a copy to the volume that fails", nil, "qemu-img convert -n", SSHReply{Output: "qemu-img: error while writing", Code: 1}).enWith(enFreed()...),
		enRun(l, "a copy that cannot be read", enOne, nil, nil, func(l *enLab) {
			l.shell = map[string]SSHReply{"dd if='/dev/pve/vm-500-disk-0'": {Output: "R0 ERR input/output error\n"}}
		}).enWith(enFreed()...),
		shell("an image that is damaged", enFiles(), "qemu-img check", SSHReply{Output: "{\"corruptions\": 3}\nQEMU_IMG_CHECK_RC=2\n"}),
		enRun(l, "an attachment that Proxmox refuses", enOne, nil, nil, func(l *enLab) {
			l.refuse = map[string]any{"PUT /config": PVERefusal{500, "can't lock file"}}
		}).enWith(enFreed()...),
		enRun(l, "a disk count that differs", enTwo, nil, []any{"nfcConcurrency", 1, "disks", list{obj{"index": 1, "targetStorage": "files"}}}, func(l *enLab) { l.v2v.exported = 2 }),
	)
}

func enVCenterStops() []Step {
	l := newENLab()
	stays := func(name, part string, body ...any) Step {
		return enStays(l, enRun(l, name, enOne, nil, body, func(l *enLab) { l.stays = part }))
	}
	return enRules(slices.Concat(enExports("v2v-home", "nutanix"), enSilent(enAdded, enRemoved, "body.data.logs"), enNames()), enVC(l),
		stays("while a disk is downloaded", "disk-0"), enStoppedV2V("cancel the download", true).
			enWith(&Rewrite{Place: "database.migration_jobs.added", Match: regexp.MustCompile(`"transfer_speed":"0\.0 MB/s[^"]*"`), With: `"transfer_speed":null`, Why: enAtOnce}),
		stays("while a guest is converted", "v2v.exit"), enStoppedV2V("cancel the conversion", true).enWith(enGone()),
		stays("until the server stops", "v2v.exit"),
		tnGet("the server starts again", "admin", mgOne("{{job}}", ""), 200).tnBut("body.data.logCount", enNoFile).enWait(enQuiet).tnBefore(func(t testing.TB, s *Side) {
			s.Restart(t)
			enOver(enSoon)(t, s)
		}),
		tnSend("retry after the restart", "admin", "POST", mgOne("{{job}}", "/retry"), nil, 200).enWait(enQuiet).tnBefore(l.with(nil)),
	)
}

const enAsks = "[   1.0] Inspecting the source\n\n***\nDual- or multi-boot operating system detected.  Choose the root filesystem\nthat contains the main operating system from the list below:\n\n [1] %s (SUSE Linux Enterprise Server 15 SP4)\n [2] %s (%s)\n\nEnter a number between 1 and 2, or 'exit': virt-v2v: error: aborted\n"

// enPicks waits until a migration asks which system to convert.
func enPicks(t testing.TB, s *Side) {
	for end := time.Now().Add(2 * time.Minute); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		var n int
		if err := s.DB.QueryRow(t.Context(), `SELECT count(*) FROM migration_jobs WHERE current_step = 'awaiting_root_choice' AND status NOT IN ('failed', 'cancelled', 'completed') AND logs::text LIKE '%Waiting up to%'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			time.Sleep(enSoon)
			return
		}
	}
	t.Errorf("%s: no migration asks", s.Name)
}

func enRoots() []Step {
	l := newENLab()
	asks := func(name, second, says string, body ...any) Step {
		return enRun(l, name, enOne, nil, body, func(l *enLab) {
			l.v2v.log, l.exits["v2v.exit"] = fmt.Sprintf(enAsks, "/dev/system/root", second, says), "1"
		})
	}
	waits := func(name string) Step {
		s := asks(name, "/dev/sdb1", "Debian 11")
		s.Wait, s.Save = enPicks, map[string]string{"job": "data.jobId"}
		return s
	}
	return enRules(slices.Concat(enExports("v2v-home", "nutanix"), enSilent(enAdded, enRemoved)), enVC(l),
		asks("a system with snapshots", "btrfsvol:/dev/system/root/@/.snapshots/1/snapshot", "SUSE Linux Enterprise Server 15 SP4").enWith(enGone()),
		asks("a system that was named", "/dev/sdb1", "Debian 11", "v2vRoot", "/dev/system/other").enWith(enGone()),
		waits("two systems"),
		tnSend("choose a system", "admin", "POST", mgOne("{{job}}", "/root-choice"), obj{"root": "/dev/sdb1"}, 200).enWait(enQuiet).enWith(enGone(), enDrop("proxmox", `"/api2/json/nodes/pve1/network"`, "Go knows the address of the node already.")),
		waits("two systems again"),
		enStoppedV2V("cancel instead of a choice", false).enWith(enGone()),
	)
}

// enDirect has virt-v2v read a Windows from an ESXi host.
func enDirect() []Step {
	l := newENLab()
	windows := func(name string, body []any, change func(*enLab)) Step {
		return enRun(l, name, enOne, enWinProps, body, func(l *enLab) {
			enWinLab(l)
			l.v2v.files = []string{"web-sda"}
			if change != nil {
				change(l)
			}
		})
	}
	with := func(part string, answer SSHReply) func(*enLab) {
		return func(l *enLab) { l.shell = map[string]SSHReply{part: answer} }
	}
	stays := enStays(l, windows("while the host is read", nil, func(l *enLab) { l.stays = "v2v.exit" }))
	return enRules(slices.Concat(enExports("nutanix"), enNames()), enCold(l),
		windows("a Windows of a host with a password", nil, nil),
		windows("with a choice for its disk", enFiles("disks", list{obj{"index": 0, "ssd": true}}), nil),
		windows("a host with another key", nil, with("BatchMode=yes", SSHReply{Output: "Host key verification failed.", Code: 255})),
		windows("a key that cannot be made", nil, with("KEYGEN_OK", SSHReply{Code: 1})),
		windows("a key that cannot be put on the host", nil, with("echo DEPLOYED", SSHReply{Output: "Permission denied", Code: 255})).enWith(enTaken()),
		windows("a key that the host does not take", nil, with("KEYOK", SSHReply{Output: "Permission denied (publickey)", Code: 255})).enWith(enTaken()),
		windows("without an agent", nil, with("ssh-agent -a", SSHReply{Code: 1})),
		windows("a key that cannot be revoked", nil, with("REVOKED", SSHReply{Output: "Permission denied", Code: 255})),
		windows("a conversion that finds nothing", nil, func(l *enLab) {
			l.v2v.log, l.exits["v2v.exit"] = "virt-v2v: error: No root device found in this operating system image.\n", "1"
		}),
		stays, enStoppedV2V("cancel the read", true),
		windows("a Windows of a host with a key", nil, nil).tnBefore(func(t testing.TB, s *Side) {
			keys, err := s.Keyring()
			if err != nil {
				t.Fatal(err)
			}
			sealed, err := keys.Encrypt("-----BEGIN OPENSSH PRIVATE KEY-----\nabcd\n-----END OPENSSH PRIVATE KEY-----")
			if err != nil {
				t.Fatal(err)
			}
			tnSQL(`UPDATE "Connection" SET "sshAuthMethod" = 'key', "sshKeyEnc" = '`+sealed+`' WHERE id = 'vsource001'`)(t, s)
			l.machine("vm-10", enProps("web", enOne, enWinProps...))
			l.with(func(l *enLab) { enWinLab(l); l.v2v.files = []string{"web-sda"} })(t, s)
		}),
	)
}

func enTaken() *Rewrite {
	return enDrop("ssh", `echo 'REVOKED'|echo '\\''REVOKED`, "Go removes the key from the host, where it may be. Node leaves it there.")
}

func enFrom(l *enLab, name, source, vm string, body []any, change func(*enLab)) Step {
	return enPost(name, "admin", enBody(vm, append([]any{"sourceConnectionId", source, "sourceVmName", "web"}, body...)...), 200).tnBefore(l.with(change)).enWait(enQuiet)
}

func enNutanix() []Step {
	l := newENLab()
	run := func(name, vm string, body []any, change func(*enLab)) Step {
		return enFrom(l, name, "nx", vm, body, change)
	}
	three := func(l *enLab) { l.v2v.files = []string{"web-sda", "web-sdb", "web-sdc"} }
	stays := run("while a disk of Nutanix is downloaded", "nx-1", nil, func(l *enLab) { l.stays = "disk-0" })
	stays.Wait, stays.Save = l.untilStays, map[string]string{"job": "data.jobId"}
	return enRules(append(append(append(enExports("v2v-home"), enNames()...), &Rewrite{Place: "ssh", Match: regexp.MustCompile(`\nsilent\nfail\n`), With: "\nsilent\n", Why: "Go notices that Prism Central answers with an error. Node takes the page of the error for the disk."}), enEnded()), enCold(l, hyPrism, hySource("nx", "nutanix", "", "{{prism}}", true)),
		run("a machine of Nutanix", "nx-1", nil, three),
		run("a machine of Nutanix to file storage", "nx-1", enFiles("startAfterMigration", true), three),
		run("a machine of Nutanix without disks", "nx-2", nil, nil).enWith(enNoFolder()),
		run("a machine of Nutanix that is gone", "nx-9", nil, nil).tnBut("database.migration_jobs.added.0.error", enUnread, "database.migration_jobs.added.0.logs.5.msg", enUnread).enWith(enNoFolder()),
		run("an image that cannot be made", "nx-3", nil, nil),
		run("a conversion of Nutanix that fails", "nx-1", nil, func(l *enLab) { l.v2v.log, l.exits["v2v.exit"] = "virt-v2v: error: no\n", "1" }),
		stays, enStoppedV2V("cancel the download of an image", true),
	)
}

func enNoFolder() *Rewrite {
	return enDrop("ssh", `^rm -rf '/tmp/nutanix-`, "Go removes only the folders it made.")
}

const enUnread = "Go does not take a machine that cannot be read for one without disks."

func enHyperV() []Step {
	l := newENLab()
	const off = "11111111-2222-3333-4444-555555555555"
	run := func(name, vm string, body []any, change func(*enLab)) Step {
		return enFrom(l, name, "hv", vm, body, change)
	}
	with := func(more map[string]SSHReply) func(*enLab) {
		return func(l *enLab) { enWinLab(l); l.shell = more }
	}
	return enRules(append(append(enExports("v2v-home", "nutanix")[1:], enNames()...), &Rewrite{Place: "ssh", Match: regexp.MustCompile(`(PASSWD_FD=0 )?mount -t cifs (.*) -o username='root'(,password='[^']*')?,([^\n]*)(\n[\s\S]*)?`), With: "mount -t cifs $2 $4", Why: "Go gives the password of the share as input. In the command, every user of the node can read it."}), enCold(l, hyWindows, hySource("hv", "hyperv", "", "http://127.0.0.1:5985", true, "share", "It's Disks")),
		run("a machine of Hyper-V", off, nil, enWinLab),
		run("a machine of Hyper-V with a share that is there", off, enFiles(), with(map[string]SSHReply{"mountpoint -q": {Output: "mounted\n"}, "findmnt": {Output: `//127.0.0.1/It's\x20Disks` + "\n"}})).
			enWith(enDrop("ssh", `^findmnt `, "Go makes sure that the share which is mounted is the one it needs.")),
		run("a machine of Hyper-V with disks that were named", off, []any{"diskPaths", list{"/mnt/hyperv/web.vhdx"}}, with(nil)),
		run("a machine of Hyper-V that runs", "aaaaaaaa-2222-3333-4444-555555555555", nil, nil),
		run("a machine of Hyper-V with checkpoints", "bbbbbbbb-2222-3333-4444-555555555555", nil, nil),
		run("a share that cannot be mounted", off, nil, with(map[string]SSHReply{"mount -t cifs": {Output: "mount error(13): Permission denied", Code: 32}})),
		run("a disk that is elsewhere on the share", off, nil, with(map[string]SSHReply{"&& echo yes || echo no": {Output: "no\n"}, "-iname": {Output: "/mnt/hyperv/other/web.vhdx\n"}})),
		run("a disk that is not on the share", off, nil, with(map[string]SSHReply{"&& echo yes || echo no": {Output: "no\n"}, "-iname": {}, "head -40": {Output: "/mnt/hyperv/a.vhdx\n/mnt/hyperv/b.vhdx\n"}})),
		run("a disk that is on the share twice", off, nil, with(map[string]SSHReply{"&& echo yes || echo no": {Output: "no\n"}, "-iname": {Output: "/mnt/hyperv/a/web.vhdx\n/mnt/hyperv/b/web.vhdx\n"}})),
		run("a conversion of Hyper-V that fails", off, nil, func(l *enLab) { l.v2v.log, l.exits["v2v.exit"] = "virt-v2v: error: no\n", "1" }),
	)
}

// enExports are the differences of all that virt-v2v converts. not has the
// folders that Node removes although this kind of source has none.
func enExports(not ...string) []*Rewrite {
	rules := []*Rewrite{
		// Hyper-V brings no secret in this way, and leaves the first out.
		{Place: "ssh", Match: regexp.MustCompile(`(?s)^printf '%s' '(header = |-----BEGIN )(.*)' > ('[^']*') && chmod 600 '[^']*'$`), With: "umask 077; cat > $3\n<<\n$1$2\n", Why: "Go gives a password, a session or a key to the node as input. In the command, every user of the node can read it."},
		{Place: "proxmox", Match: regexp.MustCompile(`"/api2/json/nodes/pve1/network"`), Once: true, Why: "Node looks up the address of the node again for each part of the work. Go does it once."},
		enDrop("ssh", `'/\S*/v2v-pwfile-`, enNoFile),
	}
	for _, folder := range not {
		rules = append(rules, enDrop("ssh", `^rm -rf '/\S*/`+folder+`-`, "Go removes only the folders it made."))
	}
	return rules
}

// enNames says that Go names the volume of each disk in the log.
func enNames() []*Rewrite {
	return []*Rewrite{enDrop("database.migration_jobs.added.logs", `"msg":"Allocated volume `, "Go says in the log which volume each disk goes to, as it does for the other ways of migrating.")}
}

const enNoFile = "Node writes the password of the source to a file on the node that nothing reads. Go does not."

const (
	enAdded   = "database.migration_jobs.added.logs"
	enRemoved = "database.migration_jobs.removed.logs"
)

// enRandom leaves out what is new in the name of each snapshot.
func enRandom() []*Rewrite {
	name := regexp.MustCompile(`proxcenter-live-[a-z0-9]{12}`)
	return []*Rewrite{{Place: enAdded, Match: name, With: "proxcenter-live-<job>", Why: enName}, {Place: "vsphere", Match: name, With: "proxcenter-live-<job>", Why: enName}}
}

const enName = "The name of the snapshot ends like the id of the job, which is random."

// enSilent leaves out what Node says about its file with the password. places
// have the logs of the jobs.
func enSilent(places ...string) (rules []*Rewrite) {
	for _, place := range places {
		rules = append(rules, enDrop(place, `"msg":"(Preparing source connection credentials|Credentials prepared on target node)`, enNoFile))
	}
	return rules
}

// enGone is for a failure after the disks were downloaded.
func enGone() *Rewrite {
	return enDrop("ssh", `^rm -f '/\S* 1 of [^>]+>/disk-\d+\.vmdk'$`, "Go removed the folder of the job with this file in it before. Node removes the file once more.")
}

// enStoppedV2V cancels a conversion that a former step saved, which Node may
// look at once more.
func enStoppedV2V(name string, looks bool) Step {
	s := tnSend(name, "admin", "POST", mgOne("{{job}}", "/cancel"), nil, 200).enWait(enQuiet).enWith(
		enDrop("proxmox", `"/api2/json/nodes/pve1/network"`, "Go knows the address of the node already."),
		&Rewrite{Place: "database.migration_jobs.added.logs", Match: regexp.MustCompile(`"level":"error","msg":"Migration failed: Migration cancelled"`), With: `"level":"warn","msg":"Migration cancelled"`, Why: enCancelled})
	if looks {
		s = s.enWith(enDrop("ssh", `^(tail -c 4000|du -sb|perl) |\|\| echo (RUNNING|0|no)$`, enAtOnce))
	}
	return s
}

const enCancelled = "Go words a cancellation the same for every way of migrating."
