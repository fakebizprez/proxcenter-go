package harness

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// enLab plays all that a migration touches: the machines and tasks of a VMware
// host, one guest of the target cluster, and the shell of its node. It is made
// for one scenario, and reset for each migration.
//
// What it answers depends on what was asked before and never on the time, so
// that two runs see the same.
type enLab struct {
	*hyVSphere

	mu       sync.Mutex
	config   obj // of the target guest, nil while there is none
	status   string
	refuse   map[string]any      // answers of Proxmox by "METHOD end of the path"
	shell    map[string]SSHReply // answers of the node by a part of the command, "" for the usual one
	faults   map[string]string   // faults of vSphere by method
	runs     map[string]int      // looks at each program that runs on the node
	stays    string              // part of the name of a program that never ends
	exits    map[string]string   // exit codes by a part of the name of a program
	stayed   chan struct{}
	mirrors  map[string]string // of QEMU, by drive
	ready    bool              // QEMU says so of mirrors
	snaps    []string
	disks    int
	progress int
	leases   int
	v2v      enV2V
	warm     enWarm
}

func newENLab() *enLab {
	l := &enLab{hyVSphere: newHyVSphere()}
	l.reset(nil, nil)
	return l
}

// enProps are the properties of a VMware machine. more are names and values.
func enProps(name string, disks []string, more ...string) map[string]string {
	hardware := `<val xsi:type="ArrayOfVirtualDevice"><VirtualDevice xsi:type="ParaVirtualSCSIController"><key>1000</key><deviceInfo><label>SCSI controller 0</label></deviceInfo></VirtualDevice>`
	for i, file := range disks {
		hardware += fmt.Sprintf(`<VirtualDevice xsi:type="VirtualDisk"><key>%d</key><deviceInfo><label>Hard disk %d</label></deviceInfo><backing xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>%s</fileName><diskMode>persistent</diskMode><thinProvisioned>%t</thinProvisioned><changeId>52 a/%d</changeId></backing><controllerKey>1000</controllerKey><unitNumber>%d</unitNumber><capacityInKB>%d</capacityInKB><capacityInBytes>%d</capacityInBytes></VirtualDevice>`,
			2000+i, i+1, file, i == 0, i+1, i, 65536>>i, 67108864>>i)
	}
	hardware += `<VirtualDevice xsi:type="VirtualVmxnet3"><key>4000</key><deviceInfo><label>Network adapter 1</label><summary>VM Net</summary></deviceInfo><connectable><connected>true</connected></connectable><macAddress>00:50:56:aa:bb:01</macAddress></VirtualDevice></val>`
	p := map[string]string{
		"name": name, "runtime.powerState": enPower("poweredOff"), "config.guestId": "debian11_64Guest", "config.guestFullName": "Debian GNU/Linux 11 (64-bit)", "config.hardware.numCPU": "2", "config.hardware.numCoresPerSocket": "1",
		"config.hardware.memoryMB": "1024", "config.template": "false", "runtime.host": hyRef("HostSystem", "host-1"), "guest.toolsStatus": "toolsOk", "guest.toolsRunningStatus": "guestToolsRunning", "summary.guest.toolsRunningStatus": "guestToolsRunning",
		"config.version": "vmx-19", "config.uuid": "4210-" + name, "config.firmware": "bios", "config.hardware.device": hardware, "config.changeTrackingEnabled": "true",
		"config.files.vmPathName": "[ds1] " + name + "/" + name + ".vmx",
	}
	for i := 0; i < len(more); i += 2 {
		p[more[i]] = more[i+1]
	}
	return p
}

func enPower(state string) string {
	return `<val xsi:type="VirtualMachinePowerState">` + state + `</val>`
}

// machine puts a machine on the VMware host.
func (l *enLab) machine(id string, props map[string]string) {
	l.hyVSphere.mu.Lock()
	defer l.hyVSphere.mu.Unlock()
	l.props["VirtualMachine"][id] = props
}

// reset begins another migration. shell has answers of the node by a part of
// the command, and refuse those of Proxmox by "METHOD end of the path".
func (l *enLab) reset(shell map[string]SSHReply, refuse map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.config, l.status, l.shell, l.refuse = nil, "stopped", shell, refuse
	l.faults, l.runs, l.exits, l.mirrors = map[string]string{}, map[string]int{}, map[string]string{}, map[string]string{}
	l.stays, l.stayed, l.snaps, l.disks, l.ready = "", make(chan struct{}), nil, 0, true
	l.v2v = enV2V{files: []string{"web-sda"}, log: enLinuxLog, xml: enLinuxXML, free: "500", quiesced: "true"}
}

// with changes the lab before a step.
func (l *enLab) with(change func(*enLab)) func(testing.TB, *Side) {
	return func(testing.TB, *Side) {
		l.reset(nil, nil)
		l.mu.Lock()
		defer l.mu.Unlock()
		if change != nil {
			change(l)
		}
	}
}

// untilStays waits until a program that never ends was looked at.
func (l *enLab) untilStays(t testing.TB, s *Side) {
	l.mu.Lock()
	stayed := l.stayed
	l.mu.Unlock()
	select {
	case <-stayed:
		time.Sleep(700 * time.Millisecond) // for the row
	case <-time.After(time.Minute):
		t.Errorf("%s: no program stays", s.Name)
	}
}

func (l *enLab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	body := hyMatch(`(?s)<soapenv:Body>(.*)</soapenv:Body>`, hyTight(string(raw)))
	r.Body = io.NopCloser(strings.NewReader(string(raw)))
	method := hyMatch(`^<urn:(\w+)`, body)
	l.mu.Lock()
	fault := l.faults[method]
	l.mu.Unlock()
	if fault == "" && (l.warmSOAP(w, r, method, body) || l.lease(w, r, method, body)) {
		return
	}
	own := fault != "" || slices.Contains([]string{"PowerOffVM_Task", "ShutdownGuest", "CreateSnapshot_Task", "RemoveSnapshot_Task", "RemoveAllSnapshots_Task", "ReconfigVM_Task", "ConsolidateVMDisks_Task", "CurrentTime"}, method)
	if !own && !strings.Contains(body, "<urn:type>Task</urn:type>") {
		l.hyVSphere.ServeHTTP(w, r)
		return
	}
	l.add(obj{"method": r.Method, "path": r.URL.RequestURI(), "cookie": r.Header.Get("Cookie"), "action": r.Header.Get("SOAPAction"), "body": body})
	reply := func(status int, inner string) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `<?xml version="1.0"?><soapenv:Envelope><soapenv:Body>`+inner+`</soapenv:Body></soapenv:Envelope>`)
	}
	if fault != "" {
		reply(500, fault)
		return
	}
	l.hyVSphere.mu.Lock()
	defer l.hyVSphere.mu.Unlock()
	vm := l.props["VirtualMachine"][hyMatch(`<urn:_this type="VirtualMachine">([^<]*)<`, body)]
	task := "task-1"
	switch method {
	case "PowerOffVM_Task", "ShutdownGuest":
		vm["runtime.powerState"] = enPower("poweredOff")
	case "CreateSnapshot_Task":
		l.mu.Lock()
		l.snaps = append(l.snaps, hyMatch(`<urn:name>([^<]*)<`, body))
		id := len(l.snaps)
		l.mu.Unlock()
		task = fmt.Sprintf("task-snapshot-%d", id)
		vm["snapshot"] = fmt.Sprintf(`<val xsi:type="VirtualMachineSnapshotInfo"><currentSnapshot type="VirtualMachineSnapshot">snapshot-%[1]d</currentSnapshot><rootSnapshotList><snapshot type="VirtualMachineSnapshot">snapshot-%[1]d</snapshot><name>%[2]s</name></rootSnapshotList></val>`, id, hyMatch(`<urn:name>([^<]*)<`, body))
	case "RemoveSnapshot_Task", "RemoveAllSnapshots_Task":
		for _, props := range l.props["VirtualMachine"] {
			if strings.Contains(body, "RemoveSnapshot_Task") || &props == &vm || strings.Contains(props["snapshot"], ">snapshot-") {
				delete(props, "snapshot")
			}
		}
	case "CurrentTime":
		reply(200, `<CurrentTimeResponse><returnval>2026-01-02T03:04:05Z</returnval></CurrentTimeResponse>`)
		return
	case "RetrievePropertiesEx":
		result := `<propSet><name>info.state</name><val xsi:type="TaskInfoState">success</val></propSet>`
		if id := hyMatch(`task-snapshot-(\d+)`, body); id != "" {
			result = `<propSet><name>info.result</name><val xsi:type="ManagedObjectReference" type="VirtualMachineSnapshot">snapshot-` + id + `</val></propSet>` + result
		}
		reply(200, `<RetrievePropertiesExResponse><returnval><objects><obj type="Task">`+hyMatch(`<urn:obj type="Task">([^<]*)<`, body)+`</obj>`+result+`</objects></returnval></RetrievePropertiesExResponse>`)
		return
	}
	reply(200, `<`+method+`Response><returnval type="Task">`+task+`</returnval></`+method+`Response>`)
}

const (
	enGuest = "/nodes/pve1/qemu/500"
	enTask  = "UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:qm:500:root@pam!harness:"
)

// proxmox answers for the guest 500, which migrations make.
func (l *enLab) proxmox(_ testing.TB, s *Side) {
	on := func(call string, answer func(url.Values) any) {
		s.PVE.Answer(call, PVEReply(func(f url.Values) any {
			l.mu.Lock()
			defer l.mu.Unlock()
			for end, reply := range l.refuse {
				method, path, _ := strings.Cut(end, " ")
				if strings.HasPrefix(call, method+" ") && strings.HasSuffix(call, path) {
					return reply
				}
			}
			return answer(f)
		}))
	}
	always := func(v any) func(url.Values) any { return func(url.Values) any { return v } }
	gone := PVERefusal{500, "Configuration file 'nodes/pve1/qemu-server/500.conf' does not exist"}
	on("GET /cluster/nextid", func(f url.Values) any {
		if l.warm.on && l.config != nil {
			return cmp.Or(f.Get("vmid"), "501")
		}
		return l.v2v.free
	})
	on("POST /nodes/pve1/qemu", func(f url.Values) any {
		if l.warm.on && f.Get("vmid") > "500" {
			l.warm.mu.Lock()
			defer l.warm.mu.Unlock()
			l.warm.test = obj{}
			for k := range f {
				l.warm.test[k] = f.Get(k)
			}
			return enTask
		}
		l.config = obj{"digest": "0123456789abcdef0123456789abcdef01234567"}
		for k := range f {
			l.config[k] = f.Get(k)
		}
		delete(l.config, "vmid")
		if l.config["efidisk0"] != nil {
			l.config["efidisk0"], l.disks = "local-lvm:vm-500-disk-0,efitype=4m,pre-enrolled-keys=1,size=4M", 1
		}
		return enTask
	})
	on("GET "+enGuest+"/config", func(url.Values) any {
		if l.config == nil {
			return gone
		}
		return l.config
	})
	on("PUT "+enGuest+"/config", func(f url.Values) any {
		if l.config == nil {
			return gone
		}
		for k := range f {
			l.config[k] = f.Get(k)
		}
		return nil
	})
	on("POST "+enGuest+"/config", func(f url.Values) any {
		for k := range f {
			l.config[k] = f.Get(k)
		}
		return enTask
	})
	on("DELETE "+enGuest, func(url.Values) any {
		if l.config == nil {
			return gone
		}
		if l.status == "running" {
			return PVERefusal{500, "VM 500 is running - destroy failed"}
		}
		l.config = nil
		return enTask
	})
	on("POST "+enGuest+"/status/start", func(url.Values) any { l.status = "running"; return enTask })
	for _, how := range []string{"stop", "shutdown"} {
		on("POST "+enGuest+"/status/"+how, func(url.Values) any { l.status = "stopped"; return enTask })
	}
	on("GET "+enGuest+"/status/current", func(url.Values) any { return obj{"status": l.status, "vmid": 500, "qmpstatus": l.status} })
	on("POST "+enGuest+"/move_disk", func(f url.Values) any {
		l.config[f.Get("disk")] = strings.Replace(fmt.Sprint(l.config[f.Get("disk")]), ",", ".qcow2,", 1)
		return enTask
	})
	on("GET /nodes/pve1/tasks/"+enTask+"/status", always(obj{"status": "stopped", "exitstatus": "OK", "upid": enTask}))
	on("GET /nodes/pve1/tasks", always(list{}))
	for name, storage := range map[string]obj{"local-lvm": {"type": "lvmthin", "content": "images"}, "files": {"type": "dir", "path": "/mnt/files", "content": "images"}, "san": {"type": "lvm", "content": "images", "shared": 1, "snapshot-as-volume-chain": 1}} {
		storage["storage"] = name
		on("GET /storage/"+name, always(storage))
		on("GET /nodes/pve1/storage/"+name+"/status", always(obj{"avail": 20 << 30, "type": storage["type"], "active": 1, "enabled": 1}))
	}
	on("GET /storage", always(list{obj{"storage": "local-lvm", "type": "lvmthin"}, obj{"storage": "files", "type": "dir"}, obj{"storage": "san", "type": "lvm", "shared": 1}}))
}

var (
	enExit   = regexp.MustCompile(`^cat "([^"]+)" 2>/dev/null \|\| echo RUNNING$`)
	enAlloc  = regexp.MustCompile(`^pvesm alloc '([^']+)' \d+ '([^']+)'`)
	enPath   = regexp.MustCompile(`^pvesm path '[^':]+:(?:\d+/)?([^']+)'`)
	enHash   = regexp.MustCompile(`echo "R(\d+) \$\(sha256sum`)
	enQM     = regexp.MustCompile(`^echo '(.*)' \| qm monitor 500 2>&1$`)
	enMirror = regexp.MustCompile(`drive_mirror -n (?:-f )?(\S+) (\S+) raw`)
	enHashes = regexp.MustCompile(`proxcenter-integrity`)
)

// node is the shell of the node.
func (l *enLab) node(command string) SSHReply {
	l.mu.Lock()
	defer l.mu.Unlock()
	reads := strings.HasPrefix(command, "umask 077; cat >") || strings.HasPrefix(command, "IFS= read -r ") || strings.Contains(command, "PASSWD_FD=0") || strings.Contains(command, "password_stdin") && strings.HasPrefix(command, "mkdir -p")
	longest := ""
	for part := range l.shell {
		if strings.Contains(command, part) && len(part) > len(longest) {
			longest = part
		}
	}
	if longest != "" {
		answer := l.shell[longest]
		answer.ReadsInput = reads
		return answer
	}
	out := func(text string) SSHReply { return SSHReply{Output: text, ReadsInput: reads} }
	if m := enExit.FindStringSubmatch(command); m != nil {
		return out(l.look(m[1]))
	}
	if m := enAlloc.FindStringSubmatch(command); m != nil {
		return out("  Logical volume \"" + m[2] + "\" created.\nsuccessfully created '" + m[1] + ":" + m[2] + "'\n")
	}
	if m := enPath.FindStringSubmatch(command); m != nil {
		return out("/dev/pve/" + m[1] + "\n")
	}
	if m := enHash.FindAllStringSubmatch(command, -1); m != nil {
		var lines strings.Builder
		for _, r := range m {
			fmt.Fprintf(&lines, "R%s %x\n", r[1], sha256.Sum256([]byte(r[1])))
		}
		return out(lines.String())
	}
	if m := enQM.FindStringSubmatch(command); m != nil {
		return out("Entering QEMU Monitor for VM 500 - type 'help' for help\n" + l.qemu(m[1]))
	}
	if text, ok := l.convert(command); ok {
		return out(text)
	}
	switch {
	case command == "echo ok":
		return out("ok\n")
	case strings.HasPrefix(command, "(set -C; : > "):
		return out("NEW\n")
	case strings.HasPrefix(command, "which "):
		return out("/usr/bin/" + strings.TrimPrefix(command, "which ") + "\n")
	case strings.Contains(command, "test -w "):
		return out("OK\n")
	case strings.HasPrefix(command, "test -f "):
		return out("EXISTS\n")
	case strings.HasPrefix(command, `test -S "`):
		return out("EXISTS\n")
	case strings.Contains(command, "nohup bash -c "):
		l.progress++
		return out(fmt.Sprintf("%d\n", 4000+l.progress))
	case strings.HasPrefix(command, "qemu-img check"):
		return out("{\n    \"image-end-offset\": 262144,\n    \"check-errors\": 0,\n    \"filename\": \"x\",\n    \"format\": \"qcow2\"\n}\nQEMU_IMG_CHECK_RC=0\n")
	case strings.HasPrefix(command, "qemu-img info --output=json"):
		return out(`{"virtual-size": 67108864, "filename": "x", "format": "qcow2"}`)
	case strings.HasPrefix(command, "timeout 10 qemu-img info"):
		return out("image: x\nfile format: raw\nvirtual size: 64 MiB (67108864 bytes)\n")
	case strings.Contains(command, "echo CONVERT_OK"):
		return out("CONVERT_OK\n")
	case strings.Contains(command, "echo ADOPT_OK"):
		return out("ADOPT_OK\n")
	case strings.HasPrefix(command, "qm disk import"):
		return out("Successfully imported disk as 'unused0:files:500/vm-500-disk-7.qcow2'\n")
	case strings.Contains(command, "grep -oP '^\\d+'"), strings.HasPrefix(command, "stat -c %s "):
		return out("33554432\n")
	case strings.Contains(command, "/100%"):
		return out("50.02\n")
	case strings.Contains(command, "pvesm free "):
		return out("Removed volume\nVOLUME_FREED\n")
	case strings.Contains(command, "readlink -f "):
		return out("/vmfs/volumes/5f0c-" + hyMatch(`/vmfs/volumes/(\w+)`, command) + "\n")
	case strings.HasPrefix(command, `ls "`):
		return out("vm\n")
	case strings.HasPrefix(command, "df -Pk "):
		return out("20971520\n")
	case strings.Contains(command, ".stats\" 2>/dev/null"), strings.Contains(command, "proxcenter-mig-") && strings.Contains(command, ".stats' 2>/dev/null"):
		return out(`{"speed":1048576.5,"size":67108864,"time":64.2,"http_code":200}`)
	case strings.HasPrefix(command, "grep '^scsihw:'"):
		return out("scsihw: virtio-scsi-single\n")
	case strings.Contains(command, "INJECT_RESULT=$RESULT"):
		return out("INJECT_RESULT=ALREADY_PRESENT\n")
	case strings.Contains(command, "stat -c %s "):
		return out("33554432\n")
	}
	return out("")
}

// look is a look at the exit code of a program. It ends at the second one.
func (l *enLab) look(file string) string {
	l.runs[file]++
	if l.stays != "" && strings.Contains(file, l.stays) {
		if l.runs[file] == 2 {
			close(l.stayed)
		}
		return "RUNNING\n"
	}
	if l.runs[file] < 2 {
		return "RUNNING\n"
	}
	for part, code := range l.exits {
		if strings.Contains(file, part) {
			return code + "\n"
		}
	}
	return "0\n"
}

// qemu is the monitor of the guest 500.
func (l *enLab) qemu(command string) string {
	drive := command[strings.LastIndex(command, " ")+1:]
	switch {
	case command == "info block":
		var out strings.Builder
		for _, kind := range []string{"sshfs", "nbd"} {
			for i := range 2 {
				name, at := fmt.Sprintf("%s-disk%d", kind, i), "/tmp/remote/disk"
				if strings.HasPrefix(l.mirrors[name], "moved ") {
					at = strings.TrimPrefix(l.mirrors[name], "moved ")
				}
				fmt.Fprintf(&out, "%s (#block%d1): %s (raw)\n    Cache mode:       writeback\n", name, i, at)
			}
		}
		return out.String()
	case strings.HasPrefix(command, "drive_mirror"):
		m := enMirror.FindStringSubmatch(command)
		l.mirrors[m[1]] = m[2]
		return ""
	case command == "info block-jobs":
		var out strings.Builder
		for _, name := range []string{"sshfs-disk0", "sshfs-disk1", "nbd-disk0", "nbd-disk1"} {
			if l.mirrors[name] != "" && !strings.HasPrefix(l.mirrors[name], "moved ") {
				l.runs[name]++
				ready, done := "", 33554432
				if l.stays != "" && strings.Contains(name, l.stays) {
					if l.runs[name] == 4 {
						close(l.stayed)
					}
				} else if l.runs[name] > 3 && l.ready {
					ready, done = ", ready", 67108864
				} else if l.runs[name] > 3 {
					done = 67108864
				}
				fmt.Fprintf(&out, "Type mirror, device %s: Completed %d of 67108864 bytes, speed limit 0 bytes/s%s\n", name, done, ready)
			}
		}
		if out.Len() == 0 {
			return "No active jobs\n"
		}
		return out.String()
	case strings.HasPrefix(command, "block_job_complete"):
		if l.mirrors[drive] == "" {
			return "Error: No active block job on device '" + drive + "'\n"
		}
		l.mirrors[drive] = "moved " + l.mirrors[drive]
	case strings.HasPrefix(command, "block_job_cancel"):
		delete(l.mirrors, drive)
	}
	return ""
}

// What a log or a row says about time.
var enTimed = []timed{
	{regexp.MustCompile(`^((?:Mirror|SSHFS|Cloning): )?[\d.]+ [KM]B/s$`), "${1}<speed>"},
	{regexp.MustCompile(` in \d+s \([\d.]+ [KM]B/s\)`), " in <time> (<speed>)"},
	{regexp.MustCompile(` in [\d.]+ s\)`), " in <time>)"},
	{regexp.MustCompile(` in \d+s\)`), " in <time>)"},
	{regexp.MustCompile(`\(\d+s\)`), "(<time>)"},
	{regexp.MustCompile(`: \d+s$`), ": <time>"},
	{regexp.MustCompile(`\(\d+ MB/s\)$`), "(<speed>)"},
}

// enCold has the lab at the source vsource001, which is an ESXi host with SSH.
func enCold(l *enLab, more ...func(testing.TB, *Side)) []Step {
	return enStage(append([]func(testing.TB, *Side){
		hyAddVSphereAt(l, l.take), l.proxmox,
		tnSQL(`UPDATE "Connection" SET "baseUrl" = '{{vsphere}}/esxi' WHERE id = 'vsource001'`),
		func(_ testing.TB, s *Side) {
			s.SSH.ReplyWith(l.node)
			s.SSH.Together(enHashes)
			s.mask.timed = enTimed
			at := s.variables["vsphere"]
			s.mask.hide("/dev/tcp/127.0.0.1/"+at[strings.LastIndex(at, ":")+1:]+"'", "/dev/tcp/<vsphere host>'")
		},
	}, more...)...)
}

// enRules adds intended differences to every step.
func enRules(rules []*Rewrite, parts ...any) []Step {
	steps := cnJoin(parts...)
	for i := range steps {
		steps[i].Rewrites = append(slices.Clone(steps[i].Rewrites), rules...)
	}
	return steps
}

const (
	enCookie = "Go brings the session of the host to the node as input, into a file of root. Node has it in the command, which every user of the node can read."
	enTwice  = "Node signs in and reads the machine once more to find out whether virt-v2v can convert it. Go reads it once."
	enAtOnce = "Go stops at once when a migration is cancelled. Node looks at the program once more."
)

func enSessions() []*Rewrite {
	return []*Rewrite{
		{Place: "ssh", Match: regexp.MustCompile(`^(umask 077; cat >|rm -f) '\S+ 1 of [^>]+>-esxi\.cookie'`), Drop: true, Why: enCookie},
		{Place: "ssh", Match: regexp.MustCompile(`-b 'vmware_soap_session=1'|-H @'[^']+-esxi\.cookie'`), With: "<session>", Why: enCookie},
	}
}

func enReadsTwice() *Rewrite {
	return &Rewrite{Place: "vsphere", Match: regexp.MustCompile(`urn:(RetrieveServiceContent|Login|Logout|RetrievePropertiesEx)>`), Once: true, Why: enTwice}
}

func enStopsAtOnce() *Rewrite {
	return &Rewrite{Place: "ssh", Match: regexp.MustCompile(`\|\| echo (RUNNING|0)$`), Drop: true, Why: enAtOnce}
}

// enOwnSnapshot are the differences of a live migration.
func enOwnSnapshot() []*Rewrite {
	return []*Rewrite{
		{Place: "vsphere", Match: regexp.MustCompile(`<urn:(RemoveAllSnapshots_Task|RemoveSnapshot_Task)>.*</urn:(RemoveAllSnapshots_Task|RemoveSnapshot_Task)>`), With: "<remove the snapshot>", Why: "Go removes the snapshot it made. Node removes every snapshot of the machine, also those of its owner."},
		{Place: "vsphere", Match: regexp.MustCompile(`<urn:pathSet>info\.(error|result)</urn:pathSet>`), Why: "Go asks for the error and the result of each task."},
	}
}

func enDrop(place, match, why string) *Rewrite {
	return &Rewrite{Place: place, Match: regexp.MustCompile(match), Drop: true, Why: why}
}

// enFreed is for a failure after a volume was made that the machine never got.
func enFreed() []*Rewrite {
	const why = "Go removes the volume that the job asked for and no machine has. Node leaves it on the storage."
	return []*Rewrite{enDrop("ssh", `^pvesm free '`, why), enDrop("database.migration_jobs.added.logs", `"msg":"Freed orphan volume `, why)}
}

// enKept is for a volume whose storage never said that it was made.
func enKept() []*Rewrite {
	const why = "The storage did not say that it made this volume, so its name may belong to the machine of somebody else. Go leaves it alone. Node removes it."
	return []*Rewrite{enDrop("ssh", `^pvesm free 'local-lvm:vm-500-disk-0' `, why)}
}

// enRemovedItself is for a creation that Proxmox ended with a failure.
func enRemovedItself() []*Rewrite {
	const why = "Proxmox removes what a failed creation left, and then somebody else may take the number. Go leaves it alone. Node deletes whatever has it."
	return []*Rewrite{
		enDrop("proxmox", `"method":"DELETE","path":"/api2/json/nodes/pve1/qemu/500"`, why),
		enDrop("proxmox", `"path":"/api2/json/nodes/pve1/storage","query":\{"enabled"`, why),
		enDrop("database.migration_jobs.added.logs", `"msg":"Cleaned up partial VM 500\.`, why),
	}
}

// enEnded is for runs that start or delete a machine.
func enEnded() *Rewrite {
	return enDrop("proxmox", `"path":"/api2/json/nodes/pve1/tasks/UPID[^"]*/status"`, "Go waits until the task that starts or deletes a machine has ended, and says so when it failed. Node takes its beginning for success.")
}

const enFirst = "Go checks the node before it turns the source off."

// enChecksFirst is for cold migrations of a machine that runs.
func enChecksFirst() *Rewrite {
	return enDrop("database.migration_jobs.added.logs", `"msg":"(VM is powered on - powering off|Source VM powered off"|VM was already powered off|Cannot power off via API|VM powered off manually|VM still running after 120s|Warning: VM has \d+ snapshot)`,
		"Go turns the source off only after it has checked the source and the node, so these lines come later. Node turns it off first, and leaves it off when a check fails.")
}

// enWith adds an intended difference to one step.
func (s Step) enWith(rules ...*Rewrite) Step {
	s.Rewrites = append(slices.Clone(s.Rewrites), rules...)
	return s
}
