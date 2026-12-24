package harness

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// enWarm is what the lab knows of a warm migration: the blocks that changed on
// the source, the readers and devices of the node, and a machine for a test.
type enWarm struct {
	mu      sync.Mutex
	on      bool
	once    map[string]string // faults of vSphere by method that come only once
	version string            // of the hardware
	copies  int               // copies that ran
	stays   int               // the copy that goes on until it is stopped, from 1
	stop    chan struct{}
	stopped bool
	test    obj // the guest of a test
	testOn  string
	log     string // of virt-v2v
	fills   bool   // the node has no room left after a conversion
	full    bool
	changed string // what the source says of the second pass and later, "" for a block
}

const (
	enWarmLinux = `{"message":"Setting up the source: -i libvirtxml","type":"message"}
{"message":"Converting Debian GNU/Linux 11 (bullseye) to run on KVM","type":"message"}
{"message":"This guest has virtio drivers installed.","type":"info"}
{"message":"Finishing off","type":"message"}
`
	enWarmWindows = `{"message":"Converting Windows Server 2019 Standard (win2k19) to run on KVM","type":"message"}
{"message":"The QEMU guest agent could not be found","type":"warning"}
{"message":"This guest has virtio drivers installed.","type":"info"}
`
	enWarmReady = "v2v-in-place\nvirtio-win\nsrvany\nnbd-chain\nv2v-version=2.7.1\nv2v-probed\nv2v-knows=2k25\nv2v-space=/var/tmp,53687091200,/\nv2v-space=/tmp,8589934592,/tmp\n"
	enVDDK      = "nbdkit=/usr/bin/nbdkit\nnbd-client=/usr/sbin/nbd-client\nvddk-plugin=/usr/lib/x86_64-linux-gnu/nbdkit/plugins/nbdkit-vddk-plugin.so\nvddk-lib=/usr/lib/openvddk/lib64/libvixDiskLib.so.8\nvddk-real=/usr/lib/openvddk/lib/libvixDiskLib.so.8.0.3\nopenvddk-sha=d8256c7a19712a27f53702402250c9c52c97a1231479b0b398f57be3f401443b\ndebian-major=13\n"
	enPrint     = "sha1 Fingerprint=AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD\n"
)

// warmed prepares the lab for a warm migration of a step.
func (l *enLab) warmed(change func(*enLab)) func(*enLab) {
	return func(l *enLab) {
		l.warm.mu.Lock()
		defer l.warm.mu.Unlock()
		l.warm.on, l.warm.once, l.warm.copies, l.warm.stays, l.warm.test, l.warm.testOn = true, map[string]string{}, 0, 0, nil, "stopped"
		l.warm.stop, l.warm.stopped, l.warm.log, l.warm.changed = make(chan struct{}), false, enWarmLinux, ""
		l.warm.fills, l.warm.full = false, false
		if change != nil {
			change(l)
		}
	}
}

var (
	enCopy  = regexp.MustCompile(`(?s)^set -e\ndd if=`)
	enScan  = regexp.MustCompile(`^: scan='?([^';]+)'?; for i in \$\(seq 0 (\d+)\)`)
	enScans = regexp.MustCompile(`proxcenter-integrity|^: scan=`)
	enSocks = regexp.MustCompile(`-(\d+)\.sock`)
	enPaths = regexp.MustCompile(`pvesm path '([^':]+):(\d+)/([^']+)'`)
	enCount = regexp.MustCompile(` count=(\d+) seek=`)
)

// warmNode is the shell of the node in a warm migration.
func (l *enLab) warmNode(command string) SSHReply {
	if strings.HasPrefix(command, "pkill -f '[s]can=") {
		l.warm.mu.Lock()
		if !l.warm.stopped {
			l.warm.stopped = true
			close(l.warm.stop)
		}
		l.warm.mu.Unlock()
		return SSHReply{}
	}
	if enCopy.MatchString(command) {
		l.warm.mu.Lock()
		l.warm.copies++
		stays, stop := l.warm.copies == l.warm.stays, l.warm.stop
		l.warm.mu.Unlock()
		if stays {
			l.mu.Lock()
			close(l.stayed)
			l.mu.Unlock()
			select {
			case <-stop:
			case <-time.After(time.Minute):
			}
			return SSHReply{Output: "Terminated\n", Code: 143}
		}
	}
	if strings.HasPrefix(command, "(umask 077; printf '%s' ") || strings.HasPrefix(command, "umask 077; cat >") {
		return l.node(command) // it reads its input in Go only
	}
	l.mu.Lock()
	set := false
	for part := range l.shell {
		set = set || strings.Contains(command, part)
	}
	l.mu.Unlock()
	reads := strings.HasPrefix(command, "(umask 077; cat > ") // in Go only
	if !set {
		if text, ok := l.warmAnswer(command); ok {
			return SSHReply{Output: text, ReadsInput: reads || strings.HasPrefix(command, "IFS= read -r ")}
		}
	}
	answer := l.node(command)
	answer.ReadsInput = answer.ReadsInput || reads
	return answer
}

const (
	enWarmSecret = "Go brings the password of the source, or the name of an export that holds the session of the pool, to the node as input. Node has it in the command, which every user of the node can read."
	enWarmLost   = "Node writes the log by reading and writing all of it, so of two lines at the same moment one is lost. Which one depends on the time."
)

// enWarmRules are the differences of every warm migration.
func enWarmRules() []*Rewrite {
	return []*Rewrite{
		{Place: "ssh", Match: regexp.MustCompile(`(?s)^\(umask 077; printf '%s' '([^']*)' > ('[^']*')\)(; .*nohup nbdkit .*)$`), With: "(umask 077; cat > $2)$3\n<<\n$1", Why: enWarmSecret},
		{Place: "vsphere", Match: regexp.MustCompile(`(<urn:type>Task</urn:type>)(<urn:pathSet>info\.\w+</urn:pathSet>)+`), With: "$1", Why: "Go reads the state, the result and the error of a task together. Node asks for the state first and for the others in another way."},
	}
}

func enWarmMerge() *Rewrite {
	return &Rewrite{Place: "vsphere", Match: regexp.MustCompile(`runtime\.consolidationNeeded`), Once: true, Why: "Node asks twice in a row whether vSphere has to merge a snapshot. Go asks once."}
}

func enWarmXenRules() []*Rewrite {
	return []*Rewrite{
		{Place: "ssh", Match: regexp.MustCompile(`(?s)^(rm -rf .*nohup nbdkit .* export=)'([^']*)'( .*)$`), With: "IFS= read -r EXPORT; ${1}\"$$EXPORT\"$3\n<<\n$2\n", Why: enWarmSecret},
	}
}

const (
	enWarmZeros = `"msg":"Disk \d: (the array (accepted|refused) |zeroed )`
	enWarmScans = `"msg":"Disk \d: checksum scan `
)

// enWarmLines leaves out a kind of line that Node loses now and then.
func enWarmLines(match string) *Rewrite {
	return enDrop("database.migration_jobs.added.logs", match, enWarmLost)
}

func (l *enLab) warmAnswer(command string) (string, bool) {
	l.warm.mu.Lock()
	defer l.warm.mu.Unlock()
	has, starts := func(part string) bool { return strings.Contains(command, part) }, func(part string) bool { return strings.HasPrefix(command, part) }
	if m := enScan.FindStringSubmatch(command); m != nil {
		out := ""
		n := 0
		_, _ = fmt.Sscan(m[2], &n)
		for i := range n + 1 {
			out += fmt.Sprintf("%032x\n", i+len(m[1])) // the source and the target differ
		}
		return out, true
	}
	if m := enPaths.FindAllStringSubmatch(command, -1); m != nil {
		out := ""
		for _, p := range m {
			out += "/mnt/" + p[1] + "/images/" + p[2] + "/" + p[3] + "\n"
		}
		return out, true
	}
	switch {
	case enCopy.MatchString(command):
		out := ""
		for _, m := range enCount.FindAllStringSubmatch(command, -1) {
			out += "0+1 records in\n0+1 records out\n" + m[1] + " bytes copied, 1 s, 64 MB/s\n"
		}
		return out, true
	case starts(`echo "nbdkit=$(command -v nbdkit`):
		return enVDDK, true
	case starts("command -v nbdkit >/dev/null"):
		return "nbdkit=ok\nnbdkit-nbd-plugin=ok\nnbd-client=ok\nnbdinfo=ok\nnbd-module=ok\n", true
	case starts("pgrep -a -f "):
		return "", true
	case has("openssl s_client"):
		return enPrint, true
	case has("port-902=open"):
		return "port-902=open\nport-443=open\nvcenter-resolve=ok\nvcenter-443=open\n", true
	case has("zero-error"):
		return "zero-mode: offload\n67108864 bytes copied, 0.500 s\n", true
	case has("nohup nbdkit "):
		return "4321\n", true
	case starts("test -S '") && has("&& echo EXISTS"):
		return "EXISTS\n", true
	case starts("modprobe nbd max_part=0"):
		return "NBD_DEV=/dev/nbd" + enNBD(command) + "\n", true
	case starts("nbdinfo --map --json"):
		// Disk 1 is half as large as disk 0.
		rest := 35586048
		if m := enSocks.FindStringSubmatch(command); m != nil && m[1] == "1" {
			rest = 2031616
		}
		return fmt.Sprintf(`[{"offset": 0, "length": 1048576, "type": 0, "description": "data"}, {"offset": 1048576, "length": 30408704, "type": 3, "description": "hole,zero"}, {"offset": 31457280, "length": 65536, "type": 0, "description": "data"}, {"offset": 31522816, "length": %d, "type": 3, "description": "hole,zero"}]`, rest), true
	case starts("test -x /usr/bin/virt-v2v-in-place"):
		return enWarmReady, true
	case starts("for d in /var/tmp /tmp; do df"):
		if l.warm.full {
			return "v2v-space=/var/tmp,1000,/\nv2v-space=/tmp,8589934592,/tmp\n", true
		}
		return "v2v-space=/var/tmp,53687091200,/\nv2v-space=/tmp,8589934592,/tmp\n", true
	case starts("cat '") && has("/nbd-fallback'"):
		return "RUNNING\n", true
	case starts("cat '") && has("/commit-exit'"):
		return "ok\n", true
	case starts("cat '") && has("proxcenter-convert-") && has("/v2v.log'"):
		l.warm.full = l.warm.fills
		return l.warm.log, true
	case starts("cat '") && has("/netpin.txt'"):
		return "pinned ens192 00:50:56:aa:bb:01\nunmatched eth7\n", true
	case starts("cat '") && has("/online-disks.exit'"):
		return "0\n\n", true
	case starts("du -B1 -c "):
		return "1048576\n21474836480\n", true
	case starts("rbd showmapped"):
		return "[]\n", true
	}
	return "", false
}

// enNBD gives each reader a device of its own.
func enNBD(command string) string {
	n := 0
	for _, c := range hyMatch(`-(?:unix) '[^']*-([^'-]+)\.sock'`, command) {
		if c >= '0' && c <= '9' {
			n = int(c-'0') + n*10
		}
	}
	return fmt.Sprint(n % 16)
}

// warmSOAP answers what only a warm migration asks of vSphere. It is false for
// other calls.
func (l *enLab) warmSOAP(w http.ResponseWriter, r *http.Request, method, body string) bool {
	l.warm.mu.Lock()
	defer l.warm.mu.Unlock()
	if !l.warm.on {
		return false
	}
	inner, status := "", 200
	disk := 0
	_, _ = fmt.Sscan(hyMatch(`<urn:deviceKey>(\d+)<`, body), &disk)
	size := int64(67108864)
	if disk > 2000 {
		size >>= disk - 2000
	}
	switch fault := l.warm.once[method]; {
	case fault != "":
		delete(l.warm.once, method)
		inner, status = fault, 500
	case method == "QueryChangedDiskAreas":
		// The answer comes in two parts.
		areas, from, length := "", int64(0), size/2
		if hyMatch(`<urn:startOffset>(\d+)<`, body) != "0" {
			from = size / 2
		}
		area := func(at, length int64) {
			areas += fmt.Sprintf(`<changedArea><start>%d</start><length>%d</length></changedArea>`, at, length)
		}
		switch mark := hyMatch(`<urn:changeId>([^<]*)<`, body); {
		case mark == "*" && from == 0:
			area(0, 65536)
			area(5<<20, 1<<20)
		case mark == "*":
			area(from, 131072)
		case from == 0 && l.warm.changed != "nothing":
			area(3<<20+4096, 8192)
		}
		inner = fmt.Sprintf(`<QueryChangedDiskAreasResponse><returnval><startOffset>%d</startOffset><length>%d</length>%s</returnval></QueryChangedDiskAreasResponse>`, from, length, areas)
	case method == "SelectVnicForNicType" || method == "DeselectVnicForNicType":
		inner = "<" + method + "Response/>"
	case method == "RetrievePropertiesEx" && strings.Contains(body, "<urn:type>VirtualMachineSnapshot</urn:type>"):
		id := hyMatch(`<urn:obj type="VirtualMachineSnapshot">([^<]*)<`, body)
		l.hyVSphere.mu.Lock()
		hardware := l.props["VirtualMachine"]["vm-10"]["config.hardware.device"]
		l.hyVSphere.mu.Unlock()
		inner = `<RetrievePropertiesExResponse><returnval><objects><obj type="VirtualMachineSnapshot">` + id + `</obj><propSet><name>config.hardware.device</name>` + strings.ReplaceAll(hardware, "<changeId>52 a/", "<changeId>52 "+id+"/") + `</propSet></objects></returnval></RetrievePropertiesExResponse>`
	case method == "ConsolidateVMDisks_Task":
		l.hyVSphere.mu.Lock()
		delete(l.props["VirtualMachine"]["vm-10"], "runtime.consolidationNeeded")
		l.hyVSphere.mu.Unlock()
		return false
	default:
		return false
	}
	l.add(obj{"method": r.Method, "path": r.URL.RequestURI(), "cookie": r.Header.Get("Cookie"), "action": r.Header.Get("SOAPAction"), "body": body})
	w.Header().Set("Content-Type", "text/xml")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `<?xml version="1.0"?><soapenv:Envelope><soapenv:Body>`+inner+`</soapenv:Body></soapenv:Envelope>`)
	return true
}

// warmGuest answers for the guest that a test makes. A migration gives each of its
// tests another number.
func (l *enLab) warmGuest(_ testing.TB, s *Side) {
	on := func(call string, answer func(url.Values) any) {
		s.PVE.Answer(call, PVEReply(func(f url.Values) any {
			l.mu.Lock()
			for end, reply := range l.refuse {
				method, path, _ := strings.Cut(end, " ")
				if strings.HasPrefix(call, method+" ") && strings.HasSuffix(call, path) {
					l.mu.Unlock()
					return reply
				}
			}
			l.mu.Unlock()
			l.warm.mu.Lock()
			defer l.warm.mu.Unlock()
			return answer(f)
		}))
	}
	for vmid := 501; vmid < 508; vmid++ {
		guest, gone := fmt.Sprintf("/nodes/pve1/qemu/%d", vmid), PVERefusal{500, fmt.Sprintf("Configuration file 'nodes/pve1/qemu-server/%d.conf' does not exist", vmid)}
		there := func(answer func() any) func(url.Values) any {
			return func(url.Values) any {
				if l.warm.test == nil || l.warm.test["vmid"] != fmt.Sprint(vmid) {
					return gone
				}
				return answer()
			}
		}
		on("GET "+guest+"/config", there(func() any { return l.warm.test }))
		on("DELETE "+guest, there(func() any { l.warm.test = nil; return enTask }))
		on("POST "+guest+"/status/start", there(func() any { l.warm.testOn = "running"; return enTask }))
		on("POST "+guest+"/status/stop", there(func() any { l.warm.testOn = "stopped"; return enTask }))
		on("GET "+guest+"/status/current", there(func() any { return obj{"status": l.warm.testOn, "vmid": vmid} }))
	}
	on("GET /nodes/pve1/status", func(url.Values) any {
		return obj{"memory": obj{"available": 17179869184, "free": 1, "total": 34359738368}}
	})
	on("GET /nodes/pve1/storage", func(url.Values) any {
		return list{obj{"storage": "files", "type": "dir", "avail": 21474836480}, obj{"storage": "local-lvm", "type": "lvmthin", "avail": 21474836480}}
	})
	on("GET /nodes/pve1/network", func(url.Values) any { return list{obj{"iface": "vmbr0"}, obj{"iface": "vmbr9"}} })
}

// What a log or a row of a warm migration says about time and speed.
var enWarmTimed = append([]timed{
	{regexp.MustCompile(`^\d+ MB/s$`), "<speed>"},
	{regexp.MustCompile(`( GB) at \d+ MB/s$`), "$1 at <speed>"},
	{regexp.MustCompile(` in \d+ s \((.*), \d+ MB/s average`), " in <time> ($1, <speed> average"},
	{regexp.MustCompile(` in \d+ s\. Stopping`), " in <time>. Stopping"},
	{regexp.MustCompile(` converted in \d+s`), " converted in <time>"},
	{regexp.MustCompile(` consolidating after \d+s`), " consolidating after <time>"},
}, enTimed...)

// enWarmCalls leaves out the calls that keep a session, because their number
// depends on the time.
func (l *enLab) enWarmCalls() []string {
	var out []string
	for _, c := range l.take() {
		if !strings.Contains(c, "urn:CurrentTime") {
			out = append(out, c)
		}
	}
	return out
}

func enWarmMask(s *Side) {
	s.mask.timed = enWarmTimed
	s.mask.measured = map[string]bool{}
	for _, name := range []string{"projected_downtime_sec", "projectedDowntimeSec", "suggested_sync_interval_sec", "suggestedSyncIntervalSec", "changeRateBytesPerSec", "throughputBytesPerSec", "passOverheadSec"} {
		s.mask.measured[name] = true
	}
}

// enWarmAt has the lab at vsource001. at is "esxi" or "vc".
func enWarmAt(l *enLab, at string) []Step {
	sub := "NULL"
	if at == "vc" {
		sub = "'vcenter'"
	}
	return enStage(hyAddVSphereAt(l, l.enWarmCalls), l.proxmox, l.warmGuest,
		tnSQL(`UPDATE "Connection" SET "baseUrl" = '{{vsphere}}/`+at+`', sub_type = `+sub+` WHERE id = 'vsource001'`),
		func(_ testing.TB, s *Side) {
			s.SSH.ReplyWith(l.warmNode)
			s.SSH.Together(enScans)
			s.SSH.Decodes()
			enWarmMask(s)
			l.hyVSphere.mu.Lock()
			defer l.hyVSphere.mu.Unlock()
			l.props["Datastore"] = map[string]map[string]string{
				"datastore-1": {"summary.name": "ds1", "summary.capacity": "1099511627776", "summary.freeSpace": "549755813888"},
				"datastore-2": {"summary.name": "ds &lt;2&gt;", "summary.capacity": "107374182400", "summary.freeSpace": "5368709120"},
			}
		})
}

// enWarmProps are the properties of a machine that runs.
func enWarmProps(disks []string, more ...string) map[string]string {
	p := enProps("web", disks, append([]string{"runtime.powerState", enPower("poweredOn"),
		"storage.perDatastoreUsage", `<val xsi:type="ArrayOfVirtualMachineUsageOnDatastore"><VirtualMachineUsageOnDatastore><datastore type="Datastore">datastore-1</datastore><committed>1048576</committed></VirtualMachineUsageOnDatastore><VirtualMachineUsageOnDatastore><datastore type="Datastore">datastore-2</datastore><committed>5</committed></VirtualMachineUsageOnDatastore></val>`}, more...)...)
	p["config.hardware.device"] = strings.Replace(p["config.hardware.device"], "<macAddress>", "<slotInfo><pciSlotNumber>192</pciSlotNumber></slotInfo><macAddress>", 1)
	return p
}

// enWarmBody asks for a warm migration.
func enWarmBody(more ...any) obj {
	return enBody("vm-10", append([]any{"sourceVmName", "web", "migrationType", "warm", "transferMode", nil}, more...)...)
}

// enWarmRun migrates vm-10 while it runs.
func enWarmRun(l *enLab, name string, disks []string, machine []string, body []any, change func(*enLab)) Step {
	before := func(t testing.TB, s *Side) {
		l.machine("vm-10", enWarmProps(disks, machine...))
		l.with(l.warmed(change))(t, s)
		tnSQL(enSeen)(t, s)
	}
	return enPost(name, "admin", enWarmBody(body...), 200).tnBefore(before).enWait(enQuiet)
}

// enUntil waits until a query about the migration says true.
func enUntil(query string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		for end := time.Now().Add(3 * time.Minute); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			var is bool
			if err := s.DB.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM migration_jobs WHERE id = $1 AND (`+query+`))`, s.variables["job"]).Scan(&is); err != nil {
				t.Fatal(err)
			}
			if is {
				time.Sleep(700 * time.Millisecond) // for what comes right after
				return
			}
		}
		var row string
		_ = s.DB.QueryRow(t.Context(), `SELECT status || ' ' || current_step || ' idle ' || coalesce(hold_idle_at::text, 'no') || ' test ' || coalesce(test_state::text, 'no') || ' ' || (SELECT string_agg(l->>'msg', E'\n') FROM jsonb_array_elements(logs) l) FROM migration_jobs WHERE id = $1`, s.variables["job"]).Scan(&row)
		t.Errorf("%s: never %s, but %s", s.Name, query, row)
	}
}

// enSyncs makes the time between two copies short.
var enSyncs = tnSQL(`UPDATE "Connection" SET "migrationSyncIntervalSec" = 60 WHERE id = 'vsource001'`)

// enHolds makes a step go on until the migration waits between two copies.
func (s Step) enHolds() Step {
	before := s.Before
	s.Before = func(t testing.TB, side *Side) { enSyncs(t, side); before(t, side) }
	s.Save, s.Wait = map[string]string{"job": "data.jobId"}, enUntil("status = 'delta_sync' AND hold_idle_at IS NOT NULL")
	return s
}
