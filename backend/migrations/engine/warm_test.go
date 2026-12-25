package engine

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/migrations"
)

func TestAligned(t *testing.T) {
	const size = 10*mib + 5
	got := aligned([]extent{{Offset: 5 * mib, Length: 1}, {Offset: 10, Length: 20}, {Offset: 0, Length: mib + 1}, {Offset: 10 * mib, Length: mib}, {Offset: 20 * mib, Length: 5}, {Offset: 3 * mib, Length: 0}}, size)
	want := []extent{{Offset: 0, Length: 2 * mib}, {Offset: 5 * mib, Length: mib}, {Offset: 10 * mib, Length: 5}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// Every changed byte must be in exactly one of the scripts.
func TestCopyScripts(t *testing.T) {
	var parts []extent
	for i := range int64(2000) {
		parts = append(parts, extent{Offset: 3 * i * mib, Length: 10})
	}
	scripts := copyScripts("/dev/nbd0", "/dev/x", parts, 6000*mib)
	lines, bytes := 0, int64(0)
	for _, s := range scripts {
		if len(s.text) > longestScript || !strings.HasPrefix(s.text, "set -e\n") {
			t.Errorf("a script of %d bytes: %.40s", len(s.text), s.text)
		}
		lines += strings.Count(s.text, "\ndd if='/dev/nbd0' of='/dev/x' ")
		bytes += s.bytes
	}
	if len(scripts) < 2 || lines != 2000 || bytes != 2000*mib {
		t.Errorf("%d scripts, %d parts, %d bytes", len(scripts), lines, bytes)
	}
	if copyScripts("a", "b", nil, mib) != nil {
		t.Error("nothing is copied with a command")
	}
}

func TestMeter(t *testing.T) {
	var m meter
	for _, step := range []struct {
		chunk string
		bytes int64
		ok    bool
	}{
		{"1048576 bytes (1.0 MB, 1.0 MiB) cop", 0, false},
		{"ied, 2 s, 524 kB/s\r", 1048576, true},
		{"4194304 bytes (4.2 MB) copied, 4 s, 1 MB/s\n1+0 records in\n", 4194304, true},
		{"1000 bytes copied, 1 s, 1 kB/s", 4195304, true}, // the next dd
	} {
		if bytes, _, _, ok := m.read(step.chunk); ok != step.ok || ok && bytes != step.bytes {
			t.Errorf("%q: %d, %t", step.chunk, bytes, ok)
		}
	}
}

func TestMapped(t *testing.T) {
	for text, want := range map[string][]extent{
		`[{"offset":0,"length":10,"type":0},{"offset":10,"length":80,"type":3},{"offset":90,"length":20,"type":1}]`: {{Offset: 0, Length: 10}, {Offset: 90, Length: 10}},
		`[{"offset":0,"length":100,"type":2}]`:                                   nil,
		`[{"offset":0,"length":10,"type":0}]`:                                    {{Offset: -1}},
		`[{"offset":0,"length":10,"type":0},{"offset":20,"length":80,"type":3}]`: {{Offset: -1}},
		`oops`: {{Offset: -1}},
	} {
		got, ok := mapped(text, 100)
		if bad := len(want) == 1 && want[0].Offset < 0; bad == ok || ok && !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, %t", text, got, ok)
		}
	}
}

func TestCompareSums(t *testing.T) {
	got, err := compareSums([]string{"a", "b", "c"}, []string{"a", "x"}, 3, 10, "/dev/s")
	if err != nil || !reflect.DeepEqual(got, []extent{{Offset: 10, Length: 10}, {Offset: 20, Length: 10}}) {
		t.Errorf("%v, %v", got, err)
	}
	// A block of the source that cannot be read must not pass as equal.
	for _, from := range [][]string{{"a", "b"}, {"a", ofNothing, "c"}} {
		if _, err := compareSums(from, from, 3, 10, "/dev/s"); err == nil {
			t.Errorf("%v passes", from)
		}
	}
}

func TestDecide(t *testing.T) {
	b := budget{allowed: 300, fixed: 150, passes: 3}
	for _, c := range []struct {
		pass    int
		changed int64
		speed   float64
		manual  bool
		want    decision
		seconds int
	}{
		{0, 0, 0, false, cutOverNow, 150},
		{0, 1000, 10, false, cutOverNow, 250},
		{0, 10000, 10, false, copyAgain, 1150},
		{2, 10000, 10, false, askOperator, 1150},
		{0, 10, 0, false, copyAgain, mostSeconds},
		{9, 0, 0, true, copyAgain, 150},
	} {
		b.manual = c.manual
		if got, seconds := b.decide(c.pass, c.changed, c.speed); got != c.want || seconds != c.seconds {
			t.Errorf("%+v: %v, %d", c, got, seconds)
		}
	}
}

func TestSuggest(t *testing.T) {
	m := measure{Rate: mib, Speed: 100 * mib, Overhead: 30, Fixed: 150, Allowed: 300}
	for _, c := range []struct {
		pass, window float64
		want         int
	}{{10, 60, 120}, {200, 300, 900}, {10, 100000, 7200}, {100000, 1, 86400}} {
		if got := m.suggest(c.pass, c.window); got != c.want {
			t.Errorf("%v, %v: %d, want %d", c.pass, c.window, got, c.want)
		}
	}
	if got := m.downtime(3600); got != 151 {
		t.Errorf("down for %d s", got)
	}
}

func TestZeroScript(t *testing.T) {
	for rate, slice := range map[int]int64{0: gib, 100: 24 * mib, 1: 4 * mib, 100000: gib} {
		if got := sliceOf(rate); got != slice {
			t.Errorf("%d MiB/s: slices of %d", rate, got)
		}
	}
	text := zeroScript("/dev/san/vm-1-disk-0", 100)
	for _, part := range []string{"\ncap=104857600\n", "\nslice=25165824\n", "blkdiscard -z ", "z3\" & p3=$!", `[ "$off" -eq "$sz" ]`} {
		if !strings.Contains(text, part) {
			t.Errorf("no %q in %s", part, text)
		}
	}
}

func TestZeroRate(t *testing.T) {
	k, e := quiet(t)
	w := &warm{job: ready(t, k, e)}
	w.want.Target = "target"
	for _, c := range []struct {
		own     *int
		cluster string
		want    int
	}{{nil, "NULL", 0}, {new(50), "NULL", 50}, {nil, "80", 80}, {new(50), "80", 50}, {new(90), "80", 80}, {new(-1), "80", 80}} {
		apitest.Exec(t, k, `UPDATE "Connection" SET "warmZeroRateLimitMBps" = `+c.cluster+` WHERE id = 'target'`)
		w.want.ZeroRate = c.own
		if got := w.zeroRate(); got != c.want {
			t.Errorf("own %v, cluster %s: %d", c.own, c.cluster, got)
		}
	}
}

func TestRateArgs(t *testing.T) {
	if got := rateArgs("/tmp/a.sock", 50); got != "rate=400M rate-file='/tmp/a.sock.rate'" {
		t.Error(got)
	}
	if got := rateArgs("/tmp/a.sock", 0); got != "rate-file='/tmp/a.sock.rate'" {
		t.Error(got)
	}
}

func TestReadersIn(t *testing.T) {
	got := readersIn("11 nbdkit -f -r -U /tmp/proxcenter-vddk-abc-2000.sock --filter=rate vddk\n12 nbdkit x\n13 vi nbdkit -U /tmp/proxcenter-vddk-abc-1.sock\n14 nbdkit -f -U /tmp/proxcenter-xapi-c_1-full-0.sock nbd")
	want := []leftReader{{"11", "/tmp/proxcenter-vddk-abc-2000.sock", "vddk", "abc"}, {"14", "/tmp/proxcenter-xapi-c_1-full-0.sock", "xapi", "c_1"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v", got)
	}
	line := endReaders(append(got, leftReader{"1", "/tmp/proxcenter-vddk-a-1.sock", "vddk", "a"}, leftReader{"15", "/tmp/proxcenter-vddk-a-1.sock'; reboot", "vddk", "a"}))
	if strings.Contains(line, "reboot") || strings.Contains(line, "kill 1 ") || !strings.Contains(line, "chk 11 '/tmp/proxcenter-vddk-abc-2000.sock' && kill 11 ") || !strings.HasSuffix(line, "; rm -f /tmp/proxcenter-vddk-abc-* /tmp/proxcenter-xapi-c_1-*") {
		t.Error(line)
	}
	if endReaders(nil) != "" {
		t.Error("a command for no readers")
	}
}

func TestElsewhere(t *testing.T) {
	const net = "virtio=00:50:56:aa:bb:01,bridge=vmbr0,tag=7,firewall=1,queues=2"
	if got := elsewhere(net, "vmbr9", nil); got != "virtio=00:50:56:aa:bb:01,bridge=vmbr9,queues=2" {
		t.Error(got)
	}
	if got := elsewhere(net, "vmbr9", new(5)); got != "virtio=00:50:56:aa:bb:01,bridge=vmbr9,tag=5,queues=2" {
		t.Error(got)
	}
}

func TestUntrackable(t *testing.T) {
	for _, c := range []struct {
		version string
		disk    hypervisors.Disk
		want    string
	}{
		{"vmx-19", hypervisors.Disk{Mode: "persistent"}, ""},
		{"vmx-04", hypervisors.Disk{}, "hardware version vmx-04 is below vmx-07"},
		{"vmx-19", hypervisors.Disk{Mode: "independent_persistent"}, "independent disk present"},
		{"vmx-19", hypervisors.Disk{Sharing: "sharingMultiWriter"}, "multi-writer disk present"},
	} {
		if got := untrackable(c.version, []hypervisors.Disk{c.disk}); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

func TestWhyNoPrint(t *testing.T) {
	for out, want := range map[string]string{
		"s_client-exit=124\n":                             "no answer from h on port 443",
		"s_client-exit=1\nBIO_lookup_ex: x":               "cannot resolve",
		"connect: Connection refused":                     "refused the connection",
		"No route to host":                                "no route to h",
		"4027:error:0A00010B:SSL routines::wrong version": "TLS handshake with h:443 failed (SSL routines::wrong version)",
		"": "presented no certificate",
	} {
		if got := whyNoPrint(out, "h"); !strings.Contains(got, want) {
			t.Errorf("%q: %s", out, got)
		}
	}
}

func TestSpellLong(t *testing.T) {
	for seconds, want := range map[float64]string{0.4: "0 s", 59: "59 s", 65: "1 min 05 s", 3700: "1 h 01 min"} {
		if got := spellLong(seconds); got != want {
			t.Errorf("%v: %s", seconds, got)
		}
	}
}

func TestMachineChanges(t *testing.T) {
	from := machine{slots: []string{"scsi0", "scsi1"}, nets: []string{"virtio,bridge=a", "e1000=aa:bb,bridge=a"}}
	to := machine{slots: []string{"sata0", "scsi1"}, nets: []string{"e1000,bridge=a", "e1000=aa:bb,bridge=a"}}
	if got := strings.Join(to.changes(from), "; "); got != "Disk 1 scsi0 → sata0; net0 virtio → e1000" {
		t.Error(got)
	}
	if got := strings.Join(from.virtio(), " "); got != "scsi0 scsi1 net0" {
		t.Error(got)
	}
}

// Two copies of one machine would undo each other's snapshots.
func TestTakeSource(t *testing.T) {
	_, e := quiet(t)
	if by := e.takeSource("a:1", reading); by != "" {
		t.Error(by)
	}
	if e.takeSource("a:1", cleaning) != reading || e.takeSource("a:2", reading) != "" {
		t.Error("the machine is not taken, or another one is")
	}
	e.leaveSource("a:1")
	if e.takeSource("a:1", cleaning) != "" {
		t.Error("the machine stays taken")
	}
}

func TestTakeSlot(t *testing.T) {
	k, e := quiet(t)
	apitest.Exec(t, k, `UPDATE "Connection" SET "migrationMaxParallel" = 1 WHERE id = 'target'`)
	addJobs(t, k, map[string]row{"a": {status: "delta_sync", idle: true}, "b": {status: "full_copy", source: "other"}})
	w := &warm{job: newJob(e, "a")}
	if err := w.load(); err != nil {
		t.Fatal(err)
	}
	if w.takeSlot(forCopy) {
		t.Error("a slot past the limit")
	}
	if !w.takeSlot(forCutover) {
		t.Error("a cutover waits for a copy")
	}
	apitest.Exec(t, k, `UPDATE migration_jobs SET cutover_requested_at = now() WHERE id = 'b'`)
	if w.takeSlot(forCutover) {
		t.Error("a second cutover")
	}
	apitest.Exec(t, k, `UPDATE migration_jobs SET status = 'completed' WHERE id = 'b'`)
	if !w.takeSlot(forCopy) {
		t.Error("no slot although one is free")
	}
}

func TestWithdraw(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	j.run(func(j *job) error {
		apitest.Exec(t, k, `UPDATE migration_jobs SET cutover_requested_at = '2026-01-01' WHERE id = 'j'`)
		if err := j.look(); err != nil || !j.cutover() {
			t.Fatalf("the request is not seen: %v", err)
		}
		apitest.Exec(t, k, `UPDATE migration_jobs SET cutover_requested_at = '2026-01-02' WHERE id = 'j'`)
		if j.withdraw(); !j.cutover() {
			t.Error("a newer request is gone")
		}
		if j.withdraw(); j.cutover() {
			t.Error("the request stays")
		}
		return nil
	})
}

// A pass that fails is tried again, since the target holds the last whole copy.
func TestAgain(t *testing.T) {
	k, e := quiet(t)
	w := &warm{job: ready(t, k, e)}
	during(w, func() {
		apitest.Exec(t, k, `UPDATE migration_jobs SET cutover_requested_at = now() WHERE id = 'j'`)
		_, cut, err := w.again("Pass", func() (int64, error) { return 0, errors.New("x") })
		if !cut || err != nil {
			t.Errorf("%t, %v", cut, err)
		}
		bytes, cut, err := w.again("Pass", func() (int64, error) { return 5, nil })
		if bytes != 5 || cut || err != nil {
			t.Errorf("%d, %t, %v", bytes, cut, err)
		}
	})
}

// during does something while the job runs.
func during(w *warm, do func()) { w.job.run(func(*job) error { do(); return nil }) }

// fakeSource is a source that only knows its power.
type fakeSource struct {
	warmSource
	power  bool
	refuse error
	silent bool // no tools
	halts  int
	after  func()
}

func (f *fakeSource) shutdown() error {
	if f.refuse == nil {
		f.power = false
	}
	if f.after != nil {
		f.after()
	}
	return f.refuse
}
func (f *fakeSource) off() (bool, error) { return !f.power, nil }
func (f *fakeSource) halt() error        { f.halts++; f.power = false; return nil }
func (f *fakeSource) deaf(error) bool    { return f.silent }

// The source is turned off by force only when its guest cannot be asked, or
// when the operator says so.
func TestPowerOff(t *testing.T) {
	k, e := quiet(t)
	w := &warm{job: ready(t, k, e)}
	during(w, func() {
		for _, c := range []struct {
			name   string
			source fakeSource
			halts  int
		}{
			{"asked", fakeSource{}, 0},
			{"deaf", fakeSource{refuse: errors.New("no tools"), silent: true}, 1},
			{"forced", fakeSource{refuse: errors.New("busy"), after: func() {
				apitest.Exec(t, k, `UPDATE migration_jobs SET force_poweroff_requested_at = now() WHERE id = 'j'`)
			}}, 1},
		} {
			f := &c.source
			f.power, w.src = true, f
			if err := w.powerOff("x", "cutover"); err != nil || f.power || f.halts != c.halts {
				t.Errorf("%s: %v, power %t, %d by force", c.name, err, f.power, f.halts)
			}
		}
		f := &fakeSource{power: true, refuse: errors.New("busy"), after: func() { apitest.Exec(t, k, `UPDATE migration_jobs SET status = 'cancelled' WHERE id = 'j'`) }}
		w.src = f
		if err := w.powerOff("x", "cutover"); !errors.Is(err, errCancelled) || !f.power {
			t.Errorf("cancelled: %v, power %t", err, f.power)
		}
	})
}

func TestJudge(t *testing.T) {
	line := func(kind, text string) string { return `{"type":"` + kind + `","message":"` + text + `"}` + "\n" }
	for _, c := range []struct {
		name, log string
		code      int
		ok        bool
		why       string
	}{
		{"drivers", line("message", "Converting Debian (debian11) to run on KVM") + line("info", "This guest has virtio drivers installed."), 0, true, ""},
		{"nothing said", "", 0, false, "did not report"},
		{"error", line("error", "virt-v2v-in-place: error: broken"), 1, false, "broken"},
		{"plain error", "a\nlibguestfs: error: x\nb\n", 1, false, "libguestfs: error: x"},
		{"hibernated", line("error", "the disk was mounted read-only"), 1, false, "not shut down cleanly"},
		{"overlay", "", noOverlay, false, "overlay"},
	} {
		if o, _ := judge(c.log, c.code, ""); o.ok != c.ok || !strings.Contains(o.why, c.why) {
			t.Errorf("%s: %+v", c.name, o)
		}
	}
}

// Nothing of a machine that ran may be removed, whatever the operator asked.
func TestStartedTargetStays(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	w := &warm{job: j, started: true}
	during(w, func() {
		w.made, w.vmid = true, 500
		w.removeMachine(true)
	})
	if _, _, last := end(t, k); !strings.HasPrefix(last, "Kept target VM 500: it was started") {
		t.Error(last)
	}
}

func TestTestForm(t *testing.T) {
	tr := &trial{warm: &warm{job: &job{id: "j"}, data: []warmDisk{{kept: kept{}}}}, vmid: 501}
	m := machine{name: "web", slots: []string{"scsi0"}, boot: "scsi0", nets: []string{"virtio=aa,bridge=vmbr0"}, efi: "san:1,efitype=4m"}
	f := tr.testForm(m, migrations.TestRequest{Storage: "files"})
	got := map[string]string{}
	for _, p := range f {
		got[p[0]] = p[1]
	}
	if got["name"] != "web-test" || got["efidisk0"] != "files:1,efitype=4m" || !strings.HasPrefix(got["scsi0"], "files:501/vm-501-test-j-0.qcow2,backup=0") || got["net0"] != "" || !strings.Contains(got["description"], testMark("j")) {
		t.Errorf("%v", got)
	}
}

// The clean-up after a crash reads these lines from the log of the job.
func TestLinesForTheCleanUp(t *testing.T) {
	if m := mappedLine.FindStringSubmatch("Disk 2: target ceph:vm-500-disk-1 → /dev/rbd3 (0.1 GB)"); m == nil || m[1] != "ceph:vm-500-disk-1" || m[2] != "/dev/rbd3" {
		t.Errorf("%q", m)
	}
	if mappedLine.MatchString("Disk 1: target local-lvm:vm-500-disk-0 → /dev/pve/vm-500-disk-0 (0.1 GB)") {
		t.Error("a device that is not of RBD")
	}
	if !trackedSome.MatchString("CBT enabled on 1 of 2 source disk(s), already on for the others (left as is)") || trackedSome.MatchString(trackedDisks) {
		t.Error("the line about some disks is not told apart")
	}
}

// A newer migration of the machine cleans the source itself.
func TestCleanUpLeavesNewerRuns(t *testing.T) {
	k, e := quiet(t)
	addJobs(t, k, map[string]row{"a": {status: "failed"}})
	apitest.Exec(t, k, `UPDATE migration_jobs SET config = config || '{"migrationType": "warm"}', source_vm_id = 'vm', target_vmid = 500 WHERE id = 'a'`)
	e.takeSource("source:vm", reading)
	e.cleanAfterCrash("a")
	var lines int
	if err := k.DB.QueryRow(t.Context(), `SELECT coalesce(jsonb_array_length(CASE WHEN jsonb_typeof(logs) = 'array' THEN logs END), 0) FROM migration_jobs WHERE id = 'a'`).Scan(&lines); err != nil || lines != 0 {
		t.Errorf("%d lines, %v", lines, err)
	}
	e.leaveSource("source:vm")
	e.cleanAfterCrash("a")
	if by := e.takeSource("source:vm", reading); by != "" {
		t.Error("the clean-up keeps the machine")
	}
	if err := k.DB.QueryRow(t.Context(), `SELECT jsonb_array_length(logs) FROM migration_jobs WHERE id = 'a'`).Scan(&lines); err != nil || lines == 0 {
		t.Errorf("nothing was told: %v", err)
	}
}
