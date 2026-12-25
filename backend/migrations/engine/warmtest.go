package engine

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/migrations"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// While a warm migration waits for the operator, they can start a copy of the
// machine to see whether it works. It runs on overlays, so the volumes are only
// read, and it is removed again.

const (
	testEvery  = time.Second
	testGone   = 10 * time.Second
	probeEvery = 30 * time.Second
	testRoom   = 2 * gib // free on the storage to begin
	leastRoom  = gib     // and to go on
	testMemory = 1024    // MiB that the node keeps free
)

// endOfTest is why a test ends before its time.
type endOfTest struct {
	why     string
	level   level
	refused bool // it did not work
}

func (e *endOfTest) Error() string { return e.why }

func refuseTest(format string, args ...any) error {
	return &endOfTest{fmt.Sprintf(format, args...), warn, true}
}

// trial is one test.
type trial struct {
	*warm
	node     *node
	state    object
	vmid     int
	overlays []string
	made     bool // the machine may exist
}

func (t *trial) report(more object) {
	for name, v := range more {
		t.state[name] = v
	}
	_, _ = t.DB.Exec(t.ctx, `UPDATE migration_jobs SET test_state = $2, updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1`, t.id, t.state)
}

func (t *trial) say(l level, format string, args ...any) { t.node.log(l, format, args...) }

// stop says whether the test must end.
func (t *trial) stop() error {
	s := t.signal()
	switch {
	case t.check() != nil:
		return t.check()
	case s.Cutover != nil:
		return &endOfTest{"a cutover was requested", info, false}
	case s.TestStop:
		return &endOfTest{"stopped by the operator", info, false}
	}
	return nil
}

func moment() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z") }

// test runs the test that the operator asked for. Only the end of the whole
// migration is an error.
func (w *warm) test() error {
	own := *w.node
	own.prefix = "Test: "
	t := &trial{warm: w, node: &own, state: object{"phase": "preparing"}}
	err := t.guard(t.run)
	if w.ctx.Err() != nil {
		return w.ctx.Err() // the next start cleans up
	}
	end := &endOfTest{why: "ended", level: info}
	if cancelled := w.check() != nil; cancelled {
		end.why = "the migration was cancelled"
	} else if err != nil && !errors.As(err, &end) {
		end = &endOfTest{err.Error(), bad, true}
	}
	stays := false
	if t.made {
		t.report(object{"phase": "stopping"})
		if err := w.removeTest(t.vmid, t.overlays); err != nil {
			left := fmt.Sprintf("test VM %d could not be removed (%s): stop and delete it in Proxmox", t.vmid, err)
			if end.refused {
				left = end.why + "; " + left
			}
			end, stays = &endOfTest{left, bad, true}, true
		}
	} else {
		w.removeOverlays(t.overlays)
	}
	phase, resume := "ended", ", syncs resume"
	if end.refused {
		phase = "failed"
	}
	if w.check() != nil {
		resume = ""
	}
	t.report(object{"phase": phase, "reason": w.clean(end.why), "endedAt": moment()})
	switch {
	case stays:
		t.say(end.level, "%s. No sync runs until it is gone, because it may still read what a sync writes", end.why)
	case end.refused && t.vmid == 0:
		t.say(end.level, "not started: %s", end.why)
	case end.refused:
		t.say(end.level, "stopped: %s. Test VM %d and its overlays removed", end.why, t.vmid)
	case t.made:
		t.say(end.level, "ended (%s); test VM %d and its overlays removed%s", end.why, t.vmid, resume)
	default:
		t.say(end.level, "ended (%s) before the test VM was created%s", end.why, resume)
	}
	for try := 0; ; try++ {
		if err := w.forget(`test_request = NULL, test_stop_requested_at = NULL`); err == nil {
			break
		}
		if try == 2 {
			t.say(bad, "could not clear the test request on the job: it may start again; stop it from the migrate dialog")
			break
		}
		_ = w.wait(2 * testEvery)
	}
	if stays && w.gone(t.vmid, t.overlays, testGone) {
		t.say(info, "test VM %d is gone, syncs resume", t.vmid)
	}
	return w.check()
}

func (t *trial) run() error {
	guest := t.system
	guest.static = t.staticIPs()
	request, err := migrations.ReadTest(t.signal().Test)
	if err != nil {
		return refuseTest("%s", err)
	}
	t.report(object{"storage": request.Storage, "step": "checks", "preparingSince": moment()})
	t.say(info, "syncs paused; preparing a test VM on %s", request.Storage)
	if err := t.stop(); err != nil {
		return err
	}
	if err := inTurn(func() error { return t.affordable(request.Storage) }, t.stop, func() error { return t.places(request.Storage) }); err != nil {
		return err
	}
	wanted, done := t.wantsConversion(), false
	if wanted {
		t.report(object{"step": "conversion"})
		o, err := t.node.convert(guest, t.devices(), t.overlays, t.stop)
		if err != nil {
			return err
		}
		if done = o.ok; done {
			t.say(success, "guest converted in %ds%s, as the cutover would", o.seconds, inBrackets(o.system))
		} else {
			t.say(warn, "guest conversion not applied: %s. The test boots the hardware the cutover would fall back to", strings.TrimRight(o.why, "."))
		}
	} else {
		t.report(object{"step": "overlay"})
	}
	if !done {
		if r := t.node.sh(overlayScript(t.devices(), t.overlays), 0); !r.Success {
			return refuseTest("the overlays could not be created: %s", cmp.Or(r.Error, r.Output, "qemu-img failed"))
		}
	}
	t.report(object{"step": "boot"})
	t.src.silenceTest(t.node, t.overlays[0])
	if err := t.stop(); err != nil {
		return err
	}
	m := t.new
	if done {
		m = t.src.machine(converted)
	} else if wanted {
		m = t.src.machine(withoutNew)
	}
	if err := t.boot(m, request); err != nil {
		return err
	}
	return t.watchTest(m, request)
}

// affordable makes sure that the node and the storage have room for the test.
func (t *trial) affordable(storage string) error {
	node, err := proxmox.Get[struct {
		Memory struct {
			Available any `json:"available"`
			Free      any `json:"free"`
		} `json:"memory"`
	}](t.ctx, t.Proxmox, t.conn, t.onNode()+"/status")
	if err != nil {
		return err
	}
	bytes, _ := loose.Numeric(cmp.Or(node.Memory.Available, node.Memory.Free))
	if free := int(bytes / mib); free < t.new.memory+testMemory {
		return refuseTest("not enough RAM on %s: %d MiB available, the test VM needs %d MiB plus %d MiB of margin", t.want.Node, free, t.new.memory, testMemory)
	}
	at, err := proxmox.Get[struct {
		Free any `json:"avail"`
	}](t.ctx, t.Proxmox, t.conn, t.onNode()+"/storage/"+proxmox.Escape(storage)+"/status")
	if err != nil {
		return err
	}
	if free, _ := loose.Numeric(at.Free); free < testRoom {
		return refuseTest("only %s GiB free on %s, a test needs at least %s GiB free", inGB(int64(free)), storage, inGB(testRoom))
	}
	return nil
}

// overlayName has the job in it: two clusters that share the storage can take
// the same number for a test.
func (t *trial) overlayName(storage string, i int) string {
	return fmt.Sprintf("%[1]s:%[2]d/vm-%[2]d-test-%[3]s-%[4]d.qcow2", storage, t.vmid, t.id, i)
}

// places finds a number for the machine and the files of its disks.
func (t *trial) places(storage string) (err error) {
	if t.vmid, err = t.numbers.reserve(t.ctx, t.want.Target, t.id, t.nextID); err != nil {
		return err
	}
	var ask []string
	for i := range t.data {
		ask = append(ask, "pvesm path "+q(t.overlayName(storage, i)))
	}
	r := t.node.sh(strings.Join(ask, " && "), 0)
	paths := linesOf(r.Output)
	for _, p := range paths {
		if !deviceForm.MatchString(p) {
			paths = nil
			break
		}
	}
	if !r.Success || len(paths) != len(t.data) {
		return refuseTest("the overlay paths on %s could not be resolved: %s", storage, cmp.Or(r.Error, r.Output, "no output"))
	}
	t.overlays = paths
	t.report(object{"testVmid": t.vmid, "overlays": paths})
	return nil
}

// testMark is in the description of the machine of a test. Nothing without it
// is ever removed.
func testMark(job string) string { return "ProxCenter migration test of job " + job }

var netPlace = regexp.MustCompile(`^(bridge|tag|firewall)=`)

// elsewhere connects a network card to the network of the test.
func elsewhere(net, bridge string, tag *int) string {
	parts := strings.Split(net, ",")
	out := parts[0] + ",bridge=" + bridge
	if tag != nil {
		out += ",tag=" + strconv.Itoa(*tag)
	}
	for _, p := range parts[1:] {
		if !netPlace.MatchString(p) {
			out += "," + p
		}
	}
	return out
}

// testForm is the request that creates the machine of the test.
func (t *trial) testForm(m machine, r migrations.TestRequest) form {
	on := func(value string) string {
		if value == "" {
			return ""
		}
		return r.Storage + value[strings.Index(value, ":"):]
	}
	bare := m
	bare.name, bare.nets, bare.efi, bare.tpm = m.name+"-test", nil, on(m.efi), on(m.tpm)
	f := bare.form(t.vmid)
	f = append(f, form{{"tags", "proxcenter-test"}, {"onboot", "0"}, {"description", testMark(t.id)}}...)
	for i := range t.data {
		f = append(f, [2]string{m.slots[i], t.overlayName(r.Storage, i) + ",backup=0" + t.driveOptions(i, m.slots[i])})
	}
	f = append(f, [2]string{"boot", "order=" + m.boot})
	if r.Bridge != nil {
		for i, n := range m.nets {
			f = append(f, [2]string{"net" + strconv.Itoa(i), elsewhere(n, *r.Bridge, r.Tag)})
		}
	}
	return f
}

const lostWait = 15 * time.Second

// boot creates the machine of the test and starts it.
func (t *trial) boot(m machine, r migrations.TestRequest) error {
	ask := func(path string, body any) error {
		task, err := t.change(http.MethodPost, path, body, 0)
		if err == nil && task != "" && task != "null" {
			return t.finished(task, taskTime)
		}
		if err != nil && proxmox.MaybeDone(err) {
			_ = t.wait(lostWait) // so that the clean-up finds what was made
		}
		return err
	}
	t.made = true
	if err := ask(t.onNode()+"/qemu", t.testForm(m, r)); err != nil {
		return err
	}
	return ask(fmt.Sprintf("%s/qemu/%d/status/start", t.onNode(), t.vmid), nil)
}

// watchTest waits for the end of the test. The overlays grow, so it ends early
// when the storage fills up.
func (t *trial) watchTest(m machine, r migrations.TestRequest) error {
	start := time.Now().UTC()
	end := start.Add(time.Duration(r.Seconds) * time.Second)
	t.report(object{"phase": "running", "startedAt": start.Format("2006-01-02T15:04:05.000Z"), "endsAt": end.Format("2006-01-02T15:04:05.000Z")})
	network := "no network"
	if r.Bridge != nil {
		if network = "network on " + *r.Bridge; r.Tag != nil {
			network += fmt.Sprintf(" VLAN %d", *r.Tag)
		}
	}
	t.say(success, "VM %d (%s-test) started on %s, %s; it stops by itself after %d h", t.vmid, m.name, t.want.Node, network, r.Seconds/3600)
	files := make([]string, len(t.overlays))
	for i, f := range t.overlays {
		files[i] = q(f)
	}
	look := fmt.Sprintf("du -B1 -c %s 2>/dev/null | tail -n1 | cut -f1; df -B1 --output=avail %s | tail -n1", strings.Join(files, " "), q(foldersOf(t.overlays)[0]))
	for probed := (time.Time{}); ; {
		var ends *endOfTest
		if err := t.stop(); errors.As(err, &ends) && t.signal().Cutover != nil {
			ends.level = warn
			return ends
		} else if err != nil {
			return err
		}
		if !time.Now().Before(end) {
			return &endOfTest{"time limit reached", info, false}
		}
		if time.Since(probed) >= probeEvery {
			probed = time.Now()
			said := strings.Split(t.node.sh(look, 0).Output, "\n")
			number := func(i int) float64 {
				if i < len(said) {
					if n, err := strconv.ParseFloat(strings.TrimSpace(said[i]), 64); err == nil {
						return n
					}
				}
				return math.NaN()
			}
			if used := number(0); used > 0 {
				t.report(object{"overlayBytes": int64(used)})
			}
			if number(1) < leastRoom {
				return &endOfTest{fmt.Sprintf("free space on %s fell under %s GiB", r.Storage, inGB(leastRoom)), warn, false}
			}
		}
		_ = t.sleep(testEvery)
	}
}

// gone waits until a test machine that could not be removed is gone. It is false
// when the job ends before that.
func (j *job) gone(vmid int, overlays []string, every time.Duration) bool {
	for j.wait(every) == nil && j.check() == nil {
		if j.removeTest(vmid, overlays) == nil {
			return true
		}
	}
	return false
}

func (j *job) removeOverlays(files []string) {
	if j.node == nil || len(files) == 0 {
		return
	}
	line := "rm -f"
	for _, f := range files {
		line += " " + q(f)
	}
	j.node.sh(line, 0)
	line = "rmdir --ignore-fail-on-non-empty"
	for _, f := range foldersOf(files) {
		line += " " + q(f)
	}
	j.node.sh(line, 0)
}

var notThere = regexp.MustCompile(`(?i)does not exist|not found`)

// marked reports whether a machine is that of the test of this job.
func (j *job) marked(config object) bool {
	return strings.Contains(text(config["description"]), testMark(j.id))
}

// onOverlays reports whether a machine has disks of the test of this job.
func (j *job) onOverlays(config object) bool {
	for _, value := range config {
		if strings.Contains(text(value), "-test-"+j.id+"-") {
			return true
		}
	}
	return false
}

// removeTest removes the machine of a test and its overlays. A machine that is
// not of this job is left alone.
func (j *job) removeTest(vmid int, overlays []string) error {
	at := fmt.Sprintf("%s/qemu/%d", j.onNode(), vmid)
	config, err := proxmox.Get[object](j.ctx, j.Proxmox, j.conn, at+"/config")
	if err != nil && !notThere.MatchString(err.Error()) {
		return err
	}
	if err != nil { // somebody may have moved it to another node
		rows, err := proxmox.Get[[]object](j.ctx, j.Proxmox, j.conn, "/cluster/resources?type=vm")
		if err != nil {
			return err
		}
		for _, row := range rows {
			if loose.Text(row["vmid"]) != strconv.Itoa(vmid) || row["type"] != "qemu" || row["node"] == j.want.Node {
				continue
			}
			node := text(row["node"])
			moved, err := proxmox.Get[object](j.ctx, j.Proxmox, j.conn, fmt.Sprintf("/nodes/%s/qemu/%d/config", proxmox.Escape(node), vmid))
			if err != nil {
				return err
			}
			if j.marked(moved) || j.onOverlays(moved) {
				return fmt.Errorf("VM %d is on %s now, so nothing was removed: delete it in Proxmox", vmid, node)
			}
		}
	}
	if err != nil || !j.marked(config) {
		if j.onOverlays(config) {
			return fmt.Errorf("VM %d has the disks of the test, but not its description any more, so nothing was removed: delete it in Proxmox", vmid)
		}
		j.removeOverlays(overlays)
		return nil
	}
	finish := func(task string, err error) error {
		if err == nil && task != "" && task != "null" {
			err = j.finished(task, taskTime)
		}
		return err
	}
	if s, err := proxmox.Get[object](j.ctx, j.Proxmox, j.conn, at+"/status/current"); err != nil || s["status"] != "stopped" {
		if err := finish(j.change(http.MethodPost, at+"/status/stop", nil, 0)); err != nil {
			return err
		}
	}
	if _, err := j.removeWith(vmid, finish); err != nil {
		return err
	}
	j.removeOverlays(overlays)
	return nil
}
