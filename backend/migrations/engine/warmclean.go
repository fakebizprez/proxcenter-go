package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// What a warm migration leaves behind when the server stops: programs on the
// node, the machine of a test, and snapshots at the source, which grow until
// someone removes them.

// leftReader is an nbdkit on a node.
type leftReader struct{ pid, sock, family, job string }

var readerLine = regexp.MustCompile(`^(\d+)\s+nbdkit\s.*?\s-U\s+(/tmp/proxcenter-(vddk|xapi)-([A-Za-z0-9_]+)-\S*)`)

func readersIn(output string) (out []leftReader) {
	for _, line := range linesOf(output) {
		if m := readerLine.FindStringSubmatch(line); m != nil {
			out = append(out, leftReader{pid: m[1], sock: m[2], family: m[3], job: m[4]})
		}
	}
	return out
}

var readerSock = regexp.MustCompile(`^/tmp/proxcenter-(vddk|xapi)-[A-Za-z0-9_]+-[A-Za-z0-9_.-]+$`)

// endReaders ends some nbdkits. Each is looked at again first, because its
// number can be that of another program by then.
func endReaders(all []leftReader) string {
	var soft, hard, files []string
	for _, r := range all {
		if !pidForm.MatchString(r.pid) || r.pid == "1" || !readerSock.MatchString(r.sock) {
			continue
		}
		line := "chk " + r.pid + " '" + r.sock + "' && kill"
		if slices.Contains(soft, line+" "+r.pid+" 2>/dev/null") {
			continue
		}
		soft, hard = append(soft, line+" "+r.pid+" 2>/dev/null"), append(hard, line+" -9 "+r.pid+" 2>/dev/null")
		if at := "/tmp/proxcenter-" + r.family + "-" + r.job + "-*"; !slices.Contains(files, at) {
			files = append(files, at)
		}
	}
	if soft == nil {
		return ""
	}
	return `chk() { c=$(tr '\0' ' ' 2>/dev/null < /proc/$1/cmdline) || return 1; case "$c" in "nbdkit "*" -U $2 "*) return 0;; esac; return 1; }; ` +
		strings.Join(slices.Concat(soft, []string{"sleep 1"}, hard), "; ") + "; rm -f " + strings.Join(files, " ")
}

// clearReaders ends the nbdkits on the node that belong to finished migrations.
// A failure is only told. own is the job that asks.
func (n *node) clearReaders(own string) {
	r := n.sh(`pgrep -a -f '^[n]bdkit .* -U /tmp/proxcenter-(vddk|xapi)-' 2>/dev/null || true`, 0)
	if !r.Success {
		n.log(warn, "Could not list leftover nbdkit readers on %s (%s); continuing", n.name, saidOr(r))
		return
	}
	all := readersIn(r.Output)
	if all == nil {
		return
	}
	var ids []string
	for _, r := range all {
		ids = append(ids, r.job)
	}
	over := map[string]bool{}
	rows, err := n.DB.Query(n.ctx, `SELECT id, status IN ('completed', 'failed', 'cancelled') FROM migration_jobs WHERE id = ANY($1)`, ids)
	if err == nil {
		for rows.Next() {
			var id string
			var is bool
			if err = rows.Scan(&id, &is); err != nil {
				break
			}
			over[id] = is
		}
		rows.Close()
		if err == nil {
			err = rows.Err()
		}
	}
	if err != nil {
		n.log(warn, "Leftover reader sweep skipped: %s", err)
		return
	}
	var orphans []leftReader
	var ended, busy, foreign []string
	for _, r := range all {
		switch is, known := over[r.job]; {
		case r.job == own:
		case !known:
			foreign = append(foreign, r.pid)
		case is:
			orphans, ended = append(orphans, r), append(ended, r.pid)
		default:
			busy = append(busy, r.pid)
		}
	}
	if busy != nil {
		n.log(info, "%d nbdkit reader(s) of other running migrations on %s (pid %s); left running", len(busy), n.name, strings.Join(busy, ", "))
	}
	if foreign != nil {
		n.log(warn, "%d nbdkit reader(s) on %s belong to no migration this server knows (pid %s); left running", len(foreign), n.name, strings.Join(foreign, ", "))
	}
	line := endReaders(orphans)
	if line == "" {
		return
	}
	if r := n.sh(line, time.Minute); !r.Success {
		n.log(warn, "Could not stop the leftover nbdkit readers on %s (%s); continuing", n.name, saidOr(r))
		return
	}
	n.log(warn, "Stopped %d leftover nbdkit reader(s) of finished migrations on %s: pid %s, socket and password files removed", len(orphans), n.name, strings.Join(ended, ", "))
}

func saidOr(r nodessh.Result) string {
	if s := said(r); s != "" {
		return s
	}
	return "no output"
}

// cleanAfterCrash cleans up after a warm migration that a stopped server left.
// The target stays, because it may be all that is left of the machine.
func (e *Engine) cleanAfterCrash(id string) {
	j := newJob(e, id)
	j.after = true
	if j.load() != nil || j.want.Type != "warm" {
		return
	}
	pool, at := j.want.SourceType == "xcpng", "vSphere"
	if pool {
		at = "the XCP-ng pool"
	}
	if err := j.guard(func() error { return j.cleanWarm(pool) }); err != nil && j.ctx.Err() == nil {
		j.log(warn, "Could not clean the source VM after the restart (%s): remove any proxcenter-warm-* snapshot from it in %s.", err, at)
	}
}

func (j *job) cleanWarm(pool bool) error {
	machine := j.want.Source + ":" + j.want.VM
	if j.takeSource(machine, cleaning) != "" {
		return nil // a newer migration cleans the source itself
	}
	defer j.leaveSource(machine)
	var vmid *int
	var state struct {
		VMID     int      `json:"testVmid"`
		Phase    string   `json:"phase"`
		Overlays []string `json:"overlays"`
	}
	var test any
	var lines []string
	if err := j.DB.QueryRow(j.ctx, `SELECT target_vmid, test_state, ARRAY(SELECT coalesce(l->>'msg', '') FROM jsonb_array_elements(CASE WHEN jsonb_typeof(logs) = 'array' THEN logs ELSE '[]' END) l) FROM migration_jobs WHERE id = $1`, j.id).Scan(&vmid, &test, &lines); err != nil {
		return err
	}
	if raw, err := json.Marshal(test); err == nil {
		_ = json.Unmarshal(raw, &state)
	}
	if vmid != nil {
		j.vmid = *vmid
		j.log(warn, "Target VM %d on %s was left as the interrupted run made it. Delete it in Proxmox if you do not keep it; a retry creates a new VM.", j.vmid, j.want.Node)
	}
	lost := inTurn(j.openTarget, func() error { return j.openNode(nodessh.OpMigrateWarm) })
	if state.VMID != 0 && state.Phase != "ended" && state.Phase != "failed" {
		err := lost
		if err == nil {
			err = j.removeTest(state.VMID, state.Overlays)
		}
		if err == nil {
			_, err = j.DB.Exec(j.ctx, `UPDATE migration_jobs SET test_state = test_state || jsonb_build_object('phase', 'ended', 'reason', 'the server restarted', 'endedAt', $2::text), test_request = NULL, test_stop_requested_at = NULL, updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1`, j.id, moment())
		}
		if err != nil {
			j.log(warn, "Could not remove test VM %d on %s (%s): delete it in Proxmox, with its disks", state.VMID, j.want.Node, err)
		} else {
			j.log(info, "Test VM %d removed after the server restarted", state.VMID)
		}
	}
	var newer bool
	if err := j.DB.QueryRow(j.ctx, `SELECT EXISTS (SELECT FROM migration_jobs WHERE id <> $1 AND source_connection_id = $2 AND source_vm_id = $3 AND status NOT IN ('completed', 'failed', 'cancelled', 'queued'))`, j.id, j.want.Source, j.want.VM).Scan(&newer); err != nil || newer {
		return err
	}
	if lost != nil {
		j.log(warn, "Could not stop the copy reader of this run on %s (%s); the next warm job on that node will.", j.want.Node, lost)
	} else {
		j.node.clearReaders("")
		if vmid != nil {
			j.unmapAfterCrash(lines)
		}
	}
	if pool {
		return j.cleanPool(lines)
	}
	return j.cleanVSphere(lines)
}

var mappedLine = regexp.MustCompile(`^Disk \d+: target (\S+) → (/dev/rbd\d+) `)

// unmapAfterCrash lets go of the RBD devices of the target, unless it runs.
func (j *job) unmapAfterCrash(lines []string) {
	type device struct{ volume, path string }
	var all []device
	for _, line := range lines {
		if m := mappedLine.FindStringSubmatch(line); m != nil {
			all = append(all, device{m[1], m[2]})
		}
	}
	if all == nil {
		return
	}
	if strings.Contains(j.node.sh(fmt.Sprintf("qm status %d 2>&1", j.vmid), 0).Output, "status: running") {
		j.log(info, "Target VM %d is running: its RBD mappings on %s are left alone", j.vmid, j.want.Node)
		return
	}
	var now []struct{ Name, Device string }
	_ = json.Unmarshal([]byte(j.node.sh("rbd showmapped --format json 2>/dev/null", 0).Output), &now)
	own := regexp.MustCompile(`^vm-` + strconv.Itoa(j.vmid) + `-disk-\d+$`)
	var released, kept []string
	for _, d := range all {
		for _, m := range now {
			if m.Device != d.path || !own.MatchString(m.Name) || !strings.HasSuffix(d.volume, ":"+m.Name) {
				continue
			}
			if j.node.sh("rbd unmap "+q(d.path)+" 2>/dev/null", 0).Success {
				released = append(released, d.path+" ("+d.volume+")")
			} else {
				kept = append(kept, d.path)
			}
			break
		}
	}
	if released != nil {
		j.log(info, "Released the RBD mapping(s) of target VM %d on %s: %s", j.vmid, j.want.Node, strings.Join(released, ", "))
	}
	if kept != nil {
		j.log(warn, `Could not release %s on %s (still in use?); run "rbd unmap" on the node once the VM is checked`, strings.Join(kept, ", "), j.want.Node)
	}
}

const (
	noneLeft       = "No warm snapshot left on the source VM after the restart"
	crashMergeTime = time.Hour
)

func (j *job) cleanVSphere(lines []string) error {
	source, err := hypervisors.Open(j.ctx, j.DB, j.Keys, j.tenant, j.want.Source, "vmware")
	if errors.Is(err, hypervisors.ErrNoSource) {
		return nil
	}
	if err != nil {
		return err
	}
	j.hide(source.Password)
	v, err := hypervisors.DialVSphere(j.ctx, source)
	if err != nil {
		return err
	}
	defer v.Close(j.ctx)
	say := func(l level, text string) { j.log(l, "%s", text) }
	if sweepVMware(j.ctx, v, j.want.VM, say) == 0 {
		j.log(info, noneLeft)
	}
	if due, err := v.Merging(j.ctx, j.want.VM); err == nil && due {
		mergeAfter(j.ctx, v, j.want.VM, crashMergeTime, "after the snapshot removal", `: run "Consolidate" on the VM in vSphere before migrating it again.`, say)
	}
	if slices.Contains(lines, trackedByUs) {
		if err := v.Track(j.ctx, j.want.VM, false); err != nil {
			j.log(warn, "Could not disable CBT on the source again: %s. It was off before the migration; switch it off in vSphere if you do not want it.", err)
		} else {
			j.log(info, "CBT disabled on source again (it was off before the migration)")
		}
	}
	return nil
}

var trackedSome = regexp.MustCompile(`^CBT enabled on \d+ of \d+ source disk\(s\), already on for the others`)

func (j *job) cleanPool(lines []string) error {
	x, _, err := j.openXen()
	if err != nil {
		return err
	}
	defer x.Close(j.ctx)
	pool := x.Pool()
	if pool == nil {
		return nil
	}
	ref, err := pool.Ref(j.ctx, j.want.VM)
	if err != nil {
		return err
	}
	left, err := pool.SnapshotsNamed(j.ctx, ref, warmPrefix+"-")
	if err != nil {
		return err
	}
	for _, snapshot := range left {
		if err := pool.RemoveSnapshot(j.ctx, snapshot); err != nil {
			j.log(warn, "Could not remove warm snapshot %s (%s); delete it on the XCP-ng pool", snapshot, err)
		} else {
			j.log(warn, "Removed leftover warm snapshot %s and its disks from the source VM", snapshot)
		}
	}
	if len(left) == 0 {
		j.log(info, noneLeft)
	}
	switch {
	case slices.Contains(lines, trackedDisks):
		m, err := x.Machine(j.ctx, j.want.VM)
		if err != nil {
			return err
		}
		failed := 0
		for _, d := range m.Disks {
			if pool.Untrack(j.ctx, d.Ref) != nil {
				failed++
			}
		}
		if failed > 0 {
			j.log(warn, "Could not disable CBT on %d source disk(s) again. It was off before the migration; switch it off on the XCP-ng pool if you do not want it.", failed)
		} else {
			j.log(info, "CBT disabled on the source disks again (it was off before the migration)")
		}
	case slices.ContainsFunc(lines, trackedSome.MatchString):
		j.log(warn, "CBT was switched on by this run for some source disks only and stays on: check the disks on the XCP-ng pool if you do not want it.")
	}
	return nil
}
