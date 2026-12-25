package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

type (
	object = map[string]any
	form   = proxmox.Form
)

func text(v any) string { s, _ := v.(string); return s }

// open loads the connection of the target.
func (j *job) openTarget() (err error) {
	j.conn, err = j.Loader.PVE(j.ctx, proxmox.System(j.tenant), j.want.Target)
	return err
}

func (j *job) onNode() string { return "/nodes/" + proxmox.Escape(j.want.Node) }

func (j *job) onMachine() string { return j.onNode() + "/qemu/" + strconv.Itoa(j.vmid) }

func (j *job) config() (object, error) {
	return proxmox.Get[object](j.ctx, j.Proxmox, j.conn, j.onMachine()+"/config")
}

// change sends a change to Proxmox once, and returns the task it starts.
func (j *job) change(method, path string, body any, within time.Duration) (string, error) {
	raw, err := j.Proxmox.PVE(j.ctx, j.conn, proxmox.Request{Method: method, Path: path, Body: body, Timeout: within})
	if err != nil {
		return "", err
	}
	return strings.Trim(string(raw), `"`), nil
}

const configureTime = 2 * time.Minute

// configure changes the configuration of the machine.
func (j *job) configure(f form) error {
	_, err := j.change(http.MethodPut, j.onMachine()+"/config", f, configureTime)
	return err
}

// settled looks what became of a change whose answer was lost. It returns nil
// when the slot has the volume, and otherwise the error.
func (j *job) settled(slot, volume string, err error) error {
	if !proxmox.MaybeDone(err) {
		return err
	}
	for range 5 {
		if j.wait(3*time.Second) != nil {
			return err
		}
		if config, lost := j.config(); lost == nil {
			if has, _, _ := strings.Cut(text(config[slot]), ","); has == volume {
				return nil
			}
		}
	}
	return err
}

const (
	taskTime  = 5 * time.Minute
	taskEvery = 3 * time.Second
)

// taskFailed is a task that Proxmox ended with a failure.
type taskFailed struct{ why string }

func (e *taskFailed) Error() string { return "PVE task failed: " + e.why }

// finished waits for a task of Proxmox. A task goes on while it cannot be read,
// so some looks in a row may fail.
func (j *job) finished(task string, within time.Duration) error {
	start, lost := time.Now(), 0
	for time.Since(start) < within {
		s, err := proxmox.Get[struct {
			Status string `json:"status"`
			Exit   string `json:"exitstatus"`
		}](j.ctx, j.Proxmox, j.conn, j.onNode()+"/tasks/"+proxmox.Escape(task)+"/status")
		switch {
		case err != nil:
			if lost++; lost >= mostLost || j.ctx.Err() != nil {
				return err
			}
		case s.Status == "stopped" && (s.Exit == "OK" || strings.HasPrefix(s.Exit, "WARNINGS:")):
			return nil
		case s.Status == "stopped":
			return &taskFailed{cmp.Or(s.Exit, "unknown error")}
		default:
			lost = 0
		}
		if err := j.wait(taskEvery); err != nil {
			return err
		}
	}
	return fmt.Errorf("PVE task timed out after %ds", int(within.Seconds()))
}

// taskOf finds the task of a kind that Proxmox started for the machine since a
// moment, after the answer that names it was lost.
func (j *job) taskOf(kind string, since time.Time) string {
	for range 5 {
		if j.wait(taskEvery) != nil {
			return ""
		}
		tasks, err := proxmox.Get[[]struct {
			ID    string `json:"upid"`
			Start int64  `json:"starttime"`
		}](j.ctx, j.Proxmox, j.conn, fmt.Sprintf("%s/tasks?source=all&typefilter=%s&vmid=%d&since=%d", j.onNode(), kind, j.vmid, since.Add(-time.Minute).Unix()))
		if err == nil && len(tasks) == 1 {
			return tasks[0].ID
		}
	}
	return ""
}

// place is a storage of the target.
type place struct {
	storage, kind string
	files         bool   // it holds files, not block devices
	root          string // of the storage on the nodes, "" without files
	folder        string // for the images of the machine, "" without files
	format        string // of an image that is brought there
}

var fileStorages = map[string]bool{"dir": true, "nfs": true, "cifs": true, "glusterfs": true, "btrfs": true, "cephfs": true}

func (j *job) placeOf(storage string) (place, error) {
	c, err := proxmox.Get[struct {
		Type string `json:"type"`
		Path string `json:"path"`
	}](j.ctx, j.Proxmox, j.conn, "/storage/"+proxmox.Escape(storage))
	if err != nil {
		return place{}, err
	}
	p := place{storage: storage, kind: cmp.Or(c.Type, "dir"), format: "raw"}
	if fileStorages[p.kind] {
		p.files, p.format = true, "qcow2"
		if p.root, err = nodessh.AbsPath(cmp.Or(c.Path, "/var/lib/vz")); err != nil {
			return place{}, err
		}
		p.folder = fmt.Sprintf("%s/images/%d", p.root, j.vmid)
	}
	return p, nil
}

const margin = 1.1

// fits checks the free space of each storage. need is in bytes by storage.
func (j *job) fits(storages []string, need map[string]int64) error {
	for _, storage := range storages {
		s, err := proxmox.Get[struct {
			Free any `json:"avail"`
		}](j.ctx, j.Proxmox, j.conn, j.onNode()+"/storage/"+proxmox.Escape(storage)+"/status")
		if err != nil {
			return err
		}
		n, _ := loose.Numeric(s.Free)
		free, needed := int64(max(n, 0)), need[storage]
		j.log(info, `Target storage "%s": %s GB free, need %s GB`, storage, inGB(free), inGB(needed))
		if float64(free) < float64(needed)*margin {
			return fmt.Errorf(`Insufficient disk space on "%s": %s GB free, need %s GB`, storage, inGB(free), inGB(needed))
		}
	}
	return nil
}

// chooseNumber takes the number the operator chose for the machine, or the next
// free one.
func (j *job) chooseNumber() (err error) {
	if j.want.VMID != 0 {
		j.vmid = j.want.VMID
		j.log(info, "Using user-specified VMID %d", j.vmid)
	} else {
		j.log(info, "Allocating VMID on Proxmox cluster...")
		if j.vmid, err = j.numbers.reserve(j.ctx, j.want.Target, j.id, j.nextID); err != nil {
			return err
		}
		j.log(info, "Allocated VMID %d", j.vmid)
	}
	return nil
}

func errNoNumber(from, to int) error {
	return fmt.Errorf("No free VMID found between %d and %d", from, to)
}

func (j *job) nextID(ctx context.Context, from int) (int, error) {
	path := "/cluster/nextid"
	if from != 0 {
		path += "?vmid=" + strconv.Itoa(from)
	}
	v, err := proxmox.Get[any](ctx, j.Proxmox, j.conn, path)
	if err != nil {
		return 0, err
	}
	n, ok := loose.Numeric(v)
	if !ok || n < 100 || n != float64(int(n)) {
		return 0, fmt.Errorf("Unexpected /cluster/nextid answer: %s", loose.Text(v))
	}
	return int(n), nil
}

const unconfirmed = "Proxmox did not confirm the creation of VM %d: check whether it exists, because it is not removed"

// create makes the target machine without data disks, and waits for it.
func (j *job) create(f form) error {
	task, err := j.change(http.MethodPost, j.onNode()+"/qemu", f, 0)
	if err != nil {
		// Someone else may have taken the number at the same time. A machine that
		// may be theirs is never used, and never removed.
		if proxmox.MaybeDone(err) {
			j.log(warn, unconfirmed, j.vmid)
		}
		return err
	}
	if task == "" || task == "null" {
		j.log(warn, unconfirmed, j.vmid)
		return errors.New("Proxmox did not name the task that creates the VM")
	}
	if err := j.finished(task, taskTime); err != nil {
		// Proxmox removes what a failed creation left. The number is free then,
		// and somebody else may have it already.
		if ended := (*taskFailed)(nil); !errors.As(err, &ended) {
			j.log(warn, unconfirmed, j.vmid)
		}
		return err
	}
	j.made = true
	return nil
}

// destroy removes the target machine that this run made.
func (j *job) destroy() {
	if !j.made {
		return
	}
	note, err := j.remove(j.vmid)
	switch {
	case err == nil:
		j.log(warn, "Cleaned up partial VM %d%s", j.vmid, note)
	case j.ctx.Err() == nil:
		j.log(warn, "Could not remove the partial VM %d: %s", j.vmid, err)
	}
}

// ended waits for the task that a change started. The answer says only that it
// began.
func (j *job) ended(task string, err error) error {
	if err == nil && task != "" && task != "null" {
		err = j.finished(task, taskTime)
	}
	return err
}

// remove deletes a machine of the target. note says which disks were kept.
func (j *job) remove(vmid int) (note string, err error) {
	options := "?purge=1"
	all, keeps := guests.Unreferenced(j.call(), j.conn, "qemu", j.want.Node, strconv.Itoa(vmid))
	if all {
		options += "&destroy-unreferenced-disks=1"
	}
	if err := j.ended(j.change(http.MethodDelete, fmt.Sprintf("%s/qemu/%d%s", j.onNode(), vmid, options), nil, 0)); err != nil {
		return "", err
	}
	switch {
	case all:
	case len(keeps) == 0:
		note = ". Unreferenced disks were kept: the shared storages could not be checked and another cluster runs a guest with this VMID."
	default:
		note = ". Kept " + strings.Join(keeps, ", ") + ": another cluster runs a guest with this VMID and may use it."
	}
	return note, nil
}

// removeVolumes frees the volumes of this run that no machine has.
func (j *job) removeVolumes(copies bool) {
	for _, v := range j.disks {
		if v.id != "" && !v.attached && (copies || !v.copied) {
			j.node.free(v)
		}
	}
}

// start starts the target machine. The migration is complete without it, so a
// failure is only told.
func (j *job) start(done string) bool {
	if err := j.ended(j.change(http.MethodPost, j.onMachine()+"/status/start", nil, 0)); err != nil {
		j.log(warn, "Migration complete, but VM %d could not be started: %s. Its disks are attached and consistent: start it from Proxmox (node %s).", j.vmid, err, j.want.Node)
		return false
	}
	j.log(success, "%s", done)
	return true
}

var (
	dataSlot    = regexp.MustCompile(`^(?:scsi|sata|virtio|ide)\d+$`)
	sizeForm    = regexp.MustCompile(`(?:^|,)size=(\d+)([KMGTP])?(?:,|$)`)
	lockedForm  = regexp.MustCompile(`(?i)got lock request timeout|can't lock file .{1,300} - got timeout`)
	lockWaits   = []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute}
	convertTime = 24 * time.Hour
)

type rawDisk struct {
	slot, volume, storage string
	size                  float64
}

// toQCOW2 converts the raw disks of this run where the storage takes snapshots
// only of qcow2. The migration is complete without it.
func (j *job) toQCOW2() error {
	if !j.want.QCOW2 {
		return nil
	}
	err := j.convertDisks()
	if errors.Is(err, errCancelled) || j.ctx.Err() != nil {
		return err
	}
	if err != nil {
		j.log(warn, `qcow2 conversion did not complete: %s. The migration itself succeeded — the VM is migrated and usable, its disks are simply still raw. Convert them manually with "Move disk" (same storage, format qcow2) if you need snapshots.`, err)
	}
	return nil
}

func (j *job) convertDisks() error {
	config, err := j.config()
	if err != nil {
		return err
	}
	var found []rawDisk
	for slot, value := range config {
		id, _, _ := strings.Cut(text(value), ",")
		if !dataSlot.MatchString(slot) || j.disks.of(id) == nil || id == "" || strings.HasSuffix(id, ".qcow2") {
			continue
		}
		d := rawDisk{slot: slot, volume: id, storage: j.want.Storage}
		if at, _, ok := strings.Cut(id, ":"); ok && at != "" {
			d.storage = at
		}
		if m := sizeForm.FindStringSubmatch(text(value)); m != nil {
			d.size, _ = strconv.ParseFloat(m[1], 64)
			for range strings.Index("KMGTP", cmp.Or(m[2], "?")) + 1 {
				d.size *= 1024
			}
		}
		found = append(found, d)
	}
	if found == nil {
		j.log(info, "Skipping qcow2 conversion: no raw data disks from this migration are attached to VM %d.", j.vmid)
		return nil
	}
	slices.SortFunc(found, func(a, b rawDisk) int { return bySlot(a.slot, b.slot) })
	var storages []string
	for _, d := range found {
		if !slices.Contains(storages, d.storage) {
			storages = append(storages, d.storage)
		}
	}
	var disks []rawDisk
	var named []string
	for _, storage := range storages {
		ours := slices.DeleteFunc(slices.Clone(found), func(d rawDisk) bool { return d.storage != storage })
		c, err := proxmox.Get[object](j.ctx, j.Proxmox, j.conn, "/storage/"+proxmox.Escape(storage))
		if err != nil {
			return err
		}
		if chain := loose.Text(c["snapshot-as-volume-chain"]); c["type"] != "lvm" || chain != "1" && chain != "true" {
			j.log(info, `Skipping qcow2 conversion: storage "%s" (%s) does not default to qcow2 (requires an LVM storage with snapshot-as-volume-chain). Disks keep their native format.`, storage, cmp.Or(text(c["type"]), "unknown"))
			continue
		}
		s, err := proxmox.Get[object](j.ctx, j.Proxmox, j.conn, j.onNode()+"/storage/"+proxmox.Escape(storage)+"/status")
		if err != nil {
			return err
		}
		free, _ := loose.Numeric(s["avail"])
		largest := 0.0
		for _, d := range ours {
			largest = max(largest, d.size)
		}
		if free < largest {
			j.log(warn, `Skipping qcow2 conversion: free space on "%s" (%s GiB) is below the largest disk to convert (%s GiB) — the conversion transiently needs a second full copy of the disk. Free up space and convert manually with "Move disk" if you need snapshots.`,
				storage, inGB(int64(free)), inGB(int64(largest)))
			continue
		}
		disks, named = append(disks, ours...), append(named, `"`+storage+`"`)
	}
	if disks == nil {
		return nil
	}
	if err := j.set("converting_disks", fields{"progress": 95}); err != nil {
		return err
	}
	j.log(info, "Converting %d disk(s) to qcow2 on %s so they can take Proxmox snapshots. This rewrites every byte in the background (hours on multi-TB disks); a running VM stays available.", len(disks), strings.Join(named, ", "))
	for i, d := range disks {
		if err := j.check(); err != nil {
			return err
		}
		if err := j.convertDisk(d); err != nil {
			return fmt.Errorf("disk %s (%s): %w", d.slot, d.volume, err)
		}
		config, err := j.config()
		if err != nil {
			return err
		}
		id, _, _ := strings.Cut(text(config[d.slot]), ",")
		if v := j.disks.of(d.volume); id != "" {
			v.id, v.device = id, ""
		}
		j.log(success, "Disk %s: converted to qcow2 → %s", d.slot, cmp.Or(id, "(new volume)"))
		if err := j.set("converting_disks", fields{"progress": 95 + int(round(float64(i+1)/float64(len(disks))*4))}); err != nil {
			return err
		}
	}
	j.log(success, "qcow2 conversion complete: %d disk(s) now support Proxmox snapshots.", len(disks))
	return nil
}

func bySlot(a, b string) int {
	x, y := letters.FindString(a), letters.FindString(b)
	m, _ := strconv.Atoi(a[len(x):])
	n, _ := strconv.Atoi(b[len(y):])
	return cmp.Or(strings.Compare(x, y), m-n)
}

// convertDisk converts one disk, and tries again while another operation holds
// the storage.
func (j *job) convertDisk(d rawDisk) error {
	for try := 0; ; try++ {
		start := time.Now()
		task, err := j.change(http.MethodPost, j.onMachine()+"/move_disk", form{{"disk", d.slot}, {"storage", d.storage}, {"format", "qcow2"}, {"delete", "1"}}, 0)
		if proxmox.MaybeDone(err) {
			if found := j.taskOf("qmmove", start); found != "" {
				task, err = found, nil
			}
		}
		if err == nil && (task == "" || task == "null") {
			err = errors.New("move_disk returned no task id")
		}
		if err == nil {
			err = j.finished(task, convertTime)
		}
		if err == nil {
			return nil
		}
		if try >= len(lockWaits) || !lockedForm.MatchString(err.Error()) {
			return err
		}
		j.log(info, `Disk %s: storage "%s" is locked by another operation, trying again in %.0fs (try %d of %d)`, d.slot, d.storage, lockWaits[try].Seconds(), try+1, len(lockWaits))
		if err := j.sleep(lockWaits[try]); err != nil {
			return err
		}
		config, err := j.config()
		if err != nil {
			return err
		}
		if now, _, _ := strings.Cut(text(config[d.slot]), ","); now != "" && now != d.volume {
			return nil
		}
	}
}
