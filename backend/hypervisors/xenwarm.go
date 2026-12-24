package hypervisors

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// What a copy of a machine that runs in a pool needs: snapshots, the blocks that
// changed between two of them, and the server that hands blocks out.

// codeOf is what a pool names an error, or "" when it did not answer.
func codeOf(err error) string {
	if e := (*Error)(nil); errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func taskFault(info []any) error {
	e := &Error{Code: "TASK_FAILED"}
	if len(info) > 0 {
		e.Code = fmt.Sprint(info[0])
		info = info[1:]
	}
	e.Message = e.Code
	for _, d := range info {
		e.Message += " " + fmt.Sprint(d)
	}
	return e
}

type xenTask struct {
	Status string `json:"status"`
	Result any    `json:"result"`
	Error  []any  `json:"error_info"`
}

// step looks at a task once. over is false while it runs.
func (x *XAPI) step(ctx context.Context, task, method string) (result string, over bool, err error) {
	var t xenTask
	if err := x.Call(ctx, &t, "task.get_record", task); err != nil {
		return "", true, err
	}
	switch t.Status {
	case "success":
		result, _ = t.Result.(string)
		return result, true, nil
	case "failure":
		return "", true, taskFault(t.Error)
	case "cancelled", "cancelling":
		return "", true, &Error{Code: "TASK_CANCELLED", Message: "TASK_CANCELLED " + method}
	}
	return "", false, nil
}

// run starts a task of the pool and waits for it. stop ends the wait early.
func (x *XAPI) run(ctx context.Context, within time.Duration, stop func() bool, method string, params ...any) (string, error) {
	var task string
	if err := x.Call(ctx, &task, "Async."+method, params...); err != nil {
		return "", err
	}
	defer func() { _ = x.Call(ctx, nil, "task.destroy", task) }()
	lost := 0
	for start := time.Now(); time.Since(start) < within; {
		if stop != nil && stop() {
			_ = x.Call(ctx, nil, "task.cancel", task)
			return "", failed("XAPI task %s cancelled", method)
		}
		result, over, err := x.step(ctx, task, method)
		if err != nil && codeOf(err) == "" { // the task goes on while it cannot be read
			if lost++; lost >= 5 {
				return "", err
			}
		} else if over {
			return result, err
		} else {
			lost = 0
		}
		if err := pause(ctx, pollEvery); err != nil {
			return "", err
		}
	}
	_ = x.Call(ctx, nil, "task.cancel", task)
	return "", failed("XAPI task %s timed out after %.0fs", method, within.Seconds())
}

// PoolInfo is what a pool can do.
type PoolInfo struct {
	Brand, Version string
	Untracked      bool // its licence has no changed block tracking
}

// Info reads what the pool runs.
func (x *XAPI) Info(ctx context.Context) (p PoolInfo, err error) {
	pools, err := x.records(ctx, "pool")
	if err != nil || len(pools) == 0 {
		return p, err
	}
	p.Untracked = at(pools[0], "restrictions", "restrict_cbt") == "true"
	if master := str(pools[0]["master"]); master != "" {
		var host object
		if x.Call(ctx, &host, "host.get_record", master) == nil {
			p.Brand, p.Version = str(at(host, "software_version", "product_brand")), str(at(host, "software_version", "product_version"))
		}
	}
	return p, nil
}

// Product names what the pool runs.
func (p PoolInfo) Product() string { return cmp.Or(strings.TrimSpace(p.Brand), "XCP-ng") }

// TooOld says why a machine cannot be copied from the pool while it runs, or "".
func (p PoolInfo) TooOld() string {
	m := pattern(`^(\d+)\.(\d+)`).FindStringSubmatch(p.Version)
	if m == nil {
		return ""
	}
	if major, minor := number(m[1]), number(m[2]); major > 7 || major == 7 && minor >= 3 {
		return ""
	}
	return p.Product() + " " + p.Version + " has neither changed block tracking nor the NBD server (both arrived in XenServer 7.3): a warm migration cannot run from this pool. Use an offline migration (the VM is shut down for the copy), or upgrade the pool first"
}

// Serves reports whether a network of the pool hands out blocks.
func (x *XAPI) Serves(ctx context.Context) (bool, error) {
	networks, err := x.records(ctx, "network")
	return slices.ContainsFunc(networks, func(n object) bool {
		purpose := items(n["purpose"])
		return slices.Contains(purpose, any("nbd")) || slices.Contains(purpose, any("insecure_nbd"))
	}), err
}

// ManagementNetwork is the id of the network of the management interface, or a
// placeholder for an instruction.
func (x *XAPI) ManagementNetwork(ctx context.Context) string {
	cards, _ := x.records(ctx, "PIF")
	for _, c := range cards {
		if truthy(c["management"]) {
			var network object
			_ = x.Call(ctx, &network, "network.get_record", c["network"])
			return either(str(network["uuid"]), "<network uuid>")
		}
	}
	return "<network uuid>"
}

// trackingStores are the types of storage that can tell which blocks changed.
var trackingStores = []string{"ext", "nfs", "lvm", "lvmoiscsi", "lvmohba", "lvmofcoe", "smb", "cifs", "xfs", "zfs"}

// UntrackedBecause says why the pool cannot tell which blocks of a machine change, or
// "".
func (p PoolInfo) UntrackedBecause(disks []XenDisk) string {
	if p.Untracked {
		return "the pool licence does not include changed block tracking (a XenServer Premium Edition feature)"
	}
	for _, d := range disks {
		if d.StoreType == "" {
			return `SR type unknown for disk "` + d.Label + `"`
		}
		if !slices.Contains(trackingStores, d.StoreType) {
			return `SR type "` + d.StoreType + `" of disk "` + d.Label + `" does not support changed block tracking`
		}
	}
	return ""
}

// Track turns changed block tracking of a disk on. It is false when it was on.
func (x *XAPI) Track(ctx context.Context, disk string) (bool, error) {
	var on bool
	if err := x.Call(ctx, &on, "VDI.get_cbt_enabled", disk); err != nil || on {
		return false, err
	}
	return true, x.Call(ctx, nil, "VDI.enable_cbt", disk)
}

// Untrack turns changed block tracking of a disk off.
func (x *XAPI) Untrack(ctx context.Context, disk string) error {
	return x.Call(ctx, nil, "VDI.disable_cbt", disk)
}

// XenSnapshot is a snapshot of a machine, with a disk for each of its disks.
type XenSnapshot struct {
	Ref, ID, Name string
	disks         []XenDisk
	real          bool // it is a snapshot and not a machine
}

// Disk is the snapshot of the disk at a position.
func (s *XenSnapshot) Disk(position int) (XenDisk, bool) {
	for _, d := range s.disks {
		if d.Position == position {
			return d, true
		}
	}
	return XenDisk{}, false
}

// Ref finds the reference of a machine.
func (x *XAPI) Ref(ctx context.Context, vm string) (ref string, err error) {
	return ref, x.Call(ctx, &ref, "VM.get_by_uuid", vm)
}

const poolSnapshotTime = 10 * time.Minute

var opaque = pattern(`OpaqueRef:[0-9a-fA-F-]+`)

// Snapshot makes a snapshot of a machine. An error does not mean that there is
// none: see SnapshotsNamed.
func (x *XAPI) Snapshot(ctx context.Context, vm, name string, stop func() bool) (*XenSnapshot, error) {
	result, err := x.run(ctx, poolSnapshotTime, stop, "VM.snapshot", vm, name)
	if err != nil {
		return nil, err
	}
	ref := opaque.FindString(result)
	if ref == "" {
		return nil, failed("The pool did not name the snapshot %s that it made", name)
	}
	return x.describe(ctx, ref)
}

func (x *XAPI) describe(ctx context.Context, ref string) (*XenSnapshot, error) {
	var vm object
	if err := x.Call(ctx, &vm, "VM.get_record", ref); err != nil {
		return nil, err
	}
	s := &XenSnapshot{Ref: ref, ID: str(vm["uuid"]), Name: str(vm["name_label"]), real: truthy(vm["is_a_snapshot"])}
	for _, device := range items(vm["VBDs"]) {
		vdi, disk, at, err := x.disk(ctx, str(device))
		if err != nil {
			return nil, err
		}
		if vdi != nil {
			s.disks = append(s.disks, XenDisk{ID: str(vdi["uuid"]), Ref: disk, Position: at, Size: int64(num(vdi["virtual_size"]))})
		}
	}
	slices.SortStableFunc(s.disks, func(a, b XenDisk) int { return a.Position - b.Position })
	return s, nil
}

const inUseTries = 5

// RemoveSnapshot destroys a snapshot and its disks. One that is gone is no
// error. It never destroys a machine.
func (x *XAPI) RemoveSnapshot(ctx context.Context, ref string) error {
	s, err := x.describe(ctx, ref)
	if codeOf(err) == "HANDLE_INVALID" {
		return nil
	}
	if err != nil {
		return err
	}
	if !s.real {
		return failed("%s is not a snapshot", ref)
	}
	var left []string
	for _, d := range s.disks {
		for try := 1; ; try++ {
			err := x.Call(ctx, nil, "VDI.destroy", d.Ref)
			if err == nil || codeOf(err) == "HANDLE_INVALID" {
				break
			}
			if codeOf(err) != "VDI_IN_USE" || try >= inUseTries {
				left = append(left, either(d.ID, d.Ref)+": "+err.Error())
				break
			}
			x.detach(ctx, d.Ref)
			if err := pause(ctx, pollEvery); err != nil {
				return err
			}
		}
	}
	if err := x.Call(ctx, nil, "VM.destroy", ref); err != nil && codeOf(err) != "HANDLE_INVALID" {
		return err
	}
	if left != nil {
		return failed("snapshot %s partially destroyed: %s", ref, strings.Join(left, "; "))
	}
	return nil
}

// detach takes a disk from the control domain, which serves its blocks.
func (x *XAPI) detach(ctx context.Context, disk string) {
	var devices []string
	_ = x.Call(ctx, &devices, "VDI.get_VBDs", disk)
	for _, d := range devices {
		var vm string
		var control bool
		if x.Call(ctx, &vm, "VBD.get_VM", d) != nil || x.Call(ctx, &control, "VM.get_is_control_domain", vm) != nil || !control {
			continue
		}
		_ = x.Call(ctx, nil, "VBD.unplug", d)
		_ = x.Call(ctx, nil, "VBD.destroy", d)
	}
}

// SnapshotsNamed finds the snapshots of a machine whose name starts with a text.
func (x *XAPI) SnapshotsNamed(ctx context.Context, vm, prefix string) ([]string, error) {
	var all, out []string
	if err := x.Call(ctx, &all, "VM.get_snapshots", vm); err != nil {
		return nil, err
	}
	for _, ref := range all {
		var name string
		if err := x.Call(ctx, &name, "VM.get_name_label", ref); err != nil {
			return out, err
		}
		if strings.HasPrefix(name, prefix) {
			out = append(out, ref)
		}
	}
	return out, nil
}

// Export is where the blocks of a disk are served. Name holds the session, so it
// is a secret.
type Export struct {
	Address     string `json:"address"`
	Port        any    `json:"port"`
	Name        string `json:"exportname"`
	Certificate string `json:"cert"`
}

// Serve asks where the blocks of a disk are served.
func (x *XAPI) Serve(ctx context.Context, disk string) (Export, error) {
	var all []Export
	if err := x.Call(ctx, &all, "VDI.get_nbd_info", disk); err != nil {
		return Export{}, err
	}
	if len(all) == 0 {
		return Export{}, failed("XAPI returned no NBD export for this VDI: is NBD enabled on a pool network (purpose=nbd)?")
	}
	e := all[0]
	e.Port = int(cmp.Or(num(e.Port), 10809))
	return e, nil
}

const blockSize = 64 << 10

// Changed returns the parts of a disk that changed between two snapshots of it.
func (x *XAPI) Changed(ctx context.Context, from, to string, size int64) ([]Extent, error) {
	var bits string
	if err := x.Call(ctx, &bits, "VDI.list_changed_blocks", from, to); err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(bits)
	if err != nil {
		return nil, failed("The pool master sent an odd answer to VDI.list_changed_blocks")
	}
	// Bits that are missing would be blocks that are never copied.
	if need := (size + blockSize - 1) / blockSize; int64(len(raw))*8 < need {
		return nil, failed("The pool master told of %d blocks, and the disk has %d", len(raw)*8, need)
	}
	return bitExtents(raw, size), nil
}

// bitExtents reads a bit for each block, the first in the highest place.
func bitExtents(bits []byte, size int64) []Extent {
	var out []Extent
	for i := range int64(len(bits)) * 8 {
		at := i * blockSize
		if at >= size || bits[i/8]>>(7-i%8)&1 == 0 {
			continue
		}
		length := min(blockSize, size-at)
		if n := len(out); n > 0 && out[n-1].Offset+out[n-1].Length == at {
			out[n-1].Length += length
		} else {
			out = append(out, Extent{at, length})
		}
	}
	return out
}

// Halted reports whether a machine is off.
func (x *XAPI) Halted(ctx context.Context, vm string) (bool, error) {
	var power string
	err := x.Call(ctx, &power, "VM.get_power_state", vm)
	return power == "Halted", err
}

const shutdownWatch = 30 * time.Second

// Shutdown asks the guest to shut down. It returns after a while also when the
// guest is not off yet.
func (x *XAPI) Shutdown(ctx context.Context, vm string, stop func() bool) error {
	const method = "VM.clean_shutdown"
	var task string
	if err := x.Call(ctx, &task, "Async."+method, vm); err != nil {
		return err
	}
	for start := time.Now(); time.Since(start) < shutdownWatch && !stop(); {
		_, over, err := x.step(ctx, task, method)
		if err != nil && codeOf(err) == "" {
			return err
		}
		if over {
			_ = x.Call(ctx, nil, "task.destroy", task)
			return err
		}
		if err := pause(ctx, pollEvery); err != nil {
			return err
		}
	}
	return nil
}

// Halt turns a machine off by force.
func (x *XAPI) Halt(ctx context.Context, vm string) error {
	_, err := x.run(ctx, 5*time.Minute, nil, "VM.hard_shutdown", vm)
	return err
}
