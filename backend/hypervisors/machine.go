package hypervisors

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// What a migration needs of a VMware machine: its full configuration, power,
// snapshots, exports and the blocks that changed.

// Disk is a disk of a machine to migrate.
type Disk struct {
	Label     string
	File      string // "[datastore] folder/name.vmdk"
	Datastore string // "" when File has another form
	Path      string // in the datastore
	Size      int64
	Thin      bool
	Bus       string // "scsi", "sata", "ide", or "" when not known

	// The position on the controller. Unit is -1 when not known.
	Controller, Unit int

	Key      int // of the device
	Mode     string
	Sharing  string
	ChangeID string // of the last snapshot, with changed block tracking
}

// Machine is a VMware machine to migrate.
type Machine struct {
	Name, GuestID, GuestOS string
	CPUs, Cores, Sockets   int
	MemoryMB               int
	EFI, TPM               bool
	Version, UUID          string // Version is that of the hardware, such as "vmx-19"
	VMX                    string // "[datastore] folder/name.vmx"
	Power                  string
	Committed              int64 // bytes used on the datastores
	Disks                  []Disk
	NICs                   []NIC
	Snapshots              int
	Tools                  Tools
	ToolsSaid              [2]string // the status and the running status, as vSphere gives them
	Tracking               *bool     // changed block tracking, nil when not told
	Stores                 []string  // ids of its datastores
}

// Tools is the state of VMware Tools in a guest.
type Tools string

// States of VMware Tools. A host that says nothing gives ToolsUnknown.
const (
	ToolsRunning Tools = "running"
	ToolsStopped Tools = "not-running"
	ToolsMissing Tools = "not-installed"
	ToolsUnknown Tools = "unknown"
)

func toolsOf(status, running string) Tools {
	switch {
	case status == "toolsNotInstalled":
		return ToolsMissing
	case running == "guestToolsRunning" || running == "guestToolsExecutingScripts":
		return ToolsRunning
	case running == "guestToolsNotRunning" || status == "toolsNotRunning":
		return ToolsStopped
	case status == "toolsOk" || status == "toolsOld":
		return ToolsRunning
	}
	return ToolsUnknown
}

// Windows reports whether the system of a machine is a Windows, as a migration
// judges it.
func (m *Machine) Windows() bool {
	return strings.Contains(strings.ToLower(m.GuestID), "win") || strings.Contains(strings.ToLower(m.GuestOS), "windows")
}

// Bytes adds up the size of the disks.
func (m *Machine) Bytes() int64 {
	var sum int64
	for _, d := range m.Disks {
		sum += d.Size
	}
	return sum
}

func positive(n, otherwise int) int {
	if n > 0 {
		return n
	}
	return otherwise
}

var errMachineGone = failed("VM not found on ESXi host")

func (v *VSphere) machineText(ctx context.Context, vm string) (string, error) {
	text, err := v.call(ctx, soapTimeout, v.read("VirtualMachine", machineConfig, vm))
	if err == nil && strings.Contains(text, "ManagedObjectNotFound") {
		err = errMachineGone
	}
	return text, err
}

// Machine reads a machine to migrate.
func (v *VSphere) Machine(ctx context.Context, vm string) (*Machine, error) {
	text, err := v.machineText(ctx, vm)
	if err != nil {
		return nil, err
	}
	m := parseMachine(text)
	v.nameNICs(ctx, pointers(m.NICs))
	return m, nil
}

func parseMachine(text string) *Machine {
	get := func(name string) string { return prop(text, name) }
	hardware := get("config.hardware.device")
	m := &Machine{
		Name: textProp(text, "name"), GuestID: textProp(text, "config.guestId"), GuestOS: textProp(text, "config.guestFullName"),
		CPUs: positive(int(leading(get("config.hardware.numCPU"))), 1), Cores: positive(int(leading(get("config.hardware.numCoresPerSocket"))), 1),
		MemoryMB: positive(int(leading(get("config.hardware.memoryMB"))), 512), EFI: get("config.firmware") == "efi", TPM: strings.Contains(hardware, `xsi:type="VirtualTPM"`),
		Version: get("config.version"), UUID: textProp(text, "config.uuid"), VMX: textProp(text, "config.files.vmPathName"), Power: get("runtime.powerState"),
		Committed: number(first(`<committed>(\d+)</committed>`, get("storage.perDatastoreUsage"))),
		NICs:      parseNICs(hardware), Snapshots: strings.Count(get("snapshot"), `<snapshot type="VirtualMachineSnapshot"`),
	}
	for _, at := range pattern(`<datastore[^>]*>([^<]+)</datastore>`).FindAllStringSubmatch(get("storage.perDatastoreUsage"), -1) {
		m.Stores = append(m.Stores, strings.TrimSpace(at[1]))
	}
	m.Stores = unique(m.Stores)
	m.ToolsSaid = [2]string{either(get("guest.toolsStatus"), get("summary.guest.toolsStatus")), either(get("guest.toolsRunningStatus"), get("summary.guest.toolsRunningStatus"))}
	m.Tools = toolsOf(m.ToolsSaid[0], m.ToolsSaid[1])
	m.Sockets = (m.CPUs + m.Cores - 1) / m.Cores
	if on := get("config.changeTrackingEnabled"); on == "true" || on == "false" {
		tracked := on == "true"
		m.Tracking = &tracked
	}
	buses := map[int]string{}
	for types, bus := range map[string]string{"LSILogic(?:SAS)?(?:Controller)?|BusLogicController|BusLogic|ParaVirtual(?:SCSIController)?": "scsi", "AHCIController": "sata", "IDEController": "ide"} {
		for _, c := range devices(hardware, types) {
			buses[int(number(tag("key", c[1])))] = bus
		}
	}
	for _, part := range devices(hardware, "Disk") {
		d := Disk{
			Label: unescape(tag("label", part[1])), File: unescape(tag("fileName", part[1])), Size: capacity(part[1]), Thin: strings.Contains(part[1], "<thinProvisioned>true</thinProvisioned>"),
			Controller: int(number(tag("controllerKey", part[1]))), Unit: -1, Key: int(number(tag("key", part[1]))),
			Mode: tag("diskMode", part[1]), Sharing: tag("sharing", part[1]), ChangeID: tag("changeId", part[1]),
		}
		if at := pattern(`^\[([^\]]+)\]\s+(\S.*)$`).FindStringSubmatch(d.File); at != nil {
			d.Datastore, d.Path = at[1], at[2]
		}
		if unit := first(`<unitNumber>(\d+)</unitNumber>`, part[1]); unit != "" {
			d.Unit = int(number(unit))
		}
		switch key := d.Controller; {
		case buses[key] != "":
			d.Bus = buses[key]
		case key >= 1000 && key < 2000:
			d.Bus = "scsi"
		case key >= 15000:
			d.Bus = "sata"
		case key >= 200 && key < 300:
			d.Bus = "ide"
		}
		m.Disks = append(m.Disks, d)
	}
	return m
}

// EL10 reports whether a machine runs RHEL 10 or a rebuild, also by what the
// guest itself told vSphere. It is a hint: a failed lookup says no.
func (v *VSphere) EL10(ctx context.Context, vm string, m *Machine) bool {
	return isEL10(m.GuestID, m.GuestOS, v.guests(ctx, vm)[vm])
}

// pollEvery is the time between two looks at something that takes a while.
var pollEvery = 2 * time.Second

func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-t.C:
		return nil
	}
}

func fault(text string) string { return first(`<faultstring>([\s\S]*?)</faultstring>`, text) }

// PowerState reads whether a machine runs: "poweredOn", "poweredOff" or
// "suspended".
func (v *VSphere) PowerState(ctx context.Context, vm string) (string, error) {
	text, err := v.machineText(ctx, vm)
	return prop(text, "runtime.powerState"), err
}

// PowerOff turns a machine off, and returns once it is.
func (v *VSphere) PowerOff(ctx context.Context, vm string) error {
	text, err := v.call(ctx, soapTimeout, `<urn:PowerOffVM_Task><urn:_this type="VirtualMachine">`+escape(vm)+`</urn:_this></urn:PowerOffVM_Task>`)
	if err != nil {
		return err
	}
	if strings.Contains(text, "faultstring") && !strings.Contains(text, "InvalidPowerState") {
		return failed("Failed to power off VM: %s", either(fault(text), head(text, 500)))
	}
	for range 30 {
		if err := pause(ctx, pollEvery); err != nil {
			return err
		}
		power, err := v.PowerState(ctx, vm)
		if err != nil {
			return err
		}
		if power == "poweredOff" {
			return nil
		}
	}
	return failed("VM did not power off within 60s")
}

// Shutdown asks the guest to shut down, for which it needs VMware Tools.
func (v *VSphere) Shutdown(ctx context.Context, vm string) error {
	text, err := v.call(ctx, soapTimeout, `<urn:ShutdownGuest><urn:_this type="VirtualMachine">`+escape(vm)+`</urn:_this></urn:ShutdownGuest>`)
	if err != nil {
		return err
	}
	if why := describeFault(text); why != "" {
		return failed("ShutdownGuest failed: %s", why)
	}
	return nil
}

// How long to wait for a task of vSphere.
const (
	snapshotTime    = 30 * time.Minute
	mergeTime       = 4 * time.Hour // before another snapshot is made
	LastRemovalTime = 15 * time.Minute
	settingTime     = 2 * time.Minute
)

func span(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%.0fs", d.Seconds())
	case d < time.Hour:
		return fmt.Sprintf("%.0fmin", d.Minutes())
	case d%time.Hour == 0:
		return fmt.Sprintf("%.0fh", d.Hours())
	}
	return fmt.Sprintf("%.1fh", d.Hours())
}

// finished waits for a task. what names it for the user. The answer holds the
// state of the task, its error and its result.
func (v *VSphere) finished(ctx context.Context, task, what string, within time.Duration) (string, error) {
	started, lost := time.Now(), 0
	for time.Since(started) < within {
		every := pollEvery
		if time.Since(started) > 2*time.Minute {
			every = 5 * pollEvery
		}
		if err := pause(ctx, every); err != nil {
			return "", err
		}
		text, err := v.call(ctx, soapTimeout, v.read("Task", []string{"info.state", "info.error", "info.result"}, task))
		if err != nil {
			// The task goes on while the host cannot be asked.
			if lost++; lost < 5 && ctx.Err() == nil {
				continue
			}
			return "", err
		}
		lost = 0
		switch prop(text, "info.state") {
		case "success":
			return text, nil
		case "error":
			return text, failed("%s", either(unescape(tag("localizedMessage", text)), "Unknown error"))
		}
	}
	return "", &Error{Timeout: true, Message: fmt.Sprintf("%s did not complete within %s (vSphere task %s is still running). vCenter may still be working on it — check the source VM before retrying.", what, span(within), task)}
}

func taskIn(text string) string { return first(`<returnval type="Task">([^<]+)</returnval>`, text) }

// Snapshot makes a snapshot of the disks of a machine and returns its id. An
// error does not mean that there is none: see SnapshotsNamed. Zero for within
// means the usual time.
func (v *VSphere) Snapshot(ctx context.Context, vm, name, description string, quiesce bool, within time.Duration) (string, error) {
	if within == 0 {
		within = snapshotTime
	}
	text, err := v.call(ctx, soapTimeout, `<urn:CreateSnapshot_Task><urn:_this type="VirtualMachine">`+escape(vm)+`</urn:_this><urn:name>`+escape(name)+`</urn:name><urn:description>`+escape(description)+
		fmt.Sprintf(`</urn:description><urn:memory>false</urn:memory><urn:quiesce>%t</urn:quiesce></urn:CreateSnapshot_Task>`, quiesce))
	if err != nil {
		return "", err
	}
	if strings.Contains(text, "faultstring") {
		return "", failed("Failed to create snapshot: %s", either(fault(text), head(text, 500)))
	}
	task := taskIn(text)
	if task == "" {
		return "", failed("No task returned from CreateSnapshot_Task")
	}
	done, err := v.finished(ctx, task, fmt.Sprintf(`Snapshot creation "%s" on VM %s`, name, vm), within)
	if done != "" && err != nil {
		return "", failed("Snapshot creation failed: %s", err)
	}
	return first(`<val[^>]*type="VirtualMachineSnapshot"[^>]*>([^<]+)</val>`, done), err
}

// Quiesced reports whether the guest held still for a snapshot. vSphere makes
// one without that when the guest cannot, and says nothing.
func (v *VSphere) Quiesced(ctx context.Context, snapshot string) bool {
	text, err := v.call(ctx, soapTimeout, v.read("VirtualMachineSnapshot", []string{"config.quiesced"}, snapshot))
	return err == nil && prop(text, "config.quiesced") == "true"
}

// RemoveSnapshot removes one snapshot and waits until its changes are merged.
func (v *VSphere) RemoveSnapshot(ctx context.Context, snapshot string, children bool, within time.Duration) error {
	text, err := v.call(ctx, soapTimeout, fmt.Sprintf(`<urn:RemoveSnapshot_Task><urn:_this type="VirtualMachineSnapshot">%s</urn:_this><urn:removeChildren>%t</urn:removeChildren><urn:consolidate>true</urn:consolidate></urn:RemoveSnapshot_Task>`, escape(snapshot), children))
	if err != nil {
		return err
	}
	if strings.Contains(text, "faultstring") {
		return failed("Failed to remove snapshot %s: %s", snapshot, fault(text))
	}
	if within == 0 {
		within = mergeTime
	}
	if task := taskIn(text); task != "" {
		if done, err := v.finished(ctx, task, "Removal of snapshot "+snapshot, within); err != nil {
			if done != "" {
				return failed("Failed to remove snapshot %s: %s", snapshot, err)
			}
			return err
		}
	}
	return nil
}

// SnapshotRef is a snapshot of a machine.
type SnapshotRef struct{ Name, ID string }

// SnapshotsNamed finds the snapshots of a machine whose name starts with a text.
func (v *VSphere) SnapshotsNamed(ctx context.Context, vm, prefix string) ([]SnapshotRef, error) {
	text, err := v.call(ctx, soapTimeout, v.read("VirtualMachine", []string{"snapshot"}, vm))
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(snapshotsIn(prop(text, "snapshot")), func(s SnapshotRef) bool { return !strings.HasPrefix(s.Name, prefix) }), nil
}

// snapshotsIn walks a tree of snapshots. The id of each stands before its name.
func snapshotsIn(tree string) []SnapshotRef {
	var out []SnapshotRef
	id := ""
	for _, m := range pattern(`<snapshot\b[^>]*type="VirtualMachineSnapshot"[^>]*>([^<]*)</snapshot>|<name>([\s\S]*?)</name>`).FindAllStringSubmatch(tree, -1) {
		if m[1] != "" {
			id = strings.TrimSpace(m[1])
		} else if id != "" {
			out = append(out, SnapshotRef{unescape(strings.TrimSpace(m[2])), id})
			id = ""
		}
	}
	return out
}

// Merging reports whether vSphere still has to merge the changes of a snapshot
// that was removed. Another snapshot can hang until it has.
func (v *VSphere) Merging(ctx context.Context, vm string) (bool, error) {
	text, err := v.call(ctx, soapTimeout, v.read("VirtualMachine", []string{"runtime.consolidationNeeded"}, vm))
	return strings.TrimSpace(prop(text, "runtime.consolidationNeeded")) == "true", err
}

// Merge starts to merge what a removed snapshot left, and returns the task.
func (v *VSphere) Merge(ctx context.Context, vm string) (task string, err error) {
	text, err := v.call(ctx, soapTimeout, `<urn:ConsolidateVMDisks_Task><urn:_this type="VirtualMachine">`+escape(vm)+`</urn:_this></urn:ConsolidateVMDisks_Task>`)
	if err != nil {
		return "", err
	}
	if strings.Contains(text, "faultstring") {
		return "", failed("Failed to consolidate the disks of %s: %s", vm, fault(text))
	}
	return taskIn(text), nil
}

// AwaitMerge waits for the task of Merge.
func (v *VSphere) AwaitMerge(ctx context.Context, vm, task string, within time.Duration) error {
	if task == "" {
		return nil
	}
	_, err := v.finished(ctx, task, "Disk consolidation of "+vm, within)
	return err
}

// Track turns changed block tracking on or off.
func (v *VSphere) Track(ctx context.Context, vm string, on bool) error {
	text, err := v.call(ctx, soapTimeout, fmt.Sprintf(`<urn:ReconfigVM_Task><urn:_this type="VirtualMachine">%s</urn:_this><urn:spec><urn:changeTrackingEnabled>%t</urn:changeTrackingEnabled></urn:spec></urn:ReconfigVM_Task>`, escape(vm), on))
	if err != nil {
		return err
	}
	if why := describeFault(text); why != "" {
		return failed("ReconfigVM (CBT) failed: %s", why)
	}
	task := taskIn(text)
	if task == "" {
		return failed("ReconfigVM_Task returned no task")
	}
	_, err = v.finished(ctx, task, "ReconfigVM (CBT)", settingTime)
	return err
}

// ChangeIDs returns the mark of each disk in a snapshot, by device key. The
// blocks that change after the snapshot are asked for with it.
func (v *VSphere) ChangeIDs(ctx context.Context, snapshot string) (map[int]string, error) {
	text, err := v.call(ctx, soapTimeout, v.read("VirtualMachineSnapshot", []string{"config.hardware.device"}, snapshot))
	if err != nil {
		return nil, err
	}
	if why := describeFault(text); why != "" {
		return nil, failed("QuerySnapshotChangeIds failed: %s", why)
	}
	out := map[int]string{}
	for _, d := range devices(prop(text, "config.hardware.device"), "Disk") {
		if key := int(number(tag("key", d[1]))); key != 0 {
			out[key] = tag("changeId", d[1])
		}
	}
	return out, nil
}

// Extent is a part of a disk, in bytes.
type Extent struct{ Offset, Length int64 }

// Changed returns the parts of a disk that changed between a mark and a
// snapshot. "*" as the mark returns the parts in use.
//
// Node stops at an answer that covers nothing and takes what it has for all.
// Blocks would be missing on the target, so that is an error here.
func (v *VSphere) Changed(ctx context.Context, vm, snapshot string, disk int, mark string, size int64) ([]Extent, error) {
	var out []Extent
	for offset := int64(0); offset < size; {
		text, err := v.call(ctx, soapTimeout, fmt.Sprintf(`<urn:QueryChangedDiskAreas><urn:_this type="VirtualMachine">%s</urn:_this><urn:snapshot type="VirtualMachineSnapshot">%s</urn:snapshot><urn:deviceKey>%d</urn:deviceKey><urn:startOffset>%d</urn:startOffset><urn:changeId>%s</urn:changeId></urn:QueryChangedDiskAreas>`,
			escape(vm), escape(snapshot), disk, offset, escape(mark)))
		if err != nil {
			return nil, err
		}
		if why := describeFault(text); why != "" {
			return nil, failed("QueryChangedDiskAreas failed: %s", why)
		}
		covered := pattern(`<startOffset>(\d+)</startOffset>\s*<length>(\d+)</length>`).FindStringSubmatch(text)
		if covered == nil || number(covered[1]) > offset || number(covered[1])+number(covered[2]) <= offset {
			return nil, failed("QueryChangedDiskAreas failed: the answer does not cover the disk from byte %d on", offset)
		}
		for _, m := range pattern(`<changedArea>\s*<start>(\d+)</start>\s*<length>(\d+)</length>\s*</changedArea>`).FindAllStringSubmatch(text, -1) {
			out = append(out, Extent{number(m[1]), number(m[2])})
		}
		offset = number(covered[1]) + number(covered[2])
	}
	return out, nil
}

// KeepAlive keeps the session from ending while nothing else is asked.
func (v *VSphere) KeepAlive(ctx context.Context) {
	_, _ = v.call(ctx, soapTimeout, `<urn:CurrentTime><urn:_this type="ServiceInstance">ServiceInstance</urn:_this></urn:CurrentTime>`)
}

// Cookie is the session in the form of an HTTP header. Whoever has it is signed
// in, so it must not appear in a command or a log.
func (v *VSphere) Cookie() string { return v.cookie }

// authority is the host of the source with its port, as in its address.
func (v *VSphere) authority() string {
	at, _, _ := strings.Cut(pattern(`^https?://`).ReplaceAllString(v.URL, ""), "/")
	return at
}

// Component encodes a text as encodeURIComponent does.
func Component(s string) string {
	s = strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
	return strings.NewReplacer("%21", "!", "%27", "'", "%28", "(", "%29", ")", "%2A", "*").Replace(s)
}

// Flat is the path of the file with the data that a descriptor names.
func (d Disk) Flat() string {
	if base, ok := strings.CutSuffix(d.Path, ".vmdk"); ok {
		return base + "-flat.vmdk"
	}
	return d.Path
}

// FlatURL is where a host serves the data of a disk.
func (v *VSphere) FlatURL(d Disk) string {
	return "https://" + v.authority() + "/folder/" + strings.ReplaceAll(Component(d.Flat()), "%2F", "/") + "?dcPath=ha-datacenter&dsName=" + Component(d.Datastore)
}
