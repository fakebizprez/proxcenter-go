package engine

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// cold migrates a machine of an ESXi host without VDDK and virt-v2v. The node
// of the target fetches each disk itself, in one of these ways:
//
//   - from the API of the host with curl, while the machine is off
//   - from a datastore that the node mounts with sshfs, while the machine is off
//   - from a clone of the disk that the host makes behind a snapshot, while the
//     machine runs ("live"). It is powered off once all disks are copied.
//   - the new machine boots from the disks at the host and QEMU mirrors them
//     while it runs ("sshfs_boot", in boot.go)
//
// A block storage gets the data at once. On a storage with files, the disk
// becomes a qcow2 image that Proxmox adopts.
type cold struct {
	*job
	esx     *esxi
	v       *hypervisors.VSphere
	source  hypervisors.Source
	m       *hypervisors.Machine
	plan    diskPlan
	disks   []hypervisors.Disk // that are migrated
	new     machine
	places  map[string]place
	checks  checkSettings
	temp    string            // folder on the node, without a slash at the end
	mounts  map[string]string // folder of each datastore, in the order of stores
	stores  []string
	folders []string // of storages, where files of the run may be left

	live, boot, sshfs bool

	// ran says that the new machine ran on its own disks. They then hold newer
	// data than the source and are never removed.
	ran     bool
	started bool // by this run, from the disks of the source
	uses    bool // it may still run on those, so they stay mounted
}

// runESXi migrates a machine of an ESXi host. virt-v2v converts a Windows that is
// off, when it can reach the host with SSH.
func runESXi(j *job) error {
	c := &cold{job: j, places: map[string]place{}, mounts: map[string]string{}}
	if j.want.Type == "cold" && (j.want.Convert == nil || *j.want.Convert) {
		if e := c.convertible(); e != nil {
			c.v.Close(j.ctx)
			return runV2V(j, "esxi-direct", e)
		}
	}
	return c.migrate()
}

var vmxForm = regexp.MustCompile(`^\[([^\]]+)\]\s+(\S.*)$`)

// convertible returns how virt-v2v reaches the machine, or nil when it cannot
// convert it. An error is left to the migration, which asks again.
func (c *cold) convertible() *esxi {
	source, err := hypervisors.Open(c.ctx, c.DB, c.Keys, c.tenant, c.want.Source, "vmware")
	if err != nil {
		return nil
	}
	c.hide(source.Password)
	e, err := c.openESXi(source, true)
	if err != nil || !e.enabled || e.host == "" {
		return nil
	}
	v, err := hypervisors.DialVSphere(c.ctx, source)
	if err != nil {
		return nil
	}
	c.hideSession(v.Cookie())
	m, err := v.Machine(c.ctx, c.want.VM)
	if err != nil {
		v.Close(c.ctx)
		return nil
	}
	c.v, c.m = v, m
	at := vmxForm.FindStringSubmatch(m.VMX)
	if !m.Windows() || at == nil {
		return nil
	}
	e.converts.vmx = "/vmfs/volumes/" + at[1] + "/" + at[2]
	return e
}

func (c *cold) migrate() error {
	err := c.guard(c.run)
	if err != nil && c.failed(err) {
		c.undo()
	}
	if c.esx != nil && c.ctx.Err() == nil {
		c.esx.close(c.uses)
	}
	if c.v != nil {
		c.v.Close(c.ctx)
	}
	return err
}

// undo removes what the run made. It does not stop at an error.
func (c *cold) undo() {
	if c.node == nil {
		if c.openTarget() != nil || c.openNode(nodessh.OpMigrateVMware) != nil {
			return
		}
	}
	if c.uses {
		return // told
	}
	for _, f := range c.folders {
		at := q(f) + "/proxcenter-mig-" + c.id + "-disk*"
		c.node.sh("rm -f "+at+".vmdk "+at+".qcow2 "+at+".raw", 0)
	}
	var files []string
	for _, f := range []string{"disk*.pid*", "disk*.stats", "disk*.dl.sh", "ctrl*.pid*", "ctrl*.dl.sh", "ctrl*.progress", "ctrl*.stderr", "sshfs*.pid*", "sshfs*.exit", "sshfs*.progress", "sshfs*.sh", "sshfsblk*.pid*", "sshfsblk*.exit", "sshfsblk*.progress", "sshfsblk*.sh"} {
		files = append(files, "/tmp/proxcenter-mig-"+c.id+"-"+f)
	}
	c.node.sh("rm -f "+strings.Join(files, " "), 0)
	c.node.sh(fmt.Sprintf("fusermount -uz %[1]s 2>/dev/null; fusermount -uz %[1]s-* 2>/dev/null; rmdir %[1]s* 2>/dev/null; rm -f %[1]s.esxi-key 2>/dev/null", "/tmp/proxcenter-sshfs-"+c.id), 0)
	if c.ran {
		c.log(warn, "VM %d and its disks are kept: it ran on them, so they hold newer data than the source. Check it on %s before you start the source again.", c.vmid, c.want.Node)
		return
	}
	c.removeVolumes(true)
	c.destroy()
}

const tpmWarning = "Source VM has a virtual TPM. Its state is never copied (%s): the target gets an empty TPM 2.0 (tpmstate0), so Windows 11 / Server 2022 keep a TPM device, but BitLocker or Device Encryption will ask for the recovery key at first boot and Windows Hello / TPM-bound certificates must be re-enrolled. Have the BitLocker recovery key at hand before the cutover."

// oldCPU reports whether a type of processor is too old for RHEL 10.
func oldCPU(kind string) bool {
	return slices.Contains([]string{"qemu64", "kvm64", "x86-64-v2", "x86-64-v2-AES"}, kind)
}

func oldCPUWarning(kind string) string {
	return "This guest is an EL10 (RHEL 10 family), built for x86-64-v3: with the " + kind + ` CPU type it stops at "Run /init as init process". Set the CPU type of the target VM to x86-64-v3 (or host) before starting it.`
}

func (c *cold) run() error {
	c.temp = strings.TrimRight(cmp.Or(strings.TrimSpace(c.want.TempStorage), "/tmp"), "/")
	if _, err := nodessh.AbsPath(c.temp); err != nil {
		return err
	}
	if err := c.readSource(); err != nil {
		return err
	}
	if err := c.checkSource(); err != nil {
		return err
	}
	if err := c.readyNode(); err != nil {
		return err
	}
	if err := c.stopSource(); err != nil {
		return err
	}
	if err := c.makeMachine(); err != nil {
		return err
	}
	if err := c.copy(); err != nil {
		return err
	}
	return c.finish()
}

func (c *cold) readSource() (err error) {
	if err := c.set("preflight", nil); err != nil {
		return err
	}
	c.log(info, "Starting pre-flight checks...")
	if c.source, err = hypervisors.Open(c.ctx, c.DB, c.Keys, c.tenant, c.want.Source, "vmware"); err != nil {
		if errors.Is(err, hypervisors.ErrNoSource) {
			err = errors.New("ESXi connection not found")
		}
		return err
	}
	c.hide(c.source.Password)
	if err := c.openTarget(); err != nil {
		return err
	}
	c.log(info, "Connecting to ESXi host %s...", strings.TrimSuffix(c.source.BaseURL, "/"))
	if c.v == nil {
		if c.v, err = hypervisors.DialVSphere(c.ctx, c.source); err != nil {
			return err
		}
	}
	c.hideSession(c.v.Cookie())
	c.log(success, "Authenticated as %s", c.source.User)
	if err := c.check(); err != nil {
		return err
	}
	c.log(info, `Retrieving VM configuration for "%s"...`, c.want.VM)
	if c.m == nil {
		if c.m, err = c.v.Machine(c.ctx, c.want.VM); err != nil {
			return err
		}
	}
	if oldCPU(c.want.CPU) && c.v.EL10(c.ctx, c.want.VM, c.m) {
		c.log(warn, "%s", oldCPUWarning(c.want.CPU))
	}
	firmware := "bios"
	if c.m.EFI {
		firmware = "efi"
	}
	c.log(success, "VM config: %d vCPU, %s GB RAM, %d disk(s), firmware=%s", c.m.CPUs, fixed(float64(c.m.MemoryMB)/1024, 1), len(c.m.Disks), firmware)
	c.plan = c.want.planDisks(len(c.m.Disks))
	if line := c.plan.described(c.want.Storage); line != "" {
		c.log(info, "%s", line)
	}
	for _, k := range c.plan.kept {
		c.disks = append(c.disks, c.m.Disks[k.index])
	}
	if err := c.set("preflight", fields{"source_vm_name": c.m.Name, "total_disks": len(c.disks), "total_bytes": c.bytes()}); err != nil {
		return err
	}
	if c.m.TPM {
		c.log(warn, tpmWarning, "vSphere keeps it encrypted")
	}
	c.checks = c.checkSettings()
	c.live, c.boot = c.want.Type == "live", c.want.Type == "sshfs_boot"
	c.esx, err = c.openESXi(c.source, false)
	return err
}

func (c *cold) bytes() (sum int64) {
	for _, d := range c.disks {
		sum += d.Size
	}
	return sum
}

// checkSource refuses what cannot be copied. The machine still runs then.
func (c *cold) checkSource() error {
	if c.boot && !c.esx.enabled {
		return errors.New("SSHFS Boot migration requires SSH to be configured on the ESXi connection.")
	}
	if c.live && c.m.Power == "poweredOn" {
		c.log(info, "VM is running - live migration will clone disks on ESXi via vmkfstools, then transfer (minimal downtime)")
	}
	var vsan []string
	for _, d := range c.disks {
		if d.Datastore == "" || d.Path == "" {
			return fmt.Errorf(`Disk "%s" has no datastore path: %s`, d.Label, d.File)
		}
		if strings.Contains(strings.ToLower(d.Datastore), "vsan") && !slices.Contains(vsan, d.Datastore) {
			vsan = append(vsan, d.Datastore)
		}
	}
	if vsan != nil {
		return fmt.Errorf("Source VM has disks on vSAN (%s). A cold migration cannot read them through a direct ESXi connection: vSAN keeps no -flat.vmdk file, and the descriptor points at vsan:// URIs that neither qemu-img nor the HTTPS datastore endpoint can resolve. Two ways forward: run a warm migration, which reads through VDDK and handles vSAN on this same ESXi connection, or add a vCenter connection that manages this host and migrate from there.", strings.Join(vsan, ", "))
	}
	return c.check()
}

// stopSource powers the machine off, unless it stays on while it is copied. It
// comes after every check, because nothing turns the machine on again.
func (c *cold) stopSource() error {
	if c.live {
		return nil
	}
	if c.m.Power == "poweredOn" {
		if c.boot {
			c.log(warn, "VM is powered on - powering off for SSHFS Boot migration (VM will boot on Proxmox from remote disks within seconds)...")
		} else {
			c.log(warn, "VM is powered on - powering off for offline migration...")
		}
		if err := c.powerOff(); err != nil {
			return err
		}
	}
	if c.m.Snapshots > 0 {
		c.log(warn, "Warning: VM has %d snapshot(s). Disk data will be from current state.", c.m.Snapshots)
	}
	return c.check()
}

// powerOff turns the source off. A host with the free license refuses that to
// the API, and then the operator has two minutes to do it.
func (c *cold) powerOff() error {
	err := c.v.PowerOff(c.ctx, c.want.VM)
	if err == nil {
		c.log(success, "Source VM powered off")
		return nil
	}
	why := err.Error()
	switch {
	case strings.Contains(why, "InvalidPowerState") || strings.Contains(why, "poweredOff"):
		c.log(info, "VM was already powered off")
		return nil
	case !strings.Contains(why, "license") && !strings.Contains(why, "prohibits"):
		return err
	}
	c.log(warn, "Cannot power off via API (ESXi license restriction). Please power off the VM manually now.")
	for range 24 {
		if err := c.sleep(5 * time.Second); err != nil {
			return err
		}
		power, err := c.v.PowerState(c.ctx, c.want.VM)
		if err != nil {
			return err
		}
		if power == "poweredOff" {
			c.log(success, "VM powered off manually")
			return nil
		}
	}
	c.log(warn, "VM still running after 120s — proceeding anyway (disk image may be crash-consistent)")
	return nil
}

// readyNode makes sure that the node can fetch the disks and has room.
func (c *cold) readyNode() error {
	if err := c.openNode(nodessh.OpMigrateVMware); err != nil {
		return err
	}
	c.esx.node = c.node
	c.log(info, "Testing SSH to Proxmox node %s (%s)...", c.want.Node, c.node.address())
	if r := c.node.sh("echo ok", 0); !r.Success {
		return errors.New("SSH to Proxmox node failed: " + r.Error)
	}
	c.log(success, "SSH connectivity OK")
	if c.temp != "/tmp" && !strings.Contains(c.node.sh(fmt.Sprintf(`mkdir -p "%[1]s" && test -w "%[1]s" && echo OK || echo FAIL`, c.temp), 0).Output, "OK") {
		return fmt.Errorf(`Temp storage "%s" is not writable on the target Proxmox node. Pick a different path or ensure the directory is writable by the SSH user.`, c.temp)
	}
	if c.esx.enabled && c.esx.key == "" {
		if !c.node.has("sshpass") {
			return errors.New("sshpass is not installed on the Proxmox node. Install it with: apt install sshpass")
		}
		c.log(success, "sshpass available on PVE node")
	}
	way := cmp.Or(c.want.Transfer, "sshfs")
	c.sshfs = c.boot || way == "sshfs" || way == "auto" && c.esx.enabled
	if !c.sshfs {
		c.log(info, "Transfer mode: HTTPS (download via ESXi API)")
	} else {
		if !c.esx.enabled {
			return errors.New("SSHFS transfer mode requires SSH to be configured on the ESXi connection. Please enable SSH in the connection settings.")
		}
		if !c.node.has("sshfs") {
			return errors.New("sshfs is not installed on the Proxmox node. Install it with: apt install sshfs")
		}
		c.log(success, "Transfer mode: SSHFS (mount ESXi datastore on PVE node)")
		if c.temp == "/tmp" {
			c.log(warn, "Using /tmp as temp base — on most Proxmox hosts this is a small tmpfs. If the VM disk is large, pick a custom Temporary Storage in the dialog to avoid filling /tmp.")
		}
	}
	need := map[string]int64{}
	for i, k := range c.plan.kept {
		need[k.storage] += c.disks[i].Size
	}
	if err := c.fits(c.plan.storages(c.want.Storage), need); err != nil {
		return err
	}
	return c.check()
}

func (n *node) address() string {
	if n.at.Port != 0 && n.at.Port != 22 {
		return fmt.Sprintf("%s:%d", n.at.Host, n.at.Port)
	}
	return n.at.Host
}

// makeMachine creates the new machine without its data disks.
func (c *cold) makeMachine() error {
	if err := c.set("creating_vm", nil); err != nil {
		return err
	}
	if err := c.chooseNumber(); err != nil {
		return err
	}
	if err := c.set("creating_vm", fields{"target_vmid": c.vmid}); err != nil {
		return err
	}
	c.new = c.want.fromVMware(c.m, c.disks, false, nil)
	if line := c.want.described(); line != "" {
		c.log(info, "%s", line)
	}
	c.log(info, "Creating VM: %s (%s, %s, %s, %d NIC(s))...", c.new.name, c.new.system, c.new.firmware, controller, len(c.new.nets))
	if err := c.create(c.new.form(c.vmid)); err != nil {
		return err
	}
	c.log(success, "VM %d created on %s", c.vmid, c.want.Node)
	if c.new.tpm != "" {
		c.log(info, `Empty TPM 2.0 state created on "%s" (tpmstate0): the guest keeps a TPM device, with fresh keys`, c.want.Storage)
	}
	if err := c.check(); err != nil {
		return err
	}
	if err := c.set("transferring", fields{"progress": 0}); err != nil {
		return err
	}
	for _, storage := range c.plan.storages(c.want.Storage) {
		p, err := c.placeOf(storage)
		if err != nil {
			return err
		}
		if c.places[storage] = p; p.files {
			c.node.sh("mkdir -p "+q(p.folder), 0)
			c.folders = append(c.folders, p.folder)
			c.log(info, `Temp directory: %s (on target storage "%s")`, p.folder, storage)
		}
	}
	return nil
}

// form is the request that creates a machine.
func (m machine) form(vmid int) form {
	f := form{{"vmid", strconv.Itoa(vmid)}, {"name", m.name}, {"ostype", m.system}, {"cores", strconv.Itoa(m.cores)}, {"sockets", strconv.Itoa(m.sockets)}, {"memory", strconv.Itoa(m.memory)}, {"cpu", m.cpu},
		{"scsihw", controller}, {"bios", m.firmware}, {"machine", m.board}, {"agent", m.tool}, {"serial0", "socket"}}
	for i, n := range m.nets {
		f = append(f, [2]string{"net" + strconv.Itoa(i), n})
	}
	if m.efi != "" {
		f = append(f, [2]string{"efidisk0", m.efi})
	}
	if m.tpm != "" {
		f = append(f, [2]string{"tpmstate0", m.tpm})
	}
	return f
}

func (c *cold) place(i int) place { return c.places[c.plan.kept[i].storage] }

func (c *cold) options(i int, slot string) string {
	return c.want.driveOptions(slot, c.place(i).kind, c.plan.kept[i].options)
}

// file is the start of the names of the files of a disk.
func (c *cold) file(i int) string {
	return fmt.Sprintf("%s/proxcenter-mig-%s-disk%d", cmp.Or(c.place(i).folder, c.temp), c.id, i)
}

func (c *cold) control(name string, i int) string {
	return fmt.Sprintf("/tmp/proxcenter-mig-%s-%s%d", c.id, name, i)
}

// block makes a volume for a disk on a block storage.
func (j *job) block(storage string, bytes int64) (*volume, error) {
	config, err := j.config()
	if err != nil {
		return nil, err
	}
	return j.node.allocate(storage, j.disks.nextDisk(config, j.vmid), bytes)
}

func (c *cold) allocateFor(i int) (*volume, error) {
	return c.block(c.place(i).storage, c.disks[i].Size)
}

// attach gives the machine a volume of this run. When Proxmox refuses, the
// volume stays an orphan that a failure removes, and the operator is told.
func (j *job) attach(v *volume, slot, options, disk string) error {
	err := j.configure(form{{slot, v.id + options}})
	if err != nil {
		err = j.settled(slot, v.id, err)
	}
	if err != nil {
		j.log(warn, "Warning: Could not auto-attach %s: %s", slot, err)
		return err
	}
	v.attached = true
	j.log(success, "%s attached as %s (%s)", disk, slot, v.id)
	return nil
}

func (c *cold) attachDisk(i int, v *volume) {
	slot := c.new.slots[i]
	_ = c.attach(v, slot, c.options(i, slot), diskName(i)) // told
}

func diskName(i int) string { return fmt.Sprintf("Disk %d", i+1) }

// copy moves the data of all disks.
func (c *cold) copy() (err error) {
	if c.sshfs {
		defer func() {
			if c.ctx.Err() != nil || c.uses {
				return
			}
			for _, store := range c.stores {
				if c.mounts[store] != "" {
					c.esx.unmount(c.mounts[store])
				}
			}
		}()
		base := c.temp + "/proxcenter-sshfs-" + c.id
		for _, d := range c.disks {
			if !slices.Contains(c.stores, d.Datastore) {
				c.stores = append(c.stores, d.Datastore)
			}
		}
		for _, store := range c.stores {
			folder := base
			if len(c.stores) > 1 {
				folder += "-" + oddFolder.ReplaceAllString(store, "_")
			}
			if err := c.esx.mount(folder, store); err != nil {
				return err
			}
			c.mounts[store] = folder
		}
	}
	switch {
	case c.boot:
		err = c.bootFirst()
	case c.live:
		err = c.copyLive()
	default:
		err = c.copyAll(c.sshfs)
	}
	return cmp.Or(err, c.check())
}

var oddFolder = regexp.MustCompile(`[^a-zA-Z0-9_-]`)

// copyAll copies the disks one after the other.
func (c *cold) copyAll(mounted bool) error {
	for i, d := range c.disks {
		if err := c.set("transferring", fields{"current_disk": i, "progress": share(i, len(c.disks))}); err != nil {
			return err
		}
		var err error
		switch files := c.place(i).files; {
		case mounted && files:
			err = c.imageFromMount(i, d)
		case mounted:
			err = c.toBlock(i, func(v *volume) error { return c.blockFromMount(i, d, v) })
		case files:
			if err = c.download(i, d); err == nil {
				if err = c.check(); err == nil {
					err = c.convert(i)
				}
			}
		default:
			err = c.toBlock(i, func(v *volume) error { return c.stream(i, d, v) })
		}
		if err != nil {
			return err
		}
		if err := c.set("transferring", fields{"current_disk": i + 1, "progress": share(i+1, len(c.disks))}); err != nil {
			return err
		}
	}
	return nil
}

// toBlock fills a new volume and gives it to the machine.
func (c *cold) toBlock(i int, fill func(*volume) error) error {
	v, err := c.allocateFor(i)
	if err != nil {
		return err
	}
	if err := cmp.Or(fill(v), c.check()); err != nil {
		return err
	}
	c.attachDisk(i, v)
	return nil
}

// progress shows how far the copy of a disk is. scale is the part of the whole
// that copying makes up.
func (c *cold) progress(i int, bytes, size int64, start time.Time, before string, scale float64) (speed string, err error) {
	speed = since(bytes, start)
	return speed, c.set("transferring", fields{"bytes_transferred": bytes, "transfer_speed": before + speed, "progress": int(round(float64(part(i, len(c.disks), bytes, size)) * scale))})
}

func (c *cold) scale() float64 {
	if c.live {
		return 0.7
	}
	return 1
}

func (c *cold) begins(i int, step string, size int64) error {
	return c.set("transferring", fields{"current_step": fmt.Sprintf("%s_%d", step, i+1), "current_disk": i, "bytes_transferred": 0, "total_bytes": size})
}

const every = 3 * time.Second

// check compares the copy with the source. A live copy has none any more.
func (c *cold) checkCopy(i int, from, to data, image string) error {
	if c.live {
		c.log(info, "Integrity check, Disk %d: not available in live mode (the source clone is removed before the check could run)", i+1)
		return nil
	}
	return c.node.verify(c.checks, i, c.disks[i].Size, &from, to, image, 0)
}

func hideQuery(address string) string {
	if at, _, ok := strings.Cut(address, "?"); ok {
		return at + "?..."
	}
	return address
}

func (c *cold) overHTTPS(d hypervisors.Disk) (data, error) {
	return data{url: c.v.FlatURL(d), header: c.esx.cookie()}, c.esx.openAPI(c.v.Cookie())
}

// stream copies a disk from the API of the host to a volume.
func (c *cold) stream(i int, d hypervisors.Disk, v *volume) error {
	c.log(info, `[Disk %d/%d] Streaming "%s" to block device (%s GB)...`, i+1, len(c.disks), d.Label, inGB(d.Size))
	from, err := c.overHTTPS(d)
	if err != nil {
		return err
	}
	c.log(info, "Download URL: %s", hideQuery(from.url))
	if err := c.begins(i, "streaming_disk", d.Size); err != nil {
		return err
	}
	at := c.control("ctrl", i)
	exit := at + ".pid.exit"
	files := fmt.Sprintf(`"%[1]s.pid" "%[1]s.pid.exit" "%[1]s.dl.sh" "%[1]s.progress" "%[1]s.stderr"`, at)
	script := fmt.Sprintf("curl -sk --fail -H @%s %s 2>%s | dd of=%s bs=4M status=progress 2>%s\n%s\n%s", q(from.header), q(from.url), q(at+".stderr"), q(v.device), q(at+".progress"), keepStatus, writeStatus(exit))
	pid, err := c.node.begin(at+".dl.sh", script, "DLEOF", "start streaming")
	if err != nil {
		return err
	}
	c.node.sh("echo "+pid+" > "+q(at+".pid"), 0)
	start, bytes, speed := time.Now(), int64(0), ""
	code, err := c.node.follow(program{pid: pid, exit: exit, files: files, every: every, look: func() (err error) {
		bytes = c.node.ddBytes(at + ".progress")
		speed, err = c.progress(i, bytes, d.Size, start, "", c.scale())
		return err
	}})
	if err != nil {
		return err
	}
	detail := ""
	if code != 0 {
		var parts []string
		if s := c.node.read(`cat "` + at + `.stderr" 2>/dev/null | tr -d '\000' | tail -c 500`); s != "" {
			parts = append(parts, "curl: "+strings.ReplaceAll(s, "\n", " "))
		}
		if s := c.node.read(`tail -c 500 "` + at + `.progress" 2>/dev/null | tr '\r' '\n' | tail -n 3`); s != "" {
			parts = append(parts, "dd: "+strings.ReplaceAll(s, "\n", " "))
		}
		if parts != nil {
			detail = " (" + strings.Join(parts, " | ") + ")"
		}
	}
	c.node.sh("rm -f "+files, 0)
	if code != 0 {
		return fmt.Errorf("Streaming failed: curl/dd exit code %d%s", code, detail)
	}
	if err := c.set("transferring", fields{"bytes_transferred": bytes, "transfer_speed": speed}); err != nil {
		return err
	}
	c.log(success, "Streaming complete: %s GB in %ss (%s)", inGB(bytes), seconds(start), speed)
	if err := c.checkCopy(i, from, raw(v.device), ""); err != nil {
		return err
	}
	c.node.unmap(v)
	return nil
}

const leastFile = 1 << 20 // a smaller file is an error page

// download copies a disk from the API of the host to a file.
func (c *cold) download(i int, d hypervisors.Disk) error {
	kind := "thick"
	if d.Thin {
		kind = "thin"
	}
	c.log(info, `[Disk %d/%d] Downloading "%s" (%s GB, %s)...`, i+1, len(c.disks), d.Label, inGB(d.Size), kind)
	from, err := c.overHTTPS(d)
	if err != nil {
		return err
	}
	c.log(info, "Download URL: %s", hideQuery(from.url))
	if err := c.begins(i, "downloading_disk", d.Size); err != nil {
		return err
	}
	at := c.file(i)
	image := at + ".vmdk"
	files := fmt.Sprintf(`"%[1]s.pid" "%[1]s.pid.exit" "%[1]s.stats" "%[1]s.dl.sh"`, at)
	all := `"` + image + `" ` + files
	script := fmt.Sprintf("curl -sk -H @%s -o %s -w %s %s > %s 2>&1\necho $? > %s", q(from.header), q(image), q(`{"speed":%{speed_download},"size":%{size_download},"time":%{time_total},"http_code":%{http_code}}`), q(from.url), q(at+".stats"), q(at+".pid.exit"))
	pid, err := c.node.begin(at+".dl.sh", script, "DLEOF", "start download")
	if err != nil {
		return err
	}
	c.node.sh("echo "+pid+" > "+q(at+".pid"), 0)
	start, bytes, speed := time.Now(), int64(0), ""
	code, err := c.node.follow(program{pid: pid, exit: at + ".pid.exit", files: all, every: every, look: func() (err error) {
		bytes = c.node.sizeOf(image)
		speed, err = c.progress(i, bytes, d.Size, start, "", c.scale())
		return err
	}})
	if err != nil {
		return err
	}
	fail := func(format string, args ...any) error {
		c.node.sh("rm -f "+all, 0)
		return fmt.Errorf(format, args...)
	}
	if code != 0 {
		return fail("Download failed: curl exit code %d", code)
	}
	var stats struct {
		Speed, Size, Time float64
		HTTP              int `json:"http_code"`
	}
	stats.Time = time.Since(start).Seconds()
	if _, ok := jsonIn(c.node.sh(`cat "`+at+`.stats" 2>/dev/null`, 0).Output, &stats); ok {
		speed = pace(stats.Speed)
		if stats.Size != 0 {
			bytes = int64(stats.Size)
		}
	}
	page := func() string {
		s := c.node.read(`head -c 500 "` + image + `" 2>/dev/null | tr '\n' ' '`)
		return s[:min(len(s), 200)]
	}
	if stats.HTTP >= 400 || stats.HTTP == 0 {
		return fail("Download failed: HTTP %d from ESXi. Response: %s", stats.HTTP, cmp.Or(page(), "(empty)"))
	}
	if size := c.node.sizeOf(image); size < leastFile {
		return fail("Download produced a %d-byte file (expected ~%s GB, HTTP %d). Content: %s", size, inGB(d.Size), stats.HTTP, page())
	}
	c.node.sh("rm -f "+files, 0)
	if err := c.set("transferring", fields{"bytes_transferred": bytes, "transfer_speed": speed}); err != nil {
		return err
	}
	c.log(success, "Download complete: %s GB in %ss (%s)", inGB(bytes), fixed(stats.Time, 0), speed)
	return nil
}

// convert turns a downloaded disk into an image of the storage.
func (c *cold) convert(i int) error {
	at, p := c.file(i), c.place(i)
	image := at + "." + p.format
	c.log(info, "[Disk %d/%d] Converting to %s format...", i+1, len(c.disks), p.format)
	if err := c.set("transferring", fields{"current_step": fmt.Sprintf("converting_disk_%d", i+1)}); err != nil {
		return err
	}
	r := c.node.sh(fmt.Sprintf(`qemu-img convert -f raw -O %s "%s.vmdk" "%s" 2>&1 && echo CONVERT_OK`, p.format, at, image), timeFor(c.disks[i].Size))
	if !r.Success || !strings.Contains(r.Output, "CONVERT_OK") {
		c.node.sh(`rm -f "`+at+`.vmdk" "`+image+`"`, 0)
		return errors.New("Conversion failed: " + said(r))
	}
	c.log(success, "Conversion to %s complete", p.format)
	c.node.sh(`rm -f "`+at+`.vmdk"`, 0)
	var from data
	if !c.live {
		var err error
		if from, err = c.overHTTPS(c.disks[i]); err != nil {
			return err
		}
	}
	if err := cmp.Or(c.checkCopy(i, from, data{path: image, format: "qcow2"}, image), c.check()); err != nil {
		return err
	}
	return c.adoptDisk(i, image)
}

func (c *cold) adoptDisk(i int, image string) error {
	p, slot := c.place(i), c.new.slots[i]
	c.log(info, `Adding disk to storage "%s"...`, p.storage)
	if err := c.set("transferring", fields{"current_step": fmt.Sprintf("importing_disk_%d", i+1)}); err != nil {
		return err
	}
	return c.node.adopt(image, p.format, p, p.format, slot, c.options(i, slot), diskName(i))
}

// mounted finds a disk in the mounted datastore: its data, or for a storage
// that has no file for that its descriptor.
func (c *cold) mounted(d hypervisors.Disk, note string) (data, error) {
	folder := c.mounts[d.Datastore] + "/"
	if c.node.exists(folder + d.Flat()) {
		return raw(folder + d.Flat()), nil
	}
	if !c.node.exists(folder + d.Path) {
		return data{}, fmt.Errorf("Disk file not found via SSHFS: %s (also tried descriptor: %s)", folder+d.Flat(), folder+d.Path)
	}
	c.log(info, "%s", note)
	return data{path: folder + d.Path, format: "vmdk"}, nil
}

func convertScript(from, to string, source, target, progress, exit string) string {
	return fmt.Sprintf("qemu-img convert -p -f %s -O %s %s %s 2>%s\necho $? > %s", from, to, q(source), q(target), q(progress), q(exit))
}

// complaint is what a program printed besides its progress.
func (n *node) complaint(file string) string {
	return n.read(`tail -c 2000 "` + file + `" 2>/dev/null | tr '\r' '\n' | grep -v '/100%' | tail -10`)
}

// imageFromMount converts a disk of the mounted datastore into an image.
func (c *cold) imageFromMount(i int, d hypervisors.Disk) error {
	c.log(info, `[Disk %d/%d] Converting "%s" via SSHFS (%s GB)...`, i+1, len(c.disks), d.Label, inGB(d.Size))
	from, err := c.mounted(d, "Using VMDK descriptor (vSAN/object storage): qemu-img will read via descriptor")
	if err != nil {
		return err
	}
	if err := c.begins(i, "converting_disk", d.Size); err != nil {
		return err
	}
	at, p := c.control("sshfs", i), c.place(i)
	image := c.file(i) + "." + p.format
	files := fmt.Sprintf(`"%[1]s.sh" "%[1]s.pid" "%[1]s.exit" "%[1]s.progress"`, at)
	pid, err := c.node.begin(at+".sh", convertScript(from.format, p.format, from.path, image, at+".progress", at+".exit"), "CONVEOF", "start qemu-img convert")
	if err != nil {
		return err
	}
	c.node.sh("echo "+pid+` > "`+at+`.pid"`, 0)
	start := time.Now()
	code, err := c.node.follow(program{pid: pid, exit: at + ".exit", files: files + ` "` + image + `"`, every: every, first: true, look: func() error {
		done := c.node.imgPercent(at + ".progress")
		bytes := int64(round(done / 100 * float64(d.Size)))
		_, err := c.progress(i, bytes, d.Size, start, "SSHFS: ", c.scale())
		return err
	}})
	if err != nil {
		return err
	}
	why := ""
	if code != 0 {
		why = c.node.complaint(at + ".progress")
	}
	c.node.sh("rm -f "+files, 0)
	if code != 0 {
		c.node.sh(`rm -f "`+image+`"`, 0)
		if why != "" {
			why = "qemu-img stderr (last lines): " + why
		} else {
			why = "No stderr captured. Common causes: VMDK descriptor references missing -flat file (vSAN object access issue), VMDK locked by running VM (power off and retry), or sparse VMDK with broken extent map."
		}
		return fmt.Errorf("qemu-img convert failed (exit %d) on %s. Source format: %s, target format: %s. %s", code, from.path, from.format, p.format, why)
	}
	took, speed := seconds(start), since(d.Size, start)
	c.log(success, "Conversion complete: %s GB in %ss (%s), output %s GB", inGB(d.Size), took, speed, inGB(c.node.sizeOf(image)))
	if err := c.checkCopy(i, from, data{path: image, format: "qcow2"}, image); err != nil {
		return err
	}
	return c.adoptDisk(i, image)
}

// blockFromMount copies a disk of the mounted datastore to a volume.
func (c *cold) blockFromMount(i int, d hypervisors.Disk, v *volume) error {
	c.log(info, `[Disk %d/%d] Streaming "%s" via SSHFS to block device (%s GB)...`, i+1, len(c.disks), d.Label, inGB(d.Size))
	from, err := c.mounted(d, "Using VMDK descriptor (vSAN/object storage): qemu-img convert will read disk data via descriptor")
	if err != nil {
		return err
	}
	if err := c.begins(i, "streaming_disk", d.Size); err != nil {
		return err
	}
	at := c.control("sshfsblk", i)
	files := fmt.Sprintf(`"%[1]s.sh" "%[1]s.pid" "%[1]s.exit" "%[1]s.progress"`, at)
	tool, start := "dd", time.Now()
	script := fmt.Sprintf("dd if=%s of=%s bs=4M status=progress 2>%s\necho $? > %s", q(from.path), q(v.device), q(at+".progress"), q(at+".exit"))
	if from.format == "vmdk" {
		tool, script = "qemu-img convert", convertScript("vmdk", "raw", from.path, v.device, at+".progress", at+".exit")
	}
	pid, err := c.node.begin(at+".sh", script, "XFEREOF", "start "+tool)
	if err != nil {
		return err
	}
	c.node.sh("echo "+pid+` > "`+at+`.pid"`, 0)
	bytes := int64(0)
	code, err := c.node.follow(program{pid: pid, exit: at + ".exit", files: files, every: every, first: true, look: func() error {
		if from.format == "vmdk" {
			bytes = int64(round(c.node.imgPercent(at+".progress") / 100 * float64(d.Size)))
		} else {
			bytes = c.node.ddBytes(at + ".progress")
		}
		_, err := c.progress(i, bytes, d.Size, start, "SSHFS: ", c.scale())
		return err
	}})
	if err != nil {
		return err
	}
	why := ""
	if code != 0 {
		why = c.node.complaint(at + ".progress")
	}
	c.node.sh("rm -f "+files, 0)
	if code != 0 {
		if why != "" {
			why = tool + " stderr (last lines): " + why
		} else {
			why = "No stderr captured. For vSAN: descriptor may reference unreachable -flat object. For block storage: target device may be in use or wrong size."
		}
		return fmt.Errorf("%s failed (exit %d) on %s -> %s. %s", tool, code, from.path, v.device, why)
	}
	c.log(success, "SSHFS streaming complete: %s GB in %ss (%s)", inGB(bytes), seconds(start), since(bytes, start))
	if err := c.checkCopy(i, from, raw(v.device), ""); err != nil {
		return err
	}
	c.node.unmap(v)
	return nil
}

const liveSnapshot = "proxcenter-live-mig"

// copyLive copies a machine that runs: the host clones each disk behind a
// snapshot, and the clone is copied. Then the machine is powered off.
func (c *cold) copyLive() error {
	if !c.esx.enabled {
		return errors.New("Live migration requires SSH to be configured on the ESXi connection. ESXi locks VMDK files while VMs run — SSH is needed to run vmkfstools clone on the host.")
	}
	c.log(info, "Creating snapshot on ESXi (base disk becomes read-only)...")
	snapshot, err := c.v.Snapshot(c.ctx, c.want.VM, liveSnapshot, "ProxCenter live migration - do not delete manually", false, 0)
	if err != nil {
		if left, lost := c.v.SnapshotsNamed(c.ctx, c.want.VM, liveSnapshot); lost != nil || len(left) > 0 {
			c.log(warn, `The source may keep a snapshot "%s" of this migration: look in vSphere and remove it there`, liveSnapshot)
		}
		return fmt.Errorf("Failed to create ESXi snapshot (required for live migration): %w", err)
	}
	c.log(success, "Snapshot created")
	c.log(info, "Cloning disks on ESXi via vmkfstools (VM stays running)...")
	volumes := make([]*volume, len(c.disks)) // nil for a file
	err = func() error {
		for i, d := range c.disks {
			if err := c.set("transferring", fields{"current_disk": i}); err != nil {
				return err
			}
			if !c.place(i).files {
				if volumes[i], err = c.allocateFor(i); err != nil {
					return err
				}
			}
			if err := cmp.Or(c.fromClone(i, d, volumes[i]), c.check()); err != nil {
				return err
			}
		}
		return nil
	}()
	if c.ctx.Err() != nil {
		return c.ctx.Err()
	}
	c.log(info, "Removing ESXi snapshot...")
	if snapshot == "" {
		c.log(warn, `Warning: failed to remove snapshot: vSphere did not name it. Remove "%s" there.`, liveSnapshot)
	} else if err := c.v.RemoveSnapshot(c.ctx, snapshot, false, hypervisors.LastRemovalTime); err != nil {
		c.log(warn, "Warning: failed to remove snapshot: %s", err)
	}
	if err != nil {
		return err
	}

	off := time.Now()
	c.log(warn, "All disks transferred - powering off source VM (downtime starts now)...")
	if err := c.powerOff(); err != nil {
		return err
	}
	if slices.Contains(volumes, nil) {
		c.log(info, "Converting and importing disks to Proxmox...")
	}
	if slices.ContainsFunc(volumes, func(v *volume) bool { return v != nil }) {
		c.log(info, "Attaching pre-streamed volumes to VM...")
	}
	for i, v := range volumes {
		if err := c.set("transferring", fields{"current_disk": i, "progress": 70 + int(round(float64(i)/float64(len(volumes))*25))}); err != nil {
			return err
		}
		if v != nil {
			c.attachDisk(i, v)
		} else if err := cmp.Or(c.convert(i), c.check()); err != nil {
			return err
		}
	}
	down := int(round(time.Since(off).Seconds()))
	text := fmt.Sprintf("%ds", down)
	if down >= 60 {
		text = fmt.Sprintf("%dm %ds", down/60, down%60)
	}
	c.log(info, "Source VM downtime: %s", text)
	return nil
}

// fromClone has the host clone a disk, and copies the clone to a volume, or to
// a file without one. The clone is removed in any case.
func (c *cold) fromClone(i int, d hypervisors.Disk, v *volume) error {
	if err := c.esx.signIn(); err != nil {
		return err
	}
	name := fmt.Sprintf(".proxcenter-clone-%s-disk%d", c.id, i)
	clone, flat := inStore(d.Datastore, name+".vmdk"), inStore(d.Datastore, name+"-flat.vmdk")
	remove := func() {
		if c.ctx.Err() != nil {
			return
		}
		workers := "for w in $(ps -c | grep -F -- " + q(".proxcenter-clone-"+c.id+"-") + ` | grep -v grep | awk '{print $1}'); do kill -9 "$w" 2>/dev/null; done; true`
		if err := c.esx.tidy(fmt.Sprintf("%s; vmkfstools -U %s 2>/dev/null || rm -f %s %s", workers, q(clone), q(clone), q(flat))); err != nil {
			c.log(warn, "Warning: failed to cleanup ESXi clone: %s", err)
		}
	}
	if begun, err := c.clone(i, d, clone, flat); err != nil {
		if begun {
			remove()
		}
		return fmt.Errorf("vmkfstools clone failed: %w", err)
	}
	var bytes int64
	var line string
	var err error
	if v != nil {
		bytes, line, err = c.streamClone(i, d, flat, v)
	} else {
		bytes, line, err = c.downloadClone(i, d, flat)
	}
	remove()
	if err != nil {
		return err
	}
	if err := c.set("transferring", fields{"bytes_transferred": bytes, "transfer_speed": line[strings.LastIndex(line, "(")+1 : len(line)-1]}); err != nil {
		return err
	}
	c.log(success, "%s", line)
	if v != nil {
		c.node.unmap(v)
	}
	return nil
}

// clone has the host copy a disk to another file of its datastore. begun says
// that something of the clone may be there.
func (c *cold) clone(i int, d hypervisors.Disk, clone, flat string) (begun bool, err error) {
	c.log(info, `[Disk %d/%d] Cloning "%s" on ESXi via vmkfstools (%s GB)...`, i+1, len(c.disks), d.Label, inGB(d.Size))
	if err := c.begins(i, "cloning_disk", d.Size); err != nil {
		return false, err
	}
	at := c.control("clone", i)
	files := fmt.Sprintf(`"%[1]s.sh" "%[1]s.exit" "%[1]s.stderr" "%[1]s.out" "%[1]s.esxi-key"`, at)
	setup, ssh := c.esx.login()
	line := c.esx.onHost(ssh, fmt.Sprintf("vmkfstools -i %s %s -d thin", q(inStore(d.Datastore, d.Path)), q(clone)))
	c.node.sh(fmt.Sprintf("cat > \"%[1]s.sh\" << 'CLEOF'\n%[2]s\n%[3]s >%[4]s 2>%[5]s\nEXIT_CODE=$?\n\necho $EXIT_CODE > \"%[1]s.exit\"\nCLEOF", at, setup, line, q(at+".out"), q(at+".stderr")), 0)
	pid, err := c.node.launch(at+".sh", "start vmkfstools")
	if err != nil {
		return false, err
	}
	start := time.Now()
	code, err := c.node.follow(program{pid: pid, exit: at + ".exit", files: files, every: 5 * time.Second, limit: timeFor(d.Size), late: "vmkfstools clone timed out", first: true, look: func() error {
		bytes := c.node.bytesIn(setup + " && " + c.esx.onHost(ssh, "stat -c %s "+q(flat)+" 2>/dev/null || echo 0") + " 2>/dev/null")
		if bytes == 0 {
			return nil
		}
		done := min(round(float64(bytes)/float64(d.Size)*100), 99)
		return c.set("transferring", fields{"current_step": fmt.Sprintf("cloning_disk_%d", i+1), "bytes_transferred": bytes, "total_bytes": d.Size, "transfer_speed": "Cloning: " + since(bytes, start), "progress": int(round(done * 0.3))})
	}})
	if err != nil {
		return true, err
	}
	if code != 0 {
		why := cmp.Or(c.node.read(`cat "`+at+`.stderr" 2>/dev/null | head -c 500`), "(no output)")
		c.node.sh("rm -f "+files, 0)
		c.node.sh(stopGroup(pid, copyGrace)+"; rm -f "+files, 0) // what it started may still run
		return true, fmt.Errorf("vmkfstools failed (exit %d): %s", code, why)
	}
	c.node.sh("rm -f "+files, 0)
	c.log(success, "Clone created on ESXi datastore (%ss)", seconds(start))
	return true, nil
}

// streamClone copies a file of the host to a volume over SSH. line tells how it
// went, with the speed at its end.
func (c *cold) streamClone(i int, d hypervisors.Disk, path string, v *volume) (bytes int64, line string, err error) {
	c.log(info, `[Disk %d/%d] Streaming "%s" via SSH to block device (%s GB)...`, i+1, len(c.disks), d.Label, inGB(d.Size))
	c.log(info, "Source path: %s", path)
	if err := c.begins(i, "streaming_disk", d.Size); err != nil {
		return 0, "", err
	}
	at := c.control("ctrl", i)
	files := fmt.Sprintf(`"%[1]s.pid" "%[1]s.pid.exit" "%[1]s.dl.sh" "%[1]s.progress" "%[1]s.esxi-key" "%[1]s.stderr"`, at)
	setup, ssh := c.esx.login()
	c.node.sh(fmt.Sprintf("cat > \"%s.dl.sh\" << 'DLEOF'\n%s\n%s | dd of=%s bs=4M status=progress 2>%s\n%s\n\n%s\nDLEOF", at, setup, c.esx.onHost(ssh, "dd if="+q(path)+" bs=4M"), q(v.device), q(at+".progress"), keepStatus, writeStatus(at+".pid.exit")), 0)
	pid, err := c.node.launch(at+".dl.sh", "start SSH streaming")
	if err != nil {
		return 0, "", err
	}
	c.node.sh("echo "+pid+` > "`+at+`.pid"`, 0)
	start, speed := time.Now(), ""
	code, err := c.node.follow(program{pid: pid, exit: at + ".pid.exit", files: files, every: every, look: func() (err error) {
		bytes = c.node.ddBytes(at + ".progress")
		speed, err = c.progress(i, bytes, d.Size, start, "", 0.7)
		return err
	}})
	if err != nil {
		return 0, "", err
	}
	c.node.sh("rm -f "+files, 0)
	if code != 0 {
		// Node goes on when nine tenths arrived. The rest of the disk would be
		// missing, and a live copy is not checked.
		return 0, "", fmt.Errorf("SSH streaming failed (exit %d)", code)
	}
	return bytes, fmt.Sprintf("SSH streaming complete: %s GB in %ss (%s)", inGB(bytes), seconds(start), speed), nil
}

// downloadClone copies a file of the host to a file of the node over SSH.
func (c *cold) downloadClone(i int, d hypervisors.Disk, path string) (bytes int64, line string, err error) {
	c.log(info, `[Disk %d/%d] Downloading "%s" via SSH dd (%s GB)...`, i+1, len(c.disks), d.Label, inGB(d.Size))
	c.log(info, "Source path: %s", path)
	if err := c.begins(i, "downloading_disk", d.Size); err != nil {
		return 0, "", err
	}
	at := c.file(i)
	image := at + ".vmdk"
	setup, ssh := c.esx.login()
	files := fmt.Sprintf(`"%[1]s.pid" "%[1]s.pid.exit" "%[1]s.dl.sh" "%[1]s.esxi-key" "%[1]s.stderr"`, at)
	c.node.sh(fmt.Sprintf("cat > \"%[1]s.dl.sh\" << 'DLEOF'\n%[2]s\n%[3]s > %[4]s 2>%[5]s\nEXIT_CODE=$?\n\necho $EXIT_CODE > \"%[1]s.pid.exit\"\nDLEOF", at, setup, c.esx.onHost(ssh, "dd if="+q(path)+" bs=4M"), q(image), q(at+".stderr")), 0)
	pid, err := c.node.launch(at+".dl.sh", "start SSH download")
	if err != nil {
		return 0, "", err
	}
	c.node.sh("echo "+pid+` > "`+at+`.pid"`, 0)
	start, speed := time.Now(), ""
	code, err := c.node.follow(program{pid: pid, exit: at + ".pid.exit", files: `"` + image + `" ` + files, every: every, look: func() (err error) {
		bytes = c.node.sizeOf(image)
		speed, err = c.progress(i, bytes, d.Size, start, "", 0.7)
		return err
	}})
	if err != nil {
		return 0, "", err
	}
	took, size := seconds(start), c.node.sizeOf(image)
	if code != 0 {
		why := cmp.Or(c.node.read(`cat "`+at+`.stderr" 2>/dev/null | head -c 500`), "(no stderr output)")
		c.node.sh(`rm -f "`+image+`" `+files, 0)
		return 0, "", fmt.Errorf("SSH dd download failed (exit %d): %s", code, why)
	}
	if size < leastFile {
		c.node.sh(`rm -f "`+image+`" `+files, 0)
		return 0, "", fmt.Errorf("SSH dd produced a %d-byte file (expected ~%s GB)", size, inGB(d.Size))
	}
	c.node.sh("rm -f "+files, 0)
	return bytes, fmt.Sprintf("SSH download complete: %s GB in %ss (%s)", inGB(bytes), took, speed), nil
}

// finish sets how the machine boots, starts it when that was asked for, and
// ends the job.
func (c *cold) finish() error {
	if !c.boot {
		if err := c.set("configuring", fields{"progress": 90}); err != nil {
			return err
		}
		c.log(info, "Configuring VM (boot order, agent)...")
		if err := c.configure(form{{"boot", "order=" + c.new.boot}}); err != nil {
			return err
		}
		if c.m.Windows() {
			c.log(warn, "Windows VM detected - boot disk on SATA + e1000 NIC (built-in Windows drivers). Install VirtIO drivers from the virtio-win ISO afterwards for better disk/network performance and to bring up any VirtIO SCSI data disks.")
		}
		c.log(success, "VM configuration complete")
		if c.want.Start {
			c.log(info, "Starting VM on Proxmox...")
			c.job.start("VM started")
		}
	}
	return c.completed(c.m.Name, c.bytes(), fmt.Sprintf("Migration completed successfully! VM %d is ready on %s.", c.vmid, c.want.Node), "ESXi "+c.source.Name+"/"+c.want.VM)
}

// completed ends a job that went well.
func (j *job) completed(name string, bytes int64, line, source string) error {
	if err := j.toQCOW2(); err != nil {
		return err
	}
	if err := j.set("completed", fields{"progress": 100, "bytes_transferred": bytes, "total_bytes": bytes, "completed_at": now()}); err != nil {
		return err
	}
	j.log(success, "%s", line)
	j.record(audit.Entry{Action: "create", Category: "migration", ResourceType: "vm", ResourceID: strconv.Itoa(j.vmid), ResourceName: name, Details: object{"source": source, "target": j.want.Node + "/" + j.want.Storage}})
	return nil
}

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }
