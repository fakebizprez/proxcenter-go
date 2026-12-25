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
	"github.com/fakebizprez/proxcenter-go/backend/migrations"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// v2v migrates a machine whose guest virt-v2v converts on the node. The disks
// come there in a way that depends on the source, in sources.go and nfc.go:
//
//   - a vCenter exports them, also from a snapshot while the machine runs
//   - a Hyper-V host shares its folder with them
//   - Nutanix makes images of them, which are downloaded
//   - virt-v2v itself reads them from an ESXi host over SSH
//
// The converted disks are written to the storage of the target when it holds
// files, where Proxmox can take them over without another copy. From anywhere
// else they are imported.
type v2v struct {
	*job
	kind    string // "vcenter", "hyperv", "nutanix" or "esxi-direct"
	source  hypervisors.Source
	convert bool // false leaves the guest as it is
	scsi    bool // virt-v2v can put a VirtIO SCSI driver into a Windows
	temp    string
	work    string // folder for downloads and what belongs to them
	out     string // folder with the converted disks
	direct  bool   // out is on the storage of the target
	places  map[string]place

	disks []hypervisors.Disk // of the source, or nil when it does not tell
	files []string           // disks on the node that virt-v2v reads
	size  *hypervisors.Size

	vmware *hypervisors.Machine // of a vCenter
	v      *hypervisors.VSphere
	host   *esxi // an ESXi host that virt-v2v reads
	images []string
	prism  hypervisors.Prism
	folder string  // with downloaded images
	share  *common // the mounted share, while this run uses it

	snapshots []string // of the source, made by this run
	off       bool     // the source was powered off for the cutover
	windows   bool
}

const hypervShare = "/mnt/hyperv"

func runV2V(j *job, kind string, host *esxi) error {
	c := &v2v{job: j, kind: kind, host: host, places: map[string]place{}}
	c.convert = kind != "vcenter" || j.want.Convert == nil || *j.want.Convert
	err := c.guard(c.run)
	if err != nil && c.failed(err) {
		c.undo()
	}
	c.leave()
	return err
}

// leave ends the session at the source, which is not needed once the disks are
// on the node.
func (c *v2v) leave() {
	if c.v != nil {
		c.v.Close(c.ctx)
		c.v = nil
	}
}

func (c *v2v) run() error {
	c.temp = strings.TrimRight(cmp.Or(strings.TrimSpace(c.want.TempStorage), "/tmp"), "/")
	if _, err := nodessh.AbsPath(c.temp); err != nil {
		return err
	}
	c.work = c.temp + "/v2v-" + c.id
	c.out = c.work
	if c.host != nil {
		c.host.home = c.temp + "/v2v-home-" + c.id
	}
	if err := c.ready(); err != nil {
		return err
	}
	if err := cmp.Or(c.fetch(), c.check()); err != nil {
		return err
	}
	c.leave()
	if err := c.set("creating_vm", nil); err != nil {
		return err
	}
	if err := c.chooseNumber(); err != nil {
		return err
	}
	if err := c.set("creating_vm", fields{"target_vmid": c.vmid}); err != nil {
		return err
	}
	if err := c.check(); err != nil {
		return err
	}
	var err error
	if c.convert {
		err = c.converted()
	} else {
		err = c.staged()
	}
	if err := cmp.Or(err, c.check()); err != nil {
		return err
	}
	name, err := c.makeMachine()
	if err != nil {
		return err
	}
	if err := c.importDisks(); err != nil {
		return err
	}
	return c.finish(name)
}

// ready makes sure that the node can convert, and finds out where to.
func (c *v2v) ready() error {
	if err := c.set("preflight", nil); err != nil {
		return err
	}
	c.log(info, "Starting virt-v2v pre-flight checks...")
	if err := c.openTarget(); err != nil {
		return err
	}
	// This way finds the node as the rest of the product does.
	at, err := c.SSHNodes.Endpoint(c.ctx, nodessh.Connection{ID: c.conn.ID, BaseURL: c.conn.BaseURL, BehindProxy: c.conn.BehindProxy}, c.want.Node)
	if err != nil {
		return err
	}
	c.node = &node{job: c.job, name: c.want.Node, at: at.Target, op: nodessh.OpMigrateV2V}
	c.log(info, "Target node: %s (%s)", c.want.Node, c.node.address())
	if r := c.node.sh("echo ok", 0); !r.Success {
		return errors.New("SSH to Proxmox node failed: " + r.Error)
	}
	if c.scsi = true; c.convert {
		if err := c.tools(); err != nil {
			return err
		}
	} else {
		c.log(info, "Guest conversion is off: the disks are imported as they are, virt-v2v is not used")
	}
	p, err := c.placeOf(c.want.Storage)
	if err != nil {
		return err
	}
	if c.places[c.want.Storage] = p; p.files {
		if !c.active(p.storage) {
			c.log(warn, `Target storage "%s" is file-based but not reported active on %s; keeping the conversion on the temp storage (qm disk import will copy the disks).`, p.storage, c.want.Node)
			return c.check()
		}
		c.direct, c.out = true, p.root+"/proxcenter-v2v/"+c.id
		who := "virt-v2v will convert"
		if !c.convert {
			who = "the disks are written"
		}
		c.log(info, `Target storage "%s" (%s) is file-based: %s straight into %s, so the disks can be adopted in place instead of paying a second full copy through qm disk import.`, p.storage, p.kind, who, c.out)
	}
	return c.check()
}

func (c *v2v) active(storage string) bool {
	s, err := proxmox.Get[struct {
		Active any `json:"active"`
	}](c.ctx, c.Proxmox, c.conn, c.onNode()+"/storage/"+proxmox.Escape(storage)+"/status")
	return err == nil && (s.Active == true || fmt.Sprint(s.Active) == "1")
}

// on is a storage of the target, which must be there and in use.
func (c *v2v) on(storage string) (place, error) {
	if p, known := c.places[storage]; known {
		return p, nil
	}
	p, err := c.placeOf(storage)
	if err != nil {
		return p, fmt.Errorf(`Target storage "%s" chosen for a disk in the migration options is not known to the cluster: %w`, storage, err)
	}
	if !c.active(storage) {
		return p, fmt.Errorf(`Target storage "%s" chosen for a disk in the migration options is not active on %s`, storage, c.want.Node)
	}
	c.places[storage] = p
	return p, nil
}

// planned checks the choices for single disks once the disks of the source are
// known.
func (c *v2v) planned() error {
	if len(c.want.Disks) == 0 {
		return nil
	}
	plan := c.want.planDisks(len(c.disks))
	if line := plan.described(c.want.Storage); line != "" {
		c.log(info, "%s", line)
	}
	for _, storage := range plan.only() {
		if _, err := c.on(storage); err != nil {
			return err
		}
	}
	return nil
}

const installTime = 10 * time.Minute

func (c *v2v) tools() error {
	if !c.node.has("virt-v2v") {
		return errors.New("virt-v2v is not installed on the target node. Install it with: apt-get install virt-v2v")
	}
	c.log(success, "virt-v2v is available on target node")
	if !strings.HasSuffix(c.node.read(migrations.PluginCheck), "yes") {
		c.log(info, "Installing the ntfs-3g system-compression plugin for libguestfs (Compact OS Windows guests)...")
		line, input, hide := migrations.InstallPlugin(c.call(), c.conn)
		r, _ := c.node.send(nodessh.Command{Line: line, Stdin: input, Timeout: installTime})
		if r.Success {
			c.log(success, "ntfs-3g system-compression plugin installed")
		} else {
			why := strings.TrimSpace(hide(cmp.Or(said(r), "unknown error")))
			c.log(warn, "Could not install the ntfs-3g system-compression plugin (%s). A Windows guest using Compact OS will not be recognised; run 'compact /compactos:never' in the guest or install the plugin manually.", why[:min(len(why), 300)])
		}
	}
	if c.scsi = c.node.read("virt-v2v --help 2>&1 | grep -q -- '--block-driver' && echo yes || echo no") == "yes"; !c.scsi {
		c.log(warn, "virt-v2v on this node does not support --block-driver. Falling back to virtio-blk: Windows data disks will be attached on virtio0 (matching the injected viostor.sys driver) instead of scsi0.")
	}
	return nil
}

// command runs virt-v2v on what there is. from is the root file system to
// convert, or "".
func (c *v2v) command(from string) string {
	options := ""
	if from != "" {
		options = "--root " + q(from) + " "
	}
	if c.scsi {
		options += "--block-driver virtio-scsi "
	}
	if c.direct {
		options += "-of qcow2 "
	}
	options += "-o local -os " + q(c.out) + " --machine-readable"
	switch {
	case c.host != nil:
		return c.host.converter() + " " + options
	case c.kind == "vcenter" && len(c.files) > 1:
		return "virt-v2v -i libvirtxml " + q(c.domainFile()) + " " + options
	}
	return "virt-v2v -i disk " + strings.Join(quoted(c.files), " ") + " " + options
}

func (c *v2v) domainFile() string { return c.work + "/vm.xml" }

// converted has virt-v2v convert the guest.
func (c *v2v) converted() error {
	bar, how := span{0, 100}, ""
	if c.kind == "nutanix" || c.kind == "vcenter" {
		bar = span{50, 50} // after the download
	} else if err := c.set("transferring", fields{"progress": 0}); err != nil {
		return err
	}
	if c.kind == "vcenter" {
		how = ", transport: NFC"
	}
	c.log(info, `Starting virt-v2v conversion (source: %s, VM: "%s"%s)...`, c.kind, c.want.VMName, how)
	several := c.kind == "vcenter" && len(c.files) > 1
	if several {
		c.log(info, "Multi-disk NFC path: writing synthesized libvirt domain XML for %d disks to %s", len(c.files), c.domainFile())
		if r := c.node.sh("printf '%s' "+q(domain(c.want.VMName, c.vmware.MemoryMB, c.vmware.CPUs, c.files))+" > "+q(c.domainFile()), 0); !r.Success {
			return errors.New("Failed to write synthesized libvirt XML on target node: " + said(r))
		}
	}
	pinned := strings.TrimSpace(c.want.Root)
	if pinned != "" {
		if !rootForm.MatchString(pinned) {
			return fmt.Errorf(`Invalid root filesystem "%s". Expected a device or subvolume name exactly as printed by virt-v2v, for example /dev/system/root or btrfsvol:/dev/system/root/@/.snapshots/328/snapshot.`, c.want.Root)
		}
		c.log(info, "Converting the root filesystem pinned in the migration options: %s", pinned)
	}
	c.log(info, "Running virt-v2v on %s...", c.want.Node)
	run := func(root string) (conversion, error) {
		done, err := c.node.convertGuest(c.command(root), c.out, bar)
		if err == nil && done.output != "" {
			err = c.showConversion(done.output, bar)
		}
		return done, err
	}
	done, err := run(pinned)
	if err != nil {
		return err
	}
	hint := ""
	if all := rootsIn(done.output); !done.ok && pinned == "" && all != nil {
		c.log(warn, "virt-v2v stopped to ask which root filesystem to convert. Guest inspection found %d candidate(s):\n%s", len(all), listRoots(all))
		root := chooseRoot(all)
		if root != "" {
			c.log(warn, "Selecting %s: it is the only candidate that is not a btrfs/snapper snapshot subvolume. Retrying the conversion with --root.", root)
		} else {
			hint = rootHint(all)
			if root, err = c.askRoot(pickable(all)); err != nil {
				return err
			}
		}
		if root != "" {
			c.node.sh("find "+q(c.out)+" -maxdepth 1 -name '*-sd?' -type f -delete", 0)
			if done, err = run(root); err != nil {
				return err
			}
		}
	}
	if !done.ok {
		return c.explained(done, hint)
	}
	if m := converting.FindString(done.output); el10Found.MatchString(m) && oldCPU(c.want.CPU) {
		c.log(warn, "%s", oldCPUWarning(c.want.CPU))
	}
	c.log(success, "virt-v2v conversion completed")
	if c.kind == "vcenter" {
		for _, f := range c.files {
			c.node.sh("rm -f "+q(f), 0)
		}
		c.log(info, "Cleaned up %d NFC source VMDK(s) from %s", len(c.files), c.work)
		c.files = nil
	}
	if several {
		c.node.sh("rm -f "+q(c.domainFile()), 0)
	}
	if err := c.check(); err != nil {
		return err
	}
	if c.windows = windowsFound.MatchString(done.output); c.windows {
		c.node.prepareWindows(c.out, c.temp)
	}
	return nil
}

// explained is the error of a failed conversion.
func (c *v2v) explained(done conversion, roots string) error {
	hint := hintFor(done.output, roots)
	if hint == "" && nothingFound.MatchString(done.output) {
		if len(c.files) == 0 {
			hint = "\n\nHint: guest inspection found no operating system on the disks virt-v2v read from the source, and ProxCenter only examines disks copied to the node. A warm migration with guest conversion, or its migration test, says why without touching the source."
		} else if why := c.node.inspect(c.work, c.files); why != "" {
			c.log(warn, "%s", why)
			hint = "\n\nHint: " + why
		}
	}
	return errors.New("virt-v2v failed: " + done.why + hint)
}

// staged brings the downloaded disks to the format they are imported from.
func (c *v2v) staged() error {
	if len(c.files) == 0 {
		return errors.New("No downloaded disk to import")
	}
	c.windows = c.vmware.Windows()
	c.node.sh("mkdir -p "+q(c.out), 0)
	for i, f := range c.files {
		tag := fmt.Sprintf("[Disk %d/%d]", i+1, len(c.files))
		c.log(info, "%s Writing the downloaded disk as %s, unchanged...", tag, c.format())
		r := c.node.sh(fmt.Sprintf("qemu-img convert -f vmdk -O %s %s %s 2>&1 && rm -f %s", c.format(), q(f), q(fmt.Sprintf("%s/disk-%03d.%s", c.out, i, c.format())), q(f)), stagedTime)
		if !r.Success {
			why := printed(r, "unknown error")
			return fmt.Errorf("%s Could not write the downloaded disk: %s", tag, why[:min(len(why), 500)])
		}
		c.log(success, "%s Disk written", tag)
	}
	if c.windows {
		c.log(warn, "Windows guest: boot disk on SATA and e1000 NICs, whose drivers are built into Windows. Install the VirtIO drivers from the virtio-win ISO afterwards for better disk and network performance and to bring up any VirtIO SCSI data disks.")
	}
	return nil
}

// format is that of the images in the folder out.
func (c *v2v) format() string {
	if c.direct {
		return "qcow2"
	}
	return "raw"
}

// describe finds out what the new machine must be like, or returns nil.
func (c *v2v) describe() *guest {
	if !c.convert {
		c.log(info, "Taking the VM configuration from the vCenter source...")
		g := &guest{name: c.want.VMName, memory: c.vmware.MemoryMB, cores: c.vmware.Cores, sockets: c.vmware.Sockets, efi: c.vmware.EFI, system: "l26"}
		if c.windows {
			g.system = "win10"
		}
		return g
	}
	c.log(info, "Reading virt-v2v output XML for VM configuration...")
	r := c.node.sh("cat "+q(c.out)+"/*.xml 2>/dev/null", 0)
	if !r.Success || !strings.Contains(r.Output, "<domain") {
		c.log(warn, "No XML output found from virt-v2v. Using fallback config.")
		return nil
	}
	g := readGuest(r.Output)
	c.log(success, "Parsed VM config: %s, %dMB RAM, %d cores, firmware=%s, %d disk(s), %d NIC(s)", g.name, g.memory, g.cores, g.firmware(), g.disks, len(g.cards))
	return &g
}

var numberTaken = regexp.MustCompile(`(?i)already exists on node|VM \d+ already exists`)

const mostNumbers = 5 // tried, when others take them meanwhile

// makeMachine creates the new machine without disks, and returns its name.
func (c *v2v) makeMachine() (string, error) {
	if err := c.set("configuring", nil); err != nil {
		return "", err
	}
	g := c.describe()
	if g != nil && g.efi && g.windows() {
		if c.convert {
			c.node.fallbackLoader(c.out)
		} else {
			c.log(info, `UEFI Windows guest imported unchanged: no boot loader is copied. If the VM does not find one at first boot, pick \EFI\Microsoft\Boot\bootmgfw.efi once in the firmware (Boot Maintenance Manager > Boot From File).`)
		}
	}
	if g != nil {
		if c.vmware != nil {
			c.log(info, "%s", g.asInVMware(c.vmware, c.convert))
		} else if c.size != nil {
			c.log(info, "%s", g.asIn(c.size))
		}
	}
	m := c.want.fromGuest(g)
	if line := c.want.described(); line != "" {
		c.log(info, "%s", line)
	}
	c.log(info, "Creating VM %d: %s (%s, %s)...", c.vmid, m.name, m.system, m.firmware)
	for try := 1; ; try++ {
		err := c.create(append(m.form(c.vmid), [2]string{"boot", "order=scsi0"}))
		if err == nil {
			break
		}
		if c.made || c.want.VMID != 0 || try == mostNumbers || !numberTaken.MatchString(err.Error()) {
			return "", err
		}
		before := c.vmid
		if c.vmid, err = c.numbers.reserve(c.ctx, c.want.Target, c.id, c.nextID); err != nil {
			return "", err
		}
		c.log(info, "VMID %d was created on the cluster meanwhile, using %d", before, c.vmid)
	}
	if err := c.set("creating_vm", fields{"target_vmid": c.vmid}); err != nil {
		return "", err
	}
	c.log(success, "VM %d created on %s", c.vmid, c.want.Node)
	if m.tpm != "" {
		c.log(info, `Empty TPM 2.0 state created on "%s" (tpmstate0): the guest keeps a TPM device, with fresh keys`, c.want.Storage)
	}
	return m.name, c.check()
}

// imported is a file with a converted disk.
type imported struct {
	kept
	file string
	size int64 // of the disk at the source, 0 when not known
}

// match gives each file the choices for its disk. Nothing may be imported when
// it is not sure which disk a file has.
func (c *v2v) match(files []string) (disks []imported, excluded []int, err error) {
	chosen := len(c.want.Disks) > 0
	switch {
	case chosen && c.disks == nil:
		return nil, nil, errors.New("The per-disk storage choices cannot be applied: the source VM's disk list is not known on this path. Nothing was imported; retry with every disk on the default storage.")
	case chosen && len(c.disks) != len(files):
		return nil, nil, fmt.Errorf("The per-disk storage choices cannot be matched to the converted disks: the source VM has %d disk(s) but virt-v2v produced %d disk file(s) (%s). Nothing was imported; retry with every disk on the default storage.", len(c.disks), len(files), strings.Join(files, ", "))
	}
	plan := c.want.planDisks(len(files))
	for _, k := range plan.kept {
		d := imported{kept: k, file: files[k.index]}
		if len(c.disks) == len(files) {
			d.size = c.disks[k.index].Size
		}
		disks = append(disks, d)
	}
	return disks, plan.excluded, nil
}

// slot is where the disk i of those that are imported goes.
func (c *v2v) slot(i int) string {
	switch {
	case c.windows && !c.scsi:
		return "virtio" + strconv.Itoa(i)
	case c.windows && i == 0:
		return "sata0"
	case c.windows:
		return "scsi" + strconv.Itoa(i-1)
	}
	return "scsi" + strconv.Itoa(i)
}

var lettered = regexp.MustCompile(`-sd([a-z]+)$`)

// byLetters puts the disk sdaa after sdz.
func byLetters(a, b string) int {
	x, y := first(lettered, a), first(lettered, b)
	if x == "" || y == "" {
		return 0
	}
	return cmp.Or(cmp.Compare(len(x), len(y)), strings.Compare(x, y))
}

func (c *v2v) importDisks() error {
	if c.convert {
		c.log(info, "Listing converted disk files...")
	} else {
		c.log(info, "Listing the disk files to import...")
	}
	files := linesOf(c.node.sh("ls -1 "+q(c.out)+` | grep -vE '\.(xml|vmdk|pid|exit|err|curlcfg)$' | sort`, 0).Output)
	if len(files) == 0 {
		return errors.New("virt-v2v produced no disk files. Check virt-v2v output for errors.")
	}
	slices.SortStableFunc(files, byLetters)
	c.log(info, "Found %d disk file(s): %s", len(files), strings.Join(files, ", "))
	checks := c.checkSettings()
	disks, excluded, err := c.match(files)
	if err != nil {
		return err
	}
	if n := max(len(c.disks), len(c.files)); len(files) < n {
		return fmt.Errorf("The source VM has %d disks, but only %d came out of the conversion (%s). Nothing was imported.", n, len(files), strings.Join(files, ", "))
	}
	for _, i := range excluded {
		c.log(info, "[Disk %d/%d] Excluded in the migration options: %s is not imported", i+1, len(files), files[i])
	}
	for i, d := range disks {
		p, err := c.on(d.storage)
		if err != nil {
			return err
		}
		c.log(info, `[%s/%d] Adding %s to storage "%s"...`, diskName(d.index), len(files), d.file, d.storage)
		if err := c.set("transferring", fields{"current_step": fmt.Sprintf("importing_disk_%d", i+1), "progress": int(round(70 + float64(i)/float64(len(disks))*25))}); err != nil {
			return err
		}
		slot := c.slot(i)
		if p.files {
			err = c.importFile(d, p, slot, checks)
		} else {
			err = c.importBlock(d, p, slot, checks, len(files))
		}
		if err := cmp.Or(err, c.check()); err != nil {
			return err
		}
	}
	if err := c.configure(form{{"boot", "order=" + c.slot(0)}}); err != nil {
		return err
	}
	c.log(success, "Boot order set to %s", c.slot(0))
	return c.check()
}

func (c *v2v) importFile(d imported, p place, slot string, checks checkSettings) error {
	image, disk := c.out+"/"+d.file, diskName(d.index)
	if c.direct && d.storage == c.want.Storage {
		if err := c.node.verify(checks, d.index, d.size, nil, data{}, image, d.size); err != nil {
			return err
		}
	} else {
		c.log(info, "Integrity check, %s: the %s staging image is converted again by qm disk import, which validates it; no region check is possible on this path", disk, c.format())
	}
	p.folder = fmt.Sprintf("%s/images/%d", p.root, c.vmid)
	return c.node.adopt(image, c.format(), p, "qcow2", slot, c.want.driveOptions(slot, p.kind, d.options), disk)
}

func (c *v2v) importBlock(d imported, p place, slot string, checks checkSettings, files int) error {
	image := c.out + "/" + d.file
	r := c.node.sh("stat -c %s "+q(image), 0)
	if !r.Success || strings.TrimSpace(r.Output) == "" {
		return fmt.Errorf("Failed to get file size for %s: %s", d.file, r.Error)
	}
	size, _ := strconv.ParseInt(leadingNumber.FindString(strings.TrimSpace(r.Output)), 10, 64)
	if size <= 0 {
		return fmt.Errorf("Invalid file size for %s: %s", d.file, r.Output)
	}
	if c.format() == "qcow2" {
		// The file is smaller than the disk in it. Node made the volume as large
		// as the file, and the copy failed.
		found, ok := c.node.as(nodessh.OpMigrateCommon).imageInfo(image)
		if !ok || found.Size <= 0 {
			return fmt.Errorf("Failed to read the size of the disk in %s", d.file)
		}
		size = found.Size
	}
	v, err := c.block(d.storage, size)
	if err != nil {
		return err
	}
	c.log(info, "[%s/%d] Importing to block device %s (sparse-aware)...", diskName(d.index), files, v.device)
	if r := c.node.sh(fmt.Sprintf("qemu-img convert -n -p -S 4K -O raw %s %s 2>&1", q(image), q(v.device)), importTime); !r.Success {
		return fmt.Errorf("Block write failed for %s: %s", d.file, said(r))
	}
	if err := c.node.verifyImage(checks, d.index, image, size, v.device, d.size); err != nil {
		return err
	}
	c.node.unmap(v)
	if err := c.configure(form{{slot, v.id + c.want.driveOptions(slot, p.kind, d.options)}}); err != nil {
		if err := c.settled(slot, v.id, err); err != nil {
			c.log(warn, "Warning: Could not auto-attach %s: %s", slot, err)
			return nil
		}
	}
	v.attached = true
	c.log(success, "%s imported and attached as %s", diskName(d.index), slot)
	return nil
}

// remove runs commands that clean up on the node, and returns those that failed.
func (c *v2v) remove(commands ...string) (left []string) {
	for _, line := range commands {
		if r := c.node.sh(line, 2*time.Minute); !r.Success {
			left = append(left, line+": "+cmp.Or(r.Error, "unknown"))
		}
	}
	return left
}

func (c *v2v) tellLeft(left []string) {
	if left != nil {
		c.log(warn, "Warning: %d cleanup step(s) failed on the PVE node. Manual removal may be needed to reclaim disk space:\n- %s", len(left), strings.Join(left, "\n- "))
	}
}

func (c *v2v) finish(name string) error {
	c.log(info, "Cleaning up temporary files...")
	left := c.remove("rm -rf " + q(c.out))
	if c.host != nil {
		if kept := c.host.forget(); kept != nil {
			c.log(warn, "ESXi access cleanup incomplete: %s", strings.Join(kept, "; "))
		}
	}
	if c.direct {
		left = append(left, c.remove("rm -rf "+q(c.work))...)
	}
	if c.share != nil {
		c.share.leave(func() {
			c.log(info, "Unmounting Hyper-V SMB share...")
			left = append(left, c.remove("umount "+hypervShare)...)
		})
	}
	if c.folder != "" {
		left = append(left, c.remove("rm -rf "+q(c.folder))...)
	}
	c.tellLeft(left)
	if c.want.Start {
		c.log(info, "Starting VM on Proxmox...")
		c.job.start("VM started")
	}
	if err := c.toQCOW2(); err != nil {
		return err
	}
	if err := c.set("completed", fields{"progress": 100, "completed_at": now()}); err != nil {
		return err
	}
	c.log(success, "Migration completed successfully! VM %d is ready on %s.", c.vmid, c.want.Node)
	c.record(audit.Entry{Action: "create", Category: "migration", ResourceType: "vm", ResourceID: strconv.Itoa(c.vmid), ResourceName: name,
		Details: object{"source": fmt.Sprintf("%s %s (%s)", c.kind, c.want.VMName, c.want.Source), "target": c.want.Node + "/" + c.want.Storage, "method": "virt-v2v"}})
	c.removeImages()
	return nil
}

// undo removes what the run made, at the source too. It does not stop at an
// error.
func (c *v2v) undo() {
	if !c.off {
		for _, id := range c.snapshots {
			if err := c.v.RemoveSnapshot(c.ctx, id, false, hypervisors.LastRemovalTime); err != nil {
				c.log(warn, `Warning: failed to remove live-migration snapshot on source VM: %s. Remove it manually via vCenter (VM "%s" > Snapshots > Delete All).`, err, c.want.VMName)
			} else {
				c.log(info, "Removed leftover live-migration snapshot on source VM")
			}
		}
	}
	if c.node != nil {
		left := c.remove("rm -rf " + q(c.out))
		if c.direct {
			left = append(left, c.remove("rm -rf "+q(c.work))...)
		}
		if c.host != nil {
			left = append(left, c.host.forget()...)
		}
		if c.folder != "" {
			left = append(left, c.remove("rm -rf "+q(c.folder))...)
		}
		if c.share != nil {
			c.share.leave(func() { left = append(left, c.remove("umount "+hypervShare)...) })
		}
		c.tellLeft(left)
	}
	c.removeImages()
	if c.node != nil {
		c.removeVolumes(true)
	}
	c.destroy()
}

func (c *v2v) removeImages() {
	if c.images == nil {
		return
	}
	var left []string
	for _, image := range c.images {
		if err := c.prism.DeleteImage(c.ctx, image); err != nil {
			left = append(left, image+": "+err.Error())
		}
	}
	if left != nil {
		c.log(warn, "Nutanix keeps %d image(s) of this migration, which can be deleted in Prism Central: %s", len(left), strings.Join(left, "; "))
	}
	if n := len(c.images) - len(left); n > 0 {
		c.log(info, "Cleaned up %d Nutanix image(s)", n)
	}
	c.prism.Close()
}
