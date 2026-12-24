package engine

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/migrations"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// xenCold migrates a machine of XCP-ng or XenServer that is off. The node
// downloads each disk as a VHD, from the pool or from Xen Orchestra, and
// converts it. The source is only read.
type xenCold struct {
	*job
	x     *hypervisors.Xen
	m     *hypervisors.XenMachine
	conn  string // name of the connection
	new   machine
	at    place
	temp  string // folder for the downloads
	own   bool   // the folder is of this job alone
	room  int64  // bytes free there at the start, -1 when not known
	asked bool   // the folder may hold files of the run
}

func runXen(j *job) error {
	c := &xenCold{job: j, room: -1}
	err := c.guard(c.run)
	if err != nil && c.failed(err) {
		c.undo()
	}
	if j.ctx.Err() == nil && c.own {
		// The folder goes only when it is empty.
		c.node.sh("rmdir "+q(c.temp)+" "+q(c.temp[:strings.LastIndex(c.temp, "/")])+" 2>/dev/null; true", 0)
	}
	if c.x != nil {
		c.x.Close(j.ctx)
	}
	return err
}

func (c *xenCold) undo() {
	if c.asked {
		var files []string
		for _, ending := range []string{"vhd", "qcow2", "raw", "curlrc"} {
			files = append(files, q(c.temp)+"/proxcenter-mig-"+c.id+"-disk*."+ending)
		}
		c.node.sh("rm -f "+strings.Join(files, " "), 0)
	}
	if c.node != nil {
		c.removeVolumes(true)
	}
	c.destroy()
}

const keepEvery = 5 * time.Minute

// keepAlive does something from time to time until the returned function is
// called.
func (j *job) keepAlive(every time.Duration, do func()) (stop func()) {
	done, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-j.ctx.Done():
				return
			case <-t.C:
				do()
			}
		}
	}()
	return func() { close(done); <-ended }
}

func (c *xenCold) run() error {
	if err := c.readSource(); err != nil {
		return err
	}
	if c.x.Pool() != nil {
		defer c.keepAlive(keepEvery, func() { c.x.KeepAlive(c.ctx) })()
	}
	if err := inTurn(c.readyNode, c.makeMachine); err != nil {
		return err
	}
	for i, d := range c.m.Disks {
		if err := c.set("transferring", fields{"current_disk": i, "progress": share(i, len(c.m.Disks))}); err != nil {
			return err
		}
		if err := c.download(i, d); err != nil {
			return err
		}
		bring := c.toVolume
		if c.at.files {
			bring = c.toImage
		}
		if err := inTurn(c.check, func() error { return bring(i, d) }); err != nil {
			return err
		}
		if err := c.set("transferring", fields{"current_disk": i + 1, "progress": share(i+1, len(c.m.Disks))}); err != nil {
			return err
		}
	}
	return c.finish()
}

// openXen signs in to the pool of a job.
func (j *job) openXen() (x *hypervisors.Xen, s hypervisors.Source, err error) {
	s, err = hypervisors.Open(j.ctx, j.DB, j.Keys, j.tenant, j.want.Source, "xcpng")
	if err != nil {
		if errors.Is(err, hypervisors.ErrNoSource) {
			err = errors.New("XCP-ng connection not found")
		}
		return nil, s, err
	}
	j.hide(s.Password)
	if x, err = hypervisors.OpenXen(j.ctx, s); err != nil {
		return nil, s, err
	}
	for _, secret := range x.Secrets() {
		j.hide(secret)
	}
	return x, s, nil
}

func (c *xenCold) readSource() (err error) {
	if err := c.set("preflight", nil); err != nil {
		return err
	}
	c.log(info, "Starting pre-flight checks...")
	x, s, err := c.openXen()
	if err != nil {
		return err
	}
	c.x, c.conn = x, s.Name
	what, short := "Xen Orchestra", "XO"
	if c.x.Pool() != nil {
		what = c.x.Product(c.ctx) + " pool"
		short = what
	}
	c.log(info, "Connecting to %s at %s...", what, c.x.Address())
	if err := c.openTarget(); err != nil {
		return err
	}
	c.log(success, "%s and PVE connections verified", short)
	if err := c.check(); err != nil {
		return err
	}
	c.log(info, `Retrieving VM configuration for "%s"...`, c.want.VM)
	if c.m, err = c.x.Machine(c.ctx, c.want.VM); err != nil {
		return err
	}
	firmware := "bios"
	if c.m.EFI {
		firmware = "uefi"
	}
	c.log(success, "VM config: %d vCPU, %s GB RAM, %d disk(s), firmware=%s", c.m.CPUs, fixed(float64(c.m.MemoryMB)/1024, 1), len(c.m.Disks), firmware)
	if err := c.set("preflight", fields{"source_vm_name": c.m.Name, "total_disks": len(c.m.Disks), "total_bytes": c.m.Bytes()}); err != nil {
		return err
	}
	if strings.EqualFold(c.m.Power, "running") {
		return errors.New("VM is powered on. Please power off the VM before migration. Offline migration requires the VM to be shut down.")
	}
	if c.m.TPM {
		c.log(warn, tpmWarning, "the pool keeps it")
	}
	if c.m.Snapshots > 0 {
		c.log(warn, "Warning: VM has %d snapshot(s). Only current state will be migrated.", c.m.Snapshots)
	}
	if len(c.m.Disks) == 0 {
		return errors.New("VM has no disks to migrate")
	}
	return c.check()
}

func (c *xenCold) readyNode() error {
	if err := c.openNode(nodessh.OpMigrateXCPng); err != nil {
		return err
	}
	c.log(info, "Testing SSH to Proxmox node %s (%s)...", c.want.Node, c.node.address())
	if r := c.node.sh("echo ok", 0); !r.Success {
		return errors.New("SSH to Proxmox node failed: " + r.Error)
	}
	c.log(success, "SSH connectivity OK")
	return cmp.Or(c.fits([]string{c.want.Storage}, map[string]int64{c.want.Storage: c.m.Bytes()}), c.check())
}

// xenSystemType is the type of system Proxmox knows for a guest of a pool.
func xenSystemType(name string) string {
	name = strings.ToLower(name)
	for _, s := range []struct{ part, system string }{
		{"windows 11", "win11"}, {"windows 10", "win10"}, {"windows 8", "win8"}, {"windows 7", "win7"}, {"windows server 2022", "win11"}, {"windows server 2025", "win11"}, {"windows", "win10"},
		{"ubuntu", "l26"}, {"debian", "l26"}, {"centos", "l26"}, {"rhel", "l26"}, {"red hat", "l26"}, {"fedora", "l26"}, {"suse", "l26"}, {"oracle", "l26"}, {"linux", "l26"}, {"alma", "l26"}, {"rocky", "l26"}, {"freebsd", "other"},
	} {
		if strings.Contains(name, s.part) {
			return s.system
		}
	}
	return "l26"
}

// fromXen maps a machine of a pool. converted says that the guest gets the
// drivers for the hardware of Proxmox.
func (c Choices) fromXen(x *hypervisors.XenMachine, converted bool) machine {
	windows := x.Windows() && !converted
	m := machine{name: nameOf(x.Name, "vm"), system: xenSystemType(x.System), cores: x.CPUs, sockets: 1, memory: x.MemoryMB, cpu: c.CPU, firmware: "seabios", board: "q35", tool: "1", boot: "scsi0"}
	if windows || x.EFI && !converted {
		m.boot = "sata0"
	}
	for i := range x.Disks {
		switch {
		case i == 0:
			m.slots = append(m.slots, m.boot)
		case windows && i < busSlots["sata"]:
			m.slots = append(m.slots, "sata"+strconv.Itoa(i))
		default:
			m.slots = append(m.slots, "scsi"+strconv.Itoa(i))
		}
	}
	model := "virtio"
	if windows {
		model = "e1000"
	}
	at := migrations.Card{Bridge: c.Bridge, Tag: c.Tag}
	for _, n := range x.NICs {
		m.nets = append(m.nets, c.net(at, model, n.MAC))
	}
	if m.nets == nil {
		m.nets = []string{c.net(at, model, "")}
	}
	if x.EFI {
		m.firmware, m.efi = "ovmf", c.Storage+":1,efitype=4m,pre-enrolled-keys=1"
	}
	if x.TPM {
		m.tpm = c.tpmDisk()
	}
	return m
}

const slack = 256 * mib // for what a VHD has besides the data

func (c *xenCold) makeMachine() (err error) {
	if err := c.set("creating_vm", nil); err != nil {
		return err
	}
	if err := c.chooseNumber(); err != nil {
		return err
	}
	if err := c.set("creating_vm", fields{"target_vmid": c.vmid}); err != nil {
		return err
	}
	c.new = c.want.fromXen(c.m, false)
	c.log(info, "Creating VM: %s (%s, %s, %s)...", c.new.name, c.new.system, c.new.firmware, controller)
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
	if c.at, err = c.placeOf(c.want.Storage); err != nil {
		return err
	}
	c.temp = "/var/lib/vz/tmp"
	if own := strings.TrimRight(strings.TrimSpace(c.want.TempStorage), "/"); own != "" {
		if _, err := nodessh.AbsPath(own); err != nil {
			return err
		}
		c.temp, c.own = fmt.Sprintf("%s/proxcenter-xcpng-migration/%d", own, c.vmid), true
	} else if c.at.files {
		c.temp = c.at.folder
	}
	c.node.sh("mkdir -p "+q(c.temp), 0)
	c.asked = true
	c.log(info, "Temp directory: %s", c.temp)
	if kb := c.node.bytesIn("df -Pk " + q(c.temp) + " | awk 'NR==2{print $4}'"); kb > 0 {
		c.room = kb * kib
		largest := int64(0)
		for _, d := range c.m.Disks {
			largest = max(largest, d.Size)
		}
		if c.room < largest+slack {
			c.log(warn, "Temporary directory %s has %s GB free and the largest disk is %s GB: its download fits only if less than that is allocated in the guest. If it fails, pick a Temporary Storage with more room in the migration dialog", c.temp, inGB(c.room), inGB(largest))
		}
	}
	return nil
}

func (c *xenCold) file(i int) string {
	return fmt.Sprintf("%s/proxcenter-mig-%s-disk%d", c.temp, c.id, i)
}

func (c *xenCold) tag(i int) string { return fmt.Sprintf("[Disk %d/%d]", i+1, len(c.m.Disks)) }

const (
	xenTries = 3
	xenEvery = 3 * time.Second
)

// download fetches a disk as a VHD. A download that fails starts again.
func (c *xenCold) download(i int, d hypervisors.XenDisk) error {
	address, headers, err := c.x.Download(d)
	if err != nil {
		return err
	}
	pairs := []string{"url", address}
	for _, h := range headers {
		pairs = append(pairs, "header", h)
	}
	options, err := curlOptions(pairs...)
	if err != nil {
		return err
	}
	if c.x.Insecure() {
		options += "insecure\n"
	}
	for try := 1; ; try++ {
		again := ""
		if try > 1 {
			again = fmt.Sprintf(" (attempt %d/%d)", try, xenTries)
		}
		c.log(info, `%s Downloading "%s" (%s GB, VHD format)%s...`, c.tag(i), d.Label, inGB(d.Size), again)
		if err := c.set("transferring", fields{"current_step": fmt.Sprintf("downloading_disk_%d", i+1), "current_disk": i, "bytes_transferred": 0, "total_bytes": d.Size}); err != nil {
			return err
		}
		why, err := c.fetch(i, d, options)
		if err != nil || why == "" {
			return err
		}
		if try == xenTries {
			return fmt.Errorf("%s (after %d attempts)", why, xenTries)
		}
		c.log(warn, "%s; retrying the download (%d/%d attempts used)", why, try, xenTries)
	}
}

var (
	curlStats = regexp.MustCompile(`\{[^{}]+\}`)
	anyBraces = regexp.MustCompile(`\{[^{}]*\}`)
)

// fetch downloads a disk once. why says what went wrong when it may be tried
// again.
func (c *xenCold) fetch(i int, d hypervisors.XenDisk, options string) (why string, err error) {
	file := c.file(i)
	image, pidFile, exit, stats, config := file+".vhd", file+".pid", file+".pid.exit", file+".stats", file+".curlrc"
	around := strings.Join(quoted([]string{pidFile, exit, stats, config}), " ")
	clean := func() { c.node.sh("rm -f "+q(image)+" "+around, 0) }
	if r := c.node.stage(config, options); !r.Success {
		return "", errors.New("Failed to start download: " + said(r))
	}
	const format = `{"speed":%{speed_download},"size":%{size_download},"time":%{time_total},"http_code":%{http_code}}`
	r := c.node.sh("rm -f "+q(exit)+" "+q(stats)+"; nohup bash -c "+q("curl -sS --fail -K "+q(config)+" -o "+q(image)+" -w "+q(format)+" > "+q(stats)+" 2>&1; echo $? > "+q(exit))+" > /dev/null 2>&1 & echo $!", 0)
	pid, ok := startedGroup(r)
	if !ok {
		clean()
		return "", errors.New("Failed to start download: " + said(r))
	}
	c.node.sh("echo "+pid+" > "+q(pidFile), 0)
	stop := func(err error) (string, error) {
		if c.ctx.Err() == nil {
			c.node.sh(fmt.Sprintf("pkill -P %[1]s 2>/dev/null; kill %[1]s 2>/dev/null", pid), 0)
			clean()
		}
		return "", err
	}
	full := func(size int64) error {
		if c.room <= 0 || size < c.room-64*mib {
			return nil
		}
		return fmt.Errorf("The temporary directory %s filled up: %s GB were free when the download started and %s GB had been written when it stopped. Pick a Temporary Storage with more room in the migration dialog, or free space on the node", c.temp, inGB(c.room), inGB(size))
	}
	sizeOf := func() int64 { return c.node.bytesIn("stat -c %s " + q(image) + " 2>/dev/null || echo 0") }

	start, lost, most, code := time.Now(), 0, int64(0), 0
	for {
		if err := cmp.Or(c.check(), c.sleep(xenEvery)); err != nil {
			return stop(err)
		}
		state, ended, reason := standing(c.node.sh("cat "+q(exit)+" 2>/dev/null || echo RUNNING", 0))
		if state == unknown {
			if lost++; lost >= mostLost {
				return stop(cmp.Or(full(most), fmt.Errorf("Lost contact with the Proxmox node while monitoring the download (%d consecutive SSH failures, last: %s)", lost, reason)))
			}
			if lost == 1 {
				c.log(warn, "Progress poll failed (%s); retrying (up to %d times)", reason, mostLost)
			}
			continue
		}
		lost = 0
		size := sizeOf()
		most = max(most, size)
		if err := c.set("transferring", fields{"bytes_transferred": size, "transfer_speed": since(size, start), "progress": part(i, len(c.m.Disks), size, d.Size)}); err != nil {
			return stop(err)
		}
		if state == exited {
			code = ended
			break
		}
	}

	said, took, speed, http := c.node.sh("cat "+q(stats)+" 2>/dev/null", 0).Output, time.Since(start).Seconds(), since(most, start), ""
	var s struct {
		Speed, Time float64
		Code        int `json:"http_code"`
	}
	if json.Unmarshal([]byte(curlStats.FindString(said)), &s) == nil {
		speed, took = pace(s.Speed), cmp.Or(s.Time, took)
		if s.Code != 0 {
			http = fmt.Sprintf(" (HTTP %d)", s.Code)
		}
	}
	if code != 0 {
		clean()
		if err := full(most); err != nil {
			return "", err
		}
		lines := strings.Split(strings.TrimSpace(anyBraces.ReplaceAllString(said, "")), "\n")
		tail := strings.Join(lines[max(0, len(lines)-3):], " | ")
		if tail = tail[:min(len(tail), 300)]; tail != "" {
			tail = ": " + tail
		}
		return fmt.Sprintf("Download failed (curl exit %d%s)%s", code, http, tail), nil
	}
	size := sizeOf()
	if size == 0 {
		clean()
		return "Downloaded VHD is empty (0 bytes)" + http + "; the XO REST API may have returned an error or the VDI is not accessible", nil
	}
	c.node.sh("rm -f "+around, 0)
	if err := c.set("transferring", fields{"bytes_transferred": size, "transfer_speed": speed}); err != nil {
		return "", err
	}
	c.log(success, "Download complete: %s GB in %.0fs (%s)", inGB(size), math.Max(took, 0), speed)
	return "", nil
}

// convertVHD writes the downloaded disk to a file or a device.
func (c *xenCold) convertVHD(i int, format, to string) (why string) {
	r := c.node.sh(fmt.Sprintf("qemu-img convert -f vpc -O %s %s %s 2>&1 && echo CONVERT_OK", format, q(c.file(i)+".vhd"), q(to)), importTime)
	if r.Success && strings.Contains(r.Output, "CONVERT_OK") {
		return ""
	}
	return cmp.Or(said(r), "no output")
}

func (c *xenCold) silence(i int, disk, format string) {
	if i == 0 && c.m.Windows() {
		c.log(info, "Windows guest: disabling the Xen PV drivers of the VM Tools on the boot disk...")
		c.node.silenceXen(disk, format)
	}
}

func (c *xenCold) toVolume(i int, d hypervisors.XenDisk) error {
	v, err := c.block(c.at.storage, d.Size)
	if err != nil {
		return err
	}
	c.log(info, "%s Converting VHD directly to block device...", c.tag(i))
	if err := c.set("transferring", fields{"current_step": fmt.Sprintf("converting_disk_%d", i+1)}); err != nil {
		return err
	}
	why := c.convertVHD(i, "raw", v.device)
	c.node.sh("rm -f "+q(c.file(i)+".vhd"), 0)
	if why != "" {
		return errors.New("Conversion to block device failed: " + why)
	}
	c.log(success, "Conversion to block device complete")
	c.silence(i, v.device, "raw")
	c.node.unmap(v)
	if err := c.check(); err != nil {
		return err
	}
	slot := c.new.slots[i]
	// The operator is told, and the machine is there without the disk.
	_ = c.attach(v, slot, c.want.driveOptions(slot, c.at.kind, migrations.DiskOptions{}), fmt.Sprintf("Disk %d", i+1))
	return nil
}

func (c *xenCold) toImage(i int, _ hypervisors.XenDisk) error {
	image := c.file(i) + ".qcow2"
	c.log(info, "%s Converting VHD to qcow2 format...", c.tag(i))
	if err := c.set("transferring", fields{"current_step": fmt.Sprintf("converting_disk_%d", i+1)}); err != nil {
		return err
	}
	if why := c.convertVHD(i, "qcow2", image); why != "" {
		c.node.sh("rm -f "+q(c.file(i)+".vhd")+" "+q(image), 0)
		return errors.New("Conversion failed: " + why)
	}
	c.log(success, "Conversion to qcow2 complete")
	c.node.sh("rm -f "+q(c.file(i)+".vhd"), 0)
	c.silence(i, image, "qcow2")
	if err := c.check(); err != nil {
		return err
	}
	c.log(info, `Adding disk to storage "%s"...`, c.at.storage)
	if err := c.set("transferring", fields{"current_step": fmt.Sprintf("importing_disk_%d", i+1)}); err != nil {
		return err
	}
	slot := c.new.slots[i]
	return c.node.adopt(image, "qcow2", c.at, "qcow2", slot, c.want.driveOptions(slot, c.at.kind, migrations.DiskOptions{}), fmt.Sprintf("Disk %d", i+1))
}

func (c *xenCold) finish() error {
	if err := inTurn(c.check, func() error { return c.set("configuring", fields{"progress": 90}) }); err != nil {
		return err
	}
	c.log(info, "Configuring VM (boot order, agent)...")
	if err := c.configure(form{{"boot", "order=" + c.new.boot}}); err != nil {
		return err
	}
	if c.m.Windows() {
		c.log(warn, "Windows VM detected — boot disk on SATA + e1000 NIC (built-in Windows drivers). Install VirtIO drivers for better performance and to bring up any VirtIO SCSI data disks.")
	}
	c.log(success, "VM configuration complete")
	if c.want.Start {
		c.log(info, "Starting VM on Proxmox...")
		c.job.start("VM started")
	}
	if err := c.toQCOW2(); err != nil {
		return err
	}
	if err := c.set("completed", fields{"progress": 100, "bytes_transferred": c.m.Bytes(), "total_bytes": c.m.Bytes(), "completed_at": now()}); err != nil {
		return err
	}
	c.log(success, "Migration completed successfully! VM %d is ready on %s.", c.vmid, c.want.Node)
	c.record(audit.Entry{Action: "create", Category: "migration", ResourceType: "vm", ResourceID: strconv.Itoa(c.vmid), ResourceName: c.m.Name,
		Details: object{"source": "XCP-ng " + c.conn + "/" + c.want.VM, "target": c.want.Node + "/" + c.want.Storage}})
	return nil
}
