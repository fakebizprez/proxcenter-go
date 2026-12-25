package engine

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// The new machine boots from the disks at the ESXi host, which the node has
// mounted, and QEMU mirrors them to the target while it runs. Then it goes over
// to the new disks.
//
// Until then the disks at the host are the only ones with all data, and what
// the machine writes goes there. After that the new disks are, and nothing may
// remove them. Between the two, with some disks moved and others not, the
// machine is left running and everything stays as it is.
//
// Unlike Node, this does not trust a mirror that has vanished or a move that was
// refused: qm monitor succeeds for both, and the machine would lose what it
// wrote.

const (
	bootTime    = 8 * time.Second
	mirrorEvery = 2 * time.Second
	// A mirror that is complete for this long is finished with the machine
	// paused, because one that writes on may never be done by itself.
	pauseAfter = time.Minute
)

type mirror struct {
	drive, target string
	disk          int
	size          int64
}

// remote is the boot of a machine from disks at the host.
type remote struct {
	*cold
	kind    string // "sshfs", or "nbd" for a qemu-nbd in between
	from    []data
	sockets []string
	slots   []string // of the local disks
	bus     string
	conf    string
	local   []*volume
}

func (c *cold) bootFirst() (err error) {
	c.log(info, "=== SSHFS BOOT: Near-zero downtime migration ===")
	r := &remote{cold: c, conf: fmt.Sprintf("/etc/pve/qemu-server/%d.conf", c.vmid), bus: "sata"}
	if len(c.disks) == 0 {
		return errors.New("The source VM has no disk to boot from")
	}
	if b := c.disks[0].Bus; b != "sata" && b != "ide" {
		r.bus = "scsi"
	}
	for _, d := range c.disks {
		from, err := c.mounted(d, "vSAN detected: -flat.vmdk not found, using VMDK descriptor with format=vmdk")
		if err != nil {
			return err
		}
		r.from = append(r.from, from)
	}
	apparmor := false
	defer func() {
		if c.ctx.Err() != nil {
			return
		}
		if c.started && err != nil && !c.ran {
			c.halt()
		}
		if c.uses {
			return
		}
		r.stopBridges()
		if apparmor {
			c.node.sh("aa-enforce /etc/apparmor.d/usr.bin.kvm 2>/dev/null", 0)
		}
	}()
	if r.kind = r.readable(&apparmor); r.kind == "" {
		c.log(warn, "All remote boot methods failed - falling back to offline SSHFS copy")
		c.boot = false // so that finish sets how it boots, and starts it
		return c.copyAll(true)
	}
	if err := inTurn(c.check, r.allocate, c.check); err != nil {
		return err
	}
	if err := r.boot(); err != nil {
		return err
	}
	mirrors, err := r.mirror()
	if err != nil {
		return err
	}
	if err := r.goOver(mirrors); err != nil {
		return err
	}
	return r.settle()
}

// readable finds a way in which QEMU can read the disks.
func (r *remote) readable(apparmor *bool) string {
	r.log(info, "Trying SSHFS/FUSE boot (QEMU reads from SSHFS mount)...")
	format := ""
	if r.from[0].format == "vmdk" {
		format = "-f vmdk "
	}
	out := r.node.sh("timeout 10 qemu-img info "+format+q(r.from[0].path)+" 2>&1", 0).Output
	if strings.Contains(out, "virtual size") || strings.Contains(out, "file format") {
		r.log(info, "Setting AppArmor complain mode for FUSE access...")
		folder := r.mounts[r.disks[0].Datastore]
		*apparmor = true
		r.node.sh(fmt.Sprintf(`aa-complain /etc/apparmor.d/usr.bin.kvm 2>/dev/null; if [ -f /etc/apparmor.d/local/usr.bin.kvm ]; then echo '%s/** rk,' >> /etc/apparmor.d/local/usr.bin.kvm 2>/dev/null; echo '/tmp/proxcenter-sshfs-*/** rk,' >> /etc/apparmor.d/local/usr.bin.kvm 2>/dev/null; apparmor_parser -r /etc/apparmor.d/usr.bin.kvm 2>/dev/null; fi`, folder), 0)
		r.log(success, "SSHFS/FUSE boot: QEMU can read mounted VMDKs")
		return "sshfs"
	}
	r.log(warn, "SSHFS/FUSE test failed: %s", out[:min(len(out), 200)])
	r.log(info, "Trying NBD bridge (qemu-nbd serves SSHFS files via Unix socket)...")
	if s := r.node.sh("modprobe nbd max_part=0 2>/dev/null; which qemu-nbd 2>/dev/null", 0); s.Success && strings.TrimSpace(s.Output) != "" && r.bridge() {
		r.log(success, "NBD bridge ready")
		return "nbd"
	}
	return ""
}

// bridge serves each disk on a socket of the node.
func (r *remote) bridge() bool {
	for i, from := range r.from {
		socket := fmt.Sprintf("/tmp/proxcenter-nbd-%s-%d.sock", r.id, i)
		r.node.sh(closeSocket(socket), 0)
		s := r.node.sh(fmt.Sprintf("qemu-nbd --fork --persistent --socket=%s --format=%s --cache=writeback --aio=threads %s 2>&1", q(socket), from.format, q(from.path)), 0)
		if s.Success {
			r.sockets = append(r.sockets, socket)
		}
		if r.sleep(time.Second) != nil {
			return false
		}
		if !s.Success || !strings.Contains(r.node.sh(`test -S "`+socket+`" && echo EXISTS`, 0).Output, "EXISTS") {
			r.log(warn, "NBD disk %d: failed to start - %s", i+1, s.Output[:min(len(s.Output), 150)])
			return false
		}
		r.log(info, "NBD disk %d: %s serving %s", i+1, socket, from.path)
	}
	return true
}

func closeSocket(path string) string {
	return fmt.Sprintf(`fuser -k "%[1]s" 2>/dev/null; rm -f "%[1]s"`, path)
}

func (r *remote) stopBridges() {
	for _, s := range r.sockets {
		r.node.sh(closeSocket(s), 0)
	}
	r.sockets = nil
}

// allocate makes the local disks.
func (r *remote) allocate() error {
	var kinds []string
	for i := range r.disks {
		kind := "block"
		if r.place(i).files {
			kind = "file-based"
		}
		if !slices.Contains(kinds, kind) {
			kinds = append(kinds, kind)
		}
	}
	r.log(info, "Boot method: %s - allocating local target volumes (%s)...", r.kind, strings.Join(kinds, " and "))
	var config object
	for i, d := range r.disks {
		p := r.place(i)
		if !p.files {
			v, err := r.allocateFor(i)
			if err != nil {
				return err
			}
			r.local = append(r.local, v)
			r.log(info, "Disk %d: %s -> %s (%s GB)", i+1, v.id, v.device, inGB(d.Size))
			continue
		}
		if config == nil {
			var err error
			if config, err = r.config(); err != nil {
				return err
			}
		}
		r.node.sh("mkdir -p "+q(p.folder), 0)
		name := r.job.disks.on(p.storage).nextDisk(config, r.vmid) + ".raw"
		path, size := p.folder+"/"+name, (d.Size+gib-1)/gib
		// qemu-img would empty an image that is there. This makes the file only
		// when there is none, so from here on it is of this run.
		if made := r.node.sh("(set -C; : > "+q(path)+") 2>&1 && echo NEW", 0); !made.Success || strings.TrimSpace(made.Output) != "NEW" {
			return fmt.Errorf("Failed to create disk image: %s is there already, or cannot be made: %s", path, said(made))
		}
		v := r.job.disks.add(&volume{id: fmt.Sprintf("%s:%d/%s", p.storage, r.vmid, name), device: path})
		if s := r.node.sh(fmt.Sprintf("qemu-img create -f raw %s %dG 2>&1", q(path), size), 0); !s.Success {
			return errors.New("Failed to create disk image: " + said(s))
		}
		r.local = append(r.local, v)
		r.log(info, `Disk %d: %s (%d GB raw image on "%s")`, i+1, path, size, p.storage)
	}
	return nil
}

var controllers = map[string]string{"pvscsi": "pvscsi", "virtio-scsi-pci": "virtio-scsi-pci", "virtio-scsi-single": "virtio-scsi-pci", "lsi": "lsi53c895a", "lsi53c810": "lsi53c810", "megasas": "megasas"}

func (r *remote) drive(i int) string { return fmt.Sprintf("%s-disk%d", r.kind, i) }

// sataBoot says that the guest cannot boot from a SCSI controller.
func (r *remote) sataBoot() bool { return r.bus == "scsi" && r.new.slots[0] == "sata0" }

// arguments are what QEMU is given for the disks at the host.
func (r *remote) arguments() string {
	var words []string
	if r.bus == "scsi" {
		_, kind, _ := strings.Cut(r.node.read(`grep '^scsihw:' "`+r.conf+`" 2>/dev/null`), ":")
		words = append(words, "-device", cmp.Or(controllers[strings.TrimSpace(kind)], "virtio-scsi-pci")+",id=scsihw0")
	}
	for i, from := range r.from {
		drive := fmt.Sprintf("file=%s,format=%s,if=none,id=%s,cache=writeback,aio=threads,detect-zeroes=on", strings.ReplaceAll(from.path, ",", ",,"), from.format, r.drive(i))
		if r.kind == "nbd" {
			drive = fmt.Sprintf("file.driver=nbd,file.path=%s,format=raw,if=none,id=%s,cache=writeback,aio=threads", r.sockets[i], r.drive(i))
		}
		device := fmt.Sprintf("ide-hd,drive=%s,bus=ide.%d,unit=%d,bootindex=%d", r.drive(i), i/2, i%2, i)
		if r.bus == "scsi" && (i > 0 || !r.sataBoot()) {
			device = fmt.Sprintf("scsi-hd,bus=scsihw0.0,scsi-id=%d,lun=0,drive=%s,bootindex=%d", i, r.drive(i), i)
		}
		words = append(words, "-drive", drive, "-device", device)
	}
	for i, w := range words {
		if !plainWord.MatchString(w) {
			words[i] = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(w) + `"`
		}
	}
	return `printf '%s\n' ` + q("args: "+strings.Join(words, " ")) + " >> " + q(r.conf)
}

var plainWord = regexp.MustCompile(`^[\w.,:=/@+%-]+$`)

// power starts the machine and reports whether it runs a little later.
func (r *remote) power() (string, error) {
	_, err := r.change(http.MethodPost, r.onMachine()+"/status/start", nil, 0)
	if err == nil || proxmox.MaybeDone(err) {
		r.started, r.uses = true, true
	}
	if err != nil {
		return "", err
	}
	if err := r.sleep(bootTime); err != nil {
		return "", err
	}
	return r.status()
}

func (r *cold) status() (string, error) {
	s, err := proxmox.Get[struct {
		Status string `json:"status"`
	}](r.ctx, r.Proxmox, r.conn, r.onMachine()+"/status/current")
	return s.Status, err
}

// halt stops the new machine, which runs on the disks of the source. While it
// cannot be stopped, it and all it uses stay.
func (c *cold) halt() {
	if err := c.stopMachine(); err != nil {
		c.log(bad, "VM %d could not be stopped: %s. It may still write to the disks of the source on the ESXi host, so nothing is cleaned up. Stop it on %s before you use the source.", c.vmid, err, c.want.Node)
		return
	}
	c.uses = false
}

func (c *cold) stopMachine() error {
	if _, err := c.change(http.MethodPost, c.onMachine()+"/status/stop", nil, 0); err != nil && !proxmox.MaybeDone(err) {
		if s, lost := c.status(); lost != nil || s != "stopped" {
			return err
		}
	}
	for range 30 {
		if err := c.wait(2 * time.Second); err != nil {
			return err
		}
		if s, err := c.status(); err == nil && s == "stopped" {
			return nil
		}
	}
	return errors.New("it still runs after a minute")
}

// boot starts the machine from the disks at the host.
func (r *remote) boot() error {
	args := r.arguments()
	for i := range r.disks {
		r.node.sh(fmt.Sprintf(`sed -i '/^scsi%[1]d:/d; /^sata%[1]d:/d; /^ide%[1]d:/d; /^virtio%[1]d:/d' "%[2]s"`, i, r.conf), 0)
	}
	r.node.sh(`sed -i '/^args:/d; /^boot:/d' "`+r.conf+`"`, 0)
	if s := r.node.sh(args, 0); !s.Success {
		return errors.New("Cannot write the VM config: " + said(s))
	}
	r.log(success, "VM config written with %s drive args", r.kind)
	start := time.Now()
	r.log(info, "Starting VM %d (%s backend + cache=writeback)...", r.vmid, r.kind)
	status, err := r.power()
	if err != nil {
		return err
	}
	if status == "running" {
		r.log(success, "VM %d STARTED via %s - DOWNTIME ENDS (%ss)", r.vmid, r.kind, seconds(start))
		r.log(info, "VM is running on %s-backed storage with writeback cache", r.kind)
		return nil
	}
	why := r.node.read(fmt.Sprintf(`tail -20 /var/log/pve/qemu-server/%d.log 2>/dev/null | grep -i 'error\|failed\|abort' | tail -3`, r.vmid))
	r.log(bad, "VM failed to start (status: %s). QEMU log: %s", cmp.Or(status, "undefined"), cmp.Or(why, "(no error in logs)"))
	if r.kind == "nbd" {
		return fmt.Errorf("VM failed to start via nbd. Check QEMU logs: tail /var/log/pve/qemu-server/%d.log", r.vmid)
	}
	r.log(warn, "Retrying with NBD bridge fallback...")
	r.node.sh("modprobe nbd max_part=0 2>/dev/null", 0)
	if !r.bridge() {
		return cmp.Or(r.check(), errors.New("VM failed to start and NBD fallback also failed. Check QEMU logs on the Proxmox node."))
	}
	r.kind = "nbd"
	if s := r.node.sh(`sed -i '/^args:/d' "`+r.conf+`" && `+r.arguments(), 0); !s.Success {
		return errors.New("Cannot write the VM config: " + said(s))
	}
	if status, err = r.power(); err != nil {
		return err
	}
	if status != "running" {
		return errors.New("VM failed to start with all boot methods (SSHFS + NBD). Check QEMU logs on the Proxmox node.")
	}
	r.log(success, "VM %d STARTED via NBD bridge - DOWNTIME ENDS", r.vmid)
	return nil
}

var monitorHead = regexp.MustCompile(`(?i)^Entering.*?Monitor[^\n]*\n?`)

// monitor gives QEMU a command. A refused one is no failure of qm, so ok also
// needs an answer without an error.
func (r *remote) monitor(command string) (out string, ok bool) {
	out, ok, _ = r.tell(command)
	return out, ok
}

// tell is monitor, and says whether QEMU answered. Without an answer it may
// have done what it was told.
func (r *remote) tell(command string) (out string, ok, answered bool) {
	s := r.node.sh(fmt.Sprintf("echo %s | qm monitor %d 2>&1", q(command), r.vmid), 0)
	if !s.Success {
		return s.Error, false, false
	}
	out = strings.TrimSpace(monitorHead.ReplaceAllString(s.Output, ""))
	// QEMU says "Error". "ERROR" is of qm, when it lost QEMU before the answer.
	return out, !strings.Contains(strings.ToLower(out), "error"), !strings.Contains(out, "ERROR:")
}

func cut(s string, n int) string { return s[:min(len(s), n)] }

// mirror starts to copy each disk while the machine runs.
func (r *remote) mirror() ([]mirror, error) {
	r.log(info, "Starting live storage migration (drive-mirror)...")
	if err := r.set("transferring", fields{"progress": 5, "current_step": "drive_mirror"}); err != nil {
		return nil, err
	}
	var all []mirror
	for i, d := range r.disks {
		m := mirror{r.drive(i), r.local[i].device, i, d.Size}
		r.log(info, "drive-mirror: %s -> %s (%s GB)", m.drive, m.target, inGB(m.size))
		if out, _ := r.monitor("info block"); !strings.Contains(out, m.drive) {
			var drives []string
			for line := range strings.Lines(out) {
				if name, _, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && !strings.Contains(line, "Removable") {
					drives = append(drives, name)
				}
			}
			r.log(warn, "drive '%s' not found. Available: %s", m.drive, strings.Join(drives[:min(len(drives), 10)], ", "))
			return nil, fmt.Errorf("Drive %s not found in QEMU block graph", m.drive)
		}
		if err := r.startMirror(m); err != nil {
			return nil, err
		}
		all = append(all, m)
	}
	return all, nil
}

func (r *remote) startMirror(m mirror) error {
	for _, full := range []string{"-f ", ""} {
		line := fmt.Sprintf("drive_mirror -n %s%s %s raw", full, m.drive, m.target)
		r.log(info, "drive-mirror cmd: %s", line)
		out, ok := r.monitor(line)
		r.log(info, "drive-mirror response: %s", cut(out, 200))
		if !ok {
			r.log(warn, "drive-mirror attempt failed: %s", cut(out, 200))
			continue
		}
		r.monitor("block_job_set_speed " + m.drive + " 0")
		for i, d := range []time.Duration{1500 * time.Millisecond, 3 * time.Second} {
			if err := r.sleep(d); err != nil {
				return err
			}
			jobs, _ := r.monitor("info block-jobs")
			late := " (delayed)"
			if i == 0 {
				late = ""
				r.log(info, "block-jobs: %s", cut(jobs, 200))
			}
			if strings.Contains(jobs, m.drive) {
				r.log(success, "drive-mirror started%s: %s", late, m.drive)
				return nil
			}
		}
	}
	return fmt.Errorf("drive-mirror failed to start for %s. This can happen if QEMU cannot write to the target device.", m.drive)
}

// copied reads how far a mirror is. here is false when it is gone.
func (m mirror) copied(jobs string) (done, total int64, ready, here bool) {
	for line := range strings.Lines(jobs) {
		if !regexp.MustCompile(regexp.QuoteMeta(m.drive) + `\b`).MatchString(line) {
			continue
		}
		if at := completedOf.FindStringSubmatch(line); at != nil {
			done, _ = strconv.ParseInt(at[1], 10, 64)
			total, _ = strconv.ParseInt(at[2], 10, 64)
		}
		return done, total, strings.Contains(strings.ToLower(line), "ready"), true
	}
	return 0, 0, false, false
}

var completedOf = regexp.MustCompile(`Completed\s+(\d+)\s+of\s+(\d+)`)

const nearly = 0.995

// goOver waits until the disks are copied, and moves the machine to them.
func (r *remote) goOver(all []mirror) error {
	cancel := func(err error) error {
		for _, m := range all {
			r.monitor("block_job_cancel " + m.drive)
		}
		return err
	}
	size := int64(0)
	for _, m := range all {
		size += m.size
	}
	start, told, missed := time.Now(), time.Time{}, 0
	var whole time.Time // since when all are nearly done
	for {
		if err := r.sleep(mirrorEvery); err != nil {
			return cancel(err)
		}
		if time.Since(start) > timeFor(size) {
			return cancel(fmt.Errorf("drive-mirror timed out after %.0f hours", timeFor(size).Hours()))
		}
		jobs, ok := r.monitor("info block-jobs")
		if !ok {
			continue
		}
		sum, ready, near, gone := int64(0), 0, 0, ""
		for _, m := range all {
			done, total, is, here := m.copied(jobs)
			switch {
			case !here:
				gone = m.drive
			case is:
				ready++
				sum += m.size
				continue
			case total > 0 && float64(done) >= float64(total)*nearly:
				near++
			}
			sum += done
		}
		if gone != "" {
			if missed++; missed >= 3 {
				return cancel(fmt.Errorf("drive-mirror of %s ended by itself, so its copy is not complete. Check the QEMU log of VM %d and whether the target has space.", gone, r.vmid))
			}
			continue
		}
		missed = 0
		took := time.Since(start).Seconds()
		if err := r.set("transferring", fields{"bytes_transferred": sum, "total_bytes": size, "transfer_speed": "Mirror: " + pace(float64(sum)/took), "progress": int(min(round(float64(sum)/float64(max(size, 1))*95), 95))}); err != nil {
			return cancel(err)
		}
		if time.Since(told) >= 10*time.Second {
			for _, m := range all {
				if done, total, is, _ := m.copied(jobs); !is && total > 0 {
					r.log(info, "disk%d: %s%% (%s MB/s)", m.disk, fixed(float64(done)*100/float64(total), 1), fixed(float64(done)/mib/took, 0))
				}
			}
			told = time.Now()
		}
		switch {
		case ready == len(all):
			r.log(info, "All mirrors synced - pivoting to local storage...")
			return r.pivot(all, start, "All pivots complete - VM on local storage (%s GB in %ds)")
		case ready+near < len(all):
			whole = time.Time{}
		case whole.IsZero():
			whole = time.Now()
		case time.Since(whole) > pauseAfter:
			return r.pausedPivot(all, start, cancel)
		}
	}
}

// pausedPivot moves the machine while it is paused, so that nothing is written
// any more and each mirror can catch up.
func (r *remote) pausedPivot(all []mirror, start time.Time, cancel func(error) error) error {
	r.log(info, "%s", "All disks at 100% but not 'ready' - using pause-pivot-resume...")
	r.log(warn, "Pausing VM for atomic pivot (~1-2s)...")
	r.monitor("stop")
	caught := false
	for try := 0; try < 11 && !caught; try++ {
		if err := r.wait(time.Second); err != nil {
			return err
		}
		jobs, ok := r.monitor("info block-jobs")
		caught = ok
		for _, m := range all {
			done, total, ready, here := m.copied(jobs)
			caught = caught && here && (ready || total > 0 && done >= total)
		}
	}
	if !caught {
		r.monitor("cont")
		return cancel(errors.New("The mirrors did not catch up while the VM was paused, so it stays on the disks of the source"))
	}
	err := r.pivot(all, start, "Pause-pivot-resume complete! %s GB in %ds - VM resumed on local storage")
	r.monitor("cont")
	return err
}

// pivot moves each disk of the machine to its copy, and makes sure that it has.
func (r *remote) pivot(all []mirror, start time.Time, done string) error {
	var refused []string
	for _, m := range all {
		// From here on the copy may be the newer one.
		r.ran = true
		if out, ok, answered := r.tell("block_job_complete " + m.drive); !ok {
			r.log(warn, "Warning: pivot %s failed: %s", m.drive, cut(out, 150))
			if answered {
				refused = append(refused, m.drive)
			}
		}
	}
	if len(refused) == len(all) {
		r.ran = false
	}
	local := func(blocks string, m mirror) bool {
		for line := range strings.Lines(blocks) {
			if regexp.MustCompile(regexp.QuoteMeta(m.drive)+`\b`).MatchString(line) && strings.Contains(line, m.target) {
				return true
			}
		}
		return false
	}
	for range 10 {
		if err := r.wait(3 * time.Second); err != nil {
			return err
		}
		blocks, ok := r.monitor("info block")
		if ok && !slices.ContainsFunc(all, func(m mirror) bool { return !local(blocks, m) }) {
			r.ran, r.uses = true, false
			sum := int64(0)
			for _, m := range all {
				sum += m.size
			}
			r.log(success, done, inGB(sum), int(math.Round(time.Since(start).Seconds())))
			return nil
		}
		if !r.ran {
			break
		}
	}
	if !r.ran {
		for _, m := range all {
			r.monitor("block_job_cancel " + m.drive)
		}
		return errors.New("QEMU refused to move the VM to its local disks, so it stays on the disks of the source")
	}
	return fmt.Errorf("VM %d runs, but not all of its disks have moved to the target: those that have not are still on the ESXi host, through a mount on node %s. Do not stop the VM. Look at \"info block\" and \"info block-jobs\" in its monitor, and complete the move there.", r.vmid, r.want.Node)
}

// settle gives the machine its local disks in its configuration, and starts it
// from them.
func (r *remote) settle() error {
	r.log(info, "Reconfiguring VM with local disk references...")
	if err := r.stopMachine(); err != nil {
		return err
	}
	if r.new.firmware == "ovmf" && r.place(0).files {
		r.addLoader()
	}
	r.node.sh(`sed -i '/^args:/d' "`+r.conf+`"`, 0)
	if r.sataBoot() {
		r.log(info, "Attaching boot disk as SATA (firmware or guest cannot boot from the SCSI controller without drivers)")
	}
	var f form
	for i, v := range r.local {
		slot := r.bus + strconv.Itoa(i)
		if r.sataBoot() {
			if slot = "scsi" + strconv.Itoa(i-1); i == 0 {
				slot = "sata0"
			}
		}
		r.slots = append(r.slots, slot)
		f = append(f, [2]string{slot, v.id + r.options(i, slot)})
	}
	f = append(f, [2]string{"boot", "order=" + r.slots[0]})
	if err := r.configure(f); err != nil {
		if err := r.settled(r.slots[0], r.local[0].id, err); err != nil {
			return err
		}
	}
	for i, v := range r.local {
		v.attached = true
		r.log(success, "Disk %d attached as %s (%s)", i+1, r.slots[i], v.id)
	}
	r.log(info, "Restarting VM with local disks...")
	r.job.start("VM restarted on local storage")
	r.stopBridges()
	for _, v := range r.job.disks {
		r.node.unmap(v)
	}
	r.log(success, "SSHFS Boot migration cleanup complete")
	return nil
}

// addLoader puts the loader of Windows where a firmware without settings looks.
func (r *remote) addLoader() {
	r.log(info, "Ensuring UEFI fallback bootloader is present on EFI partition...")
	out := r.node.as(nodessh.OpMigrateVMware).sh(loaderScript(r.local[0].device), 0).Output
	_, result, _ := strings.Cut(out, "INJECT_RESULT=")
	result, _, _ = strings.Cut(result, "\n")
	switch result {
	case "WINDOWS_INJECTED":
		r.log(success, `Windows UEFI fallback bootloader installed (\EFI\Boot\bootx64.efi)`)
	case "ALREADY_PRESENT":
		r.log(info, "UEFI fallback bootloader already present, no injection needed")
	case "NO_BOOTLOADER":
		r.log(warn, "⚠ No recognized bootloader found on EFI partition — VM may not boot")
	case "NO_EFI_PART":
		r.log(warn, "⚠ No EFI system partition found on disk 0 — VM may not boot if it expects one")
	default:
		if result != "" {
			result = "INJECT_RESULT=" + result
		}
		r.log(warn, "⚠ UEFI bootloader injection skipped: %s", cmp.Or(result, cut(out, 150)))
	}
}

func loaderScript(image string) string {
	const release = `nbd_release_holders "$NBD"; qemu-nbd --disconnect "$NBD" >/dev/null 2>&1`
	return `set +e
` + holdersScript + `
modprobe nbd max_part=16 2>/dev/null
NBD=""
for i in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
  if [ ! -s /sys/block/nbd$i/pid ] 2>/dev/null; then NBD=/dev/nbd$i; break; fi
done
[ -z "$NBD" ] && { echo "INJECT_RESULT=NO_FREE_NBD"; exit 0; }
qemu-nbd --connect="$NBD" --format=raw ` + q(image) + ` 2>/dev/null || { echo "INJECT_RESULT=NBD_FAIL"; exit 0; }
sleep 1
partprobe "$NBD" 2>/dev/null
sleep 1
EFI_PART=$(lsblk -nr -o NAME,PARTTYPE "$NBD" 2>/dev/null | awk 'tolower($2)=="c12a7328-f81f-11d2-ba4b-00a0c93ec93b" {print "/dev/"$1; exit}')
if [ -z "$EFI_PART" ]; then
  for p in ${NBD}p*; do
    [ -e "$p" ] && blkid -s TYPE -o value "$p" 2>/dev/null | grep -qi vfat && EFI_PART="$p" && break
  done
fi
if [ -z "$EFI_PART" ]; then
  ` + release + `
  echo "INJECT_RESULT=NO_EFI_PART"; exit 0
fi
MNT=$(mktemp -d /tmp/efi-inject-XXXXXX)
if ! mount -t vfat -o rw "$EFI_PART" "$MNT" 2>/dev/null; then
  ` + release + `; rmdir "$MNT"
  echo "INJECT_RESULT=MOUNT_FAIL"; exit 0
fi
RESULT=NO_BOOTLOADER
if [ -f "$MNT/EFI/Microsoft/Boot/bootmgfw.efi" ]; then
  if [ -f "$MNT/EFI/Boot/bootx64.efi" ] || [ -f "$MNT/EFI/BOOT/BOOTX64.EFI" ]; then
    RESULT=ALREADY_PRESENT
  else
    mkdir -p "$MNT/EFI/Boot" && cp "$MNT/EFI/Microsoft/Boot/bootmgfw.efi" "$MNT/EFI/Boot/bootx64.efi" && RESULT=WINDOWS_INJECTED
  fi
elif [ -f "$MNT/EFI/Boot/bootx64.efi" ] || [ -f "$MNT/EFI/BOOT/BOOTX64.EFI" ]; then
  RESULT=ALREADY_PRESENT
fi
sync; umount "$MNT"; rmdir "$MNT"
` + release + `
echo "INJECT_RESULT=$RESULT"`
}
