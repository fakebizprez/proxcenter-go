package engine

import (
	"cmp"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// How the disks for virt-v2v come to the node, by kind of source.

func (c *v2v) fetch() (err error) {
	kind := c.kind
	if kind == "vcenter" || c.host != nil {
		kind = "vmware"
	}
	if c.source, err = hypervisors.Open(c.ctx, c.DB, c.Keys, c.tenant, c.want.Source, kind); err != nil {
		if errors.Is(err, hypervisors.ErrNoSource) {
			err = errors.New("Source connection credentials not found")
		}
		return err
	}
	c.hide(c.source.Password)
	switch {
	case c.host != nil:
		return c.fromESXi()
	case c.kind == "vcenter":
		return c.fromVCenter()
	case c.kind == "hyperv":
		return c.fromHyperV()
	}
	return c.fromNutanix()
}

// fromESXi lets virt-v2v read the disks itself.
func (c *v2v) fromESXi() (err error) {
	if len(c.want.Disks) > 0 {
		c.log(info, "Reading the source disk list from the ESXi host for the per-disk storage choices...")
		v, err := hypervisors.DialVSphere(c.ctx, c.source)
		if err != nil {
			return err
		}
		m, err := v.Machine(c.ctx, c.want.VM)
		v.Close(c.ctx)
		if err != nil {
			return err
		}
		c.disks = m.Disks
		c.log(info, "Source VM has %d disk(s)", len(c.disks))
		if err := c.planned(); err != nil {
			return err
		}
	}
	c.host.node = c.node
	return c.host.admitConverter()
}

const (
	liveNote  = "ProxCenter live migration snapshot"
	shortWait = 10 * time.Minute // for packages of the node
)

func (c *v2v) fromVCenter() (err error) {
	c.log(info, "Opening SOAP session to vCenter for NFC export...")
	if c.v, err = hypervisors.DialVSphere(c.ctx, c.source); err != nil {
		return err
	}
	c.hideSession(c.v.Cookie())
	if c.vmware, err = c.v.Machine(c.ctx, c.want.VM); err != nil {
		return err
	}
	c.disks = c.vmware.Disks
	var stores []string
	for _, d := range c.disks {
		if d.Datastore != "" {
			stores = append(stores, d.Datastore)
		}
	}
	c.log(info, "Source VM has %d disk(s) on datastores: %s. Using NFC transport (vCenter canonical API).", len(c.disks), cmp.Or(strings.Join(stores, ", "), "(none parsed)"))
	if c.vmware.TPM {
		c.log(warn, tpmWarning, "vSphere keeps it encrypted")
	}
	if err := c.planned(); err != nil {
		return err
	}
	if c.node.read("which nbdkit >/dev/null 2>&1 && which nbdcopy >/dev/null 2>&1 && echo ok || echo missing") != "ok" {
		c.log(warn, "nbdkit or libnbd-bin missing on target node; auto-installing (required for virt-v2v NFC path)...")
		if r := c.node.sh("apt-get update -qq || true; apt-get install -y nbdkit libnbd-bin", shortWait); !r.Success {
			why := said(r)
			return fmt.Errorf("Failed to auto-install nbdkit + libnbd-bin: %s. Install manually on the Proxmox node: apt install nbdkit libnbd-bin", why[:min(len(why), 300)])
		}
		c.log(success, "nbdkit + libnbd-bin installed successfully")
	}
	if c.want.Type == "live" {
		if c.vmware.Power != "poweredOn" {
			c.log(info, "Live migration requested but source VM is %s; running the cold path (no snapshot needed).", c.vmware.Power)
		} else if err := c.freeze(); err != nil {
			return err
		}
	}
	if err := c.set("transferring", fields{"progress": 0}); err != nil {
		return err
	}
	e := &exporter{node: c.node.as(nodessh.OpMigrateCommon), v: c.v, insecure: c.source.Insecure, vm: c.want.VM, folder: c.work, bar: span{0, 50}}
	if c.snapshots != nil {
		e.snapshot = c.snapshots[len(c.snapshots)-1]
	}
	sizes := make([]int64, len(c.disks))
	for i, d := range c.disks {
		sizes[i] = d.Size
	}
	together := c.want.Exports
	if together < 1 {
		together = usualExports
	}
	if c.files, err = e.export(sizes, min(together, mostExports)); err != nil {
		return err
	}
	if c.snapshots != nil {
		return c.cutOver()
	}
	return nil
}

var cannotHold = regexp.MustCompile(`(?i)quiesce|VMware Tools|VSS`)

// freeze makes the snapshot of a machine that runs. A Windows holds still for
// it, or virt-v2v could not write to its disks.
func (c *v2v) freeze() error {
	windows := strings.Contains(strings.ToLower(cmp.Or(c.vmware.GuestOS, c.vmware.GuestID)), "windows")
	status, running := c.vmware.ToolsSaid[0], c.vmware.ToolsSaid[1]
	if windows && (running != "guestToolsRunning" || status == "" || status == "toolsNotInstalled") {
		return fmt.Errorf("Live migration of a Windows guest requires VMware Tools to be installed AND running in the source VM (VSS quiesce is the only way to capture a clean NTFS snapshot while the VM keeps running). Current state: toolsStatus=\"%s\", toolsRunningStatus=\"%s\". Options: 1) Install VMware Tools on the guest and retry, OR 2) shut the VM down (`powercfg /h off` then `shutdown /s /f /t 0` inside Windows) and use Offline migration.",
			cmp.Or(status, "unknown"), cmp.Or(running, "unknown"))
	}
	name, held := "proxcenter-live-"+c.id[max(0, len(c.id)-12):], ""
	if windows {
		held = ", quiescing via VMware Tools"
	}
	c.log(info, `Live migration: creating snapshot "%s" on source VM (VM stays running%s)...`, name, held)
	take := func(note string, quiesce bool) (string, error) {
		id, err := c.v.Snapshot(c.ctx, c.want.VM, name, note, quiesce, 0)
		if err == nil && id == "" {
			err = errors.New("vSphere did not name the snapshot")
		}
		if err != nil {
			// The name is of this job alone, so whatever has it must go again.
			left, _ := c.v.SnapshotsNamed(c.ctx, c.want.VM, name)
			for _, s := range left {
				c.snapshots = append(c.snapshots, s.ID)
			}
			return "", err
		}
		c.snapshots = append(c.snapshots, id)
		return id, nil
	}
	id, err := take(liveNote+" - do not delete manually", windows)
	if err == nil {
		c.log(success, "Snapshot created (mor: %s)", id)
		if !windows {
			return nil
		}
		if c.v.Quiesced(c.ctx, id) {
			c.log(success, "VSS quiesce confirmed (snapshot.quiesced=true)")
		} else {
			c.log(warn, "WARNING: snapshot reports quiesced=false despite quiesce=true request. VSS silently fell back to crash-consistent. Most likely cause: VMware Tools absent, stopped, or VSS writers broken in the guest. The captured NTFS will have the dirty flag set and virt-v2v will very likely fail at conversion. Continuing anyway; if conversion fails, install/repair VMware Tools in the guest and retry, or use Offline migration after `powercfg /h off` + `shutdown /s /f /t 0` inside Windows.")
		}
		return nil
	}
	if !windows || !cannotHold.MatchString(err.Error()) {
		return fmt.Errorf("Live migration requires snapshotting the source VM, but CreateSnapshot_Task failed: %w. Retry with a cold migration, or fix the source VM state (existing snapshot chain in a bad state, datastore full, vSAN object issues).", err)
	}
	line, _, _ := strings.Cut(err.Error(), "\n")
	c.log(warn, "Quiesced snapshot failed (%s). Falling back to crash-consistent snapshot; NTFS may be dirty and require ntfsfix during conversion.", line)
	id, again := take(liveNote+" (crash-consistent fallback)", false)
	if again != nil {
		return fmt.Errorf("Live migration requires snapshotting the source VM, but both quiesced and crash-consistent CreateSnapshot_Task calls failed. Quiesce error: %w. Fallback error: %w. Retry with cold migration.", err, again)
	}
	c.log(warn, "Snapshot created without quiesce (mor: %s)", id)
	return nil
}

// cutOver powers the source off once its disks are on the node.
func (c *v2v) cutOver() error {
	start := time.Now()
	c.log(warn, "Live cutover: all disks transferred, powering off source VM (downtime starts now)...")
	if err := c.v.PowerOff(c.ctx, c.want.VM); err != nil {
		return fmt.Errorf("Live cutover: failed to power off source VM: %w. The ProxCenter snapshot is still active on the source; remove it manually via vCenter once the VM is powered off.", err)
	}
	c.off = true
	c.log(success, "Source VM powered off (downtime so far: %ss)", fixed(time.Since(start).Seconds(), 1))
	for _, id := range c.snapshots {
		if err := c.v.RemoveSnapshot(c.ctx, id, false, hypervisors.LastRemovalTime); err != nil {
			c.log(warn, `Warning: failed to remove snapshot after power off: %s. Remove it manually via vCenter (VM "%s" > Snapshots > Delete All).`, err, c.want.VMName)
		} else {
			c.log(success, "Source snapshot removed")
		}
	}
	return nil
}

// fromHyperV mounts the share of a Hyper-V host and finds the disks there.
func (c *v2v) fromHyperV() error {
	share, name := cmp.Or(c.source.Share, "VMs"), cmp.Or(c.want.VMName, c.want.VM)
	c.log(info, "Checking source VM state on the Hyper-V host...")
	attached, known, err := c.askHyperV(share, name)
	if err != nil {
		return err
	}
	if err := c.mountShare(hostIn(c.source.BaseURL), share); err != nil {
		return err
	}
	disks := c.want.DiskPaths
	if len(disks) == 0 {
		if !known {
			return errors.New("Could not read the disks attached to this VM from the Hyper-V host over WinRM, so they cannot be located on the share. Check the Hyper-V connection, or migrate the VM on its own and enter its VHDX paths.")
		}
		if len(attached) == 0 {
			return fmt.Errorf(`Hyper-V VM "%s" has no virtual hard disk attached.`, name)
		}
		c.log(info, "Disks attached to the VM on the Hyper-V host: %s", strings.Join(attached, ", "))
		disks = attached
	}
	return c.findDisks(disks)
}

// askHyperV makes sure that a machine is off and has no checkpoints, which would
// not be copied, and reads its size and disks. A host that cannot be asked does
// not stop the migration.
func (c *v2v) askHyperV(share, name string) (attached []string, known bool, err error) {
	h := hypervisors.DialHyperV(c.source)
	defer h.Close()
	state, checkpoints, err := h.State(c.ctx, c.want.VM)
	switch {
	case err != nil:
		c.log(warn, "Could not verify the source VM state over WinRM: %s", err)
		return nil, false, nil
	case state != "Off":
		return nil, false, fmt.Errorf(`Hyper-V VM "%s" is %s. Offline migration copies the virtual disk files, so the VM must be powered off first (Stop-VM).`, name, state)
	case checkpoints > 0:
		return nil, false, fmt.Errorf(`Hyper-V VM "%s" has %d checkpoint(s). Delete them (Remove-VMSnapshot merges the .avhdx chain into the base disk) before migrating.`, name, checkpoints)
	}
	c.log(success, "Source VM is powered off with no checkpoint")
	if c.size, attached, err = h.Machine(c.ctx, c.want.VM, share); err != nil {
		c.log(warn, "Could not read the source VM sizing and disks over WinRM: %s", err)
		return nil, false, nil
	}
	return attached, true, nil
}

func (c *v2v) mountShare(host, share string) error {
	at := c.commonOf("share " + c.want.Target + " " + c.want.Node)
	err := at.enter(func() (bool, error) { return c.mount(host, share) })
	if err == nil {
		c.share = at
	}
	return err
}

// mount mounts the share, unless it is mounted already. ours says that it did.
func (c *v2v) mount(host, share string) (ours bool, err error) {
	from := "//" + host + "/" + share
	if c.node.read("mountpoint -q "+hypervShare+" && echo mounted || echo not_mounted") == "mounted" {
		// Another migration, or the operator, mounted it.
		if is := c.node.read("findmnt -rn -o SOURCE " + hypervShare); is != "" && !strings.EqualFold(is, strings.ReplaceAll(from, " ", `\x20`)) {
			return false, fmt.Errorf("%s on the node shows %s, not %s. Unmount it once nothing uses it, and try again.", hypervShare, is, from)
		}
		c.log(info, "Hyper-V SMB share already mounted at %s", hypervShare)
		return false, nil
	}
	c.log(info, "Mounting Hyper-V SMB share %s...", from)
	if !c.node.has("mount.cifs") {
		c.log(info, "Installing cifs-utils...")
		c.node.sh("apt-get update -qq || true; apt-get install -y cifs-utils", shortWait)
	}
	// mount.cifs reads the password from its input.
	if r := c.node.feed(fmt.Sprintf("mkdir -p %[1]s && PASSWD_FD=0 mount -t cifs //%[2]s/%[3]s %[1]s -o username=%[4]s,file_mode=0777,dir_mode=0777", hypervShare, q(host), q(share), q(c.source.User)), c.source.Password+"\n"); !r.Success {
		return false, errors.New("Failed to mount Hyper-V share: " + said(r))
	}
	c.log(success, "Hyper-V SMB share mounted at %s", hypervShare)
	return true, nil
}

// findDisks finds disks on the share, by their names when they are elsewhere.
func (c *v2v) findDisks(wanted []string) error {
	under := func(line string) (out []string) {
		for _, f := range linesOf(c.node.sh(line, 0).Output) {
			if strings.HasPrefix(f, "/") {
				out = append(out, f)
			}
		}
		return out
	}
	for _, p := range wanted {
		// The node reads the file as root. Another place could have the disk of
		// another machine of Proxmox.
		if path.Clean(p) != p || !strings.HasPrefix(p, hypervShare+"/") {
			return fmt.Errorf("The disk %s is not on the Hyper-V share, which the node shows at %s", p, hypervShare)
		}
		if c.node.read("test -f "+q(p)+" && echo yes || echo no") == "yes" {
			c.files = append(c.files, p)
			continue
		}
		name := path.Base(p)
		found := under("find " + hypervShare + " -type f -iname " + q(name) + " 2>/dev/null || true")
		switch len(found) {
		case 1:
			c.files = append(c.files, found[0])
			c.log(warn, "%s not found, using %s", p, found[0])
		case 0:
			hint := "No VHDX/VHD file is visible on the share at all: check that the SMB share exposes the folder holding the VM disks."
			if all := under("find " + hypervShare + ` -type f \( -iname "*.vhdx" -o -iname "*.vhd" -o -iname "*.avhdx" \) 2>/dev/null | head -40 || true`); all != nil {
				hint = "Disk files visible on the share: " + strings.Join(all, ", ")
			}
			return fmt.Errorf("Disk file not found on the Hyper-V share: %s (%s is nowhere under %s). %s", p, name, hypervShare, hint)
		default:
			return fmt.Errorf("Several files named %s exist on the Hyper-V share (%s). Enter the exact path of the disk to migrate in the VHDX Disk Paths field.", name, strings.Join(found, ", "))
		}
	}
	return nil
}

const (
	imageEvery = 5 * time.Second
	imageQuiet = 60 // looks without growth
)

// fromNutanix has Prism Central make images of the disks and downloads them.
func (c *v2v) fromNutanix() (err error) {
	c.prism = hypervisors.DialPrism(c.source)
	c.hide(c.prism.Auth())
	c.hide(strings.TrimPrefix(c.prism.Auth(), "Basic "))
	if c.size, err = c.prism.Machine(c.ctx, c.want.VM); err != nil {
		c.log(warn, "Could not read the source VM sizing from Prism Central: %s", err)
	}
	if len(c.want.DiskPaths) > 0 {
		return errors.New("The disks of a Nutanix machine cannot be given as files of the node")
	}
	c.log(info, "Downloading disks from Nutanix Prism Central...")
	disks, err := c.prism.Disks(c.ctx, c.want.VM)
	if err != nil {
		return err
	}
	if len(disks) == 0 {
		return errors.New("No disks found on Nutanix VM")
	}
	named := make([]string, len(disks))
	for i, d := range disks {
		how := "direct"
		if d.Group {
			how = "VG"
		}
		named[i] = fmt.Sprintf("%s (%s, %s GB)", d.ID, how, inGB(d.Size))
	}
	c.log(info, "Found %d disk(s) to download: %s", len(disks), strings.Join(named, ", "))
	c.folder = c.temp + "/nutanix-" + c.id
	c.node.sh("mkdir -p "+q(c.folder), 0)
	for i, d := range disks {
		if err := c.check(); err != nil {
			return err
		}
		if err := c.fetchImage(i, len(disks), d); err != nil {
			return err
		}
	}
	c.log(success, "All %d disk(s) downloaded from Nutanix", len(disks))
	return nil
}

func (c *v2v) fetchImage(i, n int, d hypervisors.PrismDisk) error {
	c.log(info, "Creating image from disk %d (%s GB)...", i+1, inGB(d.Size))
	name := fmt.Sprintf("proxcenter-mig-%s-disk%d", c.id, i)
	image, task, err := c.prism.CreateImage(c.ctx, d.ID, name)
	if err != nil {
		c.log(warn, `Prism Central may keep an image "%s" of this migration, which can be deleted there`, name)
		return err
	}
	c.images = append(c.images, image)
	if task != "" {
		c.log(info, "Waiting for image creation task %s...", task)
		if err := c.prism.Await(c.ctx, task, c.sleep); err != nil {
			return err
		}
	}
	c.log(success, "Image created: %s", image)
	file, options := fmt.Sprintf("%s/disk-%d.raw", c.folder, i), fmt.Sprintf("%s/.curlcfg-%d", c.folder, i)
	c.log(info, "Downloading disk %d to %s (%s GB)...", i+1, file, inGB(d.Size))
	text, err := curlOptions("header", "Authorization: "+c.prism.Auth(), "output", file, "url", c.prism.ImageURL(image))
	if err != nil {
		return err
	}
	text += "silent\nfail\n" // Node takes the page of an error for the disk
	if c.source.Insecure {
		text += "insecure\n"
	}
	if r := c.node.stage(options, text); !r.Success {
		return errors.New("Failed to write curl config: " + r.Error)
	}
	r := c.node.sh(detached(fmt.Sprintf("curl -K %[1]s && rm -f %[1]s && echo done > %[2]s", q(options), q(file+".complete"))), 0)
	pid, ok := startedGroup(r)
	if !ok {
		return fmt.Errorf("Failed to start disk %d download: %s", i+1, said(r))
	}
	stop := func(err error) error {
		c.node.sh(stopGroup(pid, copyGrace), time.Minute)
		return err
	}
	for last, quiet, told := int64(0), 0, -1; ; {
		if err := c.sleep(imageEvery); err != nil {
			return stop(err)
		}
		if c.node.read("test -f "+q(file)+".complete && echo yes || echo no") == "yes" {
			break
		}
		size := c.node.bytesIn("stat -c '%s' " + q(file) + " 2>/dev/null || echo 0")
		if size != last {
			last, quiet = size, 0
		} else if quiet++; quiet >= imageQuiet {
			return stop(fmt.Errorf("Disk %d download stalled: no progress for 5 minutes at %s GB", i+1, inGB(size)))
		}
		if d.Size == 0 {
			continue
		}
		percent := int(round(float64(size) / float64(d.Size) * 100))
		if percent > told+9 {
			c.log(info, "Disk %d download: %d%% (%s GB)", i+1, percent, inGB(size))
			told = percent
		}
		each := 50 / float64(n)
		if err := c.set("", fields{"progress": int(round(float64(i)*each + float64(percent)/100*each))}); err != nil {
			return stop(err)
		}
	}
	size := c.node.bytesIn("stat -c '%s' " + q(file))
	if size == 0 {
		return errors.New("Downloaded disk file is empty or missing: " + file)
	}
	c.log(success, "Disk %d downloaded: %s GB", i+1, inGB(size))
	c.files = append(c.files, file)
	return nil
}

// converterSSH is what lets virt-v2v sign in at an ESXi host. It takes only
// keys, so a host with a password gets one for this run.
type converterSSH struct {
	vmx   string  // path of the machine on the host
	key   string  // the public key on the host, or ""
	known *common // the host among those the node knows, while this run needs it
	agent bool
}

func (e *esxi) socket() string { return strings.Replace(e.home, "/v2v-home-", "/v2v-agent-", 1) }

func (e *esxi) at22() string {
	if e.port == 22 {
		return e.host
	}
	return "[" + e.host + "]:" + strconv.Itoa(e.port)
}

const withPassword = "IFS= read -r SSHPASS && export SSHPASS && sshpass -e ssh "

// admitConverter prepares the node so that virt-v2v can read from the host.
func (e *esxi) admitConverter() error {
	e.log(info, "Preparing ESXi SSH credentials for virt-v2v...")
	if e.key == "" && e.pass == "" {
		return errors.New("ESXi-direct migration via virt-v2v requires either an SSH key or a password on the source ESXi connection.")
	}
	if err := e.trust(); err != nil {
		return err
	}
	key := e.home + "/.ssh/id_rsa"
	if e.key != "" {
		if r := e.stage(key, e.key); !r.Success {
			return errors.New("Failed to write SSH key: " + said(r))
		}
		e.log(info, "Using stored ESXi SSH key for virt-v2v")
	} else if err := e.lendKey(key); err != nil {
		return err
	}
	config := q(e.home + "/.ssh/config")
	text := "Host *\n    StrictHostKeyChecking yes\n    UserKnownHostsFile " + e.known() + "\n    IdentityFile " + key + "\n    IdentitiesOnly yes\n    LogLevel ERROR\n    HostKeyAlgorithms +ssh-rsa,ssh-ed25519\n    KexAlgorithms +diffie-hellman-group14-sha1,diffie-hellman-group14-sha256\n    PubkeyAcceptedAlgorithms +ssh-rsa,ssh-ed25519"
	if r := e.sh("printf '%s' "+q(text)+" > "+config+" && chmod 600 "+config, 0); !r.Success {
		return errors.New("Failed to write ssh config: " + said(r))
	}

	// nbdkit, with which virt-v2v reads, looks only at the file of root.
	e.sh("mkdir -p /root/.ssh && chmod 700 /root/.ssh", 0)
	known := e.node.commonOf("host " + e.node.want.Target + " " + e.node.want.Node + " " + e.at22())
	if err := known.enter(func() (bool, error) {
		e.forgetHost(0)
		if r := e.feed("umask 077; cat >> /root/.ssh/known_hosts", e.keys); !r.Success {
			return false, fmt.Errorf("Failed to seed /root/.ssh/known_hosts: %s. Required for nbdkit (virt-v2v's SSH disk transport) to verify the remote host.", said(r))
		}
		return true, nil
	}); err != nil {
		return err
	}
	e.converts.known = known
	r := e.sh("ssh-agent -a "+q(e.socket()+".sock"), 0)
	if !r.Success {
		return errors.New("Failed to start ssh-agent: " + said(r))
	}
	pid := first(agentPID, r.Output)
	if pid == "" {
		return errors.New("ssh-agent did not report a PID in stdout: " + r.Output[:min(len(r.Output), 200)])
	}
	e.converts.agent = true
	e.sh("printf '%s' "+q(pid)+" > "+q(e.socket()+".pid"), 0)
	if r := e.sh("SSH_AUTH_SOCK="+q(e.socket()+".sock")+" ssh-add "+q(key), 0); !r.Success {
		return errors.New("Failed to load key into ssh-agent: " + said(r))
	}
	e.log(success, "ESXi SSH identity loaded in per-job ssh-agent (for nbdkit/libssh)")
	return nil
}

var agentPID = regexp.MustCompile(`SSH_AGENT_PID=(\d+)`)

const askPassword = "-o PreferredAuthentications=keyboard-interactive,password"

// lendKey makes a key and puts it on the host.
func (e *esxi) lendKey(key string) error {
	e.log(info, "No SSH key stored — generating a one-shot keypair and deploying to ESXi...")
	if r := e.sh("ssh-keygen -t rsa -b 4096 -f "+q(key)+" -N '' -q -C "+q("proxcenter-v2v-"+e.id)+" 2>&1 && echo KEYGEN_OK", 0); !r.Success || !strings.Contains(r.Output, "KEYGEN_OK") {
		return errors.New("Failed to generate temp SSH key: " + said(r))
	}
	public := e.read("cat " + q(key+".pub"))
	if public == "" {
		return errors.New("Failed to read generated public key")
	}
	line := withPassword + e.strict() + " -o LogLevel=ERROR -o ConnectTimeout=15 -o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519 " + oldExchanges + " " + askPassword
	folder := "/etc/ssh/keys-" + e.user
	deployed := false
	for _, command := range []string{
		"mkdir -p " + q(folder) + " 2>/dev/null; echo " + q(public) + " >> " + q(folder+"/authorized_keys") + "; echo DEPLOYED",
		"mkdir -p ~/.ssh 2>/dev/null; chmod 700 ~/.ssh; echo " + q(public) + " >> ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys; echo DEPLOYED",
	} {
		e.converts.key = public // it may be there from now on
		r := e.feed(e.onHost(line, command)+" 2>&1", e.pass+"\n")
		if err := e.refusesKey(r.Output, r.Error); err != nil {
			return err
		}
		if deployed = strings.Contains(r.Output, "DEPLOYED"); deployed {
			break
		}
	}
	if !deployed {
		return fmt.Errorf("Failed to deploy temp SSH key to ESXi. Check that the ESXi SSH user (%[1]s) is allowed to write to /etc/ssh/keys-%[1]s/authorized_keys or ~/.ssh/authorized_keys.", e.user)
	}
	r := e.sh(fmt.Sprintf("ssh -i %s %s -o BatchMode=yes -o ConnectTimeout=10 -o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519 %s -o PubkeyAcceptedAlgorithms=+ssh-rsa,ssh-ed25519 -p %d %s 'echo KEYOK' 2>&1", q(key), e.strict(), oldExchanges, e.port, q(e.user+"@"+e.host)), 0)
	if !strings.Contains(r.Output, "KEYOK") {
		why := cmp.Or(r.Output[:min(len(r.Output), 200)], r.Error)
		return cmp.Or(e.refusesKey(r.Output, r.Error), errors.New("Deployed temp SSH key did not authenticate: "+why))
	}
	e.log(success, "Temp SSH key deployed and verified on ESXi")
	return nil
}

// converter is the start of the command that converts a machine of the host.
func (e *esxi) converter() string {
	parts := strings.Split(e.converts.vmx, "/")
	for i, p := range parts {
		parts[i] = hypervisors.Component(p)
	}
	return "env HOME=" + q(e.home) + " SSH_AUTH_SOCK=" + q(e.socket()+".sock") + " virt-v2v -v -x -i vmx -it ssh " + q("ssh://"+hypervisors.Component(e.user)+"@"+hypervisors.Component(e.host)+strings.Join(parts, "/"))
}

func (e *esxi) forgetHost(within time.Duration) {
	e.sh("ssh-keygen -R "+q(e.at22())+" -f /root/.ssh/known_hosts", within)
}

var special = regexp.MustCompile(`[\\/&.^$*\[\]]`)

const forgetTime = 2 * time.Minute

// forget takes back what admitConverter did, and returns what it could not.
func (e *esxi) forget() (left []string) {
	if e.node == nil {
		return nil
	}
	failed := func(what string, r nodessh.Result) {
		left = append(left, what+": "+cmp.Or(r.Error, r.Output[:min(len(r.Output), 150)], "unknown"))
	}
	if words := strings.Fields(e.converts.key); len(words) > 1 {
		material := special.ReplaceAllString(words[1][:min(len(words[1]), 40)], `\$0`)
		line := withPassword + e.strict() + " -o LogLevel=ERROR -o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519 " + oldExchanges + " " + askPassword
		r, _ := e.send(nodessh.Command{Stdin: e.pass + "\n", Timeout: forgetTime, Line: e.onHost(line, "sed -i "+q("/"+material+"/d")+" "+q("/etc/ssh/keys-"+e.user+"/authorized_keys")+" ~/.ssh/authorized_keys 2>/dev/null; echo 'REVOKED'") + " 2>&1"})
		if !strings.Contains(r.Output, "REVOKED") {
			failed("esxi-authorized-keys revoke", r)
		}
	}
	if r := e.sh("rm -rf "+q(e.home), forgetTime); !r.Success {
		failed(e.home, r)
	}
	if e.converts.agent {
		pid := strings.TrimSpace(e.sh("cat "+q(e.socket()+".pid"), forgetTime).Output)
		if digits.MatchString(pid) {
			if r := e.sh("kill "+pid, forgetTime); !r.Success {
				failed("kill ssh-agent "+pid, r)
			}
		}
		if r := e.sh("rm -f "+q(e.socket()+".sock")+" "+q(e.socket()+".pid"), forgetTime); !r.Success {
			failed("ssh-agent files", r)
		}
	}
	if e.converts.known != nil {
		e.converts.known.leave(func() { e.forgetHost(forgetTime) })
		e.converts.known = nil
	}
	return left
}
