package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/migrations"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// warmVMware copies a machine of a host or a vCenter while it runs. The library
// of VMware reads the disks of a snapshot, and vSphere says which blocks changed
// since the last one.
type warmVMware struct {
	*warm
	source  hypervisors.Source
	v       *hypervisors.VSphere
	stop    func() // ends the calls that keep the session alive
	m       *hypervisors.Machine
	disks   []hypervisors.Disk // as in warm.data
	library string             // folder on the node
	server  string             // that the library signs in to
	print   string             // of its certificate
	ours    bool               // this run turned the tracking on
	marks   map[int]string     // where the last round of each disk ended
	snaps   []string           // of this run that may still be there
}

func warmFromVMware(w *warm) warmSource {
	w.words = warmWords{
		begin: "Warm migration: planning", full: "Full copy (CBT allocated map)…", shutdown: "Cutover: requesting clean guest shutdown (VMware Tools)…",
		off:      "Source powered off (confirmed) — applying final delta",
		checksum: "Checksum fallback: requesting clean guest shutdown of the source BEFORE the copy — the VM stays powered off until the migration completes (CBT unavailable)…",
		done:     "VirtIO drivers installed, VMware Tools removed or scheduled for removal",
		goOn:     " — proceeding to final delta",
		scan:     "Disk %d: scanning source and target block checksums (%s GB) — nothing is copied during this phase; it reads the whole disk and can take a long time",
		long:     true,
	}
	return &warmVMware{warm: w, marks: map[int]string{}}
}

func (s *warmVMware) close() {
	if s.v != nil {
		s.stop()
		s.v.Close(s.ctx)
	}
}

func (s *warmVMware) plan() (err error) {
	if s.source, err = hypervisors.Open(s.ctx, s.DB, s.Keys, s.tenant, s.want.Source, "vmware"); err != nil {
		if errors.Is(err, hypervisors.ErrNoSource) {
			err = errors.New("ESXi connection not found")
		}
		return err
	}
	s.hide(s.source.Password)
	if err := inTurn(s.openTarget, func() error { return s.openNode(nodessh.OpMigrateWarm) }); err != nil {
		return err
	}
	if s.v, err = hypervisors.DialVSphere(s.ctx, s.source); err != nil {
		return err
	}
	s.stop = s.keepAlive(time.Minute, func() { s.v.KeepAlive(s.ctx) })
	s.hideSession(s.v.Cookie())
	host := hostIn(s.source.BaseURL)
	s.log(success, "Authenticated to %s as %s", host, s.source.User)
	if s.m, err = s.v.Machine(s.ctx, s.want.VM); err != nil {
		return err
	}
	p := s.want.planDisks(len(s.m.Disks))
	if line := p.described(s.want.Storage); line != "" {
		s.log(info, "%s", line)
	}
	for _, k := range p.kept {
		d := s.m.Disks[k.index]
		if d.Datastore == "" || d.Path == "" {
			return fmt.Errorf(`Disk "%s" has no datastore path: %s`, d.Label, d.File)
		}
		s.disks = append(s.disks, d)
		s.data = append(s.data, warmDisk{key: d.Key, size: d.Size, kept: k})
	}
	if len(s.data) == 0 {
		return errors.New("VM has no disks to migrate")
	}
	if err := s.planned(s.m.Name); err != nil {
		return err
	}
	if s.m.Tools == hypervisors.ToolsMissing || s.m.Tools == hypervisors.ToolsStopped {
		state := "not running"
		if s.m.Tools == hypervisors.ToolsMissing {
			state = "not installed"
		}
		s.log(warn, "VMware Tools are %s on the source: a clean shutdown will not be possible, so the source will be powered off hard at cutover (crash-consistent final delta)", state)
	}
	if oldCPU(s.want.CPU) && s.v.EL10(s.ctx, s.want.VM, s.m) {
		s.log(warn, "%s", oldCPUWarning(s.want.CPU))
	}
	if s.m.TPM {
		s.log(warn, tpmWarning, "vSphere keeps it encrypted")
	}
	s.windows = s.m.Windows()
	s.setBudget()
	return inTurn(s.onBlocks, func() error { return s.roomFor(p) }, s.readyLibrary, s.chooseWay, func() error { return s.openPath(host) }, s.check)
}

// setBudget reads what the cutover may take.
func (s *warmVMware) setBudget() {
	verify := 0.0
	if s.checks.on {
		verify = max(1, round(float64((s.checks.regions+2)*s.checks.size)/40*1.5))
	}
	s.setTimes(verify*float64(len(s.data)), true)
}

func (s *warmVMware) roomFor(p diskPlan) error {
	need := map[string]int64{}
	for _, d := range s.data {
		need[d.kept.storage] += d.size
	}
	for _, storage := range p.only() {
		if err := s.hasRoom(storage, need[storage]); err != nil {
			return err
		}
	}
	return nil
}

func (s *warmVMware) readyLibrary() error {
	file, label, folder, err := migrations.OnNode(s.call(), s.conn, s.want.Node, s.node.at).Library(s.ctx, s.want.Library)
	if err != nil {
		return err
	}
	s.library = folder
	s.log(success, "VDDK preflight OK on Proxmox node (%s in %s)", label, folder)
	s.node.clearReaders(s.id)
	note, err := migrations.JudgeSource(s.v.APIVersion, file)
	if note != "" {
		s.log(warn, "%s", note)
	}
	return err
}

var hardwareForm = regexp.MustCompile(`^(?:vmx-)?(\d+)`)

// untrackable says why vSphere cannot tell which blocks of the machine change,
// or "".
func untrackable(version string, disks []hypervisors.Disk) string {
	if n, _ := strconv.Atoi(first(hardwareForm, version)); n < 7 {
		return "hardware version " + version + " is below vmx-07"
	}
	for _, d := range disks {
		if strings.Contains(d.Mode, "independent") {
			return "independent disk present"
		}
		if d.Sharing == "sharingMultiWriter" {
			return "multi-writer disk present"
		}
	}
	return ""
}

func (s *warmVMware) chooseWay() error {
	why := untrackable(s.m.Version, s.disks)
	if why == "" && s.m.Snapshots > 0 {
		why = "pre-existing snapshot"
	}
	if s.tracked = why == ""; !s.tracked {
		s.log(warn, "CBT unavailable (%s) — using checksum block-diff fallback (downtime scales with disk size)", why)
	}
	return nil
}

const (
	thinRoom  = 10 * gib
	thinShare = 0.1
	printTime = 30 * time.Second
)

// openPath finds the address of the host that the data comes from, and makes
// sure that the node reaches it.
func (s *warmVMware) openPath(host string) error {
	address, label, direct := host, host, !s.v.VCenter
	at, err := s.v.CopyInterfaces(s.ctx, s.want.VM)
	chosen := s.want.CopyAdapter
	switch {
	case err != nil && chosen != "":
		return fmt.Errorf("Could not read the VMkernel adapters of the source host to use %s: %w", chosen, err)
	case err != nil:
		s.log(warn, "Could not read the VMkernel adapters of the source host (%s); the copy uses the connection address %s", err, host)
	default:
		if localHost.MatchString(at.Host) {
			at.Host = host
		}
		if address, label, err = s.adapter(at, host, direct); err != nil {
			return err
		}
	}
	s.server = host
	vcenter := host
	if direct {
		s.server, vcenter = address, ""
	}
	ports, err := migrations.OnNode(s.call(), s.conn, s.want.Node, s.node.at).Reaches(s.ctx, address, vcenter, label)
	if err != nil {
		return err
	}
	through := ""
	if vcenter != "" {
		through = " (VDDK connects through the vCenter " + vcenter + ", reachable on 443)"
	}
	s.log(success, "Copy network: %s, port %s reachable from %s%s", label, ports, s.want.Node, through)
	stores, err := s.v.Room(s.ctx, s.m.Stores)
	if err != nil {
		s.log(warn, "Source datastore headroom not read (%s)", err)
	}
	for _, d := range stores {
		share := 0.0
		if d.Capacity > 0 {
			share = float64(d.Free) / float64(d.Capacity)
		}
		l, more := info, ""
		if d.Free < thinRoom || d.Capacity > 0 && share < thinShare {
			l, more = warn, ". The snapshot this migration holds grows with every guest write until the cutover, and other warm jobs on the same datastore each hold their own; if it fills up the guests stall. Free space or run fewer migrations at once."
		}
		s.log(l, `Source datastore "%s": %s GB free of %s GB (%.0f%%)%s`, d.Name, inGB(d.Free), inGB(d.Capacity), round(share*100), more)
	}
	return s.readPrint()
}

var localHost = regexp.MustCompile(`(?i)^localhost(\.localdomain)?$`)

// adapter picks the adapter of the host for the copy, and has a vCenter use it
// when the operator chose it.
func (s *warmVMware) adapter(at hypervisors.CopyInterfaces, host string, direct bool) (address, label string, err error) {
	chosen := s.want.CopyAdapter
	vmk, ok := migrations.Adapter(at, chosen)
	switch {
	case chosen != "" && !slices.ContainsFunc(at.Adapters, func(a hypervisors.VMK) bool { return a.Device == chosen }):
		return "", "", fmt.Errorf("VMkernel adapter %s no longer exists on %s; pick another adapter for the copy", chosen, at.Host)
	case chosen != "" && !ok:
		return "", "", fmt.Errorf("VMkernel adapter %s on %s has no IPv4 address; pick another adapter for the copy", chosen, at.Host)
	case !ok:
		s.log(warn, "The source host %s reports no addressed VMkernel adapter; the copy uses the connection address %s", at.Host, host)
		return host, host, nil
	}
	if !direct && chosen != "" {
		changes, err := s.v.CopyThrough(s.ctx, at, vmk.Device)
		for _, c := range changes {
			s.log(warn, "Source host %s: %s (host network setting, kept after the migration)", at.Host, c)
		}
		if err != nil {
			return "", "", err
		}
		if n := len(changes); n > 0 && strings.HasPrefix(changes[n-1], "tagged") {
			vmk.Services = append(vmk.Services, "vSphereBackupNFC")
		}
	}
	tags := ""
	if len(vmk.Services) > 0 {
		tags = " (" + strings.Join(vmk.Services, ", ") + ")"
	}
	return vmk.Address, fmt.Sprintf("%s %s%s on %s", vmk.Device, vmk.Address, tags, at.Host), nil
}

const printWait = 15 // seconds

var (
	printForm  = regexp.MustCompile(`(?i)Fingerprint=((?:[0-9A-F]{2}:){19}[0-9A-F]{2})\b`)
	printExit  = regexp.MustCompile(`(?m)^s_client-exit=(\d+)$`)
	unresolved = regexp.MustCompile(`(?i)BIO_lookup|not known|name resolution|No address associated`)
	refusedBy  = regexp.MustCompile(`(?i)refused`)
	noRoute    = regexp.MustCompile(`(?i)no route|unreachable`)
	tlsDetail  = regexp.MustCompile(`(?i)error|errno`)
	tlsPrefix  = regexp.MustCompile(`(?i)^[0-9A-F]+:error:[0-9A-F]+:`)
)

// readPrint reads the certificate that the library must expect.
func (s *warmVMware) readPrint() error {
	target := s.server + ":443"
	if strings.Contains(s.server, ":") {
		target = "[" + s.server + "]:443"
	}
	r := s.node.sh(fmt.Sprintf(`out=$(echo | timeout %d openssl s_client -connect %s 2>&1); rc=$?; printf '%%s\n' "$out" | openssl x509 -fingerprint -sha1 -noout 2>/dev/null || { echo "s_client-exit=$rc"; printf '%%s\n' "$out" | grep -iE 'error|errno|refused|unreachable|no route|lookup|not known|name resolution|no peer certificate' | head -n 5; }`, printWait, q(target)), printTime)
	if !r.Success && r.Output == "" {
		return fmt.Errorf("Could not read the TLS certificate of %s from the Proxmox node %s: %s", s.server, s.want.Node, cmp.Or(r.Error, "SSH command failed"))
	}
	if found := first(printForm, r.Output); found != "" {
		s.print = strings.ToUpper(found)
		return nil
	}
	return fmt.Errorf("Could not read the TLS certificate of %s:443 from the Proxmox node %s, which the VDDK needs to connect: %s", s.server, s.want.Node, whyNoPrint(r.Output, s.server))
}

func whyNoPrint(out, host string) string {
	switch {
	case first(printExit, out) == "124":
		return fmt.Sprintf("no answer from %[1]s on port 443 within %[2]d s: a firewall between the node and %[1]s drops the connection", host, printWait)
	case unresolved.MatchString(out):
		return "the node cannot resolve the name " + host + ": add it to the node's DNS or /etc/hosts"
	case refusedBy.MatchString(out):
		return fmt.Sprintf("%[1]s refused the connection on port 443: open the firewall from the node to %[1]s", host)
	case noRoute.MatchString(out):
		return "the node has no route to " + host + ": route the node to that network"
	}
	for _, line := range linesOf(out) {
		if tlsDetail.MatchString(line) {
			return "TLS handshake with " + host + ":443 failed (" + tlsPrefix.ReplaceAllString(line, "") + ")"
		}
	}
	return host + ":443 presented no certificate"
}

const trackedByUs = "CBT enabled on source"

func (s *warmVMware) track() error {
	if s.m.Tracking != nil && *s.m.Tracking {
		s.log(info, "CBT already enabled on source, left as is")
		return nil
	}
	err := s.v.Track(s.ctx, s.want.VM, true)
	if s.ours = err == nil || hypervisors.MaybeDone(err); err != nil {
		return err
	}
	s.log(success, trackedByUs)
	return nil
}

func (s *warmVMware) untrack() {
	if !s.ours || s.ctx.Err() != nil {
		return
	}
	s.ours = false
	if err := s.v.Track(s.ctx, s.want.VM, false); err != nil {
		s.log(warn, "Could not disable CBT on the source again: %s. It was off before the migration; switch it off in vSphere if you do not want it.", err)
		return
	}
	s.log(info, "CBT disabled on source again (it was off before the migration)")
}

func (s *warmVMware) machine(as fitting) machine {
	c, buses := s.want, make([]string, len(s.data))
	for i, d := range s.data {
		buses[i] = d.kept.bus
	}
	if as == withoutNew && s.windows {
		c, buses = c.oldChoices(buses)
	}
	m := c.fromVMware(s.m, s.disks, as == converted, buses)
	if as == asSource && s.system.name == "" {
		if line := s.want.described(); line != "" {
			s.log(info, "%s", line)
		}
		s.system = warmGuest{name: s.m.Name, efi: s.m.EFI, windows: s.windows, system: s.m.GuestOS, memory: s.m.MemoryMB, cards: cardsOf(m.nets, func(i int) []string {
			if i < len(s.m.NICs) && s.m.NICs[i].Slot != 0 {
				return []string{fmt.Sprintf("ens%d", s.m.NICs[i].Slot)}
			}
			return nil
		})}
	}
	return m
}

const (
	mergeWait     = 4 * time.Hour
	mergeEvery    = 5 * time.Second
	mergeRestart  = 5 * time.Minute
	lastMergeWait = 2 * time.Minute
	lastSnapTime  = 5 * time.Minute
	undoMergeTime = 10 * time.Minute
)

func (s *warmVMware) merging() bool {
	is, err := s.v.Merging(s.ctx, s.want.VM)
	return err == nil && is
}

// merge starts a merge that vSphere says is due.
func (s *warmVMware) merge(quiet bool) {
	if _, err := s.v.Merge(s.ctx, s.want.VM); err == nil {
		s.log(info, "Source flagged for disk consolidation: started Consolidate on it")
	} else if !quiet {
		s.log(info, "Consolidate not started on the source (%s); waiting for the merge vSphere is running", err)
	}
}

// awaitMerge lets vSphere finish the merge of an old snapshot, and reads the
// names of the disks again, which change with it.
func (s *warmVMware) awaitMerge(label string, most time.Duration) error {
	if !s.merging() {
		return nil
	}
	start := time.Now()
	restarted, cleared := start, false
	s.log(warn, "Source is still consolidating a previous snapshot; waiting before the %s pass (merging a multi-terabyte delta can take hours). Cancel the job if you would rather stop here.", label)
	s.merge(false)
	for !cleared && time.Since(start) < most {
		if !s.merging() {
			cleared = true
			break
		}
		if err := s.sleep(mergeEvery); err != nil {
			return err
		}
		if time.Since(restarted) >= mergeRestart {
			restarted = time.Now()
			if s.merging() {
				s.merge(true)
			}
		}
	}
	waited := round(time.Since(start).Seconds())
	if cleared {
		s.log(info, "Source finished consolidating after %.0fs; starting the %s pass", waited, label)
	} else {
		s.log(warn, "Source is STILL consolidating after %.0fs; starting the %s pass anyway — vCenter may reject the snapshot", waited, label)
	}
	fresh, err := s.v.Machine(s.ctx, s.want.VM)
	if err != nil {
		s.log(warn, "Could not read the source disks again after the consolidation (%s); keeping the paths read at planning time", err)
		return nil
	}
	for i := range s.disks {
		old := &s.disks[i]
		for _, d := range fresh.Disks {
			if d.Key == old.Key && d.File != "" && d.File != old.File {
				s.log(info, "Disk %d: the source now runs on %s (was %s before the consolidation)", i+1, d.File, old.File)
				old.File, old.Datastore, old.Path = d.File, d.Datastore, d.Path
			}
		}
	}
	return nil
}

// freeze makes a snapshot. One that vSphere made without telling is found by its
// name.
func (s *warmVMware) freeze(label string, within time.Duration) (string, error) {
	name := warmPrefix + "-" + label
	id, err := s.v.Snapshot(s.ctx, s.want.VM, name, "warm migration", false, within)
	if err == nil && id == "" {
		err = fmt.Errorf("CreateSnapshot (%s) returned no snapshot reference; a snapshot may have been created on the source — verify and remove it manually", name)
	}
	if err == nil {
		s.snaps = append(s.snaps, id)
		return id, nil
	}
	left, _ := s.v.SnapshotsNamed(s.ctx, s.want.VM, name)
	for _, snap := range left {
		if !slices.Contains(s.snaps, snap.ID) {
			s.snaps = append(s.snaps, snap.ID)
			s.log(warn, "CreateSnapshot (%s) failed, but the snapshot %s exists on the source — it is now tracked and will be cleaned up", label, snap.ID)
		}
	}
	return "", err
}

// thaw removes a snapshot. The clean-up tries again when that fails.
func (s *warmVMware) thaw(id string, within time.Duration) {
	if s.ctx.Err() != nil {
		return
	}
	if err := s.v.RemoveSnapshot(s.ctx, id, false, within); err != nil {
		s.log(warn, "Warning: warm snapshot %s was not confirmed removed (%s); vCenter may still be consolidating it — check the source VM", id, err)
	}
	s.snaps = slices.DeleteFunc(s.snaps, func(one string) bool { return one == id })
}

// reader opens a disk of a snapshot, or the disk itself without one.
func (s *warmVMware) reader(i int, tag, snapshot string, limited bool) (*reader, error) {
	d := s.disks[i]
	at := fmt.Sprintf("/tmp/proxcenter-vddk-%s-%s%d", s.id, tag, d.Key)
	r := &reader{n: s.node, sock: at + ".sock", secret: at + ".pw", what: "nbdkit-vddk"}
	rate := 0
	if limited {
		r.rate = s.govern(r.sock)
		rate = r.rate.rate
	}
	of := ""
	if snapshot != "" {
		of = "snapshot=" + q(snapshot) + " "
	}
	line := fmt.Sprintf("(umask 077; cat > %[1]s); fuser -k %[2]s 2>/dev/null; rm -f %[2]s %[3]s; nohup nbdkit -f -r -U %[2]s --filter=rate --filter=retry vddk retries=5 retry-delay=2 libdir=%[4]s server=%[5]s user=%[6]s password=+%[1]s thumbprint=%[7]s vm=moref=%[8]s transports=nbdssl:nbd %[9]sfile=%[10]s %[11]s > %[12]s 2>&1 & echo $!",
		q(r.secret), q(r.sock), q(rateFile(r.sock)), q(s.library), q(s.server), q(s.source.User), q(s.print), q(s.want.VM), of, q(d.File), rateArgs(r.sock, rate), q(r.logFile()))
	if err := r.open(line, s.source.Password); err != nil {
		return nil, err
	}
	return r, nil
}

func (s *warmVMware) copy(label string, p *pass, last bool) (int64, error) {
	merge, make, remove := mergeWait, time.Duration(0), time.Duration(0)
	if last {
		merge, make, remove = lastMergeWait, lastSnapTime, hypervisors.LastRemovalTime
	}
	if err := s.awaitMerge(label, merge); err != nil {
		return 0, err
	}
	snapshot, err := s.freeze(label, make)
	if err != nil {
		return 0, err
	}
	defer s.thaw(snapshot, remove)
	parts := map[int][]extent{}
	for i, d := range s.disks {
		if err := s.check(); err != nil {
			return 0, err
		}
		if parts[i], err = s.v.Changed(s.ctx, s.want.VM, snapshot, d.Key, cmp.Or(s.marks[d.Key], "*"), d.Size); err != nil {
			return 0, err
		}
		p.total += bytesOf(parts[i])
	}
	if err := s.begin(p); err != nil {
		return 0, err
	}
	for i := range s.disks {
		if err := s.set(p.status, fields{"current_step": p.step, "current_disk": i}); err != nil {
			return 0, err
		}
		if len(parts[i]) == 0 {
			continue
		}
		err := s.check()
		if err == nil {
			err = s.fillFrom(i, snapshot, parts[i], p, !last)
		}
		if err != nil {
			return 0, err
		}
		p.done += bytesOf(parts[i])
	}
	marks, err := s.v.ChangeIDs(s.ctx, snapshot)
	if err != nil {
		return 0, err
	}
	for _, d := range s.disks {
		if marks[d.Key] == "" {
			s.log(warn, "Warning: no changeId captured for disk %d after %s; the next pass will re-read its full allocated map", d.Key, label)
		}
		s.marks[d.Key] = marks[d.Key]
	}
	return p.done, nil
}

func (s *warmVMware) fillFrom(i int, snapshot string, parts []extent, p *pass, limited bool) error {
	r, err := s.reader(i, "", snapshot, limited)
	if err != nil {
		return err
	}
	defer r.close()
	return s.fill(i, r, parts, p)
}

func (s *warmVMware) whole(each func(int, *reader) error) error {
	snapshot, err := s.freeze("checksum", 0)
	if err != nil {
		return err
	}
	defer s.thaw(snapshot, hypervisors.LastRemovalTime)
	one := func(i int) error {
		r, err := s.reader(i, "", snapshot, true)
		if err != nil {
			return err
		}
		defer r.close()
		return each(i, r)
	}
	for i := range s.disks {
		if err := inTurn(s.check, func() error { return one(i) }); err != nil {
			return err
		}
	}
	return nil
}

func (s *warmVMware) live(i int) (*reader, error) { return s.reader(i, "vrfy-", "", false) }

func (s *warmVMware) shutdown() error { return s.v.Shutdown(s.ctx, s.want.VM) }

func (s *warmVMware) off() (bool, error) {
	power, err := s.v.PowerState(s.ctx, s.want.VM)
	return power == "poweredOff", err
}

func (s *warmVMware) halt() error { return s.v.PowerOff(s.ctx, s.want.VM) }

var toolsGone = regexp.MustCompile(`(?i)ToolsUnavailableFault|VMware Tools is not running`)

func (s *warmVMware) deaf(err error) bool { return toolsGone.MatchString(err.Error()) }

func (s *warmVMware) settled() {}

func (s *warmVMware) silence() {}

func (s *warmVMware) silenceTest(*node, string) {}

func (s *warmVMware) verify(i int) error { return s.verifyRegions(i) }

func (s *warmVMware) addresses() []hypervisors.StaticIP { return s.v.StaticIPs(s.ctx, s.want.VM) }

func (s *warmVMware) clean() {
	if s.node != nil {
		at := "/tmp/proxcenter-vddk-" + s.id + "-"
		s.node.sh(fmt.Sprintf(`pkill -f "[n]bdkit.*%[1]s" 2>/dev/null; rm -f %[1]s*`, at), 0)
	}
	if s.v == nil {
		return
	}
	for _, id := range s.snaps {
		_ = s.v.RemoveSnapshot(s.ctx, id, false, hypervisors.LastRemovalTime)
	}
	say := func(l level, text string) { s.log(l, "%s", text) }
	sweepVMware(s.ctx, s.v, s.want.VM, say)
	if s.merging() {
		mergeAfter(s.ctx, s.v, s.want.VM, undoMergeTime, "after the warm snapshot was removed", `; the next warm run of this VM starts the consolidation itself, or run "Consolidate" on the VM in vSphere`, say)
	}
}

// sweepVMware removes the snapshots of warm migrations from a machine, and says
// how many there were.
func sweepVMware(ctx context.Context, v *hypervisors.VSphere, vm string, say func(level, string)) (removed int) {
	left, err := v.SnapshotsNamed(ctx, vm, warmPrefix+"-")
	if err != nil {
		return 0
	}
	for _, s := range left {
		if err := v.RemoveSnapshot(ctx, s.ID, false, hypervisors.LastRemovalTime); err != nil {
			say(warn, fmt.Sprintf(`Leftover warm snapshot "%s" (%s) could not be confirmed removed (%s); remove it manually if it is still there`, s.Name, s.ID, err))
			continue
		}
		removed++
		say(warn, fmt.Sprintf(`Removed leftover warm snapshot "%s" (%s) from the source VM`, s.Name, s.ID))
	}
	return removed
}

// mergeAfter merges the disks of a machine whose snapshots are gone.
func mergeAfter(ctx context.Context, v *hypervisors.VSphere, vm string, within time.Duration, when, otherwise string, say func(level, string)) {
	task, err := v.Merge(ctx, vm)
	if err == nil {
		err = v.AwaitMerge(ctx, vm, task, within)
	}
	if err != nil {
		say(warn, fmt.Sprintf("Could not consolidate the source VM disks (%s)%s", err, otherwise))
		return
	}
	say(info, "Consolidated the source VM disks (vSphere flagged a pending merge "+when+")")
}
