package engine

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/migrations"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// warmXen copies a machine of a pool of XCP-ng or XenServer while it runs. The
// pool serves the blocks of a snapshot, and says which ones differ from an older
// snapshot, so the last one stays until the next round is over.
type warmXen struct {
	*warm
	x     *hypervisors.Xen
	pool  *hypervisors.XAPI
	about hypervisors.PoolInfo
	brand string
	stop  func() // ends the calls that keep the session alive
	ref   string // of the machine
	m     *hypervisors.XenMachine
	last  *hypervisors.XenSnapshot // what the target holds
	snaps []string                 // of this run that may still be there
	ours  []string                 // disks whose tracking this run turned on
}

func warmFromXen(w *warm) warmSource {
	w.words = warmWords{
		begin: "Warm migration (XAPI changed block tracking): planning", full: "Full copy (allocated blocks of a live snapshot)…",
		off:      "Source powered off (confirmed): applying final delta",
		checksum: "Checksum fallback: requesting clean guest shutdown of the source BEFORE the copy; the VM stays powered off until the migration completes (CBT unavailable)…",
		done:     "VirtIO drivers installed",
		goOn:     ": proceeding to final delta",
		scan:     "Disk %d: scanning source and target block checksums (%s GB); nothing is copied during this phase",
	}
	return &warmXen{warm: w, brand: "XCP-ng"}
}

func (s *warmXen) close() {
	if s.stop != nil {
		s.stop()
	}
	if s.x != nil {
		s.x.Close(s.ctx)
	}
}

func (s *warmXen) plan() (err error) {
	x, source, err := s.openXen()
	if err != nil {
		return err
	}
	s.x = x
	if s.pool = s.x.Pool(); s.pool == nil {
		return errors.New("Warm migration needs a direct XCP-ng pool connection; this connection goes through Xen Orchestra, which only supports offline migration")
	}
	s.log(success, "Authenticated to %s as %s", s.x.Address(), cmp.Or(source.User, "root"))
	found, err := s.pool.Info(s.ctx)
	if err == nil {
		s.about, s.brand = found, found.Product()
		if found.Version != "" {
			s.log(info, "Source pool: %s %s", s.brand, found.Version)
		}
		if why := found.TooOld(); why != "" {
			return errors.New(why)
		}
	}
	s.words.shutdown = "Cutover: requesting clean guest shutdown (" + s.brand + " VM Tools)…"
	s.stop = s.keepAlive(keepEvery, func() { s.x.KeepAlive(s.ctx) })
	if err := inTurn(s.openTarget, func() error { return s.openNode(nodessh.OpMigrateWarm) }); err != nil {
		return err
	}
	if s.ref, err = s.pool.Ref(s.ctx, s.want.VM); err != nil {
		return err
	}
	if s.m, err = s.x.Machine(s.ctx, s.want.VM); err != nil {
		return err
	}
	if len(s.m.Disks) == 0 {
		return errors.New("VM has no disks to migrate")
	}
	if s.m.TPM {
		s.log(warn, tpmWarning, "the pool keeps it")
	}
	for i, d := range s.m.Disks {
		s.data = append(s.data, warmDisk{key: d.Position, size: d.Size, kept: kept{index: i, storage: s.want.Storage}})
	}
	s.windows = s.m.Windows()
	s.setTimes(0, false)
	return inTurn(func() error { return s.planned(s.m.Name) }, s.onBlocks, s.ready, s.check)
}

func (s *warmXen) ready() error {
	if err := migrations.OnNode(s.call(), s.conn, s.want.Node, s.node.at).BlockTools(s.ctx); err != nil {
		return err
	}
	s.log(success, "NBD tooling preflight OK on Proxmox node")
	s.node.clearReaders(s.id)
	serves, err := s.pool.Serves(s.ctx)
	if err != nil {
		return err
	}
	if !serves {
		return fmt.Errorf("NBD is not enabled on any network of the %s pool. Run once on the pool master: xe network-param-add uuid=%s param-name=purpose param-key=nbd", s.brand, s.pool.ManagementNetwork(s.ctx))
	}
	why := s.about.UntrackedBecause(s.m.Disks)
	if s.tracked = why == ""; !s.tracked {
		s.log(warn, "CBT unavailable (%s); using checksum block-diff fallback (downtime scales with disk size)", why)
	}
	return nil
}

const trackedDisks = "CBT enabled on source disks"

func (s *warmXen) track() error {
	for _, d := range s.m.Disks {
		on, err := s.pool.Track(s.ctx, d.Ref)
		if on && (err == nil || hypervisors.MaybeDone(err)) {
			s.ours = append(s.ours, d.Ref)
		}
		if err != nil {
			return err
		}
	}
	if len(s.ours) == len(s.m.Disks) {
		s.log(success, trackedDisks)
	} else {
		s.log(success, "CBT enabled on %d of %d source disk(s), already on for the others (left as is)", len(s.ours), len(s.m.Disks))
	}
	return nil
}

func (s *warmXen) untrack() {
	if s.ctx.Err() != nil {
		return
	}
	for _, disk := range s.ours {
		if err := s.pool.Untrack(s.ctx, disk); err != nil {
			s.log(warn, "Could not disable CBT on source disk %s again: %s. It was off before the migration.", disk, err)
		}
	}
	s.ours = nil
}

func (s *warmXen) machine(as fitting) machine {
	m := s.want.fromXen(s.m, as == converted)
	if as == asSource && s.system.name == "" {
		s.system = warmGuest{name: s.m.Name, efi: s.m.EFI, windows: s.windows, system: s.m.System, memory: s.m.MemoryMB, cards: cardsOf(m.nets, func(i int) []string {
			if i < len(s.m.NICs) && digits.MatchString(s.m.NICs[i].Label) {
				return []string{"eth" + s.m.NICs[i].Label, "enX" + s.m.NICs[i].Label}
			}
			return nil
		})}
	}
	return m
}

func (s *warmXen) freeze(label string) (*hypervisors.XenSnapshot, error) {
	snap, err := s.pool.Snapshot(s.ctx, s.ref, warmPrefix+"-"+label, func() bool { return s.check() != nil })
	if err != nil {
		return nil, cmp.Or(s.check(), err)
	}
	s.snaps = append(s.snaps, snap.Ref)
	return snap, nil
}

func (s *warmXen) thaw(snap *hypervisors.XenSnapshot) {
	if snap == nil || s.ctx.Err() != nil {
		return
	}
	if err := s.pool.RemoveSnapshot(s.ctx, snap.Ref); err != nil {
		s.log(warn, "Warning: snapshot %s (%s) was not removed (%s); delete it on the %s pool", snap.Name, snap.ID, err, s.brand)
	}
	s.snaps = slices.DeleteFunc(s.snaps, func(ref string) bool { return ref == snap.Ref })
}

// reader opens a disk of the pool.
func (s *warmXen) reader(disk, tag string, limited bool) (*reader, error) {
	e, err := s.pool.Serve(s.ctx, disk)
	if err != nil {
		return nil, err
	}
	s.hide(e.Name)
	if strings.TrimSpace(e.Certificate) == "" {
		return nil, errors.New("VDI.get_nbd_info returned no host certificate; cannot pin the NBD TLS connection")
	}
	r := &reader{n: s.node, sock: "/tmp/proxcenter-xapi-" + s.id + "-" + tag + ".sock", what: "nbdkit nbd reader"}
	r.ca = r.sock + ".ca"
	rate := 0
	if limited {
		r.rate = s.govern(r.sock)
		rate = r.rate.rate
	}
	// The name of the export holds the session, so it comes as input.
	line := fmt.Sprintf(`IFS= read -r EXPORT; rm -rf %[1]s; (umask 077; mkdir -p %[1]s; printf '%%s\n' %[2]s > %[3]s; rm -f %[4]s; : > %[4]s); fuser -k %[5]s 2>/dev/null; rm -f %[5]s %[6]s; nohup nbdkit -f -r -U %[5]s --filter=rate nbd hostname=%[7]s port=%[8]s export="$EXPORT" tls=require tls-certificates=%[1]s %[9]s >> %[4]s 2>&1 & echo $!`,
		q(r.ca), q(e.Certificate), q(r.ca+"/ca-cert.pem"), q(r.logFile()), q(r.sock), q(rateFile(r.sock)), q(e.Address), q(fmt.Sprint(e.Port)), rateArgs(r.sock, rate))
	if err := r.open(line, e.Name+"\n"); err != nil {
		return nil, err
	}
	return r, nil
}

// blocks are the parts of a disk to copy, with the reader when one had to be
// opened to find them.
type blocks struct {
	ref   string
	parts []extent
	r     *reader
}

func (s *warmXen) copy(label string, p *pass, last bool) (_ int64, err error) {
	snap, err := s.freeze(label)
	if err != nil {
		return 0, err
	}
	all := make([]blocks, len(s.data))
	defer func() {
		for _, b := range all {
			if b.r != nil {
				b.r.close()
			}
		}
		// Without an older one, the clean-up after a failure removes it.
		if err != nil && s.last != nil {
			s.thaw(snap)
		}
	}()
	for i := range s.data {
		if err := s.check(); err != nil {
			return 0, err
		}
		if all[i], err = s.find(i, snap, label, !last); err != nil {
			return 0, err
		}
		p.total += bytesOf(all[i].parts)
	}
	if err := s.begin(p); err != nil {
		return 0, err
	}
	for i := range s.data {
		if err := inTurn(s.check, func() error { return s.set(p.status, fields{"current_step": p.step, "current_disk": i}) }); err != nil {
			return 0, err
		}
		b := &all[i]
		if len(b.parts) > 0 {
			if b.r == nil {
				if b.r, err = s.reader(b.ref, s.tag(label, i), !last); err != nil {
					return 0, err
				}
			}
			if err := s.fill(i, b.r, b.parts, p); err != nil {
				return 0, err
			}
			p.done += bytesOf(b.parts)
		}
		if b.r != nil {
			b.r.close()
			b.r = nil
		}
	}
	s.thaw(s.last)
	s.last = snap
	return p.done, nil
}

func (s *warmXen) tag(label string, i int) string { return fmt.Sprintf("%s-%d", label, s.data[i].key) }

// find asks the pool what changed since the last snapshot. When it does not
// know, all blocks that are in use are copied.
func (s *warmXen) find(i int, snap *hypervisors.XenSnapshot, label string, limited bool) (b blocks, err error) {
	d := s.m.Disks[i]
	now, ok := snap.Disk(d.Position)
	if !ok {
		return b, fmt.Errorf(`snapshot has no disk at position %d ("%s")`, d.Position, d.Label)
	}
	b.ref = now.Ref
	if s.last != nil {
		before, ok := s.last.Disk(d.Position)
		if !ok {
			return b, fmt.Errorf("previous snapshot has no disk at position %d", d.Position)
		}
		if b.parts, err = s.pool.Changed(s.ctx, before.Ref, now.Ref, d.Size); err == nil {
			return b, nil
		}
		s.log(warn, `Disk %d ("%s"): changed block list unavailable (%s); copying every allocated block of this snapshot instead`, d.Position, d.Label, err)
	}
	if b.r, err = s.reader(now.Ref, s.tag(label, i), limited); err != nil {
		return b, err
	}
	b.parts = b.r.allocated(d.Size)
	return b, nil
}

func (s *warmXen) whole(each func(int, *reader) error) error {
	snap, err := s.freeze("checksum")
	if err != nil {
		return err
	}
	defer s.thaw(snap)
	one := func(i int) error {
		d, ok := snap.Disk(s.data[i].key)
		if !ok {
			return fmt.Errorf("snapshot has no disk at position %d", s.data[i].key)
		}
		r, err := s.reader(d.Ref, s.tag("checksum", i), true)
		if err != nil {
			return err
		}
		defer r.close()
		return each(i, r)
	}
	for i := range s.data {
		if err := inTurn(s.check, func() error { return one(i) }); err != nil {
			return err
		}
	}
	return nil
}

func (s *warmXen) live(i int) (*reader, error) {
	return s.reader(s.m.Disks[i].Ref, s.tag("vrfy", i), false)
}

// verify compares the first block of a disk. It only tells what it finds.
func (s *warmXen) verify(i int) error {
	r, err := s.live(i)
	if err == nil {
		defer r.close()
		var both sync.WaitGroup
		var from, to string
		var failed, worse error
		hash := func(device string, sum *string, err *error) func() {
			return func() {
				got := s.node.sh(hashBlocks(device, sumBlock, 1), timeFor(sumBlock))
				if *sum = strings.TrimSpace(got.Output); !got.Success {
					*err = fmt.Errorf("block checksum scan failed on %s: %s", device, said(got))
				}
			}
		}
		both.Go(hash(r.device, &from, &failed))
		both.Go(hash(s.data[i].target.device, &to, &worse))
		both.Wait()
		switch err = cmp.Or(failed, worse); {
		case err != nil:
		case from == "" || to == "" || from == ofNothing:
			err = errors.New("a block could not be read")
		case from != to:
			s.log(warn, "Verify: disk %d first-block checksum differs (source vs target) — investigate before relying on the copy", i+1)
			return nil
		default:
			s.log(success, "Verify: disk %d sampled block matches", i+1)
			return nil
		}
	}
	if stopped := s.check(); stopped != nil {
		return stopped
	}
	s.log(warn, "Verify (sampled) skipped on disk %d: %s", i+1, err)
	return nil
}

func (s *warmXen) shutdown() error {
	return s.pool.Shutdown(s.ctx, s.ref, func() bool { return s.check() != nil })
}

func (s *warmXen) off() (bool, error) { return s.pool.Halted(s.ctx, s.ref) }

func (s *warmXen) halt() error { return s.pool.Halt(s.ctx, s.ref) }

func (s *warmXen) deaf(err error) bool {
	e := (*hypervisors.Error)(nil)
	return errors.As(err, &e) && e.Code == "VM_LACKS_FEATURE"
}

func (s *warmXen) settled() {
	s.thaw(s.last)
	s.last = nil
	s.untrack()
}

func (s *warmXen) addresses() []hypervisors.StaticIP { return nil }

// silence turns the drivers for Xen off, which stop a Windows elsewhere.
func (s *warmXen) silence() {
	if s.windows {
		s.log(info, "Windows guest: disabling the Xen PV drivers of the VM Tools on the boot disk…")
		s.node.silenceXen(s.data[0].target.device, "raw")
	}
}

func (s *warmXen) silenceTest(n *node, overlay string) {
	if s.windows {
		n.silenceXen(overlay, "qcow2")
	}
}

func (s *warmXen) clean() {
	if s.pool == nil {
		return
	}
	var failed []string
	stays := func(ref string, err error) {
		failed = append(failed, ref)
		s.log(warn, "Warning: could not remove warm snapshot %s: %s; delete it on the %s pool", ref, err, s.brand)
	}
	for _, ref := range s.snaps {
		if err := s.pool.RemoveSnapshot(s.ctx, ref); err != nil {
			stays(ref, err)
		}
	}
	if s.ref == "" {
		return
	}
	left, _ := s.pool.SnapshotsNamed(s.ctx, s.ref, warmPrefix+"-")
	for _, ref := range left {
		if slices.Contains(failed, ref) {
			continue
		}
		if err := s.pool.RemoveSnapshot(s.ctx, ref); err != nil {
			stays(ref, err)
		} else {
			s.log(warn, "Removed leftover warm snapshot %s from the source VM", ref)
		}
	}
}
