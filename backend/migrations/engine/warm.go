package engine

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// A warm migration copies a machine while it runs. After the full copy it copies
// what changed, again and again, until little is left. Then the source is shut
// down, the last changes are copied, and the target takes over. Where the source
// cannot tell what changed, it is shut down first and all blocks are compared.
//
// The source is only turned off for the cutover, and it is never turned on again
// or changed besides its snapshots and the tracking of its changes, which are
// put back.

// warm is a run of such a migration.
type warm struct {
	*job
	src   warmSource
	words warmWords
	data  []warmDisk

	new     machine // as it was created, for a guest without new drivers
	system  warmGuest
	windows bool
	tracked bool // the source tells what changed

	checks   checkSettings
	budget   budget
	floor    float64 // seconds that no cutover can be faster than
	held     holding
	toldRoom bool

	copied  int64
	started bool // the target ran, and may hold newer data than the source

	// Under the lock of the job.
	announced int // rate in the log
	copies    int // that read from the source now
}

// warmDisk is a disk of the source with its volume.
type warmDisk struct {
	key    int // the position or the device at the source
	size   int64
	kept   kept
	kind   string // type of the storage
	target *volume
}

// warmSource is what differs between VMware and a pool.
type warmSource interface {
	// plan signs in and finds the disks. It changes nothing.
	plan() error
	// track has the source remember what changes.
	track() error
	// machine is the target, for what the guest can drive.
	machine(as fitting) machine
	// copy makes one round of copies of what changed since the last one that
	// succeeded. last says that the source is off.
	copy(label string, p *pass, last bool) (int64, error)
	// whole copies nothing. It gives what the source holds now to a function,
	// disk by disk.
	whole(each func(i int, r *reader) error) error
	// live reads a disk of the source, which is off.
	live(i int) (*reader, error)

	shutdown() error
	off() (bool, error)
	halt() error
	deaf(err error) bool // the guest cannot be asked to shut down

	// verify compares a disk with its copy.
	verify(i int) error
	// silence keeps drivers for the source from stopping the guest.
	silence()
	silenceTest(n *node, overlay string)
	// settled comes after the last round.
	settled()
	// addresses are those that someone set by hand in a Windows.
	addresses() []hypervisors.StaticIP
	// clean removes what the run left at the source after a failure.
	clean()
	// untrack puts the tracking of changes back as it was.
	untrack()
	close()
}

// fitting is what the guest can drive.
type fitting int

const (
	asSource   fitting = iota // what the operator chose, for a guest as it is
	converted                 // it has the drivers of Proxmox
	withoutNew                // it could not get them
)

// warmWords are the texts that differ between the sources.
type warmWords struct {
	begin, full, shutdown, off, checksum, done string
	goOn                                       string // after "Operator requested cutover"
	scan                                       string // for a disk of some GB
	long                                       bool   // some lines tell more
}

const (
	warmPrefix = "proxcenter-warm"
	sameSource = "A warm migration is already running for this source VM. Wait for it to finish or cancel it before starting another."
	emptyTPM   = `Empty TPM 2.0 state created on "%s" (tpmstate0): the guest keeps a TPM device, with fresh keys`
)

func runWarm(j *job, open func(*warm) warmSource) error {
	w := &warm{job: j, checks: j.checkSettings()}
	w.src = open(w)
	machine, mine := j.want.Source+":"+j.want.VM, false
	err := w.guard(func() error {
		if err := w.set("planning", nil); err != nil {
			return err
		}
		w.step("planning", "Planning")
		w.log(info, "%s", w.words.begin)
		for told := false; ; told = true {
			by := w.takeSource(machine, reading)
			if mine = by == ""; mine {
				break
			}
			if by != cleaning {
				return errors.New(sameSource)
			}
			if !told {
				w.log(info, "Waiting for the clean-up of the source VM after an interrupted migration")
			}
			if err := w.sleep(time.Second); err != nil {
				return err
			}
		}
		return w.run()
	})
	if err != nil && w.failedWarm(err) {
		w.undo()
	}
	w.src.close()
	if mine {
		w.leaveSource(machine)
	}
	return err
}

// failedWarm is failed, in the words of a warm migration.
func (w *warm) failedWarm(err error) bool {
	if w.ctx.Err() != nil {
		return false
	}
	status, text := "failed", w.clean(err.Error())
	if w.check() != nil {
		status = "cancelled"
	}
	if _, err := w.DB.Exec(w.ctx, `UPDATE migration_jobs SET status = $2, current_step = $2, error = $3, hold_idle_at = NULL, updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1 AND status NOT IN ('completed', 'failed')`, w.id, status, text); err != nil {
		w.Log.Error("cannot write the end of a migration", "job", w.id, "error", err)
	}
	w.log(bad, "Warm migration failed: %s", text)
	return true
}

// undo removes what the run made, except a whole copy, which is worth keeping
// when the source is off already.
func (w *warm) undo() {
	w.src.clean()
	remove := w.check() != nil && w.signal().RemovesTarget && !w.started
	if w.node != nil {
		w.release(remove)
	}
	w.removeMachine(remove)
	w.src.untrack()
}

func (w *warm) unmapAll() {
	for _, v := range w.disks {
		if v.mapped && v.device != "" && w.node.sh("rbd unmap "+q(v.device)+" 2>/dev/null", 0).Success {
			v.mapped = false
		}
	}
}

func (w *warm) release(copies bool) {
	w.unmapAll()
	for _, v := range w.disks {
		if v.id == "" || v.attached || v.copied && !copies {
			continue
		}
		r := w.node.sh("pvesm free "+q(v.id)+" 2>/dev/null", freeTime)
		switch {
		case !r.Success:
			w.log(warn, "Could not remove target volume %s (%s): remove it from the storage", v.id, strings.TrimSpace(cmp.Or(said(r), "pvesm free failed")))
		case v.copied:
			w.log(warn, "Removed target volume %s, as asked when cancelling", v.id)
		}
	}
	for _, v := range w.disks {
		if v.id != "" && v.copied && !v.attached && !copies {
			w.log(warn, "Kept target volume %s: it holds a completed copy of the source disk. Remove it manually from the storage if you do not want it.", v.id)
		}
	}
}

func (w *warm) removeMachine(copies bool) {
	if !w.made {
		return
	}
	byHand := fmt.Sprintf("'qm destroy %d --purge --destroy-unreferenced-disks'", w.vmid)
	switch {
	case w.started:
		w.log(warn, "Kept target VM %d: it was started and can hold newer data than the source. Remove it with %s if you do not want it.", w.vmid, byHand)
		return
	case w.holdsCopy() && !copies:
		w.log(warn, "Kept target VM %d: it holds a completed copy of the source disk. Remove it with %s if you do not want it.", w.vmid, byHand)
		return
	}
	note, err := w.remove(w.vmid)
	switch {
	case gone(err), w.ctx.Err() != nil:
	case err != nil:
		w.log(warn, "Could not remove target VM %d: %s. Remove it with %s before retrying with the same VMID.", w.vmid, err, byHand)
	case w.holdsCopy():
		w.log(warn, "Removed target VM %d and the copy it held, as asked when cancelling%s", w.vmid, note)
	default:
		w.log(warn, "Removed target VM %d created by this migration%s", w.vmid, note)
	}
}

var goneForm = regexp.MustCompile(`(?i)does not exist`)

func gone(err error) bool { return err != nil && goneForm.MatchString(err.Error()) }

func (w *warm) run() error {
	if err := inTurn(w.src.plan, w.check, w.prepare); err != nil {
		return err
	}
	way := w.byChanges
	if !w.tracked {
		way = w.bySums
	}
	return inTurn(way, w.verifyAll, w.handOver)
}

func (w *warm) bytes() (sum int64) {
	for _, d := range w.data {
		sum += d.size
	}
	return sum
}

// planned writes what is migrated on the row.
func (w *warm) planned(name string) error {
	return w.set("planning", fields{"source_vm_name": name, "total_disks": len(w.data), "total_bytes": w.bytes()})
}

// onBlocks makes sure that the storages of the disks hold block devices.
func (w *warm) onBlocks() error {
	kinds := map[string]string{}
	var all []string
	for _, d := range w.data {
		if !slices.Contains(all, d.kept.storage) {
			all = append(all, d.kept.storage)
		}
	}
	for _, storage := range all {
		c, err := proxmox.Get[struct {
			Type string `json:"type"`
		}](w.ctx, w.Proxmox, w.conn, "/storage/"+proxmox.Escape(storage))
		if err != nil {
			return err
		}
		if kinds[storage] = c.Type; !fileStorages[cmp.Or(c.Type, "dir")] {
			continue
		}
		holds := ""
		if len(all) > 1 {
			for _, d := range w.data {
				if d.kept.storage == storage {
					holds += fmt.Sprintf(", disk %d", d.kept.index+1)
				}
			}
			holds = " and would hold " + strings.TrimPrefix(holds, ", ")
		}
		return fmt.Errorf(`Warm migration requires a block-storage target (LVM/LVM-thin/ZFS/Ceph RBD); "%s" is file-based (%s)%s. Pick a block storage or use a cold migration.`, storage, cmp.Or(c.Type, "undefined"), holds)
	}
	for i := range w.data {
		w.data[i].kind = kinds[w.data[i].kept.storage]
	}
	return nil
}

// setTimes works out what a cutover may take, and what it takes at least. verify
// is for the check of the disks, which counts for the least when all is set.
func (w *warm) setTimes(verify float64, all bool) {
	if w.want.Convert == nil || *w.want.Convert {
		verify += convertGuess
	}
	w.floor = shutdownTime + guestBoot
	w.budget = budget{allowed: cmp.Or(w.want.Downtime, usualBudget), fixed: w.floor + verify, passes: usualPasses, manual: w.want.Cutover == "manual"}
	if all {
		w.floor += verify
	}
}

// hasRoom makes sure that a storage has room for some bytes.
func (w *warm) hasRoom(storage string, need int64) error {
	s, err := proxmox.Get[struct {
		Free any `json:"avail"`
	}](w.ctx, w.Proxmox, w.conn, w.onNode()+"/storage/"+proxmox.Escape(storage)+"/status")
	if err != nil {
		return fmt.Errorf(`Cannot read free space on "%s" (node %s): %w`, storage, w.want.Node, err)
	}
	free, _ := loose.Numeric(s.Free)
	if free < float64(need)*margin {
		return fmt.Errorf(`Insufficient disk space on "%s": %s GB free, need %s GB plus a 10%% margin. Free up space or pick another storage.`, storage, inGB(int64(max(free, 0))), inGB(need))
	}
	w.log(info, `Target storage "%s": %s GB free, need %s GB`, storage, inGB(int64(free)), inGB(need))
	return nil
}

const freshNumbers = 5

// prepare makes the target with empty volumes.
func (w *warm) prepare() error {
	if err := w.set("enabling_cbt", nil); err != nil {
		return err
	}
	w.step("prepare", "Preparing the source and the target")
	if w.tracked {
		if err := w.src.track(); err != nil {
			return err
		}
	}
	w.new = w.src.machine(asSource)
	for try := 1; ; try++ {
		if w.vmid = w.want.VMID; w.vmid == 0 {
			var err error
			if w.vmid, err = w.numbers.reserve(w.ctx, w.want.Target, w.id, w.nextID); err != nil {
				return err
			}
		}
		if err := w.check(); err != nil {
			return err
		}
		err := w.create(w.new.form(w.vmid))
		if err == nil {
			break
		}
		if w.made || w.want.VMID != 0 || try >= freshNumbers || !strings.Contains(strings.ToLower(err.Error()), "already exists") {
			return err
		}
		w.log(info, "VM %d was created on the cluster meanwhile (%s); taking a fresh id", w.vmid, err)
	}
	if err := w.set("enabling_cbt", fields{"target_vmid": w.vmid}); err != nil {
		return err
	}
	cards := ""
	if w.words.long {
		cards = fmt.Sprintf(" (%d NIC(s))", len(w.new.nets))
	}
	w.log(success, "Target VM %d created on %s%s", w.vmid, w.want.Node, cards)
	if w.new.tpm != "" {
		w.log(info, emptyTPM, w.want.Storage)
	}
	return w.provision()
}

// Storage that reads as zeros where nothing was written. Any other one shows
// what a deleted disk left there, so it must be zeroed first.
var readsZeros = []string{"lvmthin", "zfspool", "zfs", "rbd"}

func (w *warm) provision() error {
	config, err := w.config()
	if err != nil {
		return err
	}
	if err := w.set("preparing_disks", nil); err != nil {
		return err
	}
	z := &zeroing{w: w, rate: w.zeroRate()}
	for _, d := range w.data {
		if !slices.Contains(readsZeros, d.kind) {
			z.total += d.size
		}
	}
	quiet := *w.node
	quiet.quiet = true
	for i := range w.data {
		if err := w.check(); err != nil {
			return err
		}
		d := &w.data[i]
		if d.target, err = quiet.allocate(d.kept.storage, w.disks.nextDisk(config, w.vmid), d.size); err != nil {
			return err
		}
		if slices.Contains(readsZeros, d.kind) {
			// A discard that goes on would empty what the copy writes.
			if r := w.node.sh("blkdiscard "+q(d.target.device)+" 2>/dev/null || true", timeFor(d.size)); !r.Success {
				return fmt.Errorf("Nobody knows whether %s is still being emptied, so nothing is copied to it: %s", d.target.id, said(r))
			}
		} else if err := z.disk(i, d.target.device, d.size); err != nil {
			return err
		}
		w.log(info, "Disk %d: target %s → %s (%s GB)", i+1, d.target.id, d.target.device, inGB(d.size))
	}
	return nil
}

// zeroRate is how fast thick volumes may be zeroed, in MiB a second: the lower
// of what the operator chose and the limit of the cluster. 0 is no limit.
func (w *warm) zeroRate() int {
	var cluster *int
	if err := w.DB.QueryRow(w.ctx, `SELECT "warmZeroRateLimitMBps" FROM "Connection" WHERE id = $1`, w.want.Target).Scan(&cluster); err != nil {
		cluster = nil
	}
	own, all := 0, 0
	if w.want.ZeroRate != nil {
		own = max(*w.want.ZeroRate, 0)
	}
	if cluster != nil {
		all = max(*cluster, 0)
	}
	if own == 0 || all == 0 {
		return own + all
	}
	return min(own, all)
}

// speedOf is how fast bytes were copied since a moment, in bytes a second.
func speedOf(bytes int64, start time.Time) float64 {
	return float64(bytes) / max(1, time.Since(start).Seconds())
}

func inMBs(speed float64) string { return fixed(speed/mib, 0) + " MB/s" }

// begin writes that a pass starts, once its size is known.
func (w *warm) begin(p *pass) error {
	p.last = p.from
	return w.set(p.status, fields{"current_step": p.step, "progress": p.from, "total_bytes": p.total, "bytes_transferred": 0})
}

// fill copies parts of the disk i from a reader.
func (w *warm) fill(i int, r *reader, parts []extent, p *pass) error {
	return r.explain(w.transfer(r.device, w.data[i].target.device, parts, w.data[i].size, "block apply failed", i, p))
}

// byChanges copies while the source runs, and cuts over.
func (w *warm) byChanges() error {
	if short := w.shortage(); short != "" {
		w.log(warn, "%s. The copy starts anyway, but the cutover will not stop the source VM until there is room there", short)
	}
	if err := w.set("full_copy", fields{"progress": 10}); err != nil {
		return err
	}
	w.step("full_copy", "Full copy")
	w.log(info, "%s", w.words.full)
	start := time.Now()
	full, err := w.src.copy("full", &pass{status: "full_copy", step: "full_copy", from: 10, to: 80}, false)
	if err != nil {
		return err
	}
	w.copied = full
	w.disksCopied()
	speed := speedOf(full, start)
	if err := w.set("full_copy", fields{"progress": 80, "bytes_transferred": full, "transfer_speed": inMBs(speed)}); err != nil {
		return err
	}
	w.log(success, "Full copy done: %s GB at %s", fixed(float64(full)/gib, 2), inMBs(speed))
	if w.budget.manual {
		w.log(info, `Manual cutover: replication will keep running, with a sync every %s, and the migration will wait for you. Click "Cutover now" when your window opens.`, spellInterval(w.interval(w.want.Interval)))
	}
	w.step("delta", "Delta sync")
	asked, last, err := w.converge(speed)
	if err != nil {
		return err
	}
	if asked {
		if err := w.set("cutover", fields{"current_step": "catch_up"}); err != nil {
			return err
		}
		bytes, err := w.catchUp(last, func() (int64, error) {
			return w.src.copy("catchup", &pass{status: "cutover", step: "catch_up", from: 94, to: 95}, false)
		})
		if err != nil {
			return err
		}
		w.copied += bytes
	}
	if err := w.set("cutover", fields{"progress": 95}); err != nil {
		return err
	}
	w.step("cutover", "Cutover")
	w.system.static = w.staticIPs()
	if err := w.powerOff(w.words.shutdown, "cutover"); err != nil {
		return err
	}
	w.log(success, "%s", w.words.off)
	bytes, err := w.src.copy("cutover", &pass{status: "cutover", step: "cutover", from: 95, to: 98}, true)
	if err != nil {
		return err
	}
	w.copied += bytes
	w.src.settled()
	return nil
}

// converge copies what changed until the cutover may come. asked is true when
// the operator wants it, and last is when the last copy ended.
func (w *warm) converge(full float64) (asked bool, last time.Time, err error) {
	speed, passes, more := full, 0, 0 // more are those that do not count
	proceed := func() (bool, error) {
		may, err := w.mayCutOver(true)
		if may {
			w.log(info, "Operator requested cutover%s", w.words.goOn)
		}
		return may, err
	}
	for {
		if err := w.check(); err != nil {
			return false, last, err
		}
		if w.cutover() {
			if may, err := proceed(); may || err != nil {
				return may, last, err
			}
		}
		n := passes + more + 1
		p := &pass{status: "delta_sync", step: fmt.Sprintf("delta_%d", n), from: 88, to: 90}
		if !w.budget.manual {
			p.from, p.to = int(round(80+15*float64(passes)/float64(w.budget.passes))), int(round(80+15*float64(passes+1)/float64(w.budget.passes)))
		}
		start := time.Now()
		if err := w.set("delta_sync", fields{"current_step": p.step}); err != nil {
			return false, last, err
		}
		bytes, cut, err := w.again(fmt.Sprintf("Delta pass %d", n), func() (int64, error) {
			return w.src.copy(fmt.Sprintf("delta-%d", n), &pass{status: p.status, step: p.step, from: p.from, to: p.to}, false)
		})
		if err != nil {
			return false, last, err
		}
		if cut {
			if may, err := proceed(); may || err != nil {
				return may, last, err
			}
			continue
		}
		w.copied += bytes
		last = time.Now()
		took := max(1, time.Since(start).Seconds())
		if bytes > 0 {
			speed = float64(bytes) / took
		}
		w.log(info, "Delta pass %d: %s MB", n, fixed(float64(bytes)/mib, 1))
		next, down := w.budget.decide(passes, bytes, speed)
		if err := w.set("delta_sync", fields{"current_step": p.step, "projected_downtime_sec": down, "progress": p.to}); err != nil {
			return false, last, err
		}
		switch next {
		case cutOverNow:
			if may, err := w.mayCutOver(false); may || err != nil {
				return false, last, err
			}
			more++
			continue
		case askOperator:
			if err := w.gate(down); err != nil {
				return false, last, err
			}
			if may, err := w.mayCutOver(true); may || err != nil {
				return may, last, err
			}
			more++
			continue
		}
		if w.budget.manual {
			cut, err := w.hold(lap{took, bytes, full})
			if err != nil {
				return false, last, err
			}
			if cut {
				if may, err := proceed(); may || err != nil {
					return may, last, err
				}
			}
		}
		passes++
	}
}

func (w *warm) staticIPs() []hypervisors.StaticIP {
	if !w.windows {
		return nil
	}
	ips := w.src.addresses()
	var all []string
	for _, ip := range ips {
		all = append(all, fmt.Sprintf("%s (%s/%d)", ip.MAC, ip.Address, ip.Prefix))
	}
	if all != nil {
		w.log(info, "Guest network: static IPv4 configuration read from VMware Tools for %s", strings.Join(all, ", "))
	}
	return ips
}

const sumBlock = 256 * mib

// bySums turns the source off first, and copies the blocks that differ.
func (w *warm) bySums() error {
	if err := w.set("full_copy", fields{"current_step": "source_shutdown", "progress": 10}); err != nil {
		return err
	}
	w.step("full_copy", "Full copy (checksum, source powered off)")
	if short := w.shortage(); short != "" {
		return fmt.Errorf("%s. The source VM was not stopped: free up space there and start the migration again, or migrate without the guest conversion", short)
	}
	w.system.static = w.staticIPs()
	if err := w.powerOff(w.words.checksum, "full_copy"); err != nil {
		return err
	}
	if err := w.set("full_copy", fields{"progress": 10}); err != nil {
		return err
	}
	err := w.src.whole(func(i int, r *reader) error {
		d, each := w.data[i], 70/float64(len(w.data))
		from := 10 + each*float64(i)
		scanned, end := from+0.3*each, 10+each*float64(i+1)
		w.log(info, w.words.scan, i+1, inGB(d.size))
		var mu sync.Mutex
		var flushes sync.WaitGroup
		said := time.Time{}
		parts, err := w.differing(r.device, d.target.device, sumBlock, d.size, func(done, total int64) {
			mu.Lock()
			defer mu.Unlock()
			if time.Since(said) < sayEvery {
				return
			}
			said = time.Now()
			share := float64(done) / float64(total)
			flushes.Go(func() {
				if w.set("full_copy", fields{"current_disk": i, "progress": int(round(from + (scanned-from)*share)), "transfer_speed": nil}) == nil && w.words.long {
					w.log(info, "Disk %d: checksum scan %.0f%% (reading source and target)", i+1, round(share*100))
				}
			})
		})
		flushes.Wait()
		if err != nil {
			return r.explain(err)
		}
		p := &pass{status: "full_copy", step: "full_copy", from: int(round(scanned)), to: int(round(end)), last: int(round(scanned)), total: bytesOf(parts)}
		if err := w.transfer(r.device, d.target.device, parts, d.size, "checksum apply failed", i, p); err != nil {
			return r.explain(err)
		}
		w.copied += p.total
		return nil
	})
	if err != nil {
		return err
	}
	w.disksCopied()
	return nil
}

func (w *warm) verifyAll() error {
	if err := w.set("verify", fields{"progress": 98}); err != nil {
		return err
	}
	w.step("verify", "Integrity check")
	for i := range w.data {
		if err := inTurn(w.check, func() error { return w.src.verify(i) }); err != nil {
			return err
		}
	}
	return w.check()
}

// verifyRegions compares some regions of a disk, and ends the migration when
// they differ.
func (w *warm) verifyRegions(i int) error {
	if !w.checks.on {
		w.log(warn, "Integrity check disabled on the target cluster (Settings > Connections > Migrations tab): disk %d is handed over unverified", i+1)
		return nil
	}
	r, err := w.src.live(i)
	if err != nil {
		return cmp.Or(w.check(), fmt.Errorf("Integrity check could not open the source disk %d for verification: %w. The copied volumes are kept; retry once the source is reachable, or disable the check on the target cluster (Settings > Connections > Migrations tab).", i+1, err))
	}
	defer r.close()
	from := raw(r.device)
	return w.node.verify(w.checks, i, w.data[i].size, &from, raw(w.data[i].target.device), "", 0)
}

func (w *warm) devices() []string {
	out := make([]string, len(w.data))
	for i, d := range w.data {
		out[i] = d.target.device
	}
	return out
}

func (w *warm) driveOptions(i int, slot string) string {
	return w.want.driveOptions(slot, w.data[i].kind, w.data[i].kept.options)
}

// handOver converts the guest, gives the disks to the target and starts it.
func (w *warm) handOver() error {
	boots, done, changed := w.new, false, false
	if w.wantsConversion() {
		if err := w.set("verify", fields{"current_step": "guest_conversion", "progress": 98}); err != nil {
			return err
		}
		w.step("conversion", "Guest conversion")
		o, err := w.node.convert(w.system, w.devices(), nil, w.check)
		if err != nil {
			return err
		}
		if done = o.ok; done {
			boots, changed = w.src.machine(converted), true
			w.log(success, "%s", fmt.Sprintf("Guest converted in %ds%s: %s; the target boots from VirtIO SCSI with VirtIO NICs", o.seconds, inBrackets(o.system), w.words.done))
			for _, n := range o.notes {
				w.log(n.level, "%s", n.text)
			}
		} else {
			l, text := o.failure()
			w.log(l, "%s", text)
			other := w.src.machine(withoutNew)
			if changes := other.changes(w.new); changes != nil {
				boots, changed = other, true
				w.log(warn, "The VirtIO hardware chosen for this guest needs the drivers the conversion did not install, so it is replaced by hardware Windows has drivers for: %s", strings.Join(changes, ", "))
			}
		}
	} else {
		w.log(info, "Guest conversion not requested for this cutover: the guest keeps the hardware it boots on without new drivers")
	}
	w.src.silence()
	if w.windows && !done {
		if unseen := boots.virtio(); unseen != nil {
			w.log(warn, "Windows has no VirtIO driver yet and does not see %s: install virtio-win-guest-tools.exe from the VirtIO ISO in the guest", strings.Join(unseen, ", "))
		}
		var ips []string
		for _, ip := range w.system.static {
			ips = append(ips, fmt.Sprintf("%s/%d", ip.Address, ip.Prefix))
		}
		if ips != nil {
			w.log(warn, "Guest network: Windows sees a new network adapter on Proxmox and the guest was not converted, so its static IPv4 configuration (%s) must be set again from the console", strings.Join(ips, ", "))
		}
	}
	if err := w.check(); err != nil {
		return err
	}
	w.step("finish", "Attach and start")
	w.unmapAll()
	if err := w.attachAll(boots, changed); err != nil {
		return err
	}
	if w.want.Start {
		w.started = true // also when the answer is lost
		w.job.start("Target VM started")
	}
	if err := w.toQCOW2(); err != nil {
		return err
	}
	w.src.untrack()
	if err := w.set("completed", fields{"progress": 100, "bytes_transferred": w.copied, "total_bytes": w.bytes(), "completed_at": now()}); err != nil {
		return err
	}
	w.log(success, "Warm migration complete")
	return nil
}

func inBrackets(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}

// attachAll gives all volumes to the target at once.
func (w *warm) attachAll(m machine, changed bool) error {
	w.log(info, "Attaching target disks…")
	var f form
	for i, d := range w.data {
		f = append(f, [2]string{m.slots[i], d.target.id + w.driveOptions(i, m.slots[i])})
	}
	f = append(f, [2]string{"boot", "order=" + m.boot})
	if changed {
		for i, n := range m.nets {
			f = append(f, [2]string{"net" + strconv.Itoa(i), n})
		}
	}
	if err := w.configure(f); err != nil {
		if err = w.settled(m.slots[0], w.data[0].target.id, err); err != nil {
			return fmt.Errorf("FATAL: could not attach target disks at cutover: %w", err)
		}
	}
	for _, v := range w.disks {
		v.attached = true
	}
	w.log(success, "Attached %d disk(s) as %s; boot order %s", len(w.data), strings.Join(m.slots, ", "), m.boot)
	return nil
}

// virtio are the devices that a guest without new drivers does not see.
func (m machine) virtio() (out []string) {
	for _, s := range m.slots {
		if strings.HasPrefix(s, "scsi") {
			out = append(out, s)
		}
	}
	for i, n := range m.nets {
		if strings.HasPrefix(n, "virtio,") {
			out = append(out, "net"+strconv.Itoa(i))
		}
	}
	return out
}

// changes words how the hardware differs from another machine.
func (m machine) changes(from machine) (out []string) {
	for i, s := range from.slots {
		if letters.FindString(s) != letters.FindString(m.slots[i]) {
			out = append(out, fmt.Sprintf("Disk %d %s → %s", i+1, s, m.slots[i]))
		}
	}
	model := func(net string) string { kind, _, _ := strings.Cut(net, ","); return kind }
	for i, n := range from.nets {
		if model(n) != model(m.nets[i]) {
			out = append(out, fmt.Sprintf("net%d %s → %s", i, model(n), model(m.nets[i])))
		}
	}
	return out
}

// oldChoices leaves out the choices that need new drivers.
func (c Choices) oldChoices(buses []string) (Choices, []string) {
	c.Cards, buses = slices.Clone(c.Cards), slices.Clone(buses)
	for i := range c.Cards {
		if c.Cards[i].Model == "virtio" {
			c.Cards[i].Model = ""
		}
	}
	for i := range buses {
		if buses[i] == "scsi" {
			buses[i] = ""
		}
	}
	return c, buses
}
