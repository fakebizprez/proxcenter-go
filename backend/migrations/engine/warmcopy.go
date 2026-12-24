package engine

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/migrations"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// How the blocks of a machine that runs get to the node: nbdkit serves a disk of
// the source on a socket, the kernel makes a device of it, and dd copies parts
// of that device to the volume.

type extent = hypervisors.Extent

const (
	copyAlign = mib // whole parts of this size are copied
	copyBlock = 4 * mib
	copyTime  = 12 * time.Hour // and a second for each MiB
	copyQuiet = 10 * time.Minute
)

func timeFor(bytes int64) time.Duration {
	return copyTime + time.Duration((max(bytes, 0)+mib-1)/mib)*time.Second
}

// aligned makes whole blocks of parts, in order and without overlaps.
func aligned(parts []extent, size int64) []extent {
	var all, out []extent
	for _, e := range parts {
		from := max(e.Offset, 0) / copyAlign * copyAlign
		to := min((e.Offset+e.Length+copyAlign-1)/copyAlign*copyAlign, size)
		if to > from {
			all = append(all, extent{Offset: from, Length: to - from})
		}
	}
	slices.SortStableFunc(all, func(a, b extent) int { return cmp.Compare(a.Offset, b.Offset) })
	for _, e := range all {
		if n := len(out); n > 0 && e.Offset <= out[n-1].Offset+out[n-1].Length {
			out[n-1].Length = max(out[n-1].Length, e.Offset+e.Length-out[n-1].Offset)
			continue
		}
		out = append(out, e)
	}
	return out
}

func bytesOf(parts []extent) (sum int64) {
	for _, e := range parts {
		sum += e.Length
	}
	return sum
}

type copyScript struct {
	text  string
	bytes int64
}

const longestScript = 96 * kib // a longer one does not fit in a command

// copyScripts are the commands that copy parts of a device to another.
func copyScripts(from, to string, parts []extent, size int64) (out []copyScript) {
	const head = "set -e"
	one := copyScript{text: head}
	for _, e := range aligned(parts, size) {
		line := fmt.Sprintf("\ndd if=%s of=%s bs=%d iflag=skip_bytes,count_bytes oflag=seek_bytes,direct conv=notrunc status=progress skip=%d count=%d seek=%[4]d 2>&1", q(from), q(to), copyBlock, e.Offset, e.Length)
		if one.bytes > 0 && len(one.text)+len(line) > longestScript {
			out = append(out, one)
			one = copyScript{text: head}
		}
		one.text += line
		one.bytes += e.Length
	}
	if one.bytes > 0 {
		out = append(out, one)
	}
	return out
}

// meter adds up what one dd after another says that it copied.
type meter struct {
	rest          string // the end of the output, which may be half a message
	whole, latest int64
}

var ddSaid = regexp.MustCompile(`(?:^|\D)(\d+) bytes (?:\([^)]*\) )?copied, ([\d.]+) s`)

// read returns the bytes so far, and of the dd that runs its seconds and speed.
func (m *meter) read(chunk string) (bytes int64, took, speed float64, ok bool) {
	m.rest += chunk
	end := 0
	for _, at := range ddSaid.FindAllStringSubmatchIndex(m.rest, -1) {
		n, _ := strconv.ParseInt(m.rest[at[2]:at[3]], 10, 64)
		took, _ = strconv.ParseFloat(m.rest[at[4]:at[5]], 64)
		if n < m.latest {
			m.whole += m.latest
		}
		m.latest, end, ok = n, at[1], true
	}
	m.rest = m.rest[end:]
	m.rest = m.rest[max(0, len(m.rest)-256):]
	if took > 0 {
		speed = float64(m.latest) / took
	}
	return m.whole + m.latest, took, speed, ok
}

var kernelDevice = regexp.MustCompile(`^/dev/[A-Za-z0-9/_.-]+$`)

// stopCopy ends what copies from or reads a device.
func stopCopy(devices ...string) string {
	out := ""
	for _, d := range devices {
		if kernelDevice.MatchString(d) {
			out += fmt.Sprintf(`pkill -f '[s]can=.?%[1]s([^0-9]|$)' 2>/dev/null; pkill -f '[d]d if=%[1]s ' 2>/dev/null; `, d)
		}
	}
	return out + "true"
}

const stopAgain = 5 * time.Second

// stoppable does what may take hours. A cancellation ends it with a command,
// again and again, since it can come between two programs of a script.
func (n *node) stoppable(stop string, do func() error) error {
	done := make(chan struct{})
	var watching sync.WaitGroup
	watching.Go(func() {
		select {
		case <-done:
			return
		case <-n.cancelled:
		}
		for {
			n.sh(stop, 0)
			select {
			case <-done:
				return
			case <-n.ctx.Done():
				return
			case <-time.After(stopAgain):
			}
		}
	})
	err := do()
	close(done)
	watching.Wait()
	if stopped := n.check(); stopped != nil {
		return stopped
	}
	return err
}

// pass is one round of copies of all disks, and where it is on the progress of
// the job.
type pass struct {
	status, step string
	from, to     int
	total, done  int64
	last         int
}

// at is the progress after some bytes of the pass. It never goes back.
func (p *pass) at(bytes int64) int {
	p.last = max(p.last, scaled(p.from, p.to, bytes, p.total))
	return p.last
}

func scaled(from, to int, done, total int64) int {
	if total <= 0 {
		return to
	}
	part := min(1, max(0, float64(done)/float64(total)))
	return int(round(float64(from) + float64(to-from)*part))
}

const (
	sayEvery = 30 * time.Second
	firstSay = 10 * time.Second
)

// transfer copies parts of a disk. what names the copy in an error.
func (w *warm) transfer(from, to string, parts []extent, size int64, what string, i int, p *pass) error {
	var flushes sync.WaitGroup
	defer flushes.Wait() // so that none comes after a later state
	var m meter
	start, said := time.Now(), time.Time{}
	seen := func(chunk string) {
		bytes, took, speed, ok := m.read(chunk)
		if !ok || time.Since(said) < sayEvery || said.IsZero() && time.Since(start) < firstSay && took < firstSay.Seconds() {
			return
		}
		said = time.Now()
		bytes = min(p.done+bytes, p.total)
		progress, rate := p.at(bytes), fixed(speed/mib, 0)+" MB/s"
		flushes.Go(func() {
			if w.set(p.status, fields{"current_step": p.step, "current_disk": i, "progress": progress, "bytes_transferred": bytes, "transfer_speed": rate}) == nil {
				w.log(info, "Disk %d: copying %s GB at %s", i+1, inGB(bytes), rate)
			}
		})
	}
	for _, script := range copyScripts(from, to, parts, size) {
		if err := w.check(); err != nil {
			return err
		}
		err := w.node.stoppable(stopCopy(from), func() error {
			r, err := w.node.send(nodessh.Command{Line: script.text, Timeout: timeFor(script.bytes), Inactivity: copyQuiet, OnData: seen})
			if err == nil && !r.Success {
				err = fmt.Errorf("%s on disk %d: %s", what, i+1, cmp.Or(r.Output, r.Error))
			}
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// Without a list of changes, the blocks of both sides are hashed and compared.

func hashBlocks(device string, block, n int64) string {
	return fmt.Sprintf(`: scan=%[1]s; for i in $(seq 0 %[2]d); do dd if=%[1]s bs=%[3]d skip=$i count=1 2>/dev/null | md5sum | cut -d' ' -f1; done`, q(device), n-1, block)
}

// ofNothing is the hash of a block that could not be read.
const ofNothing = "d41d8cd98f00b204e9800998ecf8427e"

// sums collects one hash a line. There can be more than the output of a command
// may hold.
type sums struct {
	rest string
	all  []string
}

func (s *sums) read(chunk string) (n int) {
	s.rest += chunk
	for {
		line, rest, whole := strings.Cut(s.rest, "\n")
		if !whole {
			return n
		}
		s.rest = rest
		if line = strings.TrimSpace(line); line != "" {
			s.all = append(s.all, strings.Clone(line))
			n++
		}
	}
}

// differing finds the blocks that differ between two devices. seen gets how much
// is hashed of all there is to hash.
func (w *warm) differing(source, target string, block, size int64, seen func(done, total int64)) ([]extent, error) {
	blocks := (size + block - 1) / block
	if blocks <= 0 {
		return nil, nil
	}
	var mu sync.Mutex
	var done int64
	hash := func(device string) (*sums, error) {
		s := &sums{}
		r, err := w.node.send(nodessh.Command{Line: hashBlocks(device, block, blocks), Timeout: timeFor(size), Inactivity: copyQuiet, OnData: func(chunk string) {
			mu.Lock()
			defer mu.Unlock()
			done += int64(s.read(chunk))
			seen(done, 2*blocks)
		}})
		if err == nil && !r.Success {
			err = fmt.Errorf("block checksum scan failed on %s: %s", device, said(r))
		}
		s.read("\n")
		return s, err
	}
	var from, to *sums
	err := w.node.stoppable(stopCopy(source, target), func() error {
		var both sync.WaitGroup
		var bad, worse error
		both.Go(func() { from, bad = hash(source) })
		both.Go(func() { to, worse = hash(target) })
		both.Wait()
		return cmp.Or(bad, worse)
	})
	if err != nil {
		return nil, err
	}
	return compareSums(from.all, to.all, blocks, block, source)
}

// compareSums returns the blocks whose hashes differ. A block of the source that
// was not read is an error: it would never be copied.
func compareSums(from, to []string, blocks, block int64, source string) ([]extent, error) {
	if int64(len(from)) != blocks || slices.Contains(from, ofNothing) {
		return nil, fmt.Errorf("block checksum scan failed on %s: not every block of the source could be read", source)
	}
	var out []extent
	for i, sum := range from {
		if i >= len(to) || sum != to[i] {
			out = append(out, extent{Offset: int64(i) * block, Length: block})
		}
	}
	return out, nil
}

// reader serves one disk of the source on a device of the node.
type reader struct {
	n      *node
	sock   string
	secret string // file with a password, or ""
	ca     string // folder with a certificate, or ""
	what   string // names it in an error
	device string
	rate   *governor
}

func (r *reader) logFile() string { return r.sock + ".log" }

func rateFile(sock string) string { return sock + ".rate" }

// rateArgs are the arguments of nbdkit that limit how fast it reads.
func rateArgs(sock string, rate int) string {
	first := ""
	if rate > 0 {
		first = "rate=" + rateWord(rate) + " "
	}
	return first + "rate-file=" + q(rateFile(sock))
}

// rateWord is a rate in MiB a second as nbdkit takes it, in bits.
func rateWord(rate int) string {
	if rate > 0 {
		return strconv.Itoa(rate*8) + "M"
	}
	return "0"
}

func inWords(rate int) string {
	if rate > 0 {
		return strconv.Itoa(rate) + " MB/s"
	}
	return "unlimited"
}

var nbdDevice = regexp.MustCompile(`^/dev/nbd\d{1,4}$`)

const serverRefused = "NBD_SERVER_REFUSED:"

func connectScript(sock string) string {
	return `modprobe nbd max_part=0 2>/dev/null
ATTACHED=
REFUSED=
for i in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
  [ -s /sys/block/nbd$i/pid ] && continue
  if err=$(nbd-client -unix ` + q(sock) + ` /dev/nbd$i 2>&1); then ATTACHED=/dev/nbd$i; echo "NBD_DEV=$ATTACHED"; break; fi
  [ -s /sys/block/nbd$i/pid ] || [ "$(cat /sys/block/nbd$i/size 2>/dev/null)" != 0 ] || { REFUSED=1; break; }
done
[ -n "$ATTACHED" ] || { if [ -n "$REFUSED" ]; then echo "` + serverRefused + ` ${err}"; else echo "NBD_ALLOC_FAILED: ${err}"; fi; exit 1; }`
}

var sessionInLog = regexp.MustCompile(`session_id=[^&'"\s]+`)

// tail is the end of what nbdkit wrote.
func (r *reader) tail(lines int) string {
	out := r.n.read(fmt.Sprintf("cat %s 2>/dev/null | tail -n %d", q(r.logFile()), lines))
	return cmp.Or(sessionInLog.ReplaceAllString(out, "session_id=<redacted>"), "(empty)")
}

var errorLine = regexp.MustCompile(`\berror:`)

// errorsIn picks the errors from what nbdkit wrote.
func errorsIn(log string) (out []string) {
	for line := range strings.Lines(log) {
		if line = strings.TrimSpace(line); errorLine.MatchString(line) && !slices.Contains(out, line) {
			out = append(out, line)
		}
	}
	return out
}

func attachError(said, log string) error {
	if strings.Contains(said, serverRefused) {
		return errors.New("nbdkit could not open the source disk: " + cmp.Or(strings.Join(errorsIn(log), "\n"), log))
	}
	return errors.New("nbd-client failed to attach a free NBD device: " + strings.TrimSpace(said) + " | nbdkit log: " + log)
}

const (
	launchTime = 2 * time.Minute
	attachTime = 3 * time.Minute
	sockTries  = 60
)

// open starts nbdkit with a command, which reads a secret from its input, and
// makes a device of its socket. A reader that did not open leaves nothing.
func (r *reader) open(line, secret string) (err error) {
	defer func() {
		if err != nil {
			r.close()
		}
	}()
	started, err := r.n.send(nodessh.Command{Line: line, Stdin: secret, Timeout: launchTime})
	if err != nil {
		return err
	}
	if !started.Success {
		return fmt.Errorf("failed to launch %s: %s", r.what, sessionInLog.ReplaceAllString(said(started), "session_id=<redacted>"))
	}
	for try := 0; !strings.Contains(r.n.read("test -S "+q(r.sock)+" && echo EXISTS"), "EXISTS"); try++ {
		if try >= sockTries {
			return fmt.Errorf("%s socket never appeared. nbdkit log: %s", strings.TrimSuffix(r.what, " reader"), r.tail(20))
		}
		if err := r.n.sleep(time.Second); err != nil {
			return err
		}
	}
	got := r.n.sh(connectScript(r.sock), attachTime)
	for line := range strings.Lines(got.Output) {
		if device, ok := strings.CutPrefix(strings.TrimSpace(line), "NBD_DEV="); ok && nbdDevice.MatchString(device) {
			r.device = device
			break
		}
	}
	if !got.Success || r.device == "" {
		return attachError(sessionInLog.ReplaceAllString(cmp.Or(got.Output, got.Error), "session_id=<redacted>"), r.tail(40))
	}
	if r.rate != nil {
		r.rate.start()
	}
	return nil
}

// close lets go of the device and ends nbdkit.
func (r *reader) close() {
	if r.rate != nil {
		r.rate.stop()
	}
	line := ""
	if r.device != "" {
		line = holdersScript + "\nnbd_release_holders " + r.device + "; nbd-client -d " + r.device + " 2>/dev/null; "
	}
	line += "pkill -f " + q("[n]bdkit.*"+r.sock) + " 2>/dev/null; rm -f " + q(r.sock) + " " + q(rateFile(r.sock))
	if r.secret != "" {
		line += " " + q(r.secret)
	}
	line += " " + q(r.logFile())
	if r.ca != "" {
		line += "; rm -rf " + q(r.ca)
	}
	r.n.sh(line, 0)
}

// explain adds what the library of VMware wrote to the error of a copy.
func (r *reader) explain(err error) error {
	if err == nil || r.secret == "" || r.n.check() != nil {
		return err
	}
	why := errorsIn(r.n.read("tail -n 40 " + q(r.logFile()) + " 2>/dev/null"))
	if why == nil {
		return err
	}
	return fmt.Errorf("%w | nbdkit log: %s", err, sessionInLog.ReplaceAllString(strings.Join(why, " | "), "session_id=<redacted>"))
}

// allocated asks nbdkit which parts of a disk hold data. Without an answer the
// whole disk does.
func (r *reader) allocated(size int64) []extent {
	got := r.n.sh("nbdinfo --map --json "+q("nbd+unix:///?socket="+r.sock), 2*time.Minute)
	if parts, ok := mapped(got.Output, size); got.Success && ok {
		return parts
	}
	return []extent{{Offset: 0, Length: size}}
}

const readsAsZeros = 2 // a bit in the type of a part

func mapped(text string, size int64) (out []extent, ok bool) {
	var all []struct{ Offset, Length, Type int64 }
	if json.Unmarshal([]byte(text), &all) != nil {
		return nil, false
	}
	end := int64(0)
	for _, e := range all {
		if e.Offset != end || e.Length <= 0 {
			return nil, false // a part is missing, and it could hold data
		}
		end += e.Length
		if e.Type&readsAsZeros == 0 && e.Offset < size {
			out = append(out, extent{Offset: e.Offset, Length: min(e.Length, size-e.Offset)})
		}
	}
	return out, end >= size
}

// governor keeps a copy at the rate that its limits allow now, and shows other
// servers that it reads from the source.
type governor struct {
	w       *warm
	sock    string
	rate    int
	done    chan struct{}
	running sync.WaitGroup
	started bool
	stopped bool
}

const rateEvery = 10 * time.Second

func (w *warm) beat() {
	_, _ = w.DB.Exec(w.ctx, `UPDATE migration_jobs SET copy_active_at = now() AT TIME ZONE 'UTC', updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1`, w.id)
}

// govern finds the rate for a copy that is about to begin.
func (w *warm) govern(sock string) *governor {
	g := &governor{w: w, sock: sock, done: make(chan struct{})}
	if rate, why, err := migrations.SpeedOf(w.ctx, w.DB, w.id); err == nil {
		g.rate = rate
		w.mu.Lock()
		before := w.announced
		w.announced = rate
		w.mu.Unlock()
		if before != rate {
			w.log(info, "Copy rate cap %s (%s)", inWords(rate), why)
		}
	}
	w.beat()
	w.mu.Lock()
	w.copies++
	w.mu.Unlock()
	return g
}

func (g *governor) start() {
	g.started = true
	g.running.Go(func() {
		warned := false
		for {
			select {
			case <-g.done:
				return
			case <-g.w.ctx.Done():
				return
			case <-time.After(rateEvery):
				warned = g.round(warned)
			}
		}
	})
}

// round gives nbdkit another rate when the limits changed. It is true when that
// failed.
func (g *governor) round(warned bool) bool {
	w := g.w
	w.beat()
	rate, why, err := migrations.SpeedOf(w.ctx, w.DB, w.id)
	if err != nil {
		return warned
	}
	if rate == g.rate {
		return false
	}
	file := rateFile(g.sock)
	r := w.node.sh(fmt.Sprintf(`printf '%%s\n' %s > %s && mv -f %[2]s %[3]s`, rateWord(rate), q(file+".tmp"), q(file)), 0)
	w.beat()
	if !r.Success {
		if !warned {
			w.log(warn, "Could not change the copy rate cap to %s (%s); the copy goes on at %s", inWords(rate), cmp.Or(r.Error, "no reason"), inWords(g.rate))
		}
		return true
	}
	g.rate = rate
	w.mu.Lock()
	w.announced = rate
	w.mu.Unlock()
	w.log(info, "Copy rate cap now %s (%s)", inWords(rate), why)
	return false
}

func (g *governor) stop() {
	if g.stopped {
		return
	}
	g.stopped = true
	close(g.done)
	g.running.Wait()
	g.w.mu.Lock()
	g.w.copies--
	last := g.w.copies == 0
	g.w.mu.Unlock()
	if last {
		_, _ = g.w.DB.Exec(g.w.ctx, `UPDATE migration_jobs SET copy_active_at = NULL, updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1`, g.w.id)
	}
}
