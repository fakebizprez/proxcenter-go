package engine

import (
	"cmp"
	_ "embed"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/migrations"
)

// exporter downloads the disks of a machine from a vCenter to the node, with
// an export of its own for each disk. A disk arrives as a compressed VMDK, so a
// script reads the stream to tell how much of the disk is there.
type exporter struct {
	*node
	v            *hypervisors.VSphere
	insecure     bool
	vm, snapshot string // the snapshot of a machine that runs, or ""
	folder       string
	bar          span
	script       string // "" when it could not be written
	disks        int
	track        *tracker

	failed chan struct{} // closed when a disk fails
	once   sync.Once
}

//go:embed probe.pl
var probeScript string

const (
	nfcEvery     = 5 * time.Second
	nfcQuiet     = 60 // looks without growth
	nfcAlive     = 30 * time.Second
	leastStream  = 64 << 10
	lastLookTime = 5 * time.Minute
	lastLooks    = 3
	lastLookWait = 30 * time.Second
	usualExports = 2
	mostExports  = 8
)

func (e *exporter) path(i int) string { return fmt.Sprintf("%s/disk-%d.vmdk", e.folder, i) }

// export downloads all disks and returns their files. After an error none is
// left.
func (e *exporter) export(sizes []int64, together int) (paths []string, err error) {
	e.log(info, "Opening NFC export lease via vCenter (HttpNfcLease)...")
	e.sh("mkdir -p "+q(e.folder), 0)
	how := "ExportVm"
	if e.snapshot != "" {
		how = "ExportSnapshot"
	}
	e.log(info, "Initiating NFC export lease via vCenter %s...", how)
	files, err := e.firstExport()
	if err != nil {
		return nil, err
	}
	closed, failure := migrations.MayDownload(e.name, hypervisors.EndpointsOf(files), e.sh)
	switch {
	case failure != "":
		e.log(warn, "Could not probe the NFC download address from the node (%s); downloading anyway", failure)
	case closed != "":
		return nil, errors.New(closed)
	default:
		// An address of another form is not tried.
		var at []string
		for _, one := range hypervisors.EndpointsOf(files) {
			at = append(at, one.String())
		}
		if at != nil {
			e.log(success, "NFC download address reachable from %s: %s", e.name, strings.Join(at, ", "))
		}
	}

	e.script = e.folder + "/nfc-probe.pl"
	defer func() { e.sh("rm -f "+q(e.folder+"/nfc-probe.pl"), 0) }()
	if r := e.sh("printf '%s' "+q(probeScript)+" > "+q(e.script), 0); !r.Success {
		e.log(warn, "Could not write the stream probe to %s; progress will be estimated from bytes on the wire", e.script)
		e.script = ""
	}
	known := make([]int64, e.disks)
	copy(known, sizes)
	e.track = newTracker(known, e.bar)
	together = max(1, min(together, e.disks))
	e.log(info, "Downloading %d disk(s), up to %d at a time", e.disks, together)
	if err := e.set("transferring", fields{"progress": int(e.bar.from), "bytes_transferred": 0, "total_bytes": e.track.total(), "transfer_speed": nil}); err != nil {
		return nil, err
	}

	e.failed = make(chan struct{})
	var next, why = 0, error(nil)
	var mu sync.Mutex
	var all sync.WaitGroup
	for range together {
		all.Go(func() {
			for {
				mu.Lock()
				i := next
				next++
				stop := why != nil
				mu.Unlock()
				if stop || i >= e.disks {
					return
				}
				if err := e.disk(i, known[i]); err != nil {
					mu.Lock()
					why = cmp.Or(why, err)
					mu.Unlock()
					e.once.Do(func() { close(e.failed) })
					return
				}
			}
		})
	}
	all.Wait()
	if why == nil {
		why = e.set("transferring", fields{"progress": int(e.bar.from + e.bar.size), "bytes_transferred": e.track.total(), "transfer_speed": nil})
	}
	for i := range e.disks {
		paths = append(paths, e.path(i))
	}
	if why != nil {
		if e.ctx.Err() == nil {
			e.sh("rm -f "+strings.Join(quoted(paths), " "), 0)
		}
		return nil, why
	}
	e.log(success, "All %d disk(s) downloaded, NFC leases completed", e.disks)
	return paths, nil
}

func quoted(words []string) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = q(w)
	}
	return out
}

// firstExport finds out how many disks there are and where they come from.
func (e *exporter) firstExport() ([]hypervisors.ExportFile, error) {
	lease, err := e.v.Export(e.ctx, e.vm, e.snapshot)
	if err != nil {
		return nil, err
	}
	e.log(info, "NFC lease %s created, waiting for ready state...", lease)
	files, err := e.v.ExportFiles(e.ctx, lease)
	if err == nil {
		if e.disks = len(disksOf(files)); e.disks == 0 {
			err = errors.New("NFC lease returned no disk device URLs (VM has no disks?)")
		}
	}
	if err != nil {
		e.v.AbortExport(e.ctx, lease, err.Error())
		return nil, err
	}
	e.log(success, "NFC lease ready: %d disk URL(s) to download", e.disks)
	e.v.CompleteExport(e.ctx, lease)
	return files, nil
}

func disksOf(files []hypervisors.ExportFile) []hypervisors.ExportFile {
	return slices.DeleteFunc(slices.Clone(files), func(f hypervisors.ExportFile) bool { return !f.Disk })
}

// disk downloads one disk. size is that of the source, 0 when not known.
func (e *exporter) disk(i int, size int64) (err error) {
	if err := e.check(); err != nil {
		return err
	}
	tag := fmt.Sprintf("[NFC disk %d/%d]", i+1, e.disks)
	e.log(info, "%s Opening fresh NFC lease...", tag)
	lease, err := e.v.Export(e.ctx, e.vm, e.snapshot)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			e.v.AbortExport(e.ctx, lease, err.Error())
		} else {
			e.v.CompleteExport(e.ctx, lease)
		}
	}()
	files, err := e.v.ExportFiles(e.ctx, lease)
	if err != nil {
		return err
	}
	if files = disksOf(files); i >= len(files) {
		return fmt.Errorf("NFC lease returned %d disk URL(s) but disk index %d is missing", len(files), i)
	}
	e.log(info, "%s Fresh lease %s ready, %d device URL(s) available, targeting index %d", tag, lease, len(files), i)
	if files[i].Size == 0 && size > 0 {
		e.log(info, "%s NFC lease reported fileSize=0 (typical for thin vSAN); using the vCenter capacity of %s GB until the stream header confirms the size", tag, inGB(size))
	}
	d := &nfcDisk{exporter: e, i: i, tag: tag, file: files[i], lease: lease, path: e.path(i), size: cmp.Or(size, max(0, files[i].Size)), probed: e.script != ""}
	return d.download()
}

// nfcDisk is a disk while it is downloaded.
type nfcDisk struct {
	*exporter
	i      int
	tag    string
	file   hypervisors.ExportFile
	lease  string
	path   string
	size   int64 // of the disk, 0 when not known
	probed bool  // the script reads the stream
	seen   stream
}

// stream is what the script found in a download so far.
type stream struct {
	size, at, position, capacity int64 // at is where it goes on
	ended                        bool
}

var streamLine = regexp.MustCompile(`size=(\d+) pos=(\d+) position=(\d+) capacity=(\d+) eos=([01])`)

func readStream(output string) (stream, bool) {
	m := streamLine.FindStringSubmatch(output)
	if m == nil {
		return stream{}, false
	}
	n := func(i int) int64 { v, _ := strconv.ParseInt(m[i], 10, 64); return v }
	return stream{n(1), n(2), n(3), n(4), m[5] == "1"}, true
}

// look reads how much is there. ok is false when the node does not answer.
func (d *nfcDisk) look(within time.Duration) (size int64, ok bool) {
	if d.probed {
		r := d.sh(fmt.Sprintf("perl %s %s %d %d 2>/dev/null || echo PROBE_FAILED", q(d.script), q(d.path), d.seen.at, d.seen.position), within)
		if s, ok := readStream(r.Output); ok {
			if d.seen = s; s.capacity > 0 {
				d.size = s.capacity
			}
			return s.size, true
		}
		if !r.Success {
			return 0, false
		}
		d.probed = false
		d.log(warn, "%s Stream probe unavailable on the node (perl missing?); progress falls back to bytes on the wire against the disk capacity", d.tag)
	}
	r := d.sh("stat -c '%s' "+q(d.path)+" 2>/dev/null || echo 0", within)
	size, _ = strconv.ParseInt(leadingNumber.FindString(strings.TrimSpace(r.Output)), 10, 64)
	return size, r.Success
}

// position is how far into the disk the stream is, or -1.
func (d *nfcDisk) position() int64 {
	if d.probed && d.seen.capacity > 0 {
		return d.seen.position
	}
	return -1
}

func (d *nfcDisk) label() string {
	if d.size > 0 {
		return inGB(d.size) + " GB"
	}
	return "unknown size"
}

// wire words an amount of data that is often small.
func wire(bytes int64) string {
	if bytes < gib/20 {
		return fixed(float64(bytes)/mib, 1) + " MB"
	}
	return inGB(bytes) + " GB"
}

func (d *nfcDisk) show() error {
	speed := any(nil)
	if s, _ := d.track.speed(); s != "" {
		speed = s
	}
	return d.set("transferring", fields{"progress": d.track.whole(), "bytes_transferred": d.track.copied(), "total_bytes": d.track.total(), "transfer_speed": speed})
}

// curlValue is a value in a file with options of curl.
func curlValue(s string) (string, error) {
	if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return "", errors.New("curl config value contains a control character")
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`, nil
}

// curlOptions writes options of curl, as names and values. They hold a secret,
// so the file with them goes to the node as input.
func curlOptions(pairs ...string) (string, error) {
	out := ""
	for i := 0; i < len(pairs); i += 2 {
		v, err := curlValue(pairs[i+1])
		if err != nil {
			return "", err
		}
		out += pairs[i] + " = " + v + "\n"
	}
	return out, nil
}

func (d *nfcDisk) download() error {
	d.log(info, "%s Downloading %s (%s)...", d.tag, cmp.Or(d.file.Target, d.file.Key), d.label())
	at := d.path + ".ctrl"
	exit, options := at+".exit", at+".curlcfg"
	files := strings.Join(quoted([]string{at + ".pid", exit, at + ".err", at + ".stats"}), " ")
	text, err := curlOptions("header", "Cookie: "+d.v.Cookie(), "output", d.path, "url", d.file.URL)
	if err != nil {
		return err
	}
	text += `write-out = "http_code=%{http_code}\nresponse_code=%{response_code}\nsize_download=%{size_download}\ntime_total=%{time_total}\ncontent_type=%{content_type}\nnum_connects=%{num_connects}\nspeed_download=%{speed_download}\n"` + "\nsilent\nshow-error\nfail\n"
	if d.insecure {
		text += "insecure\n"
	}
	if r := d.stage(options, text); !r.Success {
		return errors.New("Failed to write NFC curl config: " + r.Error)
	}
	r := d.sh("nohup bash -c "+q(fmt.Sprintf("curl -K %s >%s 2>%s; echo $? > %s; rm -f %s", q(options), q(at+".stats"), q(at+".err"), q(exit), q(options)))+" > /dev/null 2>&1 & echo $!", 0)
	pid, ok := startedGroup(r)
	if !ok {
		d.sh("rm -f "+q(options), 0)
		return errors.New("Failed to start NFC download: " + said(r))
	}
	d.sh("echo "+pid+" > "+q(at+".pid"), 0)
	stop := func(err error) error {
		if d.ctx.Err() == nil {
			d.sh(fmt.Sprintf("pkill -TERM -P %[1]s 2>/dev/null; kill %[1]s 2>/dev/null; rm -f %[2]s %[3]s %[4]s", pid, q(options), q(d.path), files), 0)
		}
		return err
	}

	start, alive, told := time.Now(), time.Time{}, -10
	last, quiet := int64(0), 0
	for {
		select {
		case <-d.failed:
			return stop(errors.New(d.tag + " Download aborted after another disk failed"))
		default:
		}
		if err := d.sleep(nfcEvery); err != nil {
			return stop(err)
		}
		if code := cmp.Or(d.read("cat "+q(exit)+" 2>/dev/null || echo RUNNING"), "RUNNING"); code != "RUNNING" {
			return d.finish(code, at, files, last, start)
		}
		if size, ok := d.look(0); ok {
			if size != last {
				last, quiet = size, 0
			} else if quiet++; quiet >= nfcQuiet {
				return stop(fmt.Errorf("NFC disk download stalled: no progress for %.0f min at %s GB on the wire (disk %s)", (nfcQuiet * nfcEvery).Minutes(), inGB(size), d.label()))
			}
			d.track.update(d.i, d.position(), size, d.size, false)
			if percent := d.track.percent(d.i); percent >= told+10 {
				rate := ""
				if _, r := d.track.speed(); r >= 0 {
					rate = fmt.Sprintf(", %s MB/s on the wire", fixed(r, 1))
				}
				where := wire(size) + " on the wire" + rate
				if at := d.position(); at >= 0 && d.size > 0 {
					where = fmt.Sprintf("%s GB of %s GB, %s on the wire%s", inGB(at), inGB(d.size), wire(size), rate)
				} else if d.size > 0 {
					where = fmt.Sprintf("%s on the wire for a ~%s GB disk%s", wire(size), inGB(d.size), rate)
				}
				d.log(info, "%s %d%% (%s)", d.tag, percent, where)
				told = percent
			}
			if err := d.show(); err != nil {
				return stop(err)
			}
		}
		if time.Since(alive) >= nfcAlive {
			d.v.ExportProgress(d.ctx, d.lease, d.track.percent(d.i))
			alive = time.Now()
		}
	}
}

// again tries a last look some times, because the node may be busy.
func (d *nfcDisk) again(look func() bool) bool {
	for try := range lastLooks {
		if try > 0 && d.wait(lastLookWait) != nil {
			return false
		}
		if look() {
			return true
		}
	}
	return false
}

var vmdkMagic = regexp.MustCompile(`K[^K]{0,10}D[^D]{0,10}M[^M]{0,10}V`)

// finish judges a download whose curl has ended.
func (d *nfcDisk) finish(code, at, files string, size int64, start time.Time) error {
	complaint, stats := d.read("tail -c 1000 "+q(at+".err")+" 2>/dev/null"), d.read("cat "+q(at+".stats")+" 2>/dev/null")
	if code != "0" {
		d.sh("rm -f "+q(d.path)+" "+files, 0)
		if why := noConnection(d.name, d.file.URL, code, stats, complaint); why != "" {
			return errors.New(why)
		}
		return fmt.Errorf("NFC disk download failed (curl exit %s). URL: %s. Stats: %s. Curl stderr: %s. Common causes: vCenter cert mismatch (set insecureTLS on the connection), expired SOAP session (lease timed out), or vCenter NFC service unhealthy.", code, d.file.URL, cmp.Or(stats, "(none)"), cmp.Or(complaint, "(empty)"))
	}
	if stats != "" {
		d.log(info, "%s curl: %s", d.tag, strings.ReplaceAll(stats, "\n", " "))
	}
	defer d.sh("rm -f "+files, 0)
	answered := d.again(func() bool {
		found, ok := d.look(lastLookTime)
		if ok {
			size = found
		}
		return ok
	})
	detail := " [curl: " + strings.ReplaceAll(cmp.Or(stats, "(no stats)"), "\n", " ") + "]"
	if complaint != "" {
		detail += " [stderr: " + complaint[:min(len(complaint), 200)] + "]"
	}
	const silent = "the node did not answer the checks after the download (3 attempts of up to 5 min)"
	if size < leastStream {
		return fmt.Errorf("NFC disk download produced a suspiciously small file (%d bytes) at %s. vCenter likely terminated the NFC lease prematurely; retry the migration.%s", size, d.path, detail)
	}
	valid, magic := d.seen.capacity > 0, ""
	if !valid && !(answered && d.probed) {
		if !d.again(func() bool {
			r := d.sh("head -c 4 "+q(d.path)+` 2>/dev/null | od -An -c | tr -d ' \n\t' || echo missing`, lastLookTime)
			magic = strings.TrimSpace(r.Output)
			return r.Success
		}) {
			return fmt.Errorf("Could not verify the NFC disk download at %s: %s. Check the node and its storage, then retry the migration.%s", d.path, silent, detail)
		}
		valid = vmdkMagic.MatchString(magic)
	}
	if !valid {
		if magic != "" {
			magic = `, got: "` + magic[:min(len(magic), 40)] + `"`
		}
		return fmt.Errorf("NFC disk download did not produce a valid VMDK sparse stream at %s (expected KDMV magic%s). vCenter likely returned an error body instead of the disk stream.%s", d.path, magic, detail)
	}
	switch {
	case !answered:
		d.log(warn, "%s The stream header was valid but %s; keeping the %s downloaded, virt-v2v will reject the stream during conversion if it is truncated", d.tag, silent, wire(size))
	case d.probed && !d.seen.ended:
		d.log(warn, "%s Stream ended without its end-of-stream marker: the download may be truncated, virt-v2v will reject a malformed stream during conversion", d.tag)
	case !d.probed && d.size > gib && float64(size)/float64(d.size) < 0.005:
		d.log(warn, "%s Only %s on the wire for a %s GB disk: either an empty data disk or a silent NFC truncation, virt-v2v will reject the stream if it is malformed", d.tag, wire(size), inGB(d.size))
	}
	where := d.size
	if where == 0 {
		where = d.position()
	}
	d.track.update(d.i, where, size, d.size, true)
	if err := d.show(); err != nil {
		return err
	}
	d.log(success, "%s Download complete in %ss: %s on the wire for a %s disk", d.tag, seconds(start), wire(size), d.label())
	return nil
}

var neverConnected = regexp.MustCompile(`(?m)^num_connects=0$`)

// noConnection explains a download that never reached the host, or returns "".
func noConnection(node, address, code, stats, complaint string) string {
	if code != "7" && code != "28" || !neverConnected.MatchString(stats) {
		return ""
	}
	where := address
	if u, err := url.Parse(address); err == nil && u.Hostname() != "" {
		port := cmp.Or(u.Port(), map[bool]string{true: "80", false: "443"}[u.Scheme == "http"])
		where = u.Hostname() + ":" + port
	}
	return fmt.Sprintf("The Proxmox node %s could not connect to %s (curl exit %s, no connection made). The NFC download runs on the Proxmox node, not on ProxCenter: allow the node's IP on the vCenter side (for a hosted vCenter, its allowed IPs) and in every firewall in between. URL: %s. Curl stderr: %s.",
		node, where, code, address, cmp.Or(complaint, "(empty)"))
}

// tracker adds up the downloads of all disks.
type tracker struct {
	mu    sync.Mutex
	bar   span
	disks []tracked
	past  []sample
}

type tracked struct {
	size, position, wire int64 // position is -1 when not known
	done                 bool
}

type sample struct {
	at           time.Time
	copied, wire int64
}

const (
	paceTime  = time.Minute
	paceLeast = 10 * time.Second
)

func newTracker(sizes []int64, bar span) *tracker {
	t := &tracker{bar: bar}
	for _, s := range sizes {
		t.disks = append(t.disks, tracked{size: s, position: -1})
	}
	return t
}

func (t *tracker) update(i int, position, wire, size int64, done bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	d := &t.disks[i]
	d.size, d.position, d.wire, d.done = cmp.Or(size, d.size), position, wire, d.done || done
	now := sample{at: time.Now(), copied: t.sum()}
	for _, d := range t.disks {
		now.wire += d.wire
	}
	t.past = append(t.past, now)
	for len(t.past) > 2 && now.at.Sub(t.past[1].at) >= paceTime {
		t.past = t.past[1:]
	}
}

func (t *tracker) sum() (sum int64) {
	for _, d := range t.disks {
		if d.done {
			sum += d.size
		} else {
			sum += max(0, d.position)
		}
	}
	return sum
}

func (t *tracker) copied() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sum()
}

func (t *tracker) total() (sum int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, d := range t.disks {
		sum += d.size
	}
	return sum
}

func (d tracked) percent() int {
	switch {
	case d.done:
		return 100
	case d.size <= 0:
		return 0
	}
	at := d.position
	if at < 0 {
		at = d.wire
	}
	return int(min(99, math.Floor(float64(at)/float64(d.size)*100)))
}

func (t *tracker) percent(i int) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.disks[i].percent()
}

// whole is the progress of the job. A disk of unknown size counts as an average
// one.
func (t *tracker) whole() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	known, sum := 0.0, 0.0
	for _, d := range t.disks {
		if d.size > 0 {
			known, sum = known+1, sum+float64(d.size)
		}
	}
	average := 1.0
	if known > 0 {
		average = sum / known
	}
	weight, done := 0.0, 0.0
	for _, d := range t.disks {
		w := float64(d.size)
		if w <= 0 {
			w = average
		}
		weight, done = weight+w, done+w*float64(d.percent())/100
	}
	return int(min(t.bar.from+t.bar.size, math.Floor(t.bar.from+t.bar.size*done/weight)))
}

// speed words how fast the disks are copied, "" when not known yet. onWire is in
// MB a second, or -1.
func (t *tracker) speed() (text string, onWire float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.past) < 2 {
		return "", -1
	}
	a, b := t.past[0], t.past[len(t.past)-1]
	took := b.at.Sub(a.at)
	if took < paceLeast {
		return "", -1
	}
	rate := func(bytes int64) float64 { return float64(bytes) / mib / took.Seconds() }
	onWire = rate(b.wire - a.wire)
	return fmt.Sprintf("%s MB/s (%s MB/s on the wire)", fixed(rate(b.copied-a.copied), 1), fixed(onWire, 1)), onWire
}
