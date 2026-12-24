package engine

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// The integrity check hashes some regions of a disk at the source and at the
// target, and has qemu-img look at the structure of an image. A copy that
// differs, or that cannot be read, is not handed over.

type checkSettings struct {
	on            bool
	regions, size int // how many besides the first and last, and their MiB
}

// checkSettings reads what the target cluster asks for. Without an answer the
// usual check runs.
func (j *job) checkSettings() checkSettings {
	s := checkSettings{true, 8, 4}
	var on *bool
	var regions, size *int
	if err := j.DB.QueryRow(j.ctx, `SELECT "integrityCheckEnabled", "integrityRegionCount", "integrityRegionSizeMiB" FROM "Connection" WHERE id = $1`, j.want.Target).Scan(&on, &regions, &size); err != nil {
		return s
	}
	if on != nil {
		s.on = *on
	}
	if regions != nil && *regions >= 0 && *regions <= 64 {
		s.regions = *regions
	}
	if size != nil && *size >= 1 && *size <= 64 {
		s.size = *size
	}
	return s
}

type region struct {
	offset, length int64
	spread         bool
}

// regionsOf chooses the regions of a disk of a size.
func (s checkSettings) regionsOf(bytes int64) []region {
	if bytes <= 0 {
		return nil
	}
	size, whole := int64(s.size)*mib, bytes/mib*mib
	if whole == 0 {
		return []region{{length: bytes}}
	}
	if whole <= 2*size {
		return []region{{length: min(size, whole)}}
	}
	last := whole - size
	picked := []region{{0, size, false}, {last, size, false}}
	for k := int64(1); k <= int64(s.regions); k++ {
		at := whole * k / int64(s.regions+1) / mib * mib
		if at < size || at+size > last || slices.ContainsFunc(picked, func(r region) bool { return r.offset == at }) {
			continue
		}
		picked = append(picked, region{at, size, true})
	}
	slices.SortFunc(picked, func(a, b region) int { return int((a.offset - b.offset) / mib) })
	end := int64(-1)
	return slices.DeleteFunc(picked, func(r region) bool {
		if r.offset < end {
			return true
		}
		end = r.offset + size
		return false
	})
}

func short(bytes int64) string {
	n := float64(bytes)
	switch {
	case bytes == 0:
		return "0"
	case n/gib >= 10:
		return fixed(n/gib, 1) + " GiB"
	case bytes%mib == 0:
		return strconv.FormatInt(bytes/mib, 10) + " MiB"
	}
	return fixed(n/mib, 1) + " MiB"
}

func describeRegions(regions []region) string {
	switch len(regions) {
	case 0:
		return "no region (empty disk)"
	case 1:
		return "1 region of " + short(regions[0].length) + " at offset 0"
	}
	var at []string
	for _, r := range regions {
		if r.spread {
			at = append(at, short(r.offset))
		}
	}
	more := ""
	if n := len(at); n > 0 {
		if n > 6 {
			at = slices.Concat(at[:3], []string{"..."}, at[n-2:])
		}
		more = fmt.Sprintf(" and %d spread (offsets %s)", n, strings.Join(at, ", "))
	}
	return fmt.Sprintf("%d regions of %s: first, last%s", len(regions), short(regions[0].length), more)
}

// data is where the bytes of a disk are read from: a device or raw file, an
// image, or an address of the source.
type data struct {
	path   string
	format string // "raw", "qcow2" or "vmdk"
	url    string
	header string // file with the header that signs in at the url
}

func raw(path string) data { return data{path: path, format: "raw"} }

// hashScript prints the hash of each region, or why it cannot be read.
func hashScript(d data, regions []region) string {
	if len(regions) == 0 {
		return "true"
	}
	one := func(i int, r region, read string) string {
		return fmt.Sprintf(`T=$(mktemp "${TMPDIR:-/tmp}/proxcenter-integrity.XXXXXX"); E="$T.err"
if %[1]s && [ "$(stat -c %%s "$T" 2>/dev/null)" = "%[3]d" ]; then
  echo "R%[2]d $(sha256sum < "$T" | cut -d' ' -f1)"
else
  echo "R%[2]d ERR $(tr '\n' ' ' < "$E" 2>/dev/null | head -c 200) (got $(stat -c %%s "$T" 2>/dev/null || echo 0) bytes of %[3]d)"
fi
rm -f "$T" "$E"`, read, i, r.length)
	}
	dd := func(path string, r region) string {
		return fmt.Sprintf(`dd if=%s of="$T" bs=1M iflag=skip_bytes,count_bytes skip=%d count=%d status=none 2>"$E"`, path, r.offset, r.length)
	}
	var out []string
	switch {
	case d.url != "":
		for i, r := range regions {
			out = append(out, one(i, r, fmt.Sprintf(`code=$(curl -sk -H @%s -r %d-%d -o "$T" -w '%%{http_code}' %s 2>"$E") && [ "$code" = 206 ] || { echo "http_code=$code" >>"$E"; false; }`, q(d.header), r.offset, r.offset+r.length-1, q(d.url))))
		}
	case d.format == "raw":
		for i, r := range regions {
			out = append(out, one(i, r, dd(q(d.path), r)))
		}
	default:
		var failed []string
		for i := range regions {
			failed = append(failed, fmt.Sprintf(`echo "R%d ERR qemu-nbd attach failed: $err"`, i))
		}
		out = append(out, "modprobe nbd max_part=0 2>/dev/null\n"+holdersScript+`
NBD=
for i in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
  [ -s /sys/block/nbd$i/pid ] && continue
  if err=$(qemu-nbd -r -f `+d.format+` -c /dev/nbd$i `+q(d.path)+` 2>&1); then NBD=/dev/nbd$i; break; fi
done
[ -n "$NBD" ] || { `+strings.Join(failed, "; ")+`; exit 0; }
for i in 1 2 3 4 5 6 7 8 9 10; do [ "$(blockdev --getsize64 "$NBD" 2>/dev/null || echo 0)" != 0 ] && break; sleep 0.5; done`)
		for i, r := range regions {
			out = append(out, one(i, r, dd(`"$NBD"`, r)))
		}
		out = append(out, `nbd_release_holders "$NBD" 2>/dev/null; qemu-nbd -d "$NBD" >/dev/null 2>&1 || true`)
	}
	return strings.Join(out, "\n")
}

// holdersScript defines nbd_release_holders, which lets go of what the node
// itself opened on a device: volume groups and arrays of the guest.
const holdersScript = `nbd_release_tree() {
  for h in /sys/class/block/$1/holders/*; do
    [ -e "$h" ] || continue
    nbd_release_tree "$(basename "$h")"
  done
  case "$1" in
    dm-*) dmsetup remove --retry "/dev/$1" >/dev/null 2>&1 ;;
    md*) mdadm --stop "/dev/$1" >/dev/null 2>&1 ;;
  esac
}
nbd_release_holders() {
  d=$(basename "$1")
  for p in /sys/class/block/$d /sys/class/block/${d}p*; do
    [ -e "$p" ] || continue
    nbd_release_tree "$(basename "$p")"
  done
}`

type hash struct{ sum, why string }

var (
	hashLine = regexp.MustCompile(`^R(\d+)\s+(\S+)(?:\s(.*))?$`)
	hashForm = regexp.MustCompile(`(?i)^[0-9a-f]{64}$`)
)

func readHashes(output string, n int) []hash {
	out := make([]hash, n)
	for i := range out {
		out[i].why = "no hash printed"
	}
	for line := range strings.Lines(output) {
		line = strings.TrimSpace(line)
		m := hashLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		i, err := strconv.Atoi(m[1])
		if err != nil || i >= n {
			continue
		}
		switch {
		case m[2] == "ERR":
			out[i] = hash{why: strings.TrimSpace(m[3])}
			if m[3] == "" {
				out[i].why = "unknown error"
			}
		case hashForm.MatchString(m[2]):
			out[i] = hash{sum: strings.ToLower(m[2])}
		default:
			out[i] = hash{why: "unexpected output: " + line[:min(len(line), 120)]}
		}
	}
	return out
}

const (
	hashTime = time.Hour
	lookTime = 2 * time.Minute
)

// verify checks the copy of the disk i. size is that of the regions to choose.
// image is the qcow2 image to look at, or "", and expected its virtual size when
// that is known. from is nil when the guest was changed on the way, so that
// there is nothing to compare.
func (n *node) verify(s checkSettings, i int, size int64, from *data, to data, image string, expected int64) error {
	n = n.as(nodessh.OpMigrateCommon)
	disk, start := fmt.Sprintf("Disk %d", i+1), time.Now()
	if !s.on {
		n.log(warn, "Integrity check disabled on the target cluster (Settings > Connections > Migrations tab): %s is handed over unverified", disk)
		return nil
	}
	if from == nil {
		n.log(info, "Integrity check, %s: the guest was rewritten by virt-v2v (drivers injected), so a byte comparison with the source is not possible; checking the image structure and the virtual size instead", disk)
	} else if err := n.compare(s.regionsOf(size), disk, *from, to, start); err != nil {
		return err
	}
	if image == "" {
		return nil
	}
	return n.checkImage(disk, image, expected)
}

func (n *node) compare(regions []region, disk string, from, to data, start time.Time) error {
	n.log(info, "Integrity check, %s: hashing %s on the source and on the target (sha256)...", disk, describeRegions(regions))
	var both sync.WaitGroup
	var a, b nodessh.Result
	both.Go(func() { a = n.sh(hashScript(from, regions), hashTime) })
	both.Go(func() { b = n.sh(hashScript(to, regions), hashTime) })
	both.Wait()
	if err := n.ctx.Err(); err != nil {
		return err
	}
	source, target := readHashes(a.Output, len(regions)), readHashes(b.Output, len(regions))
	var where []string
	first, sum := int64(-1), int64(0)
	for i, r := range regions {
		sum += r.length
		for side, h := range map[string]hash{"source": source[i], "target": target[i]} {
			if h.sum != "" || side == "target" && source[i].sum == "" {
				continue
			}
			said := a.Error
			if side == "target" {
				said = b.Error
			}
			if said = strings.TrimSpace(said); said != "" {
				said = " (" + said[:min(len(said), 200)] + ")"
			}
			return fmt.Errorf("Integrity check could not read the %s region at offset %s: %s%s. The copy of %s is not trusted and the VM was not handed over; fix the access and retry, or disable the check on the target cluster (Settings > Connections > Migrations tab).", side, short(r.offset), h.why, said, disk)
		}
		if source[i].sum != target[i].sum {
			if first < 0 {
				first = r.offset
			}
			where = append(where, fmt.Sprintf("offset %s (%s, source %s, target %s)", short(r.offset), short(r.length), source[i].sum[:12], target[i].sum[:12]))
		}
	}
	if where != nil {
		n.log(bad, "Integrity check FAILED, %s: %d of %d sampled regions differ between source and target: %s", disk, len(where), len(regions), strings.Join(where, "; "))
		return fmt.Errorf("Integrity check failed on %s: %d of %d sampled regions differ between the source and the target (first at offset %s). The copy is not trusted and the VM was not handed over.", disk, len(where), len(regions), short(first))
	}
	n.log(success, "Integrity check passed, %s: %d/%d sampled regions match (%s hashed on each side in %s s)", disk, len(regions), len(regions), short(sum), fixed(time.Since(start).Seconds(), 1))
	return nil
}

var checkCode = regexp.MustCompile(`QEMU_IMG_CHECK_RC=(\d+)`)

// jsonIn finds the JSON object in an output, and returns the rest of it.
func jsonIn(output string, v any) (rest string, found bool) {
	from, to := strings.Index(output, "{"), strings.LastIndex(output, "}")
	if from < 0 || to <= from {
		return output, false
	}
	return output[:from] + output[to+1:], json.Unmarshal([]byte(output[from:to+1]), v) == nil
}

func (n *node) checkImage(disk, image string, expected int64) error {
	out := n.sh("qemu-img check -f qcow2 --output=json "+q(image)+` 2>&1; echo "QEMU_IMG_CHECK_RC=$?"`, hashTime).Output
	code := 1
	if m := checkCode.FindStringSubmatch(out); m != nil {
		code, _ = strconv.Atoi(m[1])
	}
	var found struct{ Corruptions, Leaks int }
	rest, _ := jsonIn(checkCode.ReplaceAllString(out, ""), &found)
	switch rest = strings.TrimSpace(rest); {
	case code == 2 || found.Corruptions > 0:
		return fmt.Errorf("qemu-img check found %d corruption(s) in %s (%s). The image is not trusted and the VM was not handed over.", found.Corruptions, disk, image)
	case code != 0 && code != 3:
		if rest != "" {
			rest = ", " + rest[:min(len(rest), 300)]
		}
		return fmt.Errorf("qemu-img check could not verify %s (%s): exit %d%s. The VM was not handed over.", disk, image, code, rest)
	case found.Leaks > 0:
		n.log(warn, "qemu-img check, %s: no corruption, %d leaked cluster(s) (wasted space only, the data is intact)", disk, found.Leaks)
	default:
		n.log(success, "qemu-img check passed, %s: qcow2 structure intact, no corruption", disk)
	}
	if expected <= 0 {
		return nil
	}
	i, ok := n.imageInfo(image)
	if !ok {
		return fmt.Errorf("qemu-img info could not read %s; the virtual size of %s could not be verified and the VM was not handed over.", image, disk)
	}
	if i.Size != expected {
		return fmt.Errorf("%s: the converted image is %s but the source disk is %s. The VM was not handed over.", disk, short(i.Size), short(expected))
	}
	n.log(success, "%s: virtual size %s matches the source disk", disk, short(i.Size))
	return nil
}

type imageInfo struct {
	Format string `json:"format"`
	Size   int64  `json:"virtual-size"`
}

func (n *node) imageInfo(image string) (i imageInfo, ok bool) {
	_, ok = jsonIn(n.sh("qemu-img info --output=json "+q(image)+" 2>&1", lookTime).Output, &i)
	return i, ok
}

// verifyImage compares a converted image with the volume it was copied to. size
// is that of the image file, and expected that of the disk at the source, 0 when
// not known.
func (n *node) verifyImage(s checkSettings, i int, image string, size int64, device string, expected int64) error {
	n = n.as(nodessh.OpMigrateCommon)
	disk := fmt.Sprintf("Disk %d", i+1)
	found, ok := n.imageInfo(image)
	from := raw(image)
	if found.Format == "qcow2" || found.Format == "vmdk" {
		from.format = found.Format
	}
	if found.Size > 0 {
		size = found.Size
	}
	check, whole := "", int64(0)
	if from.format == "qcow2" {
		check, whole = image, expected
	}
	if err := n.verify(s, i, size, &from, raw(device), check, whole); err != nil {
		return err
	}
	if check != "" || expected == 0 || !ok {
		return nil
	}
	if found.Size != expected {
		return fmt.Errorf("%s: the converted image is %d bytes but the source disk is %d bytes; the VM was not handed over.", disk, found.Size, expected)
	}
	n.log(success, "%s: converted image size %s GB matches the source disk", disk, fixed(float64(found.Size)/gib, 2))
	return nil
}
