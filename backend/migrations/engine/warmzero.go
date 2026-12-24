package engine

import (
	"cmp"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// A thick volume shows what a deleted disk left on the storage. A warm migration
// only copies the blocks that the source uses, so all others are zeroed first.

const (
	mostSlice  = gib
	leastSlice = copyBlock
	streams    = 4 // that write zeros at once
)

func sliceOf(rate int) int64 {
	if rate <= 0 {
		return mostSlice
	}
	return min(mostSlice, max(leastSlice, int64(rate)*mib/4/leastSlice*leastSlice))
}

// zeroScript zeroes a device slice by slice. It has the array do that, or
// writes zeros when the array refuses.
func zeroScript(device string, rate int) string {
	d := q(device)
	var write, waits strings.Builder
	for i := range streams {
		size := `"$per"`
		if i == streams-1 {
			size = fmt.Sprintf(`"$((len - %d * per))"`, i)
		}
		fmt.Fprintf(&write, "    head -c %[1]s /dev/zero | dd of=%[2]s bs=4M iflag=fullblock oflag=seek_bytes,direct conv=notrunc status=none seek=$((off + %[3]d * per)) 2>\"$t/z%[3]d\" & p%[3]d=$!\n", size, d, i)
		fmt.Fprintf(&waits, "    wait $p%d || fail=1\n", i)
	}
	return `sz=$(blockdev --getsize64 ` + d + `) || { echo "zero-error: cannot read the size of "` + d + `; exit 1; }
case "$sz" in ''|*[!0-9]*) echo "zero-error: unexpected size '$sz' for "` + d + `; exit 1;; esac
[ "$sz" -gt 0 ] || { echo "zero-error: "` + d + `" reports a size of 0"; exit 1; }
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
start=$(($(date +%s%N) / 1000000))
cap=` + fmt.Sprint(int64(rate)*mib) + `
slice=` + fmt.Sprint(sliceOf(rate)) + `
off=0
mode=offload
ms() { echo $(($(date +%s%N) / 1000000 - start)); }
report() { e=$(ms); echo "$off bytes copied, $((e / 1000)).$(printf %03d $((e % 1000))) s"; }
pace() { [ "$cap" -gt 0 ] || return 0; e=$(ms); due=$((off * 1000 / cap)); [ "$due" -gt "$e" ] || return 0; w=$((due - e)); sleep "$((w / 1000)).$(printf %03d $((w % 1000)))"; }
while [ "$off" -lt "$sz" ]; do
  len=$((sz - off)); [ "$len" -le "$slice" ] || len=$slice
  if [ "$mode" = offload ]; then
    if out=$(blkdiscard -z -o "$off" -l "$len" ` + d + ` 2>&1); then
      [ "$off" -ne 0 ] || echo "zero-mode: offload"
    else
      echo "blkdiscard-refused: $out"; echo "zero-mode: stream"; mode=stream; continue
    fi
  else
    per=$((len / ` + fmt.Sprint(streams) + ` / 4194304 * 4194304))
` + write.String() + "    fail=0\n" + waits.String() + `    if [ "$fail" -ne 0 ]; then cat "$t"/z*; exit 1; fi
  fi
  off=$((off + len)); pace; report
done
[ "$off" -eq "$sz" ] || { echo "zero-error: stopped at $off of $sz bytes"; exit 1; }`
}

var zeroRefused = regexp.MustCompile(`blkdiscard-refused: ([^\r\n]*)`)

// zeroing zeroes the volumes of a run, one after another.
type zeroing struct {
	w           *warm
	rate        int // MiB a second, 0 for no limit
	total, done int64
	last        int // progress
}

func (z *zeroing) disk(i int, device string, size int64) error {
	w, slice, start := z.w, sliceOf(z.rate)/mib, time.Now()
	w.log(info, "Disk %d: zeroing thick target %s (%s GB): mandatory on thick storage and can take a long time. Rate limit %s, %d MiB slices; mode and progress follow", i+1, device, inGB(size), inWords(z.rate), slice)
	var lines sync.WaitGroup
	var m meter
	head, mode, said := "", "", time.Time{}
	tell := func(l level, format string, args ...any) { lines.Go(func() { w.log(l, format, args...) }) }
	seen := func(chunk string) {
		if mode == "" {
			head += chunk
			if refused := zeroRefused.FindStringSubmatch(head); refused != nil && strings.Contains(head, "zero-mode: stream") {
				mode = "streamed zeros"
				tell(warn, "Disk %d: the array refused the write-zeroes offload (%s); streaming zeros from /dev/zero in %d parallel ranges per %d MiB slice instead", i+1, cmp.Or(strings.TrimSpace(refused[1]), "no reason given"), streams, slice)
			} else if strings.Contains(head, "zero-mode: offload") {
				mode = "write-zeroes offload"
				tell(info, "Disk %d: the array accepted the write-zeroes offload (blkdiscard -z); zeroing in %d MiB slices", i+1, slice)
			}
		}
		bytes, _, speed, ok := m.read(chunk)
		if !ok || time.Since(said) < sayEvery {
			return
		}
		said = time.Now()
		bytes = min(bytes, size)
		z.last = max(z.last, scaled(0, 10, z.done+bytes, z.total))
		progress := z.last
		lines.Go(func() {
			if w.set("preparing_disks", fields{"progress": progress, "transfer_speed": "Zeroing: " + inMBs(speed)}) == nil {
				w.log(info, "Disk %d: zeroed %s of %s GB (%s average)", i+1, inGB(bytes), inGB(size), inMBs(speed))
			}
		})
	}
	err := w.node.stoppable(stopZeroing(device), func() error {
		r, err := w.node.send(nodessh.Command{Line: zeroScript(device, z.rate), Timeout: copyTime, Inactivity: copyQuiet, OnData: seen})
		if err != nil {
			return err
		}
		what := "Failed to zero thick target " + device + " before warm copy (unwritten regions would expose stale data): "
		if !r.Success {
			return fmt.Errorf("%s%s", what, cmp.Or(r.Output, r.Error))
		}
		if mode == "" {
			return fmt.Errorf("%s", strings.TrimSpace(what+"the zeroing script reported no zeroed slice. "+r.Output))
		}
		return nil
	})
	lines.Wait()
	if err != nil {
		return err
	}
	z.done += size
	took := max(0.001, time.Since(start).Seconds())
	w.log(success, "Disk %d: zeroed thick target %s in %s (%s, %s average, limit %s)", i+1, device, spellLong(took), mode, inMBs(float64(size)/took), inWords(z.rate))
	return nil
}

// stopZeroing ends the script of a device, and what it runs.
func stopZeroing(device string) string {
	if !kernelDevice.MatchString(device) {
		return "true"
	}
	return fmt.Sprintf(`pkill -f '[b]lockdev --getsize64 .?%[1]s' 2>/dev/null; pkill -f '[d]d of=%[1]s ' 2>/dev/null; true`, device)
}

func spellLong(seconds float64) string {
	n := int(round(max(0, seconds)))
	switch {
	case n < 60:
		return fmt.Sprintf("%d s", n)
	case n < 3600:
		return fmt.Sprintf("%d min %02d s", n/60, n%60)
	}
	return fmt.Sprintf("%d h %02d min", n/3600, n%3600/60)
}
