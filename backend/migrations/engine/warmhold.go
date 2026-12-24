package engine

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/migrations"
)

// When a warm migration copies again, when it waits, and when it cuts over.

// cutover reports whether the operator asked for the cutover.
func (j *job) cutover() bool { return j.signal().Cutover != nil }

// forget clears a request of the operator on the row, and in the run.
func (j *job) forget(assignments string, args ...any) error {
	_, err := j.DB.Exec(j.ctx, `UPDATE migration_jobs SET `+assignments+`, updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1`, append([]any{j.id}, args...)...)
	if err != nil {
		return err
	}
	return j.look()
}

// withdraw takes a request for the cutover back. One that came meanwhile stays.
func (j *job) withdraw() {
	if at := j.signal().Cutover; at != nil {
		_ = j.forget(`cutover_requested_at = CASE WHEN cutover_requested_at = $2 THEN NULL ELSE cutover_requested_at END`, *at)
	}
}

// budget is what a cutover may take, and what it always takes, in seconds.
type budget struct {
	allowed, fixed float64
	passes         int
	manual         bool
}

const (
	usualBudget  = 300
	usualPasses  = 5
	shutdownTime = 20 // seconds that a guest needs to go down
	guestBoot    = 30 // and to come up
	convertGuess = 100
	mostSeconds  = math.MaxInt32
)

type decision int

const (
	copyAgain decision = iota
	cutOverNow
	askOperator
)

// decide says what comes after a copy of what changed, and how long the machine
// would be down if it were cut over now. pass counts from 0.
func (b budget) decide(pass int, changed int64, speed float64) (decision, int) {
	copying := 0.0
	if changed > 0 {
		copying = math.Inf(1)
		if speed > 0 {
			copying = float64(changed) / speed
		}
	}
	down := b.fixed + copying
	seconds := mostSeconds
	if down < mostSeconds {
		seconds = int(round(down))
	}
	switch {
	case b.manual:
		return copyAgain, seconds
	case down <= b.allowed:
		return cutOverNow, seconds
	case pass+1 >= b.passes:
		return askOperator, seconds
	}
	return copyAgain, seconds
}

const (
	passTries = 5
	passAgain = time.Minute
	gateEvery = 3 * time.Second
	gateTime  = 2 * time.Hour
)

// again copies what changed, and tries again after a failure: the target still
// holds the last whole copy. cut is true when the operator asked for the cutover
// in between.
func (w *warm) again(name string, pass func() (int64, error)) (bytes int64, cut bool, err error) {
	for try := 1; ; try++ {
		bytes, err := pass()
		if err == nil || w.check() != nil {
			return bytes, false, err
		}
		if try >= passTries {
			return 0, false, fmt.Errorf("%s failed %d times in a row, last error: %w", name, try, err)
		}
		w.log(warn, "%s failed (attempt %d of %d): %s. The copy on the target is intact; retrying in %.0fs from the last completed pass", name, try, passTries, err, passAgain.Seconds())
		if woken, err := w.await(passAgain, w.cutover); err != nil || woken {
			return 0, woken, err
		}
	}
}

// await waits for a time, or until one of some conditions holds.
func (j *job) await(d time.Duration, until ...func() bool) (woken bool, err error) {
	for end := time.Now().Add(d); ; {
		if err := j.check(); err != nil {
			return false, err
		}
		for _, is := range until {
			if is() {
				return true, nil
			}
		}
		left := time.Until(end)
		if left <= 0 {
			return false, nil
		}
		if err := j.sleep(min(left, time.Second)); err != nil {
			return false, err
		}
	}
}

// gate waits for the operator when the source changes too fast.
func (w *warm) gate(seconds int) error {
	if err := w.set("awaiting_cutover", fields{"projected_downtime_sec": seconds}); err != nil {
		return err
	}
	why, minutes := "The source is changing faster than it converges.", int(round(float64(seconds)/60))
	if w.budget.allowed < w.floor {
		why = fmt.Sprintf("The %vs budget is below the ~%vs floor every cutover carries (shutdown + boot), so no delta pass can ever meet it.", w.budget.allowed, w.floor)
	}
	w.log(warn, `Reached %d delta passes; projected cutover downtime ~%ds (~%d min) exceeds the %vs budget. %s Click "Cutover now" to proceed (VM offline ~%d min), or cancel and use a cold migration.`, w.budget.passes, seconds, minutes, w.budget.allowed, why, minutes)
	asked, err := w.await(gateTime, w.cutover)
	if err != nil {
		return err
	}
	if !asked {
		return fmt.Errorf("Operator gate timed out after %.0fh with no cutover decision; the job was left paused too long", gateTime.Hours())
	}
	w.log(info, "Operator requested cutover — proceeding to final delta")
	return nil
}

// wantsConversion reads whether the guest is to be converted. The operator can
// change that until the cutover.
func (w *warm) wantsConversion() bool {
	var now *bool
	if err := w.DB.QueryRow(w.ctx, `SELECT CASE WHEN jsonb_typeof(config->'convertGuest') = 'boolean' THEN (config->>'convertGuest')::boolean END FROM migration_jobs WHERE id = $1`, w.id).Scan(&now); err != nil || now == nil {
		now = w.want.Convert
	}
	return now == nil || *now
}

// shortage says what the node lacks to convert the guest, or "".
func (w *warm) shortage() string {
	if !w.wantsConversion() {
		return ""
	}
	r := w.node.sh(migrations.SpaceProbe, 0)
	if !r.Success {
		return ""
	}
	return migrations.WorkspaceIn(r.Output, false).Short
}

// mayCutOver keeps the source running while the node has no room to convert it.
func (w *warm) mayCutOver(asked bool) (bool, error) {
	short := w.shortage()
	if short == "" {
		return true, nil
	}
	if asked || w.cutover() {
		w.withdraw()
		w.log(warn, `Cutover not started: %s. The source VM stays on and the replication goes on. Free up space there and click "Cutover now" again, or clear the guest conversion in that dialog`, short)
		return false, nil
	}
	if !w.toldRoom {
		w.toldRoom = true
		w.log(warn, `Cutover on hold: %s. The source VM stays on and the replication goes on. The cutover starts by itself once there is room; to go on without the guest conversion, click "Cutover now" and clear it there`, short)
	}
	_, err := w.rest(func() time.Duration {
		if w.shortage() == "" {
			return 0
		}
		return time.Duration(w.interval(w.want.Interval)) * time.Second
	}, false)
	return false, err
}

func (w *warm) interval(own any) int {
	return migrations.IntervalOf(w.ctx, w.DB, w.tenant, w.want.Source, own)
}

// A migration that waits between two copies gives its slot to others.

type slotFor int

const (
	forCopy      slotFor = iota
	forLateCopy          // the jobs that wait in a queue go first
	forCutover           // only other cutovers count
	slotEvery    = 5 * time.Second
	intervalLook = 30 * time.Second
	queueFirst   = 3 // intervals that the queue goes first
)

func (w *warm) giveSlot() bool {
	var batch *string
	if err := w.DB.QueryRow(w.ctx, `UPDATE migration_jobs SET hold_idle_at = now() AT TIME ZONE 'UTC', updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1 AND `+open+` RETURNING batch_id`, w.id).Scan(&batch); err != nil {
		return false
	}
	if batch != nil {
		w.background(func() { w.Pump(*batch) })
	}
	return true
}

// takeSlot is false while the limits leave no slot. It can be tried again.
func (w *warm) takeSlot(why slotFor) (got bool) {
	err := pgx.BeginFunc(w.ctx, w.DB, func(tx pgx.Tx) error {
		most, err := lockLimits(w.ctx, tx, w.want.Target, w.want.Source)
		if err != nil {
			return err
		}
		own, err := slotsOf(w.ctx, tx, `WHERE id = $1`, w.id)
		if err != nil || len(own) != 1 {
			return err
		}
		where := busySlots + ` AND id <> $3`
		if why == forCutover {
			where += ` AND cutover_requested_at IS NOT NULL`
		}
		active, err := slotsOf(w.ctx, tx, where, own[0].Target, own[0].Source, w.id)
		if err != nil || !own[0].fits(active, most) {
			return err
		}
		if why == forLateCopy {
			var queued bool
			if err := tx.QueryRow(w.ctx, `SELECT EXISTS (SELECT FROM migration_jobs j JOIN migration_batches b ON b.id = j.batch_id WHERE j.status = 'queued' AND b.status = 'running' AND j.target_connection_id = $1)`, own[0].Target).Scan(&queued); err != nil || queued {
				return err
			}
		}
		_, err = tx.Exec(w.ctx, `UPDATE migration_jobs SET hold_idle_at = NULL, updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1`, w.id)
		got = err == nil
		return err
	})
	return got && err == nil
}

// fits reports whether a job has room next to those that run.
func (s slot) fits(active []slot, most limits) bool {
	target, node, host := 0, 0, 0
	for _, a := range active {
		if a.Target == s.Target {
			target++
			if a.Node == s.Node {
				node++
			}
		}
		if a.Source == s.Source && a.host() == s.host() {
			host++
		}
	}
	return target < most.cluster && node < most.node && host < most.host
}

// takeCutover waits for the turn of a cutover.
func (w *warm) takeCutover() error {
	for told := false; !w.takeSlot(forCutover); {
		if !told {
			told = true
			w.log(info, "Cutover requested: waiting for its turn, as many cutovers as the node or the source host allows are already running. The source VM stays up meanwhile.")
		}
		if err := w.sleep(slotEvery); err != nil {
			return err
		}
	}
	return nil
}

type wake int

const (
	forPass wake = iota
	forCut
	forTest
)

// woken waits, and returns early for what the operator asks.
func (w *warm) woken(d time.Duration) (wake, error) {
	why := forPass
	_, err := w.await(d, func() bool {
		s := w.signal()
		switch {
		case s.Cutover != nil:
			why = forCut
		case s.Test != nil:
			why = forTest
		}
		return why != forPass
	})
	return why, err
}

// rest waits between two copies. The interval is asked for again and again,
// because the operator can change it. rested is true when the job waits already.
func (w *warm) rest(interval func() time.Duration, rested bool) (wake, error) {
	if w.cutover() {
		if rested {
			return forCut, w.takeCutover()
		}
		return forCut, nil
	}
	every, start := interval(), time.Now()
	given, queue := w.giveSlot(), start.Add((1+queueFirst)*every)
	for left := every; left > 0; left = time.Until(start.Add(every)) {
		why, err := w.woken(min(left, intervalLook))
		if err == nil && why == forCut {
			err = w.takeCutover()
		}
		if err != nil || why != forPass {
			return why, err
		}
		every = interval()
	}
	for told := false; given; {
		how := forCopy
		if time.Now().Before(queue) {
			how = forLateCopy
		}
		if w.takeSlot(how) {
			break
		}
		if !told {
			told = true
			w.log(info, "Next sync is waiting for a free migration slot: the limits of the target cluster, of its node or of the source host are reached, or VMs of a bulk migration are still queued.")
		}
		why, err := w.woken(slotEvery)
		if err == nil && why == forCut {
			err = w.takeCutover()
		}
		if err != nil || why != forPass {
			return why, err
		}
	}
	if err := w.check(); err != nil {
		return forPass, err
	}
	if w.cutover() {
		return forCut, nil
	}
	return forPass, nil
}

// lap is what a copy of the changes took.
type lap struct {
	seconds float64
	bytes   int64
	speed   float64 // of the full copy, in bytes a second
}

// measure is what the row keeps for the estimate of a cutover.
type measure struct {
	Rate     float64 `json:"changeRateBytesPerSec"`
	Speed    float64 `json:"throughputBytesPerSec"`
	Overhead float64 `json:"passOverheadSec"`
	Fixed    float64 `json:"fixedDowntimeSec"`
	Allowed  float64 `json:"targetDowntimeSec"`
}

// downtime guesses how long the machine is down, with a time between copies.
func (m measure) downtime(interval float64) int {
	part := 0.0
	if m.Speed > 0 {
		part = min(m.Rate/m.Speed, 0.95)
	}
	return int(round(m.Fixed + part*(m.Overhead+part*interval)))
}

// The intervals that the dialog offers, in seconds.
var intervalSteps = []float64{60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 28800, 43200, 86400}

// suggest finds an interval that leaves the source time to rest and still meets
// the budget. pass is how long a copy takes, and window the time between the
// starts of the last two.
func (m measure) suggest(pass, window float64) int {
	least, most := 4*pass, 4*window
	if m.Rate > 0 && m.Speed > 0 {
		fit := intervalSteps[0]
		if spare := (m.Allowed - m.Fixed) / 2; spare > 0 {
			fit = spare * m.Speed / m.Rate
		}
		most = min(most, fit)
	}
	longest := intervalSteps[0]
	for _, s := range intervalSteps {
		if s <= most {
			longest = s
		}
	}
	if longest >= least {
		return int(longest)
	}
	for _, s := range intervalSteps {
		if s >= least {
			return int(s)
		}
	}
	return int(intervalSteps[len(intervalSteps)-1])
}

const mostSamples = 3

type syncTime struct{ took, overhead, rate float64 }

// holding is what a job remembers of its waits.
type holding struct {
	known   int // seconds of the interval that the operator was told, or 0
	warned  bool
	started time.Time // of the last copy
	samples []syncTime
}

func spell(seconds float64) string {
	n := int(round(max(0, seconds)))
	h, m, s := n/3600, n%3600/60, n%60
	switch {
	case n < 60:
		return fmt.Sprintf("%d s", n)
	case h > 0 && m > 0:
		return fmt.Sprintf("%d h %d min", h, m)
	case h > 0:
		return fmt.Sprintf("%d h", h)
	case s > 0:
		return fmt.Sprintf("%d min %d s", m, s)
	}
	return fmt.Sprintf("%d min", m)
}

func spellInterval(seconds int) string {
	if seconds >= 3600 && seconds%3600 == 0 {
		return fmt.Sprintf("%d h", seconds/3600)
	}
	return fmt.Sprintf("%.0f min", round(float64(seconds)/60))
}

// readInterval reads the time between two copies, and tells when it changed.
func (w *warm) readInterval() time.Duration {
	var own any
	if err := w.DB.QueryRow(w.ctx, `SELECT config->'syncIntervalSec' FROM migration_jobs WHERE id = $1`, w.id).Scan(&own); err != nil {
		own = w.want.Interval
	}
	now := w.interval(own)
	if h := &w.held; h.known != 0 && h.known != now {
		w.log(info, "Interval between two syncs changed from %s to %s.", spellInterval(h.known), spellInterval(now))
	}
	w.held.known = now
	return time.Duration(now) * time.Second
}

// note keeps what a copy took, to suggest an interval and to guess the time the
// machine is down.
func (h *holding) note(r lap, b budget) (m measure, suggested int, ok bool) {
	started := time.Now().Add(-time.Duration(r.seconds * float64(time.Second)))
	last := h.started
	h.started = started
	if last.IsZero() {
		return m, 0, false
	}
	window, copying := max(1, started.Sub(last).Seconds()), 0.0
	if r.speed > 0 {
		copying = float64(r.bytes) / r.speed
	}
	h.samples = append(h.samples, syncTime{r.seconds, max(0, r.seconds-copying), float64(r.bytes) / window})
	h.samples = h.samples[max(0, len(h.samples)-mostSamples):]
	most := func(of func(syncTime) float64) (n float64) {
		for _, s := range h.samples {
			n = max(n, of(s))
		}
		return n
	}
	m = measure{Rate: most(func(s syncTime) float64 { return s.rate }), Speed: r.speed, Overhead: most(func(s syncTime) float64 { return s.overhead }), Fixed: b.fixed, Allowed: b.allowed}
	return m, m.suggest(most(func(s syncTime) float64 { return s.took }), window), true
}

// hold waits until the next copy, and runs the tests that the operator asks for
// meanwhile. cut is true when the cutover comes next.
func (w *warm) hold(r lap) (cut bool, err error) {
	w.held.known = 0
	every := w.readInterval()
	if r.seconds > every.Seconds() && !w.held.warned {
		w.held.warned = true
		w.log(warn, "The last sync took %s, longer than the %s interval between two syncs: the source spends more time taking and merging snapshots than resting. A longer interval would relieve it.", spell(r.seconds), spellInterval(w.held.known))
	}
	if m, suggested, ok := w.held.note(r, w.budget); ok {
		if err := w.set("", fields{"suggested_sync_interval_sec": suggested, "sync_measure": m, "projected_downtime_sec": m.downtime(every.Seconds())}); errors.Is(err, errCancelled) {
			return false, err
		}
	}
	why, err := w.rest(w.readInterval, false)
	for err == nil && why == forTest {
		if err = w.test(); err == nil {
			why, err = w.rest(func() time.Duration { return 0 }, true)
		}
	}
	if cut = why == forCut; cut {
		w.held = holding{} // when it does not come, the time between copies says nothing
	}
	return cut, err
}

const freshCopy = 30 * time.Second

// catchUp copies once more while the source still runs, so that less is left
// when it is off. It is no failure when that does not work.
func (w *warm) catchUp(last time.Time, pass func() (int64, error)) (int64, error) {
	if !last.IsZero() && time.Since(last) < freshCopy {
		return 0, nil
	}
	w.log(info, "Cutover: one more sync first, while the source VM still runs. Only what changes during this sync is left to copy once the source is stopped.")
	start := time.Now()
	bytes, err := pass()
	if stopped := w.check(); stopped != nil {
		return 0, stopped
	}
	if err != nil {
		w.log(warn, "Catch-up sync failed (%s). Carrying on with the cutover: the changes since the last sync are copied with the source stopped, which lengthens the downtime.", err)
		return 0, nil
	}
	w.log(info, "Catch-up sync: %s MB in %.0f s. Stopping the source now.", fixed(float64(bytes)/mib, 1), max(1, round(time.Since(start).Seconds())))
	return bytes, nil
}

const (
	offWait    = 30 * time.Minute
	offLook    = 10 * time.Second // between two looks at what the operator asks
	offEvery   = 3 * time.Second
	offNote    = time.Minute
	offConfirm = 2 * time.Minute
)

// offWithin looks for a while whether the source is off. A look that fails says
// nothing.
func (w *warm) offWithin(d time.Duration) (bool, error) {
	for end := time.Now().Add(d); time.Now().Before(end); {
		if off, err := w.src.off(); err == nil && off {
			return true, nil
		}
		if err := w.sleep(min(offEvery, max(time.Until(end), time.Millisecond))); err != nil {
			return false, err
		}
	}
	return false, nil
}

// powerOff has the guest shut down, and waits until the source is off for sure.
// It is never turned off by force unless its guest cannot be asked or the
// operator wants it.
func (w *warm) powerOff(announce, status string) error {
	w.log(info, "%s", announce)
	err := w.src.shutdown()
	if stopped := w.check(); stopped != nil {
		return stopped
	}
	refused, l := "", info
	if err != nil {
		refused, l = "The guest refused the shutdown request. ", warn
		w.log(warn, "Guest shutdown could not be initiated (%s)", err)
		if w.src.deaf(err) {
			w.log(warn, "No guest tools are running on the source, so it can never honour a shutdown request: powering it off hard now. The final delta is crash-consistent, as after a power loss.")
			if err := w.src.halt(); err != nil {
				w.log(bad, "Hard power off was refused by the source host (%s); waiting for a powered-off state instead", err)
			} else {
				if off, err := w.offWithin(offConfirm); off || err != nil {
					return err
				}
				w.log(warn, "The hard power off was accepted but the source still reports a powered-on state; handing the wait over to the operator")
			}
		}
	}
	end, noted, forced := time.Now().Add(offWait), time.Now(), false
	if err := w.set(status, fields{"current_step": "awaiting_power_off"}); err != nil {
		return err
	}
	w.log(l, `%sWaiting up to %.0f min for the source to reach a confirmed powered-off state. Shut it down from the guest, or use "Force power off" to stop it now.`, refused, offWait.Minutes())
	for time.Now().Before(end) {
		if err := w.check(); err != nil {
			return err
		}
		if !forced && w.signal().PowerOff {
			forced = true
			w.log(warn, "Operator requested a hard power off of the source")
			if err := w.src.halt(); err != nil {
				w.log(bad, "Hard power off was refused by the source host (%s); still waiting for a powered-off state", err)
			}
		}
		if off, err := w.offWithin(min(offLook, time.Until(end))); off || err != nil {
			return err
		}
		if left := time.Until(end); time.Since(noted) >= offNote && left > 0 {
			noted = time.Now()
			w.log(info, "Still waiting for the source to power off; %.0f min left before the migration gives up", max(1, round(left.Minutes())))
		}
	}
	return errors.New("Cutover aborted: source VM did not reach a confirmed powered-off state (no final delta taken; any target volume holding a completed copy is kept, not deleted)")
}

// disksCopied marks the volumes as whole copies, which are kept after a failure.
func (w *warm) disksCopied() {
	for _, v := range w.job.disks {
		v.copied = true
	}
}

func (w *warm) holdsCopy() bool {
	return slices.ContainsFunc(w.job.disks, func(v *volume) bool { return v.id != "" && v.copied })
}
