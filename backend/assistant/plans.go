package assistant

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const (
	mostSteps      = 10
	enoughMemory   = 75 // percent a node may use after a plan to relieve it
	mostMoveChecks = 5  // moves of one plan that Proxmox is asked about
)

// finding is a problem a plan can fix, one step at a time.
type finding struct {
	name, kind string // of the action its steps are
	hint       string
	ofHost     bool
	build      func(*draft, args) error
}

// findings has no plan for a problem whose action is off.
func findingsFor(kinds []string) []finding {
	return keep([]finding{
		{"unprotected_guests", "backup_add", "unprotected_guests: add guests no backup job covers to an existing job (cluster optional).", false, (*draft).protect},
		{"host_memory", "migrate", "host_memory: move the biggest guests off a host short of RAM (host).", true, (*draft).relieve},
		{"pending_updates", hostKind, "pending_updates: maintenance on, install the updates, maintenance off (host).", true, (*draft).update},
	}, func(f finding) bool { return slices.Contains(kinds, f.kind) })
}

// draft is a plan being made.
type draft struct {
	*question
	plan
	summary string
	nothing string  // why there is nothing to do
	notes   []check // for the model: what was left out and why
}

func proposePlan(q *question, a args) (*result, error) {
	if q.can == nil {
		return nil, outOfScope("Actions are not enabled.")
	}
	could := findingsFor(q.can.kinds)
	name, err := a.need("finding", list(could, func(f finding) string { return f.name }))
	if err != nil {
		return nil, err
	}
	if err := q.mayPropose(); err != nil {
		return nil, err
	}
	// A plan asks Proxmox a lot, so there is one for a question.
	if !q.spend("plan", 1) {
		return nil, outOfScope("One remediation plan per question: answer with the plan already proposed, the user can ask for another one next.")
	}
	d := &draft{question: q, plan: plan{ID: ids.UUID(), Finding: name, Steps: []planStep{}}, notes: []check{}}
	f := could[slices.IndexFunc(could, func(f finding) bool { return f.name == name })]
	if err := f.build(d, a); err != nil {
		q.mu.Lock()
		q.spent["plan"]-- // the model may ask again, better
		q.mu.Unlock()
		return nil, err
	}
	if d.nothing != "" {
		return answer(o("status", "nothing-to-do", "proposed", d.nothing, "checks", d.notes)), nil
	}
	var seen []check
	for _, s := range d.Steps {
		if s.Card != nil {
			for _, c := range s.Card.Preflight.Checks {
				if c.Level != "ok" {
					seen = append(seen, check{c.Level, fmt.Sprintf("Step %d: %s", s.Step, c.Text)})
				}
			}
		}
	}
	summary := d.summary
	if summary != "" {
		summary = " (" + summary + ")"
	}
	return &result{plans: []plan{d.plan}, value: o("status", "awaiting-approval",
		"proposed", fmt.Sprintf("Proposed a %d-step plan: %s%s, waiting for the user's approval step by step", len(d.Steps), d.Title, summary),
		"checks", append([]check{}, cut(slices.Concat(seen, d.notes), mostSteps)...))}, nil
}

// room is how many cards the plan may have: more could not run in this
// conversation anyway.
func (d *draft) room() int { return max(1, min(mostSteps, d.can.most)) }

// add makes the next step, which waits for the card before it.
func (d *draft) add(kind string, t target, params row, p preflight) error {
	after := 0
	for _, s := range d.Steps {
		if s.Card != nil {
			after = s.Step
		}
	}
	c, err := d.issueStep(kind, t, params, p, d.ID, len(d.Steps)+1, after)
	if err == nil {
		d.Steps = append(d.Steps, planStep{Step: c.Step, Card: &c})
	}
	return err
}

func later(n int) string { return fmt.Sprintf("%d more left for a later conversation", n) }

// node finds the node a plan is about, which the user must have named.
func (d *draft) node(a args, typedOnly bool) (host, error) {
	ref, in := a.text("host"), a.text("cluster")
	if ref == "" {
		return host{}, badArgument("Pass host: the host the finding is about.")
	}
	if err := d.groundsCluster(in); err != nil {
		return host{}, err
	}
	_, h, err := d.seen.findHost(ref, in)
	if err != nil {
		return h, err
	}
	if err := d.can.grounds(h.target(), typedOnly, false); err != nil {
		return h, err
	}
	return h, d.oneOnly(h.target(), "")
}

// protect puts guests without a backup into jobs there are.
func (d *draft) protect(a args) error {
	if err := d.groundsCluster(a.text("cluster")); err != nil {
		return err
	}
	clusters, err := d.clustersOf(a.text("cluster"))
	if err != nil {
		return err
	}
	if len(clusters) == 0 {
		return outOfScope("Adding guests to backup jobs is not available to a vDC tenant: your backup jobs follow your pools.")
	}
	if err := d.spendProposal(); err != nil {
		return err
	}
	p, err := d.protection(clusters)
	if err != nil {
		return err
	}
	without := 0
	for _, g := range p.without {
		if len(d.Steps) >= d.room() {
			break
		}
		job := fittingJob(p.jobs[g.conn], g.guest)
		if job == "" {
			without++
			continue
		}
		params := row{"jobId": job}
		if err := d.add("backup_add", g.target(), params, d.inspect("backup_add", g.target(), params, true)); err != nil {
			return err
		}
	}
	all, steps := len(p.without), len(d.Steps)
	if steps == 0 {
		if d.nothing = "Every guest is protected by a backup job."; all > 0 {
			d.nothing = fmt.Sprintf("None of the %d unprotected guests fits an existing backup job: create a job from the Backups page.", all)
		}
		return nil
	}
	d.Title = fmt.Sprintf("Add %d unprotected guests to existing backup jobs", steps)
	d.summary = fmt.Sprintf("%d unprotected, %d in this plan", all, steps)
	if left := all - steps - without; left > 0 {
		d.summary += ", " + later(left)
	}
	if without > 0 {
		d.summary += fmt.Sprintf(", %d with no compatible job", without)
	}
	return nil
}

// relieve moves guests off a node that is short of memory.
func (d *draft) relieve(a args) error {
	h, err := d.node(a, false)
	if err != nil {
		return err
	}
	if err := d.spendProposal(); err != nil {
		return err
	}
	if h.mem <= enoughMemory {
		d.nothing = fmt.Sprintf("%s uses %s %% of its RAM, under %d %%: nothing to relieve.", h.name, js(h.mem), enoughMemory)
		return nil
	}
	guests := keep(d.seen.guests, func(g guest) bool {
		return g.conn == h.conn && g.node == h.name && g.status == "running" && !g.template
	})
	slices.SortStableFunc(guests, func(a, b guest) int { return cmp.Compare(b.memUsed, a.memUsed) })
	taken := map[string]float64{} // so that two steps do not count on the same memory
	used, asked, full := h.memUsed, 0, false
	var skipped, why []string
	for _, g := range guests {
		if used/h.memTotal*100 <= enoughMemory {
			break
		}
		if len(d.Steps) >= d.room() {
			full = true
			break
		}
		if asked >= mostMoveChecks {
			break
		}
		to := d.best(g, taken)
		if to == "" {
			continue
		}
		asked++
		params := row{"target": to, "online": true}
		p := d.inspect("migrate", g.target(), params, false)
		if b := p.block(); b != nil {
			skipped = append(skipped, g.name)
			d.notes = append(d.notes, check{"warn", "Skipped " + g.name + ": " + b.Text})
			short := "refused by the preflight"
			if strings.Contains(b.Text, "local storage") {
				short = "local storage"
			} else if strings.Contains(b.Text, "tied to its host") {
				short = "host-bound resources"
			}
			if !slices.Contains(why, short) {
				why = append(why, short)
			}
			continue
		}
		taken[to] += g.memTotal
		used -= g.memUsed
		if err := d.add("migrate", g.target(), params, p); err != nil {
			return err
		}
	}
	plural := func(n int) string {
		if n > 1 {
			return "s"
		}
		return ""
	}
	left := ""
	if n := len(skipped); n > 0 {
		left = fmt.Sprintf("%d guest%s skipped: %s", n, plural(n), strings.Join(why, ", "))
	}
	if len(d.Steps) == 0 {
		if d.nothing = "No other host of " + h.cluster + " has the RAM to take a guest of " + h.name + "."; left != "" {
			d.nothing = "No guest of " + h.name + " can move now (" + left + ")."
		}
		return nil
	}
	d.Title = "Relieve the RAM of " + h.name
	d.summary = fmt.Sprintf("%s at %s %% RAM, about %s %% once the %d moves are done", h.name, js(h.mem), js(one(used/h.memTotal*100)), len(d.Steps))
	if left != "" {
		d.summary += "; " + left
	}
	if full {
		d.summary += fmt.Sprintf("; the cap of %d action%s per conversation stops it there, more moves left for a later conversation", d.room(), plural(d.room()))
	}
	return nil
}

// update takes a node out of service, has the user install its updates, and
// takes it back.
func (d *draft) update(a args) error {
	h, err := d.node(a, true)
	if err != nil {
		return err
	}
	if !d.mayNode("node.manage", h) {
		return outOfScope("You do not have the permission to put %s in or out of maintenance.", h.name)
	}
	if err := d.spendProposal(); err != nil {
		return err
	}
	count := ""
	v, err := d.updates(h)
	if err == nil {
		all, _ := v.([]any)
		if len(all) == 0 {
			d.nothing = h.name + " has no pending update."
			return nil
		}
		count = fmt.Sprintf("%d ", len(all))
	}
	step := func(mode string) error {
		params := row{"mode": mode}
		return d.add(hostKind, h.target(), params, d.inspect(hostKind, h.target(), params, true))
	}
	cards := 0
	if h.maintenance == "" {
		if err := step("enter"); err != nil {
			return err
		}
		cards++
	}
	d.Title = "Install the pending updates of " + h.name
	d.Steps = append(d.Steps, planStep{Step: len(d.Steps) + 1, Manual: &manual{
		Text: "Install the " + count + "pending updates of " + h.name + " from the Rolling Update tab of " + h.cluster + ", then come back for the next step.",
		Link: "/infrastructure/inventory?selectType=cluster&selectId=" + proxmox.Escape(h.conn),
	}})
	if cards >= d.room() {
		d.summary = "the exit from maintenance, " + later(1)
		return nil
	}
	return step("exit")
}
