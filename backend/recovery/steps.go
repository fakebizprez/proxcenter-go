package recovery

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/replication"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// step is one thing that a run does. Each looks first at how things are, so
// doing it again is safe.
type step struct {
	Position int       `json:"position"`
	Kind     string    `json:"kind"`
	VMID     *int      `json:"vmid"`
	Title    string    `json:"title"`
	Status   string    `json:"status"` // open, running, waiting, done, failed, interrupted or skipped
	Detail   detail    `json:"detail"`
	Error    *string   `json:"error"`
	Started  *web.Time `json:"startedAt"`
	Finished *web.Time `json:"finishedAt"`
}

// detail is what a step found or made. It is stored before the step relies on
// it.
type detail struct {
	Name string `json:"name,omitempty"`
	Note string `json:"note,omitempty"` // for people

	// The machine that a step made or took over.
	Kind    string `json:"kind,omitempty"`
	Machine int    `json:"machine,omitempty"`
	Node    string `json:"node,omitempty"`
	Task    string `json:"task,omitempty"`
	Board   string `json:"board,omitempty"`
	Copy    string `json:"copy,omitempty"` // the run of replication that made it
	Proof   string `json:"proof,omitempty"`
	Wait    int    `json:"wait,omitempty"`   // seconds
	Anyway  bool   `json:"anyway,omitempty"` // a person passed over the check of the source

	// Public are the cards of a copy whose public address stays on the source.
	Public []string `json:"public,omitempty"`

	// How a source was before it was switched off. Seen says that this is known.
	// Ran of a start says that the copy runs, or may run.
	Seen  bool   `json:"seen,omitempty"`
	Ran   bool   `json:"ran,omitempty"`
	Boots bool   `json:"boots,omitempty"`
	HA    string `json:"ha,omitempty"` // "" when it is not under high availability
}

// stepsOf lists what a run of a plan does.
func stepsOf(p plan, kind string, pause bool, copies map[int]replication.Copy) (out []step) {
	add := func(kind, title string, vmid int) {
		s := step{Kind: kind, Title: title}
		if vmid != 0 {
			s.VMID, s.Detail.Name = &vmid, name(copies, vmid)
			s.Title = fmt.Sprintf(title, "“"+s.Detail.Name+"”")
		}
		out = append(out, s)
	}
	if kind == move {
		for i := len(p.Groups) - 1; i >= 0; i-- {
			for _, vmid := range p.Groups[i].Guests {
				add("stop", "Shut down %s on "+p.SourceName, vmid)
			}
		}
		for _, vmid := range p.guests() {
			add("copy", "Copy %s once more", vmid)
		}
	}
	for i, g := range p.Groups {
		for _, vmid := range g.Guests {
			switch kind {
			case rehearsal:
				add("clone", "Clone the copy of %s without its network", vmid)
			case move:
				add("claim", "Let the copy of %s take over", vmid)
			case emergency:
				add("away", "Check that %s does not run on "+p.SourceName, vmid)
				add("claim", "Let the copy of %s take over", vmid)
			}
			add("start", "Start %s on "+p.TargetName, vmid)
		}
		for _, vmid := range g.Guests {
			add("prove", "Check that %s runs", vmid)
		}
		if g.Wait > 0 && i < len(p.Groups)-1 {
			add("wait", fmt.Sprintf("Wait %d seconds after “%s”", g.Wait, g.Name), 0)
			out[len(out)-1].Detail.Name, out[len(out)-1].Detail.Wait = g.Name, g.Wait
		}
	}
	switch kind {
	case rehearsal:
		if pause {
			add("look", "Look at the clones", 0)
		}
		for _, vmid := range p.guests() {
			add("remove", "Delete the clone of %s", vmid)
		}
	case emergency:
		for _, vmid := range p.guests() {
			add("aside", "Keep %s from starting again on "+p.SourceName, vmid)
		}
	}
	return out
}

func name(copies map[int]replication.Copy, vmid int) string {
	return cmp.Or(copies[vmid].Name, strconv.Itoa(vmid))
}

// find returns the step of one kind for a guest, or nil.
func (r run) find(kind string, vmid int) *step {
	for i := range r.Steps {
		if s := &r.Steps[i]; s.Kind == kind && s.VMID != nil && *s.VMID == vmid {
			return s
		}
	}
	return nil
}

// do does one step.
func (e *engine) do(ctx context.Context, r run, s *step) error {
	switch s.Kind {
	case "wait":
		return pauseFor(ctx, time.Duration(s.Detail.Wait)*time.Second)
	case "stop":
		return e.stop(ctx, r, s)
	case "copy":
		return e.copy(ctx, r, s)
	case "clone":
		return e.clone(ctx, r, s)
	case "away":
		return e.away(ctx, r, s)
	case "claim":
		return e.claim(ctx, r, s)
	case "start":
		return e.run(ctx, r, s)
	case "prove":
		return e.prove(ctx, r, s)
	case "remove":
		return e.drop(ctx, r, s)
	case "aside":
		return e.aside(ctx, r, s)
	case "back":
		return e.back(ctx, r, s)
	}
	return errors.New("This version does not know the step “" + s.Kind + "”")
}

func pauseFor(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func (e *engine) client() *proxmox.Client { return e.kit.Proxmox }

func (e *engine) copyOf(ctx context.Context, r run, vmid int) (replication.Copy, error) {
	all, err := replication.Copies(ctx, e.kit.DB, r.plan.Tenant, r.plan.Source, r.plan.Target)
	if err != nil {
		return replication.Copy{}, err
	}
	c, there := all[vmid]
	switch {
	case !there:
		return c, errors.New("It is in no replication plan any more")
	case c.Run == "":
		return c, errors.New("It has no copy")
	}
	return c, nil
}

// source finds a guest on the source cluster. The machine is nil when the
// cluster answers but does not have it, or has another one under its number.
func (e *engine) source(ctx context.Context, r run, c replication.Copy) (m *marked.Machine, state string, config object, err error) {
	from, err := open(ctx, e.kit, r.plan, r.plan.Source)
	if err != nil {
		return nil, "", nil, err
	}
	rows, err := proxmox.Get[[]object](ctx, e.client(), from, "/cluster/resources?type=vm")
	if err != nil {
		return nil, "", nil, err
	}
	for _, row := range rows {
		if loose.Text(row["vmid"]) != strconv.Itoa(c.VMID) || row["type"] != c.Kind {
			continue
		}
		m := &marked.Machine{Conn: from, Kind: c.Kind, Node: loose.Text(row["node"]), Number: c.VMID}
		if config, err = m.Config(ctx, e.client()); err != nil {
			return nil, "", nil, err
		}
		if config == nil {
			return nil, "", nil, errors.New("The guest is moving to another node")
		}
		if !marked.Same(c.Board, marked.Identity(config)) {
			return nil, "", nil, nil
		}
		state, err := m.State(ctx, e.client())
		return m, state, config, err
	}
	return nil, "", nil, nil
}

// protection is how high availability treats a guest. It is "" for one that is
// not under it.
func (e *engine) protection(ctx context.Context, m *marked.Machine) (string, error) {
	rows, err := proxmox.Get[[]object](ctx, e.client(), m.Conn, "/cluster/ha/resources")
	if err != nil {
		return "", err
	}
	for _, row := range rows {
		if row["sid"] == sid(m) {
			if row["state"] == nil {
				return "started", nil
			}
			return loose.Text(row["state"]), nil
		}
	}
	return "", nil
}

func sid(m *marked.Machine) string {
	return map[string]string{"qemu": "vm:", "lxc": "ct:"}[m.Kind] + strconv.Itoa(m.Number)
}

// protect changes how high availability treats a guest that is under it.
func (e *engine) protect(ctx context.Context, m *marked.Machine, state string) error {
	now, err := e.protection(ctx, m)
	if err != nil || now == "" || now == state {
		return err
	}
	_, failed := e.client().PVE(ctx, m.Conn, proxmox.Request{Method: http.MethodPut, Path: "/cluster/ha/resources/" + proxmox.Escape(sid(m)), Body: proxmox.Form{{"state", state}}})
	if failed == nil || !proxmox.MaybeDone(failed) {
		return failed
	}
	if now, err = e.protection(ctx, m); err == nil && now == state {
		return nil
	}
	return errors.Join(failed, err)
}

// boot says whether a guest starts with its node.
func (e *engine) boot(ctx context.Context, m *marked.Machine, config object, on bool) error {
	value := "0"
	if on {
		value = "1"
	}
	return e.write(ctx, m, config, proxmox.Form{{"onboot", value}}, func(c object) bool { return marked.OriginOf(c).Boots == on })
}

// write changes the configuration of a guest that carries no mark, and reads it
// again. The caller has made sure that it is the right one.
func (e *engine) write(ctx context.Context, m *marked.Machine, config object, form proxmox.Form, ok func(object) bool) error {
	if ok(config) {
		return nil
	}
	_, running, failed := e.client().WriteGuestConfig(ctx, m.Conn, m.Kind, m.Node, strconv.Itoa(m.Number), form)
	if failed != nil && !proxmox.MaybeDone(failed) {
		return failed
	}
	now, err := m.Config(ctx, e.client())
	switch {
	case err == nil && now != nil && ok(now):
		return nil
	case failed != nil || err != nil:
		return errors.Join(failed, err)
	case running:
		return fmt.Errorf("Proxmox is still changing %d", m.Number)
	}
	return fmt.Errorf("%d did not take its new settings", m.Number)
}

// stop switches a source off so that it cannot come back by itself.
func (e *engine) stop(ctx context.Context, r run, s *step) error {
	c, err := e.copyOf(ctx, r, *s.VMID)
	if err != nil {
		return err
	}
	m, state, config, err := e.source(ctx, r, c)
	if err != nil {
		return err
	}
	if m == nil {
		return errors.New("The source cluster does not have this guest any more, or another one has its number")
	}
	if !s.Detail.Seen {
		if s.Detail.HA, err = e.protection(ctx, m); err != nil {
			return err
		}
		s.Detail.Seen, s.Detail.Ran, s.Detail.Boots = true, state == "running", marked.OriginOf(config).Boots
		if err := e.save(ctx, r, s); err != nil {
			return err
		}
	}
	// "ignored" keeps high availability from starting it and from forcing it off.
	if err := e.protect(ctx, m, "ignored"); err != nil {
		return fmt.Errorf("High availability could not be switched off: %w", err)
	}
	if err := e.boot(ctx, m, config, false); err != nil {
		return fmt.Errorf("The start at boot could not be switched off: %w", err)
	}
	if err := m.ShutDown(ctx, e.client(), time.Duration(r.plan.Shutdown)*time.Second); err != nil {
		return fmt.Errorf("It did not shut down. Shut it down by hand and try again, or leave it out: %w", err)
	}
	return nil
}

// off makes sure that the source of a planned move is still off. This run
// switched it off, but somebody may have started it since, so a source that does
// not answer is not enough.
func (e *engine) off(ctx context.Context, r run, c replication.Copy) error {
	m, state, _, err := e.source(ctx, r, c)
	if err != nil {
		return fmt.Errorf("Nobody knows whether it is still off on the source, so its copy was not started. Go on once the source answers, or make sure that it is off and start the copy in Proxmox: %w", err)
	}
	if m == nil {
		return errors.New("The source cluster does not show this guest any more, or another one has its number, so nobody knows whether it is still off, and its copy was not started. Make sure that it is off and start the copy in Proxmox")
	}
	if state != "stopped" {
		return errors.New("It is " + state + " on the source again. Two running copies would destroy its data, so its copy was not started")
	}
	return nil
}

// copy makes the last copy, after the source has stopped.
func (e *engine) copy(ctx context.Context, r run, s *step) error {
	off := r.find("stop", *s.VMID)
	if off == nil || off.Status != "done" || off.Finished == nil {
		return errors.New("The guest was not shut down by this run")
	}
	for {
		if s.Detail.Copy == "" {
			c, err := e.copyOf(ctx, r, *s.VMID)
			if err != nil {
				return err
			}
			if err := e.off(ctx, r, c); err != nil {
				return err
			}
			id, busy, err := replication.Ask(ctx, e.kit, c.Plan, *s.VMID, text(r.By))
			if err != nil {
				return err
			}
			if !busy {
				s.Detail.Copy = id
				if err := e.save(ctx, r, s); err != nil {
					return err
				}
			}
		} else {
			now, err := replication.StateOf(ctx, e.kit.DB, s.Detail.Copy)
			switch {
			case err != nil:
				return err
			case now.Status == "done" && now.Taken.Before(off.Finished.Time):
				s.Detail.Copy = "" // it was made while the guest still ran
				continue
			case now.Status == "done":
				return nil
			case now.Status == "failed" || now.Status == "interrupted":
				s.Detail.Copy = ""
				return errors.New("The last copy failed: " + now.Error)
			}
		}
		if err := pauseFor(ctx, marked.Every); err != nil {
			return err
		}
	}
}

func (r run) mark(vmid int) marked.Mark {
	return marked.Mark{Kind: marked.Rehearsal, Plan: r.PlanID, Run: r.ID + "-" + strconv.Itoa(vmid)}
}

// cloneOf is the machine that a rehearsal made of a copy.
func (r run) cloneOf(to proxmox.Connection, s *step) marked.Machine {
	return marked.Machine{Conn: to, Kind: s.Detail.Kind, Node: s.Detail.Node, Number: s.Detail.Machine, Mark: r.mark(*s.VMID)}
}

// clone makes the machine of a rehearsal. It has no way out before it starts.
func (e *engine) clone(ctx context.Context, r run, s *step) error {
	to, err := open(ctx, e.kit, r.plan, r.plan.Target)
	if err != nil {
		return err
	}
	m := r.cloneOf(to, s)
	if m.Number != 0 { // an earlier try
		if s.Detail.Task != "" {
			if err := marked.Wait(ctx, e.client(), to, m.Node, s.Detail.Task); ctx.Err() != nil {
				return errors.Join(ctx.Err(), err)
			}
		}
		switch config, err := m.Own(ctx, e.client()); {
		case errors.Is(err, marked.ErrForeign) || err == nil && config == nil:
			m.Number = 0
		case err != nil:
			return err
		case loose.Truthy(config["lock"]):
			return fmt.Errorf("The clone %d is locked (%s)", m.Number, loose.Text(config["lock"]))
		}
	}
	if m.Number == 0 {
		c, err := e.hold(ctx, r, *s.VMID)
		if err != nil {
			return err
		}
		from := marked.Machine{Conn: to, Kind: c.Kind, Node: c.Node, Number: c.Number, Mark: c.Mark()}
		config, err := from.Own(ctx, e.client())
		if err != nil {
			return err
		}
		if config == nil {
			return fmt.Errorf("The copy %d is gone", c.Number)
		}
		s.Detail.Kind, s.Detail.Node, s.Detail.Copy, s.Detail.Task = c.Kind, from.Node, c.Run, ""
		m = r.cloneOf(to, s)
		notes := m.Mark.Notes(fmt.Sprintf("This is a clone for the rehearsal of “%s”. ProxCenter deletes it at the end.", r.plan.Name), "")
		task, made, err := m.Make(ctx, e.client(), c.First, marked.CloneTask(c.Kind), c.Number, func(number int) error {
			s.Detail.Machine = number
			return e.save(ctx, r, s)
		}, func() (string, error) {
			return m.Clone(ctx, e.client(), c.Number, "rehearsal-"+strconv.Itoa(c.VMID), notes)
		})
		if err != nil {
			if !made {
				s.Detail.Machine = 0
			}
			return fmt.Errorf("The clone did not start: %w", err)
		}
		s.Detail.Task = task
		if err := e.save(ctx, r, s); err != nil {
			return err
		}
		if err := marked.Wait(ctx, e.client(), to, m.Node, task); err != nil {
			return fmt.Errorf("The clone failed: %w", err)
		}
	}
	if err := m.Calm(ctx, e.client()); err != nil {
		return err
	}
	ties, err := m.Untie(ctx, e.client())
	if err != nil {
		return err
	}
	if len(ties) > 0 {
		s.Detail.Note = "It starts without " + strings.Join(ties, ", ") + ", because the original uses them."
	}
	if r.plan.Isolated == "" {
		return m.Unplug(ctx, e.client())
	}
	if err := isolated(ctx, e.client(), to, m.Node, r.plan.Isolated); err != nil {
		return err
	}
	config, err := m.Own(ctx, e.client())
	if err != nil {
		return err
	}
	return m.Write(ctx, e.client(), marked.Rewire(config, func(string) (string, int) { return r.plan.Isolated, 0 }), func(c object) bool { return r.closed(c) == nil })
}

// closed makes sure that a clone cannot reach anybody.
func (r run) closed(config object) error {
	if raw := marked.Raw(config); raw != "" {
		return errors.New("The clone has the setting “" + raw + "”, so it was not started")
	}
	for _, kind := range []string{"qemu", "lxc"} {
		if ties := marked.Ties(kind, config); len(ties) > 0 {
			return errors.New("The clone still uses " + ties[0] + " of its node, so it was not started")
		}
	}
	for _, key := range marked.Cards(config) {
		if r.plan.Isolated == "" || marked.Bridge(config[key]) != r.plan.Isolated {
			return errors.New("The clone still has a network (" + key + "), so it was not started")
		}
	}
	return nil
}

// hold takes the last copy of a guest for this run, so that replication does not
// delete it.
func (e *engine) hold(ctx context.Context, r run, vmid int) (c replication.Copy, err error) {
	for range 3 { // a newer copy may take its place just now
		if c, err = e.copyOf(ctx, r, vmid); err != nil {
			return c, err
		}
		if c.Moved {
			return c, errors.New("Its copy took over already")
		}
		if err = replication.Hold(ctx, e.kit.DB, c, r.ID); err == nil {
			return c, nil
		}
	}
	return c, err
}

// cameBack is a guest that runs on the source although its copy should start.
type cameBack struct{ error }

// away asks the source cluster once more whether a guest runs there.
func (e *engine) away(ctx context.Context, r run, s *step) error {
	c, err := e.copyOf(ctx, r, *s.VMID)
	if err != nil {
		return err
	}
	ask, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	from, err := open(ask, e.kit, r.plan, r.plan.Source)
	if err != nil {
		return err
	}
	rows, err := proxmox.Get[[]object](ask, e.client(), from, "/cluster/resources?type=vm")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		s.Detail.Note = "The source cluster does not answer. Nobody knows whether the guest still runs there."
		return nil
	}
	s.Detail.Note = "The source cluster answers and does not have it."
	for _, row := range rows {
		if loose.Text(row["vmid"]) != strconv.Itoa(c.VMID) {
			continue
		}
		switch state := loose.Text(row["status"]); state {
		case "stopped":
			s.Detail.Note = "It is off on the source."
		case "unknown":
			s.Detail.Note = "Its node on the source does not answer. Nobody knows whether the guest still runs there."
		default:
			return cameBack{errors.New("It is " + state + " on the source. If its copy starts too, both write different data and answer under the same address. Shut it down there and try again.")}
		}
	}
	return nil
}

// claim lets a copy take over. The database says so first: from then on
// replication never touches the machine again.
func (e *engine) claim(ctx context.Context, r run, s *step) error {
	c, err := e.copyOf(ctx, r, *s.VMID)
	if err != nil {
		return err
	}
	if c.Moved && c.Run != s.Detail.Copy {
		return errors.New("Another recovery let this copy take over")
	}
	if off := r.find("stop", c.VMID); off != nil && off.Detail.Seen {
		c.Origin.Boots = off.Detail.Boots // the last copy was made with it switched off
	}
	if r.Kind == move && !c.Moved {
		if off := r.find("stop", c.VMID); off == nil || off.Status != "done" || c.Taken.Before(off.Finished.Time) {
			return errors.New("The copy was not made after the guest was shut down")
		}
		if err := e.off(ctx, r, c); err != nil {
			return err
		}
	}
	to, err := open(ctx, e.kit, r.plan, r.plan.Target)
	if err != nil {
		return err
	}
	m := marked.Machine{Conn: to, Kind: c.Kind, Node: c.Node, Number: c.Number, Mark: c.Mark()}
	config, err := m.Own(ctx, e.client())
	if errors.Is(err, marked.ErrForeign) && c.Moved {
		// The mark went away with the other settings, in one change.
		if config, err = m.Config(ctx, e.client()); err == nil && config != nil && !r.took(config, c) {
			return fmt.Errorf("Machine %d is not the copy any more, so it was not touched", c.Number)
		}
	}
	if err != nil {
		return err
	}
	if config == nil {
		return fmt.Errorf("The copy %d is gone", c.Number)
	}
	stays, err := public(ctx, e.kit, m, config)
	if err != nil {
		return err
	}
	rest := without(config, stays)
	if len(stays) > 0 && marked.Identity(rest) == "" {
		return errOnlyCard
	}
	there, err := bridgesOf(ctx, e.client(), to, m.Node)
	if err != nil {
		return err
	}
	if lacks := r.plan.lacks(rest, there); len(lacks) > 0 && !r.took(config, c) {
		return errors.New(lacks[0])
	}
	s.Detail.Kind, s.Detail.Machine, s.Detail.Node, s.Detail.Board, s.Detail.Copy, s.Detail.Boots = c.Kind, c.Number, m.Node, c.Board, c.Run, c.Origin.Boots
	if !r.took(config, c) {
		notes := r.plan.loses(config, stays)
		// What cannot be read here does not hold up a takeover. The check of the plan says it.
		if held, err := r.plan.walled(ctx, e.client(), m, rest); err == nil {
			notes = append(notes, held...)
		}
		for _, card := range stays {
			if !slices.Contains(s.Detail.Public, card) {
				s.Detail.Public = append(s.Detail.Public, card)
			}
		}
		for _, note := range notes {
			if !strings.Contains(s.Detail.Note, note) {
				s.Detail.Note = strings.TrimSpace(s.Detail.Note + " " + note)
			}
		}
	}
	if err := e.save(ctx, r, s); err != nil {
		return err
	}
	if !c.Moved {
		if err := replication.Give(ctx, e.kit.DB, c, r.ID); err != nil {
			return err
		}
	}
	if err := e.parted(ctx, r, s, m); err != nil {
		return err
	}
	if len(s.Detail.Public) > 0 {
		if config, err = m.Config(ctx, e.client()); err != nil {
			return err
		}
		if config == nil {
			return fmt.Errorf("The copy %d is gone", c.Number)
		}
	}
	form, drop := proxmox.Form{}, ""
	set := func(key, value string) {
		if value != "" {
			form.Add(key, value)
		} else if config[key] != nil {
			drop += "," + key
		}
	}
	set("description", c.Origin.Notes)
	set("tags", c.Origin.Tags)
	set("onboot", "") // until it runs: whoever leaves out the start has a copy that stays off
	set("protection", flag(c.Origin.Protected))
	form = append(form, marked.Rewire(config, r.plan.wired)...)
	if drop != "" {
		form.Add("delete", drop[1:])
	}
	return e.write(ctx, &m, config, form, func(now object) bool { return r.took(now, c) })
}

func flag(on bool) string {
	if on {
		return "1"
	}
	return ""
}

// took reports whether a machine has all that it gets when it takes over.
func (r run) took(config object, c replication.Copy) bool {
	now := marked.OriginOf(config)
	if now.Notes != c.Origin.Notes || now.Protected != c.Origin.Protected || !marked.Same(c.Board, marked.Identity(config)) {
		return false
	}
	for _, key := range marked.Cards(config) {
		if _, mapped := r.plan.target(marked.Bridge(config[key])); !mapped {
			return false
		}
	}
	return true
}

// target reports whether a card on this bridge is where the plan wants it.
func (p plan) target(bridge string) (string, bool) {
	for _, w := range p.Networks {
		if w.To == bridge {
			return bridge, true
		}
	}
	to, _ := p.wired(bridge)
	return bridge, to == "" || to == bridge
}

// run starts a clone, or a copy that took over.
func (e *engine) run(ctx context.Context, r run, s *step) error {
	m, config, err := e.taken(ctx, r, *s.VMID)
	if err != nil {
		return err
	}
	if r.Kind == rehearsal {
		if err := r.closed(config); err != nil {
			return err
		}
		if len(marked.Cards(config)) > 0 {
			if err := isolated(ctx, e.client(), m.Conn, m.Node, r.plan.Isolated); err != nil {
				return err
			}
		}
	}
	switch r.Kind {
	case move:
		c, err := e.copyOf(ctx, r, *s.VMID)
		if err != nil {
			return err
		}
		if err := e.off(ctx, r, c); err != nil {
			return err
		}
	case emergency:
		// The source may have come back since the first look.
		if first := r.find("away", *s.VMID); first == nil || !first.Detail.Anyway {
			if err := e.away(ctx, r, s); err != nil {
				return err
			}
		}
	}
	s.Detail.Machine, s.Detail.Node = m.Number, m.Node
	if r.Kind == rehearsal {
		return m.Start(ctx, e.client())
	}
	// Somebody may have changed its cards since it took over.
	if config, err = m.Config(ctx, e.client()); err != nil {
		return err
	}
	if config == nil {
		return fmt.Errorf("Machine %d is gone", m.Number)
	}
	if left, err := public(ctx, e.kit, m, config); err != nil {
		return err
	} else if len(left) > 0 {
		return errors.New("It has " + held.Words(config, left) + ", which is not its own on " + r.plan.TargetName + ", so it was not started. Take the card out and try again")
	}
	// Written down first: the copy may still start when nobody waits any more.
	s.Detail.Ran = true
	if err := e.save(ctx, r, s); err != nil {
		return err
	}
	if err := m.Start(ctx, e.client()); err != nil {
		var refused *proxmox.StatusError
		var failed *proxmox.TaskError
		if errors.As(err, &failed) || errors.As(err, &refused) && !proxmox.MaybeDone(err) {
			s.Detail.Ran = false
		}
		return err
	}
	if !r.find("claim", *s.VMID).Detail.Boots {
		return nil
	}
	if err := e.boot(ctx, &m, config, true); err != nil {
		return fmt.Errorf("The copy runs, but its start at boot could not be switched on: %w", err)
	}
	return nil
}

// taken returns the machine that the run made or took over for a guest.
func (e *engine) taken(ctx context.Context, r run, vmid int) (m marked.Machine, config object, err error) {
	kind := "claim"
	if r.Kind == rehearsal {
		kind = "clone"
	}
	from := r.find(kind, vmid)
	if from == nil || from.Status != "done" {
		return m, nil, errors.New("The step before it is not done")
	}
	to, err := open(ctx, e.kit, r.plan, r.plan.Target)
	if err != nil {
		return m, nil, err
	}
	m = r.cloneOf(to, from)
	if r.Kind == rehearsal {
		config, err = m.Own(ctx, e.client())
	} else {
		rows, err2 := proxmox.Get[[]object](ctx, e.client(), to, "/cluster/resources?type=vm")
		if err2 != nil {
			return m, nil, err2
		}
		for _, row := range rows { // it may have moved to another node
			if loose.Text(row["vmid"]) == strconv.Itoa(m.Number) {
				m.Node = loose.Text(row["node"])
			}
		}
		if config, err = m.Config(ctx, e.client()); err == nil && config != nil && !marked.Same(from.Detail.Board, marked.Identity(config)) {
			err = fmt.Errorf("Machine %d is another one now", m.Number)
		}
	}
	if err == nil && config == nil {
		err = fmt.Errorf("Machine %d is gone", m.Number)
	}
	return m, config, err
}

func (e *engine) prove(ctx context.Context, r run, s *step) error {
	m, _, err := e.taken(ctx, r, *s.VMID)
	if err != nil {
		return err
	}
	s.Detail.Machine, s.Detail.Node = m.Number, m.Node
	s.Detail.Proof, s.Detail.Note, err = m.Prove(ctx, e.client(), time.Duration(r.plan.Settle)*time.Second)
	return err
}

// drop deletes the clone of a rehearsal.
func (e *engine) drop(ctx context.Context, r run, s *step) error {
	made := r.find("clone", *s.VMID)
	if made == nil || made.Detail.Machine == 0 {
		s.Detail.Note = "There was no clone."
		return nil
	}
	to, err := open(ctx, e.kit, r.plan, r.plan.Target)
	if err != nil {
		return err
	}
	m := r.cloneOf(to, made)
	s.Detail.Machine, s.Detail.Node = m.Number, m.Node
	if made.Detail.Task != "" { // a clone that is still being made is locked
		if err := marked.Wait(ctx, e.client(), to, m.Node, made.Detail.Task); ctx.Err() != nil {
			return errors.Join(ctx.Err(), err)
		}
	}
	if err = m.Remove(ctx, e.client(), true); errors.Is(err, marked.ErrForeign) {
		s.Detail.Note, err = fmt.Sprintf("Machine %d is not the clone, so it was not touched.", m.Number), nil
	}
	return err
}

// aside keeps an old machine from starting by itself, once its cluster is back.
func (e *engine) aside(ctx context.Context, r run, s *step) error {
	if made := r.find("claim", *s.VMID); made == nil || made.Status != "done" {
		s.Detail.Note = "Its copy did not take over, so the old machine stays as it is."
		return nil
	}
	c, err := e.copyOf(ctx, r, *s.VMID)
	if err != nil {
		return err
	}
	m, state, config, err := e.source(ctx, r, c)
	if err != nil {
		return fmt.Errorf("The source cluster does not answer. Go on once it is back: %w", err)
	}
	if m == nil {
		s.Detail.Note = "The source does not have the old machine any more."
		return nil
	}
	if !s.Detail.Seen {
		if s.Detail.HA, err = e.protection(ctx, m); err != nil {
			return err
		}
		s.Detail.Seen, s.Detail.Ran, s.Detail.Boots = true, state == "running", marked.OriginOf(config).Boots
		if err := e.save(ctx, r, s); err != nil {
			return err
		}
	}
	if err := e.protect(ctx, m, "ignored"); err != nil {
		return fmt.Errorf("High availability could not be switched off: %w", err)
	}
	if err := e.boot(ctx, m, config, false); err != nil {
		return fmt.Errorf("The start at boot could not be switched off: %w", err)
	}
	if state != "stopped" {
		return errors.New("The old machine is " + state + " too, so both write data now. Decide which one is right and switch the other off. ProxCenter does not do that by itself")
	}
	s.Detail.Note = "The old machine is off and stays off. Delete it by hand when you no longer need it."
	return nil
}

// back gives a source its settings again, because its copy does not take over.
func (e *engine) back(ctx context.Context, r run, s *step) error {
	off := r.find("stop", *s.VMID)
	if off == nil || !off.Detail.Seen {
		return nil
	}
	c, err := e.copyOf(ctx, r, *s.VMID)
	if err != nil {
		return err
	}
	if c.Moved {
		return errors.New("Its copy took over in the meantime, so the source was not started")
	}
	m, _, config, err := e.source(ctx, r, c)
	if err != nil {
		return err
	}
	if m == nil {
		return errors.New("The source cluster does not have this guest any more, or another one has its number")
	}
	to, err := open(ctx, e.kit, r.plan, r.plan.Target)
	if err != nil {
		return err
	}
	copied := marked.Machine{Conn: to, Kind: c.Kind, Node: c.Node, Number: c.Number, Mark: c.Mark()}
	switch there, err := copied.Own(ctx, e.client()); {
	case errors.Is(err, marked.ErrForeign):
	case err != nil:
		return err
	case there != nil:
		if state, err := copied.State(ctx, e.client()); err != nil || state != "stopped" {
			return errors.Join(err, errors.New("Its copy on the target is not off, so the source was not started"))
		}
	}
	if err := e.boot(ctx, m, config, off.Detail.Boots); err != nil {
		return err
	}
	if off.Detail.Ran {
		if err := m.Start(ctx, e.client()); err != nil {
			return err
		}
	}
	if off.Detail.HA != "" {
		return e.protect(ctx, m, off.Detail.HA)
	}
	return nil
}
