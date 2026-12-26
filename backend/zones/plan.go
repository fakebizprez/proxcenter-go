package zones

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// plan is every change that brings a cluster from how it is to how it is set.
type plan struct {
	Steps []step `json:"steps"`
	// Print names exactly this plan. A run starts only with the print of the
	// plan that the cluster needs at that moment.
	Print string `json:"print"`
	// Problems keep it from being applied, and Warnings do not.
	Problems []string `json:"problems"`
	Warnings []string `json:"warnings"`
	// Offers are guests whose firewall a person may have switched on.
	Offers []offer `json:"offers"`
	// Outside says that nobody changed a zone here since the last run, so that
	// somebody must have changed something in Proxmox.
	Outside bool `json:"outside"`
	// Settles says that applying is of use, even without a step: the server then
	// knows that a zone is as it is set.
	Settles bool `json:"settles"`

	after map[string]result // by the id of the zone
	of    string            // the zones it was made for
}

type offer struct {
	VMID   int      `json:"vmid"`
	Name   string   `json:"name"`
	Zone   string   `json:"zone"`
	Notes  []string `json:"notes"` // what else it does
	Chosen bool     `json:"chosen"`
	switches
}

type switches = switched

// result is how a zone is once a run is through.
type result struct {
	Mode string `json:"mode"`
	Made bool   `json:"made"`
}

// The kinds of a step.
const (
	stepSet    = "set"    // fill a set
	stepGroup  = "group"  // add to a group
	stepAttach = "attach" // put the group at a guest
	stepLast   = "last"   // the last rule of a guest, and its switches
	stepFree   = "free"   // take ours from a guest
	stepPrune  = "prune"  // take what is too much out of a group
	stepTrim   = "trim"   // and out of a set
	stepDrop   = "drop"   // delete groups and sets
)

// target is how something should be after a step.
type target struct {
	Tag       string            `json:"tag,omitempty"`
	Comment   string            `json:"comment,omitempty"`
	Addresses map[string]string `json:"addresses,omitempty"` // with the comment of each
	Members   []int             `json:"members,omitempty"`   // the guests of a set
	Rules     []line            `json:"rules,omitempty"`

	VMID   int       `json:"vmid,omitempty"`
	Kind   string    `json:"kind,omitempty"`
	Name   string    `json:"name,omitempty"`
	Mode   string    `json:"mode,omitempty"`
	Action string    `json:"action,omitempty"`
	Switch *switched `json:"switch,omitempty"`

	Tags   []string `json:"tags,omitempty"` // whose rules are ours
	All    bool     `json:"all,omitempty"`  // everything with the mark is
	Groups []string `json:"groups,omitempty"`
	Sets   []string `json:"sets,omitempty"`
}

func (e *engine) showPlan(r request) error {
	chosen, err := numbers(r.R.URL.Query().Get("switch"))
	if err != nil {
		return err
	}
	conn, err := r.PVE(r.id)
	if err != nil {
		return err
	}
	ctx, stop := context.WithTimeout(r.Context(), 3*time.Minute)
	defer stop()
	p, err := e.plan(ctx, conn, chosen, r.R.URL.Query().Get("clear") == "1")
	if err != nil {
		return err
	}
	return r.JSON(http.StatusOK, object{"data": p})
}

func numbers(list string) ([]int, error) {
	out := []int{}
	for part := range strings.SplitSeq(list, ",") {
		if part == "" {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, bad("“" + part + "” is no guest")
		}
		out = append(out, n)
	}
	return out, nil
}

// plan compares a cluster with its zones. clear is for taking everything away.
func (e *engine) plan(ctx context.Context, conn proxmox.Connection, chosen []int, clear bool) (plan, error) {
	b, err := read(ctx, e.kit.DB, conn.ID)
	if err != nil {
		return plan{}, err
	}
	of := b.print()
	c, err := look(ctx, e.kit, conn, b)
	if err != nil {
		return plan{}, err
	}
	if c.walled, err = firewall.AllWalled(ctx, e.kit.DB, conn.ID); err != nil {
		return plan{}, err
	}
	if !clear {
		if err := locate(ctx, e.kit, conn, &b, c.guests); err != nil {
			return plan{}, err
		}
	}
	p := compare(b, c, chosen, clear)
	p.of = of
	if len(p.Steps) > 0 && !clear {
		var edited bool
		if err := e.kit.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM zones WHERE connection_id = $1 AND updated_at > coalesce((SELECT max(created_at) FROM zone_runs WHERE connection_id = $1 AND status = 'done'), '-infinity'))`, conn.ID).Scan(&edited); err != nil {
			return p, fmt.Errorf("look for changes of the zones: %w", err)
		}
		p.Outside = !edited
	}
	return p, nil
}

// draft is a plan that is being made.
type draft struct {
	plan
	b       book
	c       cluster
	tags    []string
	clear   bool
	chosen  []int
	claims  claims
	current map[string]zone // the zones in use, by id
	needed  map[string]zone // those whose set is asked for
}

func (d *draft) add(kind, title string, t target, changes ...string) {
	d.Steps = append(d.Steps, step{Kind: kind, Title: title, Changes: changes, Status: "open", target: t})
}

func (d *draft) warn(format string, args ...any) {
	if text := fmt.Sprintf(format, args...); !slices.Contains(d.Warnings, text) {
		d.Warnings = append(d.Warnings, text)
	}
}

func (d *draft) refuse(format string, args ...any) {
	if text := fmt.Sprintf(format, args...); !slices.Contains(d.Problems, text) {
		d.Problems = append(d.Problems, text)
	}
}

func compare(b book, c cluster, chosen []int, clear bool) plan {
	d := &draft{b: b, c: c, tags: b.tags(), clear: clear, chosen: chosen, current: map[string]zone{}, needed: map[string]zone{}}
	d.Steps, d.Problems, d.Warnings, d.Offers, d.after = []step{}, []string{}, []string{}, []offer{}, map[string]result{}
	if !clear {
		d.claims = settle(b, c.sets)
		d.Warnings = append(d.Warnings, d.claims.doubts...)
		for _, z := range b.zones {
			if z.Mode == off {
				continue
			}
			d.current[z.ID] = z
			for _, a := range z.Rules {
				if a.Source == "zone" {
					d.needed[a.Zone] = *b.zone(a.Zone)
				}
			}
		}
		if len(d.current) > 0 && !c.on {
			d.refuse("The firewall of the cluster is off, so no zone has an effect. Turn it on on the page “Firewall” first. That also applies the rules of the cluster, its nodes and its guests, so look at them before.")
		}
	}
	d.fillSets()
	d.fillGroups()
	kept := d.atGuests()
	d.freeGuests(kept)
	d.tidy()
	d.judge()
	raw, _ := json.Marshal(d.Steps)
	targets := []target{}
	for _, s := range d.Steps {
		targets = append(targets, s.target)
	}
	more, _ := json.Marshal([]any{targets, d.after, clear})
	sum := sha256.Sum256(append(raw, more...))
	d.Print = hex.EncodeToString(sum[:])
	return d.plan
}

func (d *draft) zonesOf(some map[string]zone) (out []zone) {
	for _, z := range d.b.zones {
		if _, in := some[z.ID]; in {
			out = append(out, z)
		}
	}
	return out
}

func setComment(z zone) string { return markFor("zone " + z.Name) }

// addresses are those the set of a zone should hold.
func (d *draft) addresses(z zone) (map[string]string, []int) {
	out, members := map[string]string{}, []int{}
	for _, m := range z.Guests {
		if d.missing(m) {
			continue
		}
		members = append(members, m.VMID)
		for _, ip := range d.claims.of[m.VMID] {
			if _, taken := out[ip]; !taken {
				out[ip] = markFor(strconv.Itoa(m.VMID))
			}
		}
	}
	return out, members
}

// missing reports whether the guest that a person put into a zone is gone.
func (d *draft) missing(m member) bool {
	g := d.c.guests[m.VMID]
	return m.Gone || g == nil || g.Kind != m.Kind
}

func (d *draft) named(ip map[string]string, at string) string {
	vmid, _ := strconv.Atoi(strings.TrimPrefix(ip[at], firewall.Mark+" "))
	if g := d.c.guests[vmid]; g != nil {
		return at + " (" + g.called() + ")"
	}
	return at
}

func (d *draft) fillSets() {
	for _, z := range d.zonesOf(d.needed) {
		want, members := d.addresses(z)
		n := d.c.sets[z.Tag]
		w, err := fill(n, z.Tag, setComment(z), want)
		if err != nil {
			d.refuse("%s.", err)
			continue
		}
		// Who is in the set must be known too, for the job that keeps it.
		if w == nil && !d.unknownIn(z, members) {
			continue
		}
		var changes []string
		switch {
		case n == nil:
			changes = append(changes, "Make the IP set "+z.Tag)
			n = &named{}
		case !firewall.SameComment(n.Comment, setComment(z)):
			changes = append(changes, "Write the name of the zone at the IP set "+z.Tag)
		}
		for _, ip := range slices.Sorted(keys(want)) {
			i := slices.IndexFunc(n.Entries, func(e entry) bool { return e.Net == ip })
			if i < 0 || n.Entries[i].Not && !n.Entries[i].foreign() {
				changes = append(changes, "Add "+d.named(want, ip)+" to "+z.Tag)
			}
		}
		if len(changes) == 0 {
			changes = append(changes, "Remember who is in "+z.Tag+". Nothing in Proxmox changes")
		}
		d.add(stepSet, "Fill the addresses of “"+z.Name+"”", target{Tag: z.Tag, Comment: setComment(z), Addresses: want, Members: members}, changes...)
	}
}

func keys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func (d *draft) unknownIn(z zone, members []int) bool {
	return slices.ContainsFunc(z.Guests, func(m member) bool {
		return slices.Contains(members, m.VMID) && (!slices.Contains(m.Sets, z.Tag) || !slices.Equal(m.Typed, m.Applied))
	})
}

// says words a rule with the names of zones.
func (d *draft) says(l line) string {
	text := l.says()
	for _, z := range d.b.zones {
		text = strings.ReplaceAll(text, "+dc/"+z.Tag, "the zone “"+z.Name+"”")
	}
	return text
}

func (d *draft) fillGroups() {
	for _, z := range d.zonesOf(d.current) {
		want := d.b.linesOf(z)
		n := d.c.groups[z.Tag]
		w, err := extend(n, z.Tag, setComment(z), want)
		if err != nil {
			d.refuse("%s.", err)
		}
		if w == nil {
			continue
		}
		var changes []string
		switch {
		case n == nil:
			changes = append(changes, "Make the security group "+z.Tag)
			n = &named{}
		case !firewall.SameComment(n.Comment, setComment(z)):
			changes = append(changes, "Write the name of the zone at the security group "+z.Tag)
		}
		for _, l := range want {
			if !slices.ContainsFunc(n.Rules, l.same) {
				changes = append(changes, "Add to "+z.Tag+": "+d.says(l))
			}
		}
		d.add(stepGroup, "Write down what “"+z.Name+"” lets in", target{Tag: z.Tag, Comment: setComment(z), Rules: want}, changes...)
	}
}

// known is what was switched on for a guest: the database knows it, or else the
// comment of its last rule.
func (d *draft) known(g *guest) *switched {
	var out *switched
	for _, m := range d.b.guests {
		if m.VMID == g.VMID && m.Kind == g.Kind && !m.Gone {
			out = m.Switched
		}
	}
	return out.and(switchedIn(g.Rules))
}

// atGuests puts the rules at the guests of zones in use, and returns the guests
// that keep ours.
func (d *draft) atGuests() map[int]bool {
	kept := map[int]bool{}
	var last []func()
	for _, z := range d.zonesOf(d.current) {
		for _, m := range z.Guests {
			g := d.c.guests[m.VMID]
			switch {
			case d.missing(m) && g != nil:
				d.warn("%s of the zone “%s” was deleted, and its number belongs to another guest now. Take it out of the zone, and put it in again if you mean the new one.", m.called(), z.Name)
				continue
			case d.missing(m):
				d.warn("%s of the zone “%s” does not exist any more. Take it out of the zone.", m.called(), z.Name)
				continue
			}
			kept[m.VMID] = true
			if !g.Read {
				d.warn("%s", d.why(g)+" It is left as it is.")
				continue
			}
			if f := d.atGuest(z, g); f != nil {
				last = append(last, f)
			}
		}
	}
	// What refuses comes after all that allows.
	for _, f := range last {
		f()
	}
	return kept
}

func (d *draft) why(g *guest) string {
	if g.Away {
		return fmt.Sprintf("The node %s of %s is off.", g.Node, g.called())
	}
	return g.called() + " could not be read."
}

// place is where the rules of a guest go.
func (t target) place(g *guest, s *switched) place {
	return place{base: g.wall(), tag: t.Tag, action: t.Action, comment: lastMark(t.Tag, s), tags: t.Tags}
}

func (d *draft) atGuest(z zone, g *guest) (last func()) {
	known := d.known(g)
	all, open := g.cards()
	if len(all) == 0 {
		d.warn("%s has no network card.", g.called())
	}
	t := target{Tag: z.Tag, VMID: g.VMID, Kind: g.Kind, Name: g.Name, Mode: z.Mode, Tags: d.tags}
	if on := firewall.IsOn(g.Options); !on || len(open) > 0 {
		o := offer{VMID: g.VMID, Name: g.Name, Zone: z.Name, Chosen: slices.Contains(d.chosen, g.VMID), Notes: d.effects(g), switches: switched{!on, append([]string{}, open...)}}
		if len(all) > 0 {
			d.Offers = append(d.Offers, o)
		}
		if o.Chosen {
			t.Switch = &switched{o.Options, o.Cards}
		} else if len(all) > 0 {
			if !g.filtered() {
				d.warn("%s is not protected, because its firewall is off.", g.called())
				return nil
			}
			d.warn("%s is not protected on %s, because the firewall is off there.", g.called(), strings.Join(open, " and "))
		}
	}
	if len(all) == 0 {
		return nil
	}
	after := known.and(t.Switch)
	t.Action = lastAction(z.Mode, *g, after)
	at := t.place(g, after)
	if at.attach(g.Rules) != nil {
		change := "Put the group " + z.Tag + " at the end of its rules"
		if i := slices.IndexFunc(g.Rules, func(l line) bool { return l.of(d.tags, false) && l.Type == "group" && l.Action == z.Tag }); i >= 0 {
			change = "Put the group " + z.Tag + " back in order"
			if !g.Rules[i].On {
				change = "Switch the group " + z.Tag + " on again"
			}
		}
		d.add(stepAttach, "Let “"+z.Name+"” decide for "+g.called(), t, change)
	}
	for i, l := range g.Rules {
		if l.of(d.tags, false) || !l.On {
			continue
		}
		if l.marked() {
			d.warn("%s has a rule of zones from another installation (%s). It comes first.", g.called(), l.says())
		} else if l.Type == "in" && !l.narrow() {
			d.warn("Rule %d of %s (%s) decides about everything, so its zone has no say.", i+1, g.called(), l.says())
		}
	}
	return func() { d.finish(z, g, t, at) }
}

// finish plans the last rule of a guest.
func (d *draft) finish(z zone, g *guest, t target, at place) {
	var changes []string
	i := slices.IndexFunc(g.Rules, at.isLast)
	want := at.last()
	what := map[string]string{"ACCEPT": "logs the rest and lets it through", "DROP": "logs the rest and drops it", "REJECT": "logs the rest and refuses it"}[want.Action]
	switch {
	case i < 0:
		changes = append(changes, "Add a last rule that "+what)
	case !g.Rules[i].same(want):
		changes = append(changes, "Change the last rule, so that it "+what)
	case i != len(g.Rules)-1:
		changes = append(changes, "Put the last rule back at the end")
	}
	for _, l := range g.Rules {
		if l.of(d.tags, false) && l.Type == "group" && l.Action != z.Tag {
			changes = append(changes, "Take the group "+l.Action+" away")
		}
	}
	if s := t.Switch; s != nil {
		if s.Options {
			changes = append(changes, "Switch the firewall of the guest on")
		}
		if len(s.Cards) > 0 {
			changes = append(changes, "Switch the firewall of "+strings.Join(s.Cards, ", ")+" on")
		}
	}
	if len(changes) == 0 && at.finish(g.Rules) != nil {
		changes = append(changes, "Take a second last rule away")
	}
	if len(changes) > 0 {
		d.add(stepLast, map[string]string{watched: "Watch ", enforced: "Protect "}[z.Mode]+g.called(), t, changes...)
	}
	if was := g.was(d.known(g).and(t.Switch)); was != "" && z.Mode == watched {
		d.warn("%s refuses what its rules do not allow already, by its policy. That stays so while the zone is watched.", g.called())
	}
}

// effects says what else happens when the firewall of a guest is switched on.
func (d *draft) effects(g *guest) []string {
	out := []string{}
	own := 0
	for _, l := range g.Rules {
		if l.On && l.foreign() {
			own++
		}
	}
	if firewall.IsOn(g.Options) {
		if policy := g.policy("policy_in", "DROP"); policy != "ACCEPT" {
			out = append(out, "Its policy refuses what no rule allows, on these cards too, also while the zone is only watched.")
		}
	}
	if own > 0 {
		out = append(out, fmt.Sprintf("Its own rules then take effect (%d).", own))
	}
	if policy := g.policy("policy_out", "ACCEPT"); policy != "ACCEPT" {
		out = append(out, "What goes out is then refused unless its own rules allow it, because of its policy.")
	}
	return out
}

// freeGuests takes ours from every guest that is in no zone in use, also from a
// clone of one that is.
func (d *draft) freeGuests(kept map[int]bool) {
	for _, vmid := range sorted(d.c.guests) {
		g := d.c.guests[vmid]
		if kept[vmid] || !g.Read {
			continue
		}
		mine := func(l line) bool { return l.of(d.tags, d.clear) }
		known := d.known(g)
		// The comment of a rule from elsewhere is not for us to act on.
		if known != nil && !slices.ContainsFunc(g.Rules, mine) && !d.recorded(g) {
			known = nil
		}
		if !slices.ContainsFunc(g.Rules, mine) && known == nil {
			if slices.ContainsFunc(g.Rules, line.marked) {
				d.warn("%s has rules of zones from another installation. Only “Take everything away” touches them.", g.called())
			}
			continue
		}
		var changes []string
		own := slices.ContainsFunc(g.Rules, func(l line) bool { return l.foreign() && l.On })
		if known != nil && d.c.walled[g.Kind+"/"+g.number()] {
			if known.Options && firewall.IsOn(g.Options) && g.policy("policy_in", "DROP") != "ACCEPT" {
				changes = append(changes, "Let in what no rule refuses. The firewall of the guest stays on, because it has a wall")
			}
		} else if known != nil {
			if known.Options && firewall.IsOn(g.Options) {
				text := "Switch the firewall of the guest off again, as it was before"
				if own {
					text += ". Its own rules have no effect then"
				}
				changes = append(changes, text)
			}
			if cards := stillOn(known.Cards, g); len(cards) > 0 {
				changes = append(changes, "Switch the firewall of "+strings.Join(cards, ", ")+" off again, as it was before")
			}
		}
		for _, l := range g.Rules {
			if mine(l) {
				if l.Type == "group" {
					changes = append(changes, "Take the group "+l.Action+" away")
				} else {
					changes = append(changes, "Take our rule away: "+l.says())
				}
			}
		}
		if len(changes) == 0 {
			changes = append(changes, "Forget what was switched on for it")
		}
		if d.member(vmid) == nil && !d.clear {
			d.warn("%s is in no zone and has rules of one, for instance because it was cloned or restored from a backup. They are taken away.", g.called())
		}
		if known == nil && firewall.IsOn(g.Options) && g.policy("policy_in", "DROP") != "ACCEPT" && g.filtered() {
			d.warn("The own firewall of %s stays on. It refuses what its own rules do not allow.", g.called())
		}
		d.add(stepFree, "Take the zone from "+g.called(), target{VMID: vmid, Kind: g.Kind, Name: g.Name, Tags: d.tags, All: d.clear}, changes...)
	}
}

func (d *draft) member(vmid int) *member {
	if i := slices.IndexFunc(d.b.guests, func(m member) bool { return m.VMID == vmid }); i >= 0 {
		return &d.b.guests[i]
	}
	return nil
}

func (d *draft) recorded(g *guest) bool {
	m := d.member(g.VMID)
	return m != nil && m.Kind == g.Kind && !m.Gone && m.Switched != nil
}

func stillOn(cards []string, g *guest) (out []string) {
	for _, card := range cards {
		if text, _ := g.Config[card].(string); firewall.HasFilter(text) {
			out = append(out, card)
		}
	}
	return out
}

// tidy plans what goes at the end: what is too much in sets and groups, and
// those that nobody needs.
func (d *draft) tidy() {
	for _, z := range d.zonesOf(d.current) {
		n, want := d.c.groups[z.Tag], d.b.linesOf(z)
		if prune(n, want) == nil {
			continue
		}
		var changes []string
		for i, l := range n.Rules {
			if l.marked() && (slices.ContainsFunc(n.Rules[:i], l.same) || !slices.ContainsFunc(want, l.same)) {
				changes = append(changes, "Take out of "+z.Tag+": "+d.says(l))
			}
		}
		d.add(stepPrune, "Take away what “"+z.Name+"” does not let in any more", target{Tag: z.Tag, Rules: want}, changes...)
	}
	for _, z := range d.zonesOf(d.needed) {
		want, members := d.addresses(z)
		n := d.c.sets[z.Tag]
		left := slices.ContainsFunc(d.b.guests, func(m member) bool { return slices.Contains(m.Sets, z.Tag) && !slices.Contains(members, m.VMID) })
		if trim(n, want) == nil && !left {
			continue
		}
		var changes []string
		if n != nil {
			for _, e := range n.Entries {
				if _, wanted := want[e.Net]; !wanted && !e.foreign() {
					changes = append(changes, "Take "+d.named(map[string]string{e.Net: e.Comment}, e.Net)+" out of "+z.Tag)
				}
			}
		}
		if len(changes) == 0 {
			changes = append(changes, "Remember who left "+z.Tag+". Nothing in Proxmox changes")
		}
		d.add(stepTrim, "Take old addresses of “"+z.Name+"” away", target{Tag: z.Tag, Addresses: want, Members: members}, changes...)
	}
	var groups, sets, changes []string
	for _, k := range []struct {
		all    map[string]*named
		wanted map[string]zone
		to     *[]string
		what   string
	}{{d.c.groups, d.current, &groups, "security group"}, {d.c.sets, d.needed, &sets, "IP set"}} {
		for _, name := range slices.Sorted(keys(k.all)) {
			n := k.all[name]
			i := slices.IndexFunc(d.b.zones, func(z zone) bool { return z.Tag == name })
			if n.held() && (n.ours() || i >= 0) {
				d.warn("Somebody put something of their own into the %s %s. That stays, and so does the %s.", k.what, name, k.what)
			}
			switch {
			case !n.ours():
				continue
			case i < 0 && !d.clear:
				d.warn("The %s %s has our mark, but belongs to no zone here. Only “Take everything away” deletes it.", k.what, name)
				continue
			case i >= 0:
				if _, wanted := k.wanted[d.b.zones[i].ID]; wanted {
					continue
				}
			}
			*k.to = append(*k.to, name)
			changes = append(changes, "Delete the "+k.what+" "+name)
		}
	}
	if len(groups)+len(sets) == 0 {
		return
	}
	if unread := d.c.unread(); len(unread) > 0 {
		d.warn("Sets and groups that nobody needs stay for now, because these guests could not be read and may use them: %s.", strings.Join(unread, ", "))
		return
	}
	d.add(stepDrop, "Delete what no zone needs", target{Groups: groups, Sets: sets}, changes...)
}

// judge looks for what keeps a zone from being enforced, and works out how the
// zones are afterwards.
func (d *draft) judge() {
	for _, z := range d.zonesOf(d.current) {
		for _, a := range z.Rules {
			if a.Source != "zone" {
				continue
			}
			from := d.b.zone(a.Zone)
			for _, m := range from.Guests {
				if d.missing(m) || len(d.claims.of[m.VMID]) > 0 {
					continue
				}
				text := fmt.Sprintf("Nobody knows the address of %s in the zone “%s”, so “%s” would refuse it.", m.called(), from.Name, z.Name)
				if z.Mode == enforced {
					d.refuse("%s Type its address in, or take it out of the zone.", text)
				} else {
					d.warn("%s", text)
				}
			}
		}
		if z.Mode == enforced && z.Applied == off {
			d.warn("The zone “%s” was never watched. Watch it first to see what it would refuse.", z.Name)
		}
	}
	if own := d.server(); own != "" {
		d.warn("This server runs on %s. Make sure that its zone lets you in, or you lock yourself out.", own)
	}
	unread := len(d.c.unread()) > 0
	for _, z := range d.b.zones {
		_, current := d.current[z.ID]
		_, needed := d.needed[z.ID]
		r := result{Mode: z.Mode, Made: current || needed}
		if d.clear {
			r.Mode = off
		}
		if g, s := d.c.groups[z.Tag], d.c.sets[z.Tag]; !r.Made && (unread && z.Made || g != nil && g.ours() && g.held() || s != nil && s.ours() && s.held()) {
			r.Made = true
		}
		d.after[z.ID] = r
		d.Settles = d.Settles || r.Mode != z.Applied || r.Made != z.Made
	}
	d.Settles = d.Settles || len(d.Steps) > 0
}

// server names the guest of a zone in use that has an address of this server.
func (d *draft) server() string {
	mine, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range mine {
		ip, ok := usable(a.String())
		if !ok {
			continue
		}
		for _, z := range d.zonesOf(d.current) {
			for _, m := range z.Guests {
				if slices.Contains(d.claims.of[m.VMID], ip) {
					return m.called()
				}
			}
		}
	}
	return ""
}
