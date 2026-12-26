package walls

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// This file changes a guest. Each step looks, changes one thing and looks again.
// Their order is such that half a wall opens nothing and cuts nothing off: the
// lists come first, and only then what makes them count. Nothing is undone after
// a failure. The row says what is missing.

// Wakes means that a wall would also make something else take effect that nobody
// has agreed to.
type Wakes struct{ What []string }

func (e *Wakes) Error() string {
	return "The wall was not put up, because more would take effect than that: " + strings.Join(e.What, " ")
}

// inTheWay is a list for a card that somebody made by hand.
type inTheWay struct{ name string }

func (e inTheWay) Error() string {
	return fmt.Sprintf("Somebody made the list %s of this guest by hand. Take it away in Proxmox first", e.name)
}

func (w *work) change(ctx context.Context, next func(context.Context) (*firewall.Write, error)) error {
	return firewall.Change(ctx, w.k.Proxmox, w.g.Conn, settling, func(ctx context.Context) (*firewall.Write, error) {
		one, err := next(ctx)
		if one != nil {
			w.changed = true
		}
		return one, err
	})
}

// write changes the row of the guest.
func (w *work) write(ctx context.Context, set string, args ...any) error {
	_, err := w.k.DB.Exec(ctx, `UPDATE guest_walls SET updated_at = $3, `+set+` WHERE connection_id = $1 AND vmid = $2`, append([]any{w.g.Conn.ID, w.g.VMID, now()}, args...)...)
	if err != nil {
		return fmt.Errorf("store the wall of a guest: %w", err)
	}
	return nil
}

// store writes down what the cards will be allowed, before any of it is changed.
// Somebody who gives out an address looks there. Whatever was given out in the
// meantime is seen by one of the two, because both write first and look then.
func (w *work) store(ctx context.Context, p plan, again func() plan) (plan, error) {
	for range 10 {
		if err := w.write(ctx, `lists = $4`, w.still(p)); err != nil {
			return p, err
		}
		if err := w.stored(ctx); err != nil {
			return p, err
		}
		next := again()
		if maps.EqualFunc(p.Lists, next.Lists, func(a, b list) bool { return slices.Equal(a.Entries, b.Entries) }) {
			return p, nil
		}
		p = next
	}
	return p, fmt.Errorf("the addresses of the networks of guest %d keep changing", w.g.VMID)
}

// still adds to the lists of a plan what the cards may use until it is taken away.
func (w *work) still(p plan) map[string]list {
	out := maps.Clone(p.Lists)
	for card, l := range out {
		had, held := w.before(card)
		one := w.Sets[setOf(card)]
		if !held || one == nil || had.How == Open {
			continue
		}
		l.Still = nil
		for _, e := range one.Entries {
			if e.ours() && e.Net != nobody && !within(l.Entries, e.Net) {
				l.Still = append(l.Still, old{Net: e.Net, Subnet: cmp.Or(had.Subnet, l.Subnet)})
			}
		}
		out[card] = l
	}
	return out
}

// put brings a guest to a plan. all also switches on what is off, and puts right
// what somebody changed by hand.
func (w *work) put(ctx context.Context, on, all bool) error {
	if name := w.foreign(); name != "" {
		return inTheWay{name}
	}
	defer func() {
		if w.changed {
			firewall.Changed(w.k, w.g.Conn, w.g.Kind, w.g.number())
		}
	}()
	again := func() plan { return w.plan(w.Config, w.Runs, on) }
	p, err := w.store(ctx, again(), again)
	if err != nil {
		return err
	}
	for _, card := range slices.Sorted(maps.Keys(p.Lists)) {
		if err := w.fill(ctx, card, p.Lists[card].Entries, all); err != nil {
			return err
		}
	}
	if w.row != nil && slices.ContainsFunc(slices.Collect(maps.Values(w.row.Lists)), func(l list) bool { return len(l.Still) > 0 }) {
		if err := w.write(ctx, `lists = $4`, p.Lists); err != nil {
			return err
		}
		w.row.Lists = p.Lists
	}
	if all {
		if err := w.switchOn(ctx, p); err != nil {
			return err
		}
		if err := w.filterCards(ctx, p); err != nil {
			return err
		}
	}
	for _, card := range w.listed() {
		if _, stays := p.Lists[card]; !stays {
			if err := w.drop(ctx, card); err != nil {
				return err
			}
		}
	}
	return nil
}

// listed names the cards that have a list, or one that is being made.
func (s *sight) listed() (cards []string) {
	for name := range s.Sets {
		card := strings.TrimPrefix(strings.TrimPrefix(name, "ipfilter-"), "pcw-")
		if !slices.Contains(cards, card) {
			cards = append(cards, card)
		}
	}
	slices.Sort(cards)
	return cards
}

// fill makes the list of a card what it should be. A new one is filled under
// another name, because an empty one would cut the card off. One that is there
// first gets what it lacks, and then loses what it has too much.
func (w *work) fill(ctx context.Context, card string, want []netip.Prefix, all bool) error {
	return w.change(ctx, func(ctx context.Context) (*firewall.Write, error) {
		s := &sight{}
		if err := w.readSets(ctx, w.g, s, card); err != nil {
			return nil, err
		}
		if name := s.foreign(); name != "" {
			return nil, inTheWay{name}
		}
		done, begun := s.Sets[setOf(card)], s.Sets[workOf(card)]
		index := w.g.wall("/ipset")
		if done == nil && begun == nil {
			return firewall.Post(index, proxmox.Form{{"name", workOf(card)}, {"comment", Mark}}, ""), nil
		}
		one := done
		if done == nil {
			one, all = begun, true
		}
		missing, extra := one.differs(want, all)
		path := index + "/" + proxmox.Escape(one.Name)
		switch {
		case len(missing) > 0:
			return firewall.Post(path, proxmox.Form{{"cidr", text(missing[0])}, {"comment", Mark}}, ""), nil
		case len(extra) > 0:
			return firewall.Delete(path+"/"+proxmox.Escape(extra[0].Name), extra[0].digest), nil
		case done == nil:
			return firewall.Post(index, proxmox.Form{{"name", setOf(card)}, {"rename", workOf(card)}, {"comment", Mark}}, s.digest), nil
		case begun != nil:
			return firewall.Delete(index+"/"+proxmox.Escape(begun.Name)+"?force=1", ""), nil
		}
		return nil, nil
	})
}

// drop takes the list of a card away. It is renamed first, because it would cut
// the card off while it gets empty.
func (w *work) drop(ctx context.Context, card string) error {
	return w.change(ctx, func(ctx context.Context) (*firewall.Write, error) {
		s := &sight{}
		if err := w.readSets(ctx, w.g, s, card); err != nil {
			return nil, err
		}
		index := w.g.wall("/ipset")
		if begun := s.Sets[workOf(card)]; begun != nil && begun.ours() {
			return firewall.Delete(index+"/"+proxmox.Escape(begun.Name)+"?force=1", ""), nil
		}
		if done := s.Sets[setOf(card)]; done != nil && done.ours() {
			return firewall.Post(index, proxmox.Form{{"name", workOf(card)}, {"rename", done.Name}, {"comment", Mark}}, s.digest), nil
		}
		return nil, nil
	})
}

// agreed refuses to go on when something else would take effect that no person has
// seen.
func (w *work) agreed(p plan) error {
	var fresh []string
	for _, what := range w.wakes(p.unheld(w.Config)) {
		if !slices.Contains(w.row.Agreed, what) {
			fresh = append(fresh, what)
		}
	}
	if len(fresh) > 0 {
		return &Wakes{fresh}
	}
	return nil
}

// remember writes down what is about to be switched on, with the value before.
func (w *work) remember(ctx context.Context, form proxmox.Form, cards ...string) error {
	s := switched{Options: maps.Clone(w.row.Switched.Options), Cards: slices.Clone(w.row.Switched.Cards)}
	if s.Options == nil {
		s.Options = map[string]any{}
	}
	for _, f := range form {
		if _, known := s.Options[f[0]]; !known {
			s.Options[f[0]] = w.Options[f[0]]
		}
	}
	for _, card := range cards {
		if !slices.Contains(s.Cards, card) {
			s.Cards = append(s.Cards, card)
		}
	}
	w.row.Switched = s
	return w.write(ctx, `switched = $4`, s)
}

func (w *work) switchOn(ctx context.Context, p plan) error {
	return w.change(ctx, func(ctx context.Context) (*firewall.Write, error) {
		if err := w.readFirewall(ctx, w.g, w.sight); err != nil {
			return nil, err
		}
		form := lacking(w.Options)
		if len(form) == 0 {
			return nil, nil
		}
		if err := w.agreed(p); err != nil {
			return nil, err
		}
		if err := w.remember(ctx, form); err != nil {
			return nil, err
		}
		digest, _ := w.Options["digest"].(string)
		return firewall.Put(w.g.wall("/options"), form, digest), nil
	})
}

func (w *work) filterCards(ctx context.Context, p plan) error {
	return w.change(ctx, func(ctx context.Context) (*firewall.Write, error) {
		if err := w.readConfig(ctx, w.g, w.sight); err != nil {
			return nil, err
		}
		cards := p.unheld(w.Config)
		if len(cards) == 0 {
			return nil, nil
		}
		// What wakes up with a firewall that we switched on was agreed to before.
		if _, ours := w.row.Switched.Options["enable"]; !ours {
			if err := w.agreed(p); err != nil {
				return nil, err
			}
		}
		if err := w.remember(ctx, nil, cards...); err != nil {
			return nil, err
		}
		return w.setCards(cards, true), nil
	})
}

// setCards switches the firewall of some cards. Those that are gone are left out.
func (w *work) setCards(cards []string, on bool) *firewall.Write {
	form := proxmox.Form{}
	for _, card := range cards {
		if line := loose.Text(w.Config[card]); w.Config[card] != nil && firewall.HasFilter(line) != on {
			form.Add(card, firewall.WithFilter(line, on))
		}
	}
	if len(form) == 0 {
		return nil
	}
	digest, _ := w.Config["digest"].(string)
	return firewall.Put(w.g.path("/config"), form, digest)
}

// ours is what a wall sets the options of a guest to.
var ours = map[string]string{"enable": "1", "ipfilter": "1", "macfilter": "1", "policy_in": "ACCEPT"}

// keepsFirewall reports whether the firewall of a guest stays on without the wall
// although the wall had switched it on: somebody has made rules since.
func (w *work) keepsFirewall() bool {
	_, switched := w.row.Switched.Options["enable"]
	return switched && slices.ContainsFunc(w.Rules, func(r object) bool { return !marks(r["comment"]) })
}

// giveBack returns the change that gives the options of a guest the values they
// had before the wall. What somebody changed since stays.
func (w *work) giveBack() proxmox.Form {
	form, unset := proxmox.Form{}, []string{}
	for _, key := range slices.Sorted(maps.Keys(w.row.Switched.Options)) {
		before := w.row.Switched.Options[key]
		if w.keepsFirewall() && (key == "enable" || key == "policy_in") || loose.Text(w.Options[key]) != ours[key] {
			continue
		}
		if before == nil {
			unset = append(unset, key)
		} else {
			form.Add(key, loose.Text(before))
		}
	}
	if len(unset) > 0 {
		form.Add("delete", strings.Join(unset, ","))
	}
	return form
}

// takeAway takes the wall from a guest. The filter goes off before the lists go,
// because a card without one has no address at all.
func (w *work) takeAway(ctx context.Context) error {
	if name := w.foreign(); name != "" {
		return inTheWay{name}
	}
	defer firewall.Changed(w.k, w.g.Conn, w.g.Kind, w.g.number())
	err := w.change(ctx, func(ctx context.Context) (*firewall.Write, error) {
		if err := w.readFirewall(ctx, w.g, w.sight); err != nil {
			return nil, err
		}
		form := w.giveBack()
		if len(form) == 0 {
			return nil, nil
		}
		digest, _ := w.Options["digest"].(string)
		return firewall.Put(w.g.wall("/options"), form, digest), nil
	})
	if err == nil && !w.keepsFirewall() {
		err = w.change(ctx, func(ctx context.Context) (*firewall.Write, error) {
			if err := w.readConfig(ctx, w.g, w.sight); err != nil {
				return nil, err
			}
			return w.setCards(w.row.Switched.Cards, false), nil
		})
	}
	for _, card := range w.listed() {
		if err == nil {
			err = w.drop(ctx, card)
		}
	}
	return err
}

// managed reports whether any card of a guest is on a network whose addresses are
// managed here, and whether new guests there are held by themselves.
func (w *work) managed(config object) (is, automatic bool) {
	for _, card := range marked.Cards(config) {
		if n := w.nets[bridgeOf(config, card)]; n != nil && !n.Public {
			is, automatic = true, automatic || n.Automatic
		}
	}
	return is, automatic
}
