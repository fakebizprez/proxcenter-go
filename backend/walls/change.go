package walls

import (
	"context"
	"fmt"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// This file follows a change of a guest that is made here. What its cards may use
// after the change is added before it, and what they do not have any more goes
// after it.

// Change is a change of the configuration of a guest with a wall. A nil one is of a
// guest without.
type Change struct {
	w    *work // nil when the wall does not follow
	had  row   // before
	done func()
}

// Has reports whether a guest has a wall.
func Has(ctx context.Context, k *api.Kit, g Guest) (bool, error) {
	w, err := firewall.Walled(ctx, k.DB, g.Conn.ID, g.Kind, g.number())
	return w != nil, err
}

// Begin gets the wall of a guest ready for the configuration that is about to be
// written. After an error it must not be written. Call End either way, and before
// that take back what the change has reserved.
func Begin(ctx context.Context, k *api.Kit, g Guest, next map[string]any) (*Change, error) {
	if is, err := Has(ctx, k, g); err != nil || !is {
		return nil, err
	}
	w, free, done, err := deskOf(k).enter(ctx, g, next, func(w *work) []string { return w.takes(w.held()) })
	c := &Change{done: done}
	if err == nil && w.row != nil && !w.row.another(g.Kind, marked.Identity(w.Config)) && w.foreign() == "" {
		// Otherwise it is of another guest, or a person has to look.
		c.w, c.had = w, *w.row
		if w.row.Spoofing {
			err = w.claimOwn(ctx, next)
		}
		if free(); err == nil {
			err = w.prepare(ctx, next)
		}
	}
	if err != nil {
		err = fmt.Errorf("the guest was not changed, because its wall could not follow: %w", err)
	}
	return c, err
}

// prepare adds what the cards may use after the change. Everything else stays.
func (w *work) prepare(ctx context.Context, next object) error {
	now := w.Runs
	if now == nil {
		now = w.Config
	}
	again := func() plan {
		p := w.plan(next, now, w.has())
		for card, l := range p.Lists {
			if one := w.Sets[setOf(card)]; one != nil && l.How != Stopped {
				for _, e := range one.Entries {
					if e.ours() {
						l.Entries = append(l.Entries, e.Net)
					}
				}
				l.Entries = tidied(l.Entries)
				if had, there := w.before(card); there && had.How == Open {
					l.How = Open // until then it is, and nothing of that stays afterwards
				}
				p.Lists[card] = l
			}
		}
		return p
	}
	p, err := w.store(ctx, again(), again)
	if err != nil {
		return err
	}
	for card, l := range p.Lists {
		if err := w.fill(ctx, card, l.Entries, false); err != nil {
			return err
		}
	}
	if err := w.addRules(ctx, p); err != nil {
		return err
	}
	// A container is known by the addresses of its cards. Until it is read again it
	// goes by both, the old and the new ones.
	if id := marked.Identity(next); w.g.Kind == "lxc" && id != "" && w.row.Identity != "" {
		return w.write(ctx, `identity = $4`, w.row.Identity+","+id)
	}
	return nil
}

// back stores what was there before the change that did not happen.
func (c *Change) back(ctx context.Context) error {
	w := c.w
	w.next = nil
	if err := w.write(ctx, `lists = $4, servers = $5`, c.had.Lists, c.had.Servers); err != nil {
		return err
	}
	return w.settle(ctx)
}

// settle brings the lists to what the guest is now.
func (w *work) settle(ctx context.Context) error {
	s, err := w.look(ctx, &w.g)
	if err != nil {
		return err
	}
	w.sight = s
	if err := w.stored(ctx); err != nil {
		return err
	}
	if err := w.forgetOwn(ctx, w.Config); err != nil {
		return err
	}
	if err := w.put(ctx, false); err != nil {
		return err
	}
	return w.write(ctx, `name = $4, identity = coalesce(nullif($5, ''), identity)`, nameIn(w.g.Kind, w.Config), marked.Identity(w.Config))
}

// End says what became of the change. Nothing more is done when nobody knows: the
// cards may use both, and the job looks later.
func (c *Change) End(ctx context.Context, unknown bool, failed error) {
	if c == nil {
		return
	}
	defer c.done()
	if c.w == nil || unknown || proxmox.MaybeDone(failed) {
		return
	}
	ctx = context.WithoutCancel(ctx)
	var err error
	if failed != nil {
		err = c.back(ctx)
	} else {
		c.w.next = nil
		err = c.w.settle(ctx)
	}
	if err != nil {
		c.w.k.Log.Error("the wall of a guest could not follow a change", "connection", c.w.g.Conn.ID, "vmid", c.w.g.VMID, "error", err)
	}
}

// Refresh brings the wall of a guest up to date now, and not only with the next
// round of the job.
func Refresh(ctx context.Context, k *api.Kit, g Guest) error {
	if is, err := Has(ctx, k, g); err != nil || !is {
		return err
	}
	return deskOf(k).follow(ctx, g)
}

// Inherit keeps the firewall of a guest on that zones had switched on and would
// switch off now, because the wall needs it. What comes in is then as open as before,
// and the wall gives the options and the cards back when it goes. held is false for a
// guest without a wall.
func Inherit(ctx context.Context, k *api.Kit, g Guest, options bool, cards []string) (held bool, err error) {
	if is, err := Has(ctx, k, g); err != nil || !is {
		return false, err
	}
	d := deskOf(k)
	defer d.lock(g)()
	w, err := d.open(ctx, g)
	if err != nil {
		return false, err
	}
	if w.row == nil || w.row.another(w.g.Kind, marked.Identity(w.Config)) {
		return false, nil
	}
	before := object{}
	if options {
		before["enable"] = nil
		if w.Options["policy_in"] != ours["policy_in"] {
			before["policy_in"] = w.Options["policy_in"]
		}
	}
	if err := w.keep(ctx, before, cards...); err != nil || !options {
		return true, err
	}
	return true, w.change(ctx, func(ctx context.Context) (*firewall.Write, error) {
		if err := w.readFirewall(ctx, w.g, w.sight); err != nil || !firewall.IsOn(w.Options) || w.Options["policy_in"] == ours["policy_in"] {
			return nil, err
		}
		digest, _ := w.Options["digest"].(string)
		return firewall.Put(w.g.wall("/options"), proxmox.Form{{"policy_in", ours["policy_in"]}}, digest), nil
	})
}
