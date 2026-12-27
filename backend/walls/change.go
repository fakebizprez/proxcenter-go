package walls

import (
	"context"
	"errors"
	"fmt"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// This file follows a change of a guest that is made here. What its cards may use
// after the change is added before it, and what they do not have any more goes
// after it.

// Change is a change of the configuration of a guest with a wall, or of one that gets a
// wall with it. A nil one is of a guest without.
type Change struct {
	w     *work // nil when the wall does not follow
	had   row   // before
	joins bool  // it is held to its own addresses from now on
	first *New  // the guest had no wall at all
	done  func()
}

// Has reports whether a guest has a wall.
func Has(ctx context.Context, k *api.Kit, g Guest) (bool, error) {
	w, err := firewall.Walled(ctx, k.DB, g.Conn.ID, g.Kind, g.number())
	return w != nil, err
}

// Begin gets the wall of a guest ready for the configuration that is about to be
// written. A guest that comes to its first network where new guests are held gets a wall
// like a new one. After an error it must not be written. Call End either way, and before
// that take back what the change has reserved.
func Begin(ctx context.Context, k *api.Kit, g Guest, next map[string]any) (*Change, error) {
	is, err := Has(ctx, k, g)
	if err == nil && !is {
		is, err = deskOf(k).undeleted(ctx, g)
	}
	if err != nil {
		return nil, err
	}
	if !is {
		return deskOf(k).join(ctx, g, next)
	}
	w, free, done, err := deskOf(k).enter(ctx, g, next, func(w *work) []string { return w.takes(w.held()) })
	if err == nil && w.row != nil && w.row.another(g.Kind, marked.Identity(w.Config)) {
		if err = w.forget(ctx); err == nil {
			done()
			return w.join(ctx, g, next)
		}
	}
	c := &Change{done: done}
	if err == nil && w.row != nil && w.foreign() == "" { // otherwise a person has to look
		c.w, c.had = w, *w.row
		_, was := w.managed(w.Config)
		_, will := w.managed(next)
		if c.joins = will && !was && !w.row.Spoofing; c.joins {
			err = w.adopt(ctx, w.held(), w.row.Agreed)
		}
		if err == nil && w.row.Spoofing {
			err = w.claimOwn(ctx, next)
		}
		if err == nil {
			err = w.makeWay(ctx)
		}
		if free(); err == nil {
			err = w.prepare(ctx, next, c.had.settings)
		}
	}
	return c, unchanged(err)
}

func unchanged(err error) error {
	if err != nil {
		err = fmt.Errorf("the guest was not changed, because its wall could not follow: %w", err)
	}
	return err
}

// undeleted goes on with the wall of a guest whose deletion has failed, and reports
// whether it has one. The job would do the same later.
func (d *desk) undeleted(ctx context.Context, g Guest) (bool, error) {
	r, err := rowOf(ctx, d.k.DB, g)
	if err != nil || r == nil || r.Gone == nil {
		return false, err
	}
	config, err := d.configOf(ctx, &g)
	if identity := marked.Identity(config); err != nil || r.Kind != g.Kind || identity == "" || !marked.Same(r.Identity, identity) {
		return false, err
	}
	if _, err := d.k.DB.Exec(ctx, `UPDATE guest_walls SET gone_at = NULL WHERE connection_id = $1 AND vmid = $2 AND identity = $3`, g.Conn.ID, g.VMID, r.Identity); err != nil {
		return false, fmt.Errorf("store that a guest was not deleted: %w", err)
	}
	return Has(ctx, d.k, g)
}

// join is Begin for a guest without a wall. It returns nil unless the change brings the
// guest to a network where new guests are held, and it was on none before. Only then is
// Proxmox asked.
func (d *desk) join(ctx context.Context, g Guest, next object) (*Change, error) {
	comes := func(config object) (bool, error) {
		nets, err := networksOf(ctx, d.k.DB, g.Conn.ID, config)
		_, automatic := managed(nets, config)
		return automatic, err
	}
	if will, err := comes(next); err != nil || !will {
		return nil, err
	}
	unlock := d.lock(g)
	c := &Change{first: &New{d: d, guest: g}, done: unlock}
	config, err := d.configOf(ctx, &g)
	if err == nil {
		var was bool
		if was, err = comes(config); err == nil && was {
			unlock()
			return nil, nil // it is one that exists already, and a person decides
		}
	}
	if err == nil {
		c.first.had, err = rowOf(ctx, d.k.DB, g)
		if had := c.first.had; had != nil && (had.Gone != nil || had.another(g.Kind, marked.Identity(config))) {
			c.first.had = nil // it is of another guest that had the number
			_, err = d.k.DB.Exec(ctx, `DELETE FROM guest_walls WHERE connection_id = $1 AND vmid = $2`, g.Conn.ID, g.VMID)
		}
		c.first.created = c.first.had == nil
	}
	if err == nil {
		// Without an identity it is one that the job gives its first wall.
		_, err = d.k.DB.Exec(ctx, `INSERT INTO guest_walls (connection_id, vmid, kind, spoofing, state, created_at, updated_at) VALUES ($1, $2, $3, false, '`+waiting+`', $4, $4)
			ON CONFLICT (connection_id, vmid) DO UPDATE SET identity = '', up_at = NULL, gone_at = NULL, state = excluded.state, problem = '', shown = NULL, created_at = excluded.created_at, updated_at = excluded.updated_at`, g.Conn.ID, g.VMID, g.Kind, now())
	}
	return c, unchanged(err)
}

// prepare adds what the cards may use after the change. Everything else stays.
func (w *work) prepare(ctx context.Context, next object, want settings) error {
	now := w.Runs
	if now == nil {
		now = w.Config
	}
	again := func() plan {
		p := w.plan(next, now, want)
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
	if c.joins {
		if err := w.revert(ctx, &c.had); err != nil {
			return err
		}
	}
	return w.settle(ctx, false)
}

// settle brings the lists to what the guest is now. all is for one that is held from
// now on.
func (w *work) settle(ctx context.Context, all bool) error {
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
	changes := w.changes(w.plan(w.Config, w.Runs, w.has()), all)
	err = w.put(ctx, all)
	if all {
		if err = w.finish(ctx, err); err == nil {
			err = w.note(ctx, "walls.protect", changes)
		}
	}
	return errors.Join(err, w.write(ctx, `name = $4, identity = coalesce(nullif($5, ''), identity)`, marked.NameIn(w.g.Kind, w.Config), marked.Identity(w.Config)))
}

// End says what became of the change. Nothing more is done when nobody knows: the
// cards may use both, and the job looks later.
func (c *Change) End(ctx context.Context, unknown bool, failed error) {
	if c == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	if c.first != nil {
		c.done()
		switch {
		case failed != nil:
			c.first.Failed(ctx, failed)
		case !unknown:
			if err := c.first.Protect(ctx); err != nil {
				c.first.d.k.Log.Error("a guest that came to a network with walls has none", "connection", c.first.guest.Conn.ID, "vmid", c.first.guest.VMID, "error", err)
			}
		}
		return
	}
	defer c.done()
	if c.w == nil || unknown || proxmox.MaybeDone(failed) {
		return
	}
	var err error
	if failed != nil {
		err = c.back(ctx)
	} else {
		c.w.next = nil
		err = c.w.settle(ctx, c.joins)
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
