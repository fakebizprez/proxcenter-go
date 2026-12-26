package walls

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// This file sees to it that an address belongs to one guest. A guest whose address
// nobody knows may use all that is free in its network. So what is given out is
// taken out of all such lists first, and is not given out when that fails.

// census is which guests a cluster has, and where.
type census struct {
	online map[string]bool // the nodes that are not off
	guests map[int]resident
}

type resident struct {
	Kind, Node, Name, Pool, Status string
	Tags                           []string
	Template                       bool
}

func (d *desk) census(ctx context.Context, conn proxmox.Connection) (census, error) {
	out := census{map[string]bool{}, map[int]resident{}}
	rows, err := proxmox.Get[[]object](ctx, d.k.Proxmox, conn, "/cluster/resources")
	if err != nil {
		return out, err
	}
	if len(rows) == 0 {
		return out, errors.New("the cluster returned no list of its guests")
	}
	for _, r := range rows {
		vmid, isGuest := loose.Whole(r["vmid"])
		switch kind := word(r["type"]); {
		case kind == "node":
			out.online[word(r["node"])] = r["status"] == nil || r["status"] == "online"
		case isGuest && (kind == "qemu" || kind == "lxc"):
			out.guests[vmid] = resident{kind, word(r["node"]), word(r["name"]), word(r["pool"]), word(r["status"]), tenant.Tags(r["tags"]), isOn(r["template"])}
		}
	}
	return out, nil
}

// connection opens a cluster for the server itself. Whoever asked was checked
// before.
func (d *desk) connection(ctx context.Context, id string) (proxmox.Connection, error) {
	return d.k.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), id)
}

// hold keeps others from giving out addresses, and from the firewall of a guest.
// free lets go of the first, done of both. Only who holds the first may ask for the
// firewall of a second guest, so two never wait for each other.
func (d *desk) hold(g Guest) (free, done func()) {
	d.rooms.Lock()
	unlock := d.lock(g.Conn.ID, g.VMID)
	open := true
	free = func() {
		if open {
			open = false
			d.rooms.Unlock()
		}
	}
	return free, func() { unlock(); free() }
}

// enter opens a guest for a change, which may be one of its configuration to next.
// It keeps others from giving out addresses only when the guest has one that is not
// stored yet. free lets them go on. Call done also after an error.
func (d *desk) enter(ctx context.Context, g Guest, next object) (w *work, free, done func(), err error) {
	unlock := d.lock(g.Conn.ID, g.VMID)
	if w, err = d.openFor(ctx, g, next); err != nil || w.row != nil && w.row.State == listed || !w.unclaimed() {
		return w, func() {}, unlock, err
	}
	unlock()
	free, done = d.hold(g)
	w, err = d.openFor(ctx, g, next)
	return w, free, done, err
}

// makeRoom takes an address of a network out of the lists of all guests but its new
// holder, and those that have it for the same reason. The caller holds d.rooms.
func (d *desk) makeRoom(ctx context.Context, subnet string, ip netip.Addr, holder Guest, who For) error {
	rows, err := rowsOf(ctx, d.k.DB, `WHERE strpos(lists::text, $1) > 0 AND NOT (connection_id = $2 AND vmid = $3) AND NOT EXISTS (SELECT 1 FROM guest_wall_addresses a
		WHERE a.connection_id = guest_walls.connection_id AND a.vmid = guest_walls.vmid AND a.address = $4 AND a.who_kind = $5 AND a.who_id = $6) ORDER BY connection_id, vmid`,
		subnet, holder.Conn.ID, holder.VMID, only(ip).String(), who.Kind, who.ID)
	if err != nil {
		return err
	}
	// Whoever asked may be a tenant, and the guest one that it may not see.
	fails := func(r row, err error) error {
		d.k.Log.Error("cannot take an address from a guest that may use all free ones", "connection", r.Connection, "vmid", r.VMID, "address", ip, "error", err)
		return &api.Refusal{Status: http.StatusServiceUnavailable, Body: map[string]any{"error": ip.String() + " cannot be given out now, because another guest may still use it. Please retry in a moment", "code": "ADDRESS_NOT_FREE"}}
	}
	there := map[string]census{}
	for _, r := range rows {
		if !r.mayUse(subnet, ip) {
			continue
		}
		conn, err := d.connection(ctx, r.Connection)
		if err != nil {
			return fails(r, err)
		}
		c, known := there[r.Connection]
		if !known {
			if c, err = d.census(ctx, conn); err != nil {
				return fails(r, err)
			}
			there[r.Connection] = c
		}
		at, is := c.guests[r.VMID]
		if !is || at.Kind != r.Kind || !c.online[at.Node] {
			continue // it sends nothing now, and its list follows
		}
		if err := d.narrow(ctx, Guest{conn, at.Kind, at.Node, r.VMID}, subnet, ip); err != nil {
			return fails(r, err)
		}
	}
	return nil
}

func (d *desk) narrow(ctx context.Context, g Guest, subnet string, ip netip.Addr) error {
	defer d.lock(g.Conn.ID, g.VMID)()
	w, err := d.open(ctx, g)
	if errors.Is(err, errGone) {
		return nil
	}
	if err != nil || w.row == nil {
		return err
	}
	if w.row.State == paused {
		err = w.lose(ctx, ip) // the rest waits until somebody has looked
	} else {
		err = w.put(ctx, false)
	}
	if err != nil {
		return err
	}
	if w.row.mayUse(subnet, ip) {
		return errors.New("it still may use it")
	}
	return nil
}

// lose takes one address out of the lists of a guest, and leaves the rest as it is.
func (w *work) lose(ctx context.Context, ip netip.Addr) error {
	if name := w.foreign(); name != "" {
		return inTheWay{name}
	}
	without := func(all []netip.Prefix) (out []netip.Prefix) {
		for _, p := range all {
			out = append(out, minus(p, []netip.Prefix{only(ip)})...)
		}
		return tidied(out)
	}
	for _, card := range w.listed() {
		var have []netip.Prefix
		if one := w.Sets[setOf(card)]; one != nil {
			for _, e := range one.Entries {
				if e.ours() {
					have = append(have, e.Net)
				}
			}
		}
		if !covers(have, ip) {
			continue
		}
		left := without(have)
		if len(left) == 0 {
			left = []netip.Prefix{nobody}
		}
		if err := w.fill(ctx, card, left, false); err != nil {
			return err
		}
	}
	for card, l := range w.row.Lists {
		l.Entries = without(l.Entries)
		w.row.Lists[card] = l
	}
	return w.write(ctx, `lists = $4`, w.row.Lists)
}

// mayUse reports whether a card that is held may use an address of a network, or may
// have it in its list yet.
func (r row) mayUse(subnet string, ip netip.Addr) bool {
	for _, l := range r.Lists {
		if l.How != Open && l.How != Stopped && l.in(subnet) && l.covers(ip) ||
			slices.ContainsFunc(l.Still, func(o old) bool { return o.Subnet == subnet && o.Net.Contains(ip) }) {
			return true
		}
	}
	return false
}

// claimOwn stores the addresses that a guest has in a configuration, unless
// somebody else has them, so that nobody else gets them. The caller holds
// d.rooms.
func (w *work) claimOwn(ctx context.Context, config object) error {
	for name, a := range w.plan(config, nil, settings{Spoofing: true}).Allowed {
		n := w.nets[bridgeOf(config, name)]
		for _, u := range a.Uses {
			if u.Why != Configuration || n == nil || n.Subnet == "" {
				continue
			}
			ip := u.Net.Addr()
			created, err := claimOwn(ctx, w.k.DB, w.g, name, n.Subnet, ip)
			if errors.Is(err, errTaken) {
				continue // somebody was faster, and the plan will say so
			}
			if err != nil {
				return err
			}
			if !created {
				continue
			}
			if err := w.makeRoom(ctx, n.Subnet, ip, w.g, For{}); err != nil {
				_, undone := w.k.DB.Exec(context.WithoutCancel(ctx), `DELETE FROM guest_wall_addresses WHERE connection_id = $1 AND vmid = $2 AND card = $3 AND address = $4 AND who_kind = $5`, w.g.Conn.ID, w.g.VMID, name, u.Net.String(), Itself)
				return errors.Join(err, undone)
			}
		}
	}
	return w.stored(ctx)
}

// unclaimed reports whether the guest has an address in its configuration, or in its
// next one, that is not stored yet.
func (w *work) unclaimed() bool {
	config := w.Config
	if w.next != nil {
		config = w.next
	}
	for name, a := range w.plan(config, nil, settings{Spoofing: true}).Allowed {
		for _, u := range a.Uses {
			if u.Why == Configuration && !slices.ContainsFunc(w.claims, func(c claim) bool { return c.of(w.g) && c.Card == name && c.Who.Kind == Itself && c.Net == u.Net }) {
				return true
			}
		}
	}
	return false
}

// forgetOwn gives back what a configuration does not have any more.
func (w *work) forgetOwn(ctx context.Context, config object) error {
	keep := []string{}
	for _, c := range w.claims {
		// While nobody manages its network, a card keeps its list and its address.
		if had, there := w.before(c.Card); c.of(w.g) && there && had.Subnet == c.Subnet && had.Bridge == bridgeOf(config, c.Card) && w.nets[had.Bridge] == nil {
			keep = append(keep, c.Card+" "+c.Net.String())
		}
	}
	for name, a := range w.plan(config, nil, settings{Spoofing: true}).Allowed {
		for _, u := range a.Uses {
			if u.Why == Configuration {
				keep = append(keep, name+" "+u.Net.String())
			}
		}
	}
	tag, err := w.k.DB.Exec(ctx, `DELETE FROM guest_wall_addresses WHERE connection_id = $1 AND vmid = $2 AND who_kind = $3 AND NOT card || ' ' || address = ANY($4)`, w.g.Conn.ID, w.g.VMID, Itself, keep)
	if err != nil {
		return fmt.Errorf("give back the addresses of a guest: %w", err)
	}
	if tag.RowsAffected() > 0 {
		return w.stored(ctx)
	}
	return nil
}

// another reports whether a stored guest is surely another one than the guest that
// has its number now. An empty identity proves nothing. Neither does that of a
// container, which is only the addresses of its cards, unless the number was free
// in between.
func (r row) another(kind, identity string) bool {
	switch {
	case r.Kind != kind:
		return true
	case r.Identity == "" || identity == "" || marked.Same(r.Identity, identity):
		return false
	}
	return kind == "qemu" || r.Gone != nil
}
