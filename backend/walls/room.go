package walls

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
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

// enter opens a guest for a change, which may be one of its configuration to next.
// takes names the networks of which the change takes addresses. Nobody else does so
// until free is called. Call done also after an error.
func (d *desk) enter(ctx context.Context, g Guest, next object, takes func(*work) []string) (w *work, free, done func(), err error) {
	var held []string
	for {
		free = d.networks(held)
		unlock := d.lock(g)
		done = func() { unlock(); free() }
		if w, err = d.openFor(ctx, g, next); err != nil {
			return w, free, done, err
		}
		more := slices.DeleteFunc(takes(w), func(subnet string) bool { return slices.Contains(held, subnet) })
		if len(more) == 0 {
			return w, free, done, nil
		}
		done() // networks come before guests, so that nobody waits for each other
		held = append(held, more...)
	}
}

// atATime is how many guests lose an address at the same time.
const atATime = 8

// makeRoom takes an address of a network out of the lists of all guests but its new
// holder, and those that have it for the same reason. The caller holds the network.
func (d *desk) makeRoom(ctx context.Context, subnet string, ip netip.Addr, holder Guest, who For) error {
	rows, err := rowsOf(ctx, d.k.DB, `WHERE strpos(lists::text, $1) > 0 AND NOT (connection_id = $2 AND vmid = $3) AND NOT EXISTS (SELECT 1 FROM guest_wall_addresses a
		WHERE a.connection_id = guest_walls.connection_id AND a.vmid = guest_walls.vmid AND a.address = $4 AND a.who_kind = $5 AND a.who_id = $6) ORDER BY connection_id, vmid`,
		subnet, holder.Conn.ID, holder.VMID, only(ip).String(), who.Kind, who.ID)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	var failed bool
	fails := func(r row, err error) {
		d.k.Log.Error("cannot take an address from a guest that may use all free ones", "connection", r.Connection, "vmid", r.VMID, "address", ip, "error", err)
		mu.Lock()
		defer mu.Unlock()
		failed = true
	}
	type place struct {
		conn proxmox.Connection
		census
	}
	there := map[string]*place{} // nil for a cluster that does not answer
	var work sync.WaitGroup
	slots := make(chan struct{}, atATime)
	for _, r := range rows {
		if !r.mayUse(subnet, ip) {
			continue
		}
		at, known := there[r.Connection]
		if !known {
			at = &place{}
			if at.conn, err = d.connection(ctx, r.Connection); err == nil {
				at.census, err = d.census(ctx, at.conn)
			}
			if err != nil {
				fails(r, err)
				at = nil
			}
			there[r.Connection] = at
		}
		if at == nil {
			break
		}
		now, is := at.guests[r.VMID]
		if !is || now.Kind != r.Kind || !at.online[now.Node] {
			continue // it sends nothing now, and its list follows
		}
		slots <- struct{}{}
		work.Go(func() {
			defer func() { <-slots }()
			if err := d.narrow(ctx, Guest{at.conn, now.Kind, now.Node, r.VMID}, subnet, ip); err != nil {
				fails(r, err)
			}
		})
	}
	work.Wait()
	if failed {
		// Whoever asked may be a tenant, and the guest one that it may not see.
		return &api.Refusal{Status: http.StatusServiceUnavailable, Body: map[string]any{"error": ip.String() + " cannot be given out now, because another guest may still use it. Please retry in a moment", "code": "ADDRESS_NOT_FREE"}}
	}
	return nil
}

// narrow takes one address out of the lists of a guest, and leaves the rest as it is.
// It writes nothing to a guest without a list of ours: another one may have the number
// by now, or somebody took the wall away. That one is like any guest without a wall.
func (d *desk) narrow(ctx context.Context, g Guest, subnet string, ip netip.Addr) error {
	unlock, err := d.borrow(ctx, g)
	if err != nil {
		return err
	}
	defer unlock()
	r, err := rowOf(ctx, d.k.DB, g)
	if err != nil || r == nil || !r.mayUse(subnet, ip) {
		return err
	}
	w := &work{desk: d, g: g, row: r, sight: &sight{}}
	config, err := d.configOf(ctx, &w.g)
	if errors.Is(err, errGone) {
		return nil
	}
	if err != nil || r.another(w.g.Kind, marked.Identity(config)) {
		return err // the job forgets the wall of the other one
	}
	without := func(all []netip.Prefix) (out []netip.Prefix) {
		for _, p := range all {
			out = append(out, minus(p, []netip.Prefix{only(ip)})...)
		}
		return tidied(out)
	}
	kept := func(all []old) (out []old) {
		for _, o := range all {
			for _, p := range minus(o.Net, []netip.Prefix{only(ip)}) {
				out = append(out, old{p, o.Subnet, o.Since})
			}
		}
		return out
	}
	for card, l := range r.Lists {
		if err := w.readSets(ctx, w.g, w.sight, card); err != nil {
			return err
		}
		var have []netip.Prefix
		if one := w.Sets[setOf(card)]; one != nil && one.ours() && l.How != Open {
			for _, e := range one.Entries {
				if e.ours() {
					have = append(have, e.Net)
				}
			}
		}
		if covers(have, ip) {
			left := without(have)
			if len(left) == 0 {
				left = []netip.Prefix{nobody}
			}
			if err := w.fill(ctx, card, left, false); err != nil {
				return err
			}
			firewall.Changed(d.k, w.g.Conn, w.g.Kind, w.g.number())
		}
		l.Entries, l.Old, l.Still = without(l.Entries), kept(l.Old), kept(l.Still)
		r.Lists[card] = l
	}
	return w.write(ctx, `lists = $4`, r.Lists)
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
// the networks.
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

// coming returns the addresses that the guest is to get, by a plan for its
// configuration or its next one, and that are not in its lists yet. What ipam gave out
// is not among them: nobody else may use that any more.
func (w *work) coming(want settings) (out []claim) {
	config := w.Config
	if w.next != nil {
		config = w.next
	}
	for name, a := range w.plan(config, nil, want).Allowed {
		n := w.nets[bridgeOf(config, name)]
		for _, u := range a.Uses {
			if n == nil || n.Subnet == "" || !u.Net.IsValid() || !u.Net.IsSingleIP() || !n.Range.Contains(u.Net.Addr()) || u.Why == GivenOut {
				continue
			}
			i := slices.IndexFunc(w.claims, func(c claim) bool { return c.of(w.g) && c.Card == name && c.Net == u.Net })
			one := w.Sets[setOf(name)]
			switch {
			case i < 0:
				out = append(out, claim{Subnet: n.Subnet, Net: u.Net})
			case one == nil || !slices.ContainsFunc(one.Entries, func(e entry) bool { return e.Net == u.Net }):
				out = append(out, claim{Subnet: n.Subnet, Net: u.Net, Who: w.claims[i].Who})
			}
		}
	}
	return out
}

// takes names the networks of which the guest is to get an address.
func (w *work) takes(want settings) (subnets []string) {
	for _, c := range w.coming(want) {
		subnets = append(subnets, c.Subnet)
	}
	return subnets
}

// makeWay takes what the guest is to get out of the lists of all others. Mostly that was
// done when it was stored, and then nothing is left to do.
func (w *work) makeWay(ctx context.Context) error {
	for _, c := range w.coming(w.has()) {
		if err := w.makeRoom(ctx, c.Subnet, c.Net.Addr(), w.g, c.Who); err != nil {
			return err
		}
	}
	return nil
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
