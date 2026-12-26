package walls

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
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
	Kind, Node, Name, Pool string
	Running                bool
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
	word := func(v any) string { s, _ := v.(string); return s }
	for _, r := range rows {
		vmid, isGuest := loose.Whole(r["vmid"])
		switch kind := word(r["type"]); {
		case kind == "node":
			out.online[word(r["node"])] = r["status"] == nil || r["status"] == "online"
		case isGuest && (kind == "qemu" || kind == "lxc"):
			out.guests[vmid] = resident{kind, word(r["node"]), word(r["name"]), word(r["pool"]), r["status"] == "running"}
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

// makeRoom takes an address of a network out of the lists of all guests but its new
// holder. The caller holds d.rooms.
func (d *desk) makeRoom(ctx context.Context, subnet string, ip netip.Addr, holder Guest) error {
	rows, err := rowsOf(ctx, d.k.DB, `WHERE strpos(lists::text, $1) > 0 AND NOT (connection_id = $2 AND vmid = $3) ORDER BY connection_id, vmid`, subnet, holder.Conn.ID, holder.VMID)
	if err != nil {
		return err
	}
	there := map[string]census{}
	for _, r := range rows {
		if !r.mayUse(subnet, ip) {
			continue
		}
		conn, err := d.connection(ctx, r.Connection)
		if err != nil {
			return err
		}
		c, known := there[r.Connection]
		if !known {
			if c, err = d.census(ctx, conn); err != nil {
				return fmt.Errorf("cannot tell where the guests are that may use %s: %w", ip, err)
			}
			there[r.Connection] = c
		}
		at, is := c.guests[r.VMID]
		if !is || at.Kind != r.Kind || !c.online[at.Node] {
			continue // it sends nothing now, and its list follows
		}
		if err := d.narrow(ctx, Guest{conn, at.Kind, at.Node, r.VMID}, subnet, ip); err != nil {
			return fmt.Errorf("cannot take %s from guest %d, which may use all free addresses: %w", ip, r.VMID, err)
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
	if err := w.put(ctx, w.row.Spoofing, false); err != nil {
		return err
	}
	if w.row.mayUse(subnet, ip) {
		return errors.New("it still may use it")
	}
	return nil
}

// mayUse reports whether a card that is held may use an address of a network.
func (r row) mayUse(subnet string, ip netip.Addr) bool {
	for _, l := range r.Lists {
		if l.How != Open && l.How != Stopped && (l.Subnet == subnet || slices.ContainsFunc(l.Old, func(o old) bool { return o.Subnet == subnet })) && l.covers(ip) {
			return true
		}
	}
	return false
}

// claimOwn stores the addresses that a guest has in a configuration, unless
// somebody else has them, so that nobody else gets them. The caller holds
// d.rooms.
func (w *work) claimOwn(ctx context.Context, config object) error {
	for name, a := range w.plan(config, nil, true).Allowed {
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
			if err := w.makeRoom(ctx, n.Subnet, ip, w.g); err != nil {
				_, undone := w.k.DB.Exec(context.WithoutCancel(ctx), `DELETE FROM guest_wall_addresses WHERE connection_id = $1 AND vmid = $2 AND card = $3 AND address = $4 AND who_kind = $5`, w.g.Conn.ID, w.g.VMID, name, u.Net.String(), Itself)
				return errors.Join(err, undone)
			}
		}
	}
	return w.stored(ctx)
}

// forgetOwn gives back what a configuration does not have any more.
func (w *work) forgetOwn(ctx context.Context, config object) error {
	keep := []string{}
	for name, a := range w.plan(config, nil, true).Allowed {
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
