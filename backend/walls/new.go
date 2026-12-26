package walls

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// This file gives new guests their wall. Whoever makes one calls Expect right
// before Proxmox is asked, and then Failed, or Protect when the guest is there.

// New is a guest that is about to be made. A nil one gets no wall.
type New struct {
	d       *desk
	guest   Guest
	created bool // the row is ours
	had     *row // what was there before
}

// Expect writes down that a guest is about to be made, so that the job finds it
// after a stop of the server. config is what the guest will have, and from the one
// it is copied from. Without both, as for a restore, the guest is looked at when it
// is there. It is nil when the guest gets no wall by itself. The row of another
// guest that has the number stays until the new one is there. When that one was deleted,
// or is replaced by a backup, it is marked, so that the job looks at what has come.
func Expect(ctx context.Context, k *api.Kit, g Guest, config map[string]any, from *Guest) (*New, error) {
	n := &New{d: deskOf(k), guest: g}
	var source *row
	var wanted bool
	var err error
	if from != nil {
		if source, err = rowOf(ctx, k.DB, *from); err != nil {
			return nil, err
		}
		claims, err := claimsOf(ctx, k.DB, *from, nil)
		if err != nil {
			return nil, err
		}
		// A copy brings the lists of its source, also those for a card of a feature.
		wanted = source != nil && (source.any() || slices.ContainsFunc(claims, func(c claim) bool { return c.Who.feature() }))
	}
	if config == nil {
		// A backup brings the firewall of its guest, also of one that is long gone.
		err = k.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM guest_walls) OR EXISTS (SELECT 1 FROM vdc_subnets s JOIN vdc_vnets n ON n.id = s.vnet_id JOIN vdcs v ON v.id = n.vdc_id LEFT JOIN vdc_walls w ON w.vdc_id = v.id
			WHERE v.connection_id = $1 AND s.ipam_enabled AND coalesce(w.automatic, true))`, g.Conn.ID).Scan(&wanted)
		if err != nil {
			return nil, fmt.Errorf("look for walls: %w", err)
		}
	} else {
		nets, err := networksOf(ctx, k.DB, g.Conn.ID, config)
		if err != nil {
			return nil, err
		}
		for _, one := range nets {
			wanted = wanted || one.holds()
		}
	}
	if !wanted {
		return nil, nil
	}
	if source == nil {
		source = &row{}
	}
	had, err := rowOf(ctx, k.DB, g)
	if err != nil {
		return nil, err
	}
	if had == nil || config != nil && had.Gone == nil {
		return n, n.write(ctx, source)
	}
	n.had = had
	if _, err := k.DB.Exec(ctx, `UPDATE guest_walls SET state = '`+expects+`', shown = NULL, updated_at = $3 WHERE connection_id = $1 AND vmid = $2`, g.Conn.ID, g.VMID, now()); err != nil {
		return nil, fmt.Errorf("store that a guest takes the place of another one: %w", err)
	}
	return n, nil
}

// write stores that the guest is being made. A copy has the firewall of its source, so
// what was switched on there was switched on here too, and what was blocked stays so.
func (n *New) write(ctx context.Context, source *row) error {
	tag, err := n.d.k.DB.Exec(ctx, `INSERT INTO guest_walls (connection_id, vmid, kind, spoofing, blocked, dns, allowed, switched, state, created_at, updated_at) VALUES ($1, $2, $3, false, $4, $5, $6, $7, '`+waiting+`', $8, $8) ON CONFLICT DO NOTHING`,
		n.guest.Conn.ID, n.guest.VMID, n.guest.Kind, source.Blocked, source.DNS, append([]way{}, source.Allowed...), source.Switched, now())
	if err != nil {
		return fmt.Errorf("store that a guest is being made: %w", err)
	}
	n.created = tag.RowsAffected() == 1
	return nil
}

// Arrive is Expect for a guest that was moved here. bridges are those of its cards, with
// the name each had on the connection from. It is nil when the guest does not come to its
// first network where new guests are held: then it is one that exists already, and brings
// its wall along if it has one.
func Arrive(ctx context.Context, k *api.Kit, g Guest, from string, bridges map[string]string) (*New, error) {
	comes := false
	for old, bridge := range bridges {
		was, err := networkOf(ctx, k.DB, from, old)
		if err != nil {
			return nil, err
		}
		if was.holds() {
			return nil, nil
		}
		is, err := networkOf(ctx, k.DB, g.Conn.ID, bridge)
		if err != nil {
			return nil, err
		}
		comes = comes || is.holds()
	}
	if !comes {
		return nil, nil
	}
	n := &New{d: deskOf(k), guest: g}
	return n, n.write(ctx, &row{})
}

// Keeps reports whether there was a wall already. Then the guest is not to run before
// Protect has put it up again.
func (n *New) Keeps() bool {
	return n != nil && n.had != nil && (n.had.any() || len(n.had.Lists) > 0)
}

// Failed forgets a guest that was surely not made.
func (n *New) Failed(ctx context.Context, err error) {
	if n == nil || proxmox.MaybeDone(err) {
		return
	}
	if n.had != nil {
		if _, err := n.d.k.DB.Exec(context.WithoutCancel(ctx), `UPDATE guest_walls SET identity = $3, state = $4, problem = $5, up_at = $6, gone_at = $7, created_at = $8
			WHERE connection_id = $1 AND vmid = $2 AND (state = '`+expects+`' OR state = '`+waiting+`' AND identity = '' AND up_at IS NULL)`, n.guest.Conn.ID, n.guest.VMID, n.had.Identity, n.had.State, n.had.Problem, n.had.Up, n.had.Gone, n.had.Created); err != nil {
			n.d.k.Log.Error("cannot store that a guest is as it was", "connection", n.guest.Conn.ID, "vmid", n.guest.VMID, "error", err)
		}
		return
	}
	if !n.created {
		return
	}
	if _, err := n.d.k.DB.Exec(context.WithoutCancel(ctx), `DELETE FROM guest_walls WHERE connection_id = $1 AND vmid = $2 AND identity = ''`, n.guest.Conn.ID, n.guest.VMID); err != nil {
		n.d.k.Log.Error("cannot forget a guest that was not made", "connection", n.guest.Conn.ID, "vmid", n.guest.VMID, "error", err)
	}
}

// Protect gives the guest its wall. It is there now.
func (n *New) Protect(ctx context.Context) error {
	if n == nil {
		return nil
	}
	_, err := Protect(ctx, n.d.k, n.guest)
	return err
}

// After does the rest of a creation when its task has ended, after the answer to
// the request.
func (n *New) After(r *http.Request, task string) {
	if n == nil {
		return
	}
	ctx := audit.Later(r).Context()
	go func() {
		if task != "" {
			err := n.d.k.Proxmox.WaitForTask(ctx, n.guest.Conn, n.guest.Node, task, proxmox.TaskWait{AcceptWarnings: true})
			var ended *proxmox.TaskError
			if errors.As(err, &ended) {
				n.Failed(ctx, err)
			}
			if err != nil {
				return // the job looks when nobody could tell
			}
		}
		if err := n.Protect(ctx); err != nil {
			n.d.k.Log.Error("a new guest has no wall", "connection", n.guest.Conn.ID, "vmid", n.guest.VMID, "error", err)
		}
	}()
}

// late is how long Proxmox may still make a change that got no answer. So long a guest
// may still come to a network with walls.
const late = 15 * time.Minute

// Protect gives a new guest its wall, or brings the one it has up to date. held is
// false when the guest was only put in the list: nobody is held by itself when more
// would take effect than the wall. For a guest that has a wall already that is an error,
// because it may not be started then. A guest without a card on a network of a virtual
// datacenter gets none.
func Protect(ctx context.Context, k *api.Kit, g Guest) (held bool, err error) {
	return deskOf(k).protect(ctx, g, false)
}

// protect is Protect. byJob says that no request asked for it.
func (d *desk) protect(ctx context.Context, g Guest, byJob bool) (held bool, err error) {
	w, free, done, err := d.enter(ctx, g, nil, func(w *work) []string { return w.takes(w.held()) })
	defer done()
	if err == nil && loose.Truthy(w.Config["lock"]) {
		err = fmt.Errorf("the guest is still being made (%s)", loose.Text(w.Config["lock"]))
	}
	if err == nil {
		w.byJob = byJob
		held, err = w.protect(ctx, free)
	}
	if err != nil && !errors.Is(err, errGone) {
		_, stored := d.k.DB.Exec(context.WithoutCancel(ctx), `UPDATE guest_walls SET problem = $3, updated_at = $4 WHERE connection_id = $1 AND vmid = $2`, g.Conn.ID, g.VMID, problem(err), now())
		err = errors.Join(err, stored)
	}
	return held, err
}

// protect is Protect for a guest that is open.
func (w *work) protect(ctx context.Context, free func()) (bool, error) {
	identity := marked.Identity(w.Config)
	replaces := w.row != nil && w.row.another(w.g.Kind, identity)
	if replaces {
		if err := w.replace(ctx); err != nil {
			return false, err
		}
	}
	_, automatic := w.managed(w.Config)
	known := w.row != nil && w.row.made()
	want := w.has()
	want.Spoofing = want.Spoofing || automatic || w.wasHeld()
	was, found, is := w.isBlocked()
	if is && !want.Blocked {
		want.Blocked, want.DNS, want.Allowed = true, was.DNS, was.Allowed
	}
	if !want.any() && !w.featured() {
		if w.byJob && !known && !replaces && w.row != nil && w.row.Created.After(now().Add(-late)) {
			return false, nil
		}
		if w.row != nil && (!w.row.made() || w.row.State == expects) { // nobody has to look after it any more
			if w.marked() && w.foreign() == "" {
				// What a card of a feature needed at the source. The card is gone here.
				free()
				return false, w.lower(ctx)
			}
			return false, w.forget(ctx)
		}
		return false, nil
	}
	if want.Blocked && want.DNS == nil {
		if err := w.askNode(ctx); err != nil {
			return false, err
		}
		if any, _ := w.servers(want, now(), w.Config, w.Runs); len(any) == 0 && is {
			want.DNS = found // nobody knows better here than its source did
		}
	}
	p := w.plan(w.Config, w.Runs, want)
	var agreed []string
	if known {
		agreed = w.row.Agreed
	}
	why, all := "", true
	if name := w.foreign(); name != "" {
		why = inTheWay{name}.Error()
	} else if fresh := except(w.wakes(p), agreed); len(fresh) > 0 {
		// A copy whose firewall is on is held to the lists of its source already.
		// They have to be its own, and the rest is for a person.
		if all = !w.marked() || !firewall.IsOn(w.Options); all {
			why = (&Wakes{fresh}).Error()
		}
	}
	if why != "" && !(known && (w.has().any() || w.featured())) {
		return false, w.list(ctx, why)
	}
	// Who has a wall keeps it, whatever firewall a backup brought. What would wake
	// something up is left to a person, and the row waits with the reason.
	changes := w.changes(p, all)
	if err := w.raise(ctx, want, agreed, nil, all, free); err != nil {
		return false, err
	}
	return true, w.note(ctx, "walls.protect", changes)
}

// wasHeld reports whether a copy or a restored guest brought a list that holds one of its
// cards. A list that lets everything through does not, and one for a card of a feature
// says nothing about the others.
func (w *work) wasHeld() bool {
	if w.foreign() != "" || w.featured() {
		return false
	}
	return slices.ContainsFunc(marked.Cards(w.Config), func(card string) bool {
		n, one := w.nets.of(w.Config, card), w.Sets[setOf(card)]
		if one == nil || n != nil && n.Public {
			return false
		}
		missing, extra := one.differs(everything, true)
		return len(missing)+len(extra) > 0
	})
}

func except(all, some []string) []string {
	return slices.DeleteFunc(slices.Clone(all), func(s string) bool { return slices.Contains(some, s) })
}

// list puts a guest in the list, for a person to look at. A copy loses the lists of
// its source: they have the addresses of another guest.
func (w *work) list(ctx context.Context, why string) error {
	if !firewall.IsOn(w.Options) {
		for _, card := range w.listed() {
			if err := w.drop(ctx, card); err != nil {
				return err
			}
		}
	}
	_, err := w.k.DB.Exec(ctx, `INSERT INTO guest_walls (connection_id, vmid, kind, name, identity, spoofing, state, problem, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, false, '`+listed+`', $6, $7, $7)
		ON CONFLICT (connection_id, vmid) DO UPDATE SET name = excluded.name, identity = excluded.identity, spoofing = false, blocked = false, state = excluded.state, problem = excluded.problem, shown = NULL, updated_at = excluded.updated_at`,
		w.g.Conn.ID, w.g.VMID, w.g.Kind, marked.NameIn(w.g.Kind, w.Config), marked.Identity(w.Config), why, now())
	if err != nil {
		return fmt.Errorf("put a guest in the list: %w", err)
	}
	return nil
}

func (w *work) forget(ctx context.Context) error {
	if _, err := w.k.DB.Exec(ctx, `DELETE FROM guest_walls WHERE connection_id = $1 AND vmid = $2`, w.g.Conn.ID, w.g.VMID); err != nil {
		return fmt.Errorf("forget the wall of a guest: %w", err)
	}
	return w.stored(ctx)
}

// replace puts the guest in the place of another one that had its number, as one that
// was just made. It does so in one step: the job looks only for guests that have a row.
func (w *work) replace(ctx context.Context) error {
	err := pgx.BeginFunc(ctx, w.k.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM guest_walls WHERE connection_id = $1 AND vmid = $2`, w.g.Conn.ID, w.g.VMID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO guest_walls (connection_id, vmid, kind, spoofing, state, created_at, updated_at) VALUES ($1, $2, $3, false, '`+waiting+`', $4, $4)`, w.g.Conn.ID, w.g.VMID, w.g.Kind, now())
		return err
	})
	if err != nil {
		return fmt.Errorf("store that a guest has the number of another one: %w", err)
	}
	return w.stored(ctx)
}

// note writes the audit row of what was done without a person asking for it. What the
// job did is in the log of whoever has the guest.
func (w *work) note(ctx context.Context, action string, changes []string) error {
	if !w.changed {
		return nil
	}
	tenant, unknown := "", error(nil)
	if w.byJob {
		tenant, unknown = w.home(ctx)
	}
	_, err := w.k.Audit.Record(ctx, audit.Entry{Action: action, Category: "firewall", Tenant: tenant, ResourceType: w.g.Kind, ResourceID: w.g.number(), ResourceName: marked.NameIn(w.g.Kind, w.Config),
		Details: map[string]any{"connectionId": w.g.Conn.ID, "node": w.g.Node, "changes": changes}})
	return errors.Join(err, unknown)
}

// home returns the tenant whose virtual datacenter has the guest in its pool, or "" for a
// guest of the provider. The networks of the guest do not say it: a machine of a balancer
// is on that of a tenant, who is to hear nothing of it.
func (w *work) home(ctx context.Context) (tenant string, err error) {
	there, err := w.census(ctx, w.g.Conn)
	if err != nil {
		return "", err
	}
	err = w.k.DB.QueryRow(ctx, `SELECT tenant_id FROM vdcs WHERE connection_id = $1 AND pve_pool_name = $2`, w.g.Conn.ID, there.guests[w.g.VMID].Pool).Scan(&tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return tenant, err
}

// Pool gives out addresses of a cluster, and respects the walls there. Whoever makes a
// guest takes its address from here.
func Pool(k *api.Kit, conn proxmox.Connection) ipam.Pool {
	return ipam.Pool{DB: k.DB, Proxmox: k.Proxmox, Conn: conn, Room: Room(k, conn)}
}

// Room is for ipam.Pool: an address is given out only when nobody else may use it
// any more.
func Room(k *api.Kit, conn proxmox.Connection) func(ctx context.Context, subnet, ip string, card ipam.Card) error {
	return func(ctx context.Context, subnet, ip string, card ipam.Card) error {
		address, err := netip.ParseAddr(ip)
		if err != nil {
			return err
		}
		holder := Guest{Conn: conn}
		if vmid := card.Holder(); vmid != nil {
			holder.VMID = *vmid
		}
		d := deskOf(k)
		defer d.networks([]string{subnet})()
		return d.makeRoom(ctx, subnet, address, holder, For{})
	}
}

// CheckBox refuses a container with an address that is not its own. Proxmox may
// always let it use the address in its configuration, whatever its list says. now
// is the configuration it has, and next the one it is to have. It refuses nothing
// where guests are not held.
func CheckBox(ctx context.Context, k *api.Kit, g Guest, now, next map[string]any) error {
	nets, err := networksOf(ctx, k.DB, g.Conn.ID, next)
	if err != nil {
		return err
	}
	r, err := rowOf(ctx, k.DB, g)
	if err != nil {
		return err
	}
	if now == nil {
		r = nil // it is another guest that has the number
	}
	for _, name := range marked.Cards(next) {
		c := readCard("lxc", next, name)
		n := nets.of(next, name)
		if n == nil || n.Public || !c.ip.IsValid() || !n.Automatic && (r == nil || !r.Spoofing) {
			continue
		}
		if had := readCard("lxc", now, name); had.ip == c.ip && had.bridge == c.bridge {
			continue // it has it already
		}
		claims, err := claimsOf(ctx, k.DB, g, []string{n.Subnet})
		if err != nil {
			return err
		}
		switch g.refusal(n, claims, c.ip, For{}) {
		case "gateway":
			return api.Refuse(http.StatusConflict, fmt.Sprintf("%s is the gateway of the network %s, so %s cannot have it", c.ip, c.bridge, name))
		case "taken":
			return api.Refuse(http.StatusConflict, fmt.Sprintf("Another guest or a balancer of the network %s has %s, so %s cannot have it", c.bridge, c.ip, name))
		}
	}
	return nil
}
