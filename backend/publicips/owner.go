package publicips

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// This file is for the parts of ProxCenter that need a public address for machines of
// their own, such as balancers. It checks no permission: the calling route has done that.
// The machines belong to no person, so they may be in a pool of the provider, and are
// known by the identity that their owner stored.

// Owner has an address.
type Owner struct{ Kind, ID string } // {"balancer", id}

// Wish is the address that an owner wants: ID is one that the virtual datacenter holds
// already. Otherwise one of the pool is taken for it, with IP that very one. By is the
// user who asked, if there is one.
type Wish struct{ VDC, ID, Pool, IP, By string }

// Address is one that an owner has.
type Address struct {
	ID, VDC, Pool string
	IP            netip.Addr
}

// Machine is one of an owner, with the identity it had when it was made.
type Machine struct {
	Connection, Kind string
	VMID             int
	Identity         string
}

// Plug is how a machine gets the address. With Shared it is for a pair where the address
// wanders: the card gets no address in Proxmox, and the filter of both machines allows
// it. Without, Way is as a tenant chooses it, “public” when empty.
type Plug struct {
	Way    string
	Open   []Opening
	Shared bool
}

// Card is what the machine has then.
type Card struct {
	Name, MAC string
	Address   netip.Prefix
	Gateway   netip.Addr
	DNS       []netip.Addr
}

// mostShared is how many machines of one owner can share an address.
const mostShared = 2

func (o Owner) check() error {
	if o.Kind == "" || o.ID == "" {
		return errors.New("an owner of a public address needs a kind and an id")
	}
	return nil
}

// told writes the audit row of what an owner does. Without a request behind it, it goes
// into the log of the tenant.
func (o Owner) told(ctx context.Context, tx pgx.Tx, action string, a owns, more object) error {
	details := object{"vdcId": a.VDC, "vdc": a.VDCName, "owner": o.Kind, "ownerId": o.ID}
	for key, v := range more {
		details[key] = v
	}
	e := audit.Entry{Action: action, Category: "sdn", ResourceType: "public_ip", ResourceID: a.IP, ResourceName: a.Address.String(), Details: details}
	if !audit.Asked(ctx) {
		e.Tenant = a.Tenant
	}
	_, err := audit.RecordTx(ctx, tx, e)
	return err
}

// Take gives an address to an owner. The vDC and then the address are locked until the
// transaction ends.
func Take(ctx context.Context, tx pgx.Tx, w Wish, by Owner) (Address, error) {
	if err := by.check(); err != nil {
		return Address{}, err
	}
	id, picked := w.ID, w.ID == ""
	if picked {
		var ip netip.Addr
		if w.IP != "" {
			var err error
			if ip, err = netip.ParseAddr(w.IP); err != nil {
				return Address{}, wrong("address", "Name an address such as 203.0.113.10")
			}
		}
		var err error
		if id, err = take(ctx, tx, wish{VDC: w.VDC, Pool: w.Pool, IP: ip, By: w.By}); err != nil {
			return Address{}, err
		}
	} else {
		if _, err := tx.Exec(ctx, `SELECT FROM vdcs WHERE id = $1 FOR KEY SHARE`, w.VDC); err != nil {
			return Address{}, err
		}
		if err := lock(ctx, tx, id); err != nil {
			return Address{}, err
		}
	}
	a, err := stored(ctx, tx, w.VDC, id)
	if err != nil {
		return Address{}, err
	}
	out := Address{ID: id, VDC: a.VDC, Pool: a.Pool, IP: a.Address}
	switch {
	case a.rests: // also of this owner, who may not have it any more
		return Address{}, errRests
	case a.owner == by:
		return out, nil
	case a.owner.Kind != "":
		return Address{}, errOwned
	case a.ID != "":
		return Address{}, refuse(http.StatusConflict, "PUBLIC_IP_ON_GUEST", "A guest has this address. Take it off first.")
	}
	if _, err := tx.Exec(ctx, `UPDATE public_ips SET owner_kind = $2, owner_id = $3, picked = $4, problem = '' WHERE id = $1`, id, by.Kind, by.ID, picked); err != nil {
		return Address{}, fmt.Errorf("store who has a public address: %w", err)
	}
	return out, by.told(ctx, tx, "take", a, nil)
}

// Site is where an address is used.
type Site struct {
	IP        netip.Addr
	VDC       string
	Owner     Owner // empty for one that only its tenant has
	Network   netip.Prefix
	Gateway   netip.Addr
	MissingOn []string // the nodes that do not have the network
}

// SiteOf reads it for an address.
func SiteOf(ctx context.Context, db authz.Querier, id string) (Site, error) {
	var pool, ip string
	var s Site
	if err := db.QueryRow(ctx, `SELECT pool_id, address, vdc_id, owner_kind, owner_id FROM public_ips WHERE id = $1`, id).Scan(&pool, &ip, &s.VDC, &s.Owner.Kind, &s.Owner.ID); errors.Is(err, pgx.ErrNoRows) {
		return Site{}, errNoAddress
	} else if err != nil {
		return Site{}, fmt.Errorf("read a public address: %w", err)
	}
	p, err := poolByID(ctx, db, pool, "")
	if err != nil {
		return Site{}, err
	}
	s.Network, s.Gateway, s.MissingOn = p.CIDR, p.Gateway, p.MissingOn
	s.IP, err = netip.ParseAddr(ip)
	return s, err
}

// owned reads an address of an owner, whatever virtual datacenter it is of.
func owned(ctx context.Context, tx pgx.Tx, id string, by Owner) (a owns, err error) {
	if err := by.check(); err != nil {
		return a, err
	}
	var vdc string
	if err := tx.QueryRow(ctx, `SELECT vdc_id FROM public_ips WHERE id = $1 FOR UPDATE`, id).Scan(&vdc); errors.Is(err, pgx.ErrNoRows) {
		return a, errNoAddress
	} else if err != nil {
		return a, err
	}
	if a, err = stored(ctx, tx, vdc, id); err == nil && a.owner != by {
		err = errOwned
	}
	return a, err
}

// machines reads the cards of an address of an owner.
func machines(ctx context.Context, tx pgx.Tx, id string) ([]plug, error) {
	return plugs(ctx, tx, `WHERE c.ip_id = $2 AND c.owned ORDER BY c.created_at, c.id`, id)
}

func (m Machine) is(p plug) bool {
	return p.Connection == m.Connection && p.Kind == m.Kind && p.VMID == m.VMID
}

// Attach puts the address of an owner on one of its machines, and returns when all steps
// are done. Called again it goes on where it stopped, or changes only the openings. When
// the machine surely could not get the card, nothing of it is left.
func Attach(ctx context.Context, k *api.Kit, id string, by Owner, to Machine, p Plug) (card Card, err error) {
	e := engineOf(k)
	way := cmp.Or(p.Way, byPublic)
	if way != byPublic && way != byOwn {
		return card, wrong("way", "The way out is public or own")
	}
	if p.Shared {
		way = byShared
	}
	open, err := opened(p.Open)
	if err != nil {
		return card, err
	}
	var c plug
	if err := pgx.BeginFunc(ctx, k.DB, func(tx pgx.Tx) (err error) {
		_, c, err = aimed(ctx, tx, id, by, to, way)
		return err
	}); err != nil {
		return card, err
	}
	// The cluster is asked without holding a lock on our rows.
	w, err := e.open(ctx, c)
	if err != nil {
		return card, err
	}
	if w.pool.Connection != to.Connection {
		return card, refuse(http.StatusConflict, "PUBLIC_IP_NODE", "The machine is on another cluster than the address.")
	}
	if err := w.see(ctx); err != nil {
		return card, err
	}
	if !marked.Same(to.Identity, marked.Identity(w.next)) || w.ID != "" && !w.known() {
		return card, errForeign
	}
	if err := w.fits(ctx); err != nil {
		return card, err
	}
	w.Name = nameOf(w.Kind, w.next)
	if w.ID == "" {
		if other, err := held.On(ctx, k.DB, w.Connection, w.Kind, w.VMID); err != nil {
			return card, err
		} else if other != nil && other.Of(w.next, w.runs) {
			return card, errHasOne
		}
		if err := w.makeRoom(ctx); err != nil {
			return card, err
		}
		var free bool
		if w.Card, free = w.freeCard(); !free {
			return card, unfitting("This machine has all the network cards it can have.")
		}
		w.Identity = marked.Identity(w.next)
	}
	if err := pgx.BeginFunc(ctx, k.DB, func(tx pgx.Tx) error {
		a, now, err := aimed(ctx, tx, id, by, to, way)
		if err != nil {
			return err
		}
		if now.ID != w.ID {
			return errBusy
		}
		w.State = attaching
		if err := e.hold(ctx, tx, &w.plug, nil); err != nil {
			return err
		}
		return by.told(ctx, tx, "attach", a, object{"open": open})
	}); err != nil {
		return card, err
	}
	if err := e.run(ctx, w.plug, func(w *work, ctx context.Context) error {
		w.Open = open
		return w.attach(ctx, "")
	}); err != nil {
		return card, err
	}
	return Card{Name: w.Card, MAC: w.MAC, Address: netip.PrefixFrom(w.Address, w.pool.CIDR.Bits()), Gateway: w.pool.Gateway, DNS: w.pool.DNS}, nil
}

// aimed is the card that a machine has of an address, or one that it can get.
func aimed(ctx context.Context, tx pgx.Tx, id string, by Owner, to Machine, way string) (a owns, p plug, err error) {
	if a, err = owned(ctx, tx, id, by); err != nil {
		return a, p, err
	}
	if a.rests {
		return a, p, errRests
	}
	all, err := machines(ctx, tx, id)
	if err != nil {
		return a, p, err
	}
	most := 1
	if way == byShared {
		most = mostShared
	}
	for _, p := range all {
		switch {
		case (p.Way == byShared) != (way == byShared), to.is(p) && p.Way != way:
			return a, p, refuse(http.StatusConflict, "PUBLIC_IP_ON_GUEST", "A machine has this address in another way. Take it off first.")
		case to.is(p) && p.Busy:
			return a, p, errBusy
		case to.is(p):
			return a, p, nil
		}
	}
	if len(all) >= most {
		return a, p, refuse(http.StatusConflict, "PUBLIC_IP_ON_GUEST", "Other machines have this address. Take it off first.")
	}
	p = a.plug
	p.Connection, p.Kind, p.VMID, p.Way, p.Owned = to.Connection, to.Kind, to.VMID, way, true
	if way == byShared {
		p.MAC = ipam.NewMAC() // both machines are there at the same time
	}
	return a, p, nil
}

// Detach takes the address of an owner off a machine. It does nothing when the machine
// has no card of it. ErrNotYet says that the machine has to be off first, or that it is
// not certain yet that it is gone: then call it again later.
func Detach(ctx context.Context, k *api.Kit, id string, by Owner, from Machine) error {
	e := engineOf(k)
	var card plug
	if err := pgx.BeginFunc(ctx, k.DB, func(tx pgx.Tx) error {
		a, err := owned(ctx, tx, id, by)
		if err != nil {
			return err
		}
		all, err := machines(ctx, tx, id)
		if err != nil {
			return err
		}
		for _, p := range all {
			switch {
			case !from.is(p):
				continue
			case !marked.Same(from.Identity, p.Identity):
				return errForeign
			case p.Busy:
				return errBusy
			}
			again := p.State == detaching
			p.State = detaching
			if err := e.hold(ctx, tx, &p, nil); err != nil {
				return err
			}
			if card = p; again {
				return nil
			}
			return by.told(ctx, tx, "detach", a, nil)
		}
		return nil
	}); err != nil || card.ID == "" {
		return err
	}
	return e.run(ctx, card, (*work).detach)
}

// Needed refuses while something else relies on an address that goes back with its owner, as
// Release does. Ask it before the machines go.
func Needed(ctx context.Context, db authz.Querier, id string, by Owner) error {
	var picked bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT FROM public_ips WHERE id = $1 AND owner_kind = $2 AND owner_id = $3 AND picked AND given_back_at IS NULL)`, id, by.Kind, by.ID).Scan(&picked); err != nil {
		return fmt.Errorf("read who has a public address: %w", err)
	}
	if !picked {
		return nil
	}
	return vdc.Free(ctx, db, "address", id)
}

// Release ends that an owner has an address. One that the tenant had before is its own
// again, and one that was taken for the owner rests. It does nothing to one that was
// released already. Call tenantdns.Settle after the transaction.
func Release(ctx context.Context, tx pgx.Tx, id string, by Owner) error {
	if err := by.check(); err != nil {
		return err
	}
	var kind, owner string
	var picked, over, on bool
	err := tx.QueryRow(ctx, `SELECT owner_kind, owner_id, picked, given_back_at IS NOT NULL FROM public_ips WHERE id = $1 FOR UPDATE`, id).Scan(&kind, &owner, &picked, &over)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (over || kind == "") {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read who has a public address: %w", err)
	}
	a, err := owned(ctx, tx, id, by)
	if err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM public_ip_cards WHERE ip_id = $1)`, id).Scan(&on); err != nil {
		return err
	}
	if on {
		return refuse(http.StatusConflict, "PUBLIC_IP_ON_GUEST", "A machine has this address. Take it off first.")
	}
	action := "release"
	if picked {
		if err := vdc.Free(ctx, tx, "address", id); err != nil {
			return err
		}
		if _, _, err := rest(ctx, tx, id, ""); err != nil {
			return err
		}
		action = "give_back"
	}
	if _, err := tx.Exec(ctx, `UPDATE public_ips SET owner_kind = CASE WHEN picked THEN owner_kind ELSE '' END, owner_id = CASE WHEN picked THEN owner_id ELSE '' END WHERE id = $1`, id); err != nil {
		return fmt.Errorf("release a public address: %w", err)
	}
	return by.told(ctx, tx, action, a, nil)
}

// InWords says which address a Wish comes to, for a person who is asked before it: the name
// of a pool that the virtual datacenter may use, or an address that it has.
func InWords(ctx context.Context, db authz.Querier, w Wish) (string, error) {
	var text string
	if w.ID != "" {
		err := db.QueryRow(ctx, `SELECT address FROM public_ips WHERE id = $1 AND vdc_id = $2 AND given_back_at IS NULL`, w.ID, w.VDC).Scan(&text)
		if errors.Is(err, pgx.ErrNoRows) {
			err = errNoAddress
		}
		return text + ", which the virtual datacenter has already", err
	}
	err := db.QueryRow(ctx, `SELECT p.name FROM public_ip_pools p JOIN public_ip_grants g ON g.pool_id = p.id WHERE p.id = $1 AND g.vdc_id = $2`, w.Pool, w.VDC).Scan(&text)
	if errors.Is(err, pgx.ErrNoRows) {
		err = errNoPool
	}
	return "a new one of the pool “" + text + "”", err
}
