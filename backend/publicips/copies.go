package publicips

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// This file is for guests that get the configuration of another guest or of another time. A
// clone, a backup and a snapshot bring a public card with its address, and a clone and a
// backup its rules too. That may belong to somebody else by now.

// Brought is what a configuration brings of public addresses.
type Brought struct {
	Cards []string
	took  took // from the other cards, as far as anybody still knows
}

// Brings looks at the configuration that a guest is about to get, or nil when it has no
// public card of others. pool is the resource pool where the guest will be. fresh says that
// its cards get new hardware addresses, so none of them can be its own.
func Brings(ctx context.Context, k *api.Kit, connection, pool, kind string, vmid int, fresh bool, config map[string]any) (*Brought, error) {
	if fresh {
		vmid = 0
	}
	cards, err := held.Foreign(ctx, k.DB, connection, pool, kind, vmid, config)
	if err != nil || len(cards) == 0 {
		return nil, err
	}
	b := &Brought{Cards: cards}
	for _, card := range cards {
		var gave took
		err := k.DB.QueryRow(ctx, `SELECT took FROM public_ip_cards WHERE connection_id = $1 AND upper(mac) = $2`, connection, held.MACOf(config[card])).Scan(&gave)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("read what a guest gave up for its public address: %w", err)
		}
		b.took.Gateways = append(b.took.Gateways, gave.Gateways...)
		if gave.DNS != "" {
			b.took.DNS = gave.DNS
		}
	}
	return b, nil
}

// TakeOut takes every public card out of a guest that is not its own, with its address and
// its rules, and gives the private card its way out back. It goes by what the guest has
// now, whatever was expected: b is nil when that was nothing. The list of the card goes
// with walls.Protect. When it fails the guest must not be started, and people are told.
func TakeOut(ctx context.Context, k *api.Kit, g walls.Guest, b *Brought) error {
	if public, err := held.Networks(ctx, k.DB, g.Conn.ID); err != nil || len(public) == 0 {
		return err
	}
	if b == nil {
		b = &Brought{}
	}
	w := &work{engine: engineOf(k), conn: g.Conn, plug: plug{Connection: g.Conn.ID, Kind: g.Kind, VMID: g.VMID, Node: g.Node, State: detaching, Took: b.took}}
	pool, err := w.takeOut(ctx, b)
	if err == nil || w.Card == "" && len(b.Cards) == 0 { // then nothing says that there is one
		return err
	}
	name := nameOf(w.Kind, w.next)
	return errors.Join(err, note(ctx, k, w.guest(), name, pool, aboutCard, fmt.Sprintf("The guest %s has a public card that is not its own, from a copy, a backup or a snapshot, and it could not be taken out. Do not start it before that card is gone.", called(w.VMID, name))))
}

func (w *work) takeOut(ctx context.Context, b *Brought) (pool string, err error) {
	row, err := w.listed(ctx, w.conn, w.Kind, w.VMID)
	if err != nil {
		return "", err
	}
	if row == nil {
		return "", nil // it was not made, or is gone again
	}
	w.Node, pool = word(row["node"]), word(row["pool"])
	if err := w.see(ctx); err != nil {
		return pool, err
	}
	cards, err := held.Foreign(ctx, w.DB, w.Connection, pool, w.Kind, w.VMID, w.next)
	if err != nil {
		return pool, err
	}
	// Outside of a virtual datacenter nobody sees by itself where the card of a clone comes
	// from.
	stray, err := held.Stray(ctx, w.DB, w.Connection, w.Kind, w.VMID, w.next)
	if err != nil {
		return pool, err
	}
	for _, card := range stray {
		if slices.Contains(b.Cards, card) && !slices.Contains(cards, card) {
			cards = append(cards, card)
		}
	}
	if len(cards) == 0 {
		return pool, nil
	}
	w.Card = cards[0]
	lostWay := false
	for _, card := range cards {
		lostWay = lostWay || option(loose.Text(w.next[w.addressKey(card)]), "gw") != ""
		if err := w.expel(ctx, card); err != nil {
			return pool, err
		}
	}
	if err := w.changeRules(ctx, func(all []object) *firewall.Write {
		for i, r := range all {
			if isOurs(r) && slices.Contains(cards, field(r, "iface")) {
				return w.dropRule(i, r)
			}
		}
		return nil
	}); err != nil {
		return pool, err
	}
	if !lostWay {
		return pool, nil
	}
	return pool, w.findWay(ctx, pool)
}

// stray is for whom the wall stops a public card that belongs to somebody else.
const stray = "stray"

// expel takes a public card out that belongs to somebody else. When the guest runs, or the
// card has to stay, it may send nothing from here on. The job clears up behind it.
func (w *work) expel(ctx context.Context, card string) error {
	who := walls.For{Kind: walls.Public, ID: stray, Agreed: true}
	nobody := single(netip.AddrFrom4([4]byte{255, 255, 255, 255})) // no guest can have it
	stop := func() error { return walls.Allow(ctx, w.Kit, w.guest(), card, who, nobody) }
	runs := w.runs != nil
	var stopped error
	if runs {
		stopped = stop()
	}
	err := w.without(ctx, card)
	if err == nil && runs {
		return walls.Revoke(ctx, w.Kit, w.guest(), who)
	}
	if err != nil && !runs {
		stopped = stop()
	}
	return errors.Join(err, stopped)
}

// without takes a card out of a guest, with its address, and gives back what was taken for
// it.
func (w *work) without(ctx context.Context, card string) error {
	if w.Card, w.MAC = card, held.MACOf(w.next[card]); w.MAC == "" {
		return fmt.Errorf("the card %s has no hardware address", card)
	}
	w.Address, _ = netip.ParseAddr(held.AddressOf(w.next, card)) // not every card has one
	if err := w.send(ctx, w.unplugging); err != nil {
		return err
	}
	if err := w.see(ctx); err != nil {
		return err
	}
	if w.there() {
		return errWaits
	}
	return nil
}

// findWay gives a card the gateway of its network when no card has one. Where nobody
// manages the network, people are told.
func (w *work) findWay(ctx context.Context, pool string) error {
	if w.Card = ""; w.hasWay() || w.asksForLease() || w.Kind == "qemu" && !hasDrive(w.next) {
		return nil // or nothing in it reads its settings
	}
	for _, card := range marked.Cards(w.next) {
		key := w.addressKey(card)
		line := loose.Text(w.next[key])
		net, err := ipam.ByBridge(ctx, w.DB, w.Connection, marked.Bridge(w.next[card]))
		if err != nil {
			return err
		}
		if net == nil || !inside(net.CIDR, ipam.StaticIP(line)) {
			continue
		}
		return w.send(ctx, func(config object) (form proxmox.Form, err error) {
			if have := loose.Text(config[key]); option(have, "gw") == "" {
				form.Add(key, have+",gw="+net.Gateway)
			}
			return form, nil
		})
	}
	name := nameOf(w.Kind, w.next)
	return note(ctx, w.Kit, w.guest(), name, pool, aboutWay, fmt.Sprintf("The guest %s lost a public card that was not its own, and its private card has no gateway. Nobody knows any more which one it had. Set it there.", called(w.VMID, name)))
}

func inside(cidr, ip string) bool {
	net, err1 := netip.ParsePrefix(cidr)
	a, err2 := netip.ParseAddr(ip)
	return err1 == nil && err2 == nil && net.Contains(a)
}

// Changed looks at a guest whose cards were changed here. A container is known by them, so
// its address has to know the new ones.
func Changed(ctx context.Context, k *api.Kit, g walls.Guest) error {
	return attended(ctx, k, g, (*work).review)
}

// Restored brings the public card of a guest up to date that came back from a backup over
// itself. That may let in what its tenant has closed since. After an error the guest must
// not be started. The claim ends with it.
func Restored(ctx context.Context, k *api.Kit, claim *held.Claim) error {
	return claimed(ctx, k, claim, func(w *work, ctx context.Context) error {
		if err := w.see(ctx); err == nil && w.there() {
			if err := w.setRules(ctx, true); err != nil {
				return err
			}
			if !firewall.HasFilter(loose.Text(w.next[w.Card])) {
				return unfitting("The firewall of the card " + w.Card + " is off, so nothing holds it to its address.")
			}
		}
		return w.review(ctx)
	})
}

// returned looks at a guest after a rollback.
func returned(k *api.Kit) func(context.Context, held.Return) error {
	return func(ctx context.Context, r held.Return) error {
		g := walls.Guest{Conn: r.Conn, Kind: r.Kind, Node: r.Node, VMID: r.VMID}
		return errors.Join(TakeOut(ctx, k, g, nil), claimed(ctx, k, r.Claim, (*work).review))
	}
}

// claimed does some work on a card that somebody has claimed. The openings of an owner are
// not stored, and its cards are for the owner to look after.
func claimed(ctx context.Context, k *api.Kit, claim *held.Claim, do func(*work, context.Context) error) error {
	if claim == nil || claim.Card.Owner != "" {
		return nil
	}
	if err := engineOf(k).run(ctx, plug{ID: claim.Card.ID, Holder: claim.Holder}, do); !errors.Is(err, ErrNotYet) {
		return err
	}
	return nil
}

// attended does some work on the card of a guest, if it has one and nobody else works on it.
func attended(ctx context.Context, k *api.Kit, g walls.Guest, do func(*work, context.Context) error) error {
	all, err := plugs(ctx, k.DB, `WHERE c.connection_id = $2 AND c.vmid = $3 AND c.kind = $4 AND NOT c.owned`, g.Conn.ID, g.VMID, g.Kind)
	if err != nil || len(all) == 0 {
		return err
	}
	e := engineOf(k)
	p := all[0]
	if mine, err := e.claim(ctx, &p); err != nil {
		return err
	} else if !mine {
		return errBusy
	}
	return e.run(ctx, p, do)
}
