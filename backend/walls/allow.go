package walls

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
)

// This file gives cards addresses that somebody needs there: a public address, a
// balancer, or a person. Who calls it has checked the rights.

// Look says what Allow would change, and what else would take effect. It changes
// nothing. seen is another one when something of that has changed.
func Look(ctx context.Context, k *api.Kit, g Guest, card string, who For, addresses ...netip.Prefix) (changes, wakes []string, seen string, err error) {
	w, err := deskOf(k).open(ctx, g)
	if err != nil {
		return nil, nil, "", err
	}
	q, err := w.would(card, who, addresses)
	return q.Changes, q.Wakes, q.Seen, err
}

func (w *work) would(card string, who For, addresses []netip.Prefix) (q question, err error) {
	if name := w.foreign(); name != "" {
		return q, inTheWay{name}
	}
	n := w.nets[bridgeOf(w.Config, card)]
	if err := w.mayHave(n, who, addresses); err != nil {
		return q, err
	}
	w.claims = slices.DeleteFunc(slices.Clone(w.claims), func(c claim) bool { return c.of(w.g) && c.Card == card && c.Who.is(who) })
	for _, p := range addresses {
		w.claims = append(w.claims, claim{Connection: w.g.Conn.ID, VMID: w.g.VMID, Card: card, Subnet: n.subnet(), Who: who, Net: p})
	}
	q.plan = w.plan(w.Config, w.Runs, w.row != nil && w.row.Spoofing)
	q.Changes, q.Wakes = w.changes(q.plan, true), append([]string{}, w.wakes(q.unheld(w.Config))...)
	q.Seen = w.seen(q.plan, q.Changes, q.Wakes)
	return q, nil
}

func (n *network) subnet() string {
	if n == nil {
		return ""
	}
	return n.Subnet
}

// mayHave refuses an address that cannot be had at a card.
func (w *work) mayHave(n *network, who For, addresses []netip.Prefix) error {
	if len(addresses) == 0 {
		return errors.New("no address was named")
	}
	for _, p := range addresses {
		if !p.IsValid() || p != p.Masked() {
			return fmt.Errorf("%s is no address", p)
		}
		if n == nil || n.Subnet == "" {
			continue // of a public pool, whose addresses somebody else gives out
		}
		one := *n
		if who.Kind == Balancer {
			// Its rows have no guest number, because they are of no guest.
			one.Given = slices.DeleteFunc(slices.Clone(n.Given), func(o given) bool { return o.VMID == 0 })
		}
		why := "outside"
		if p.IsSingleIP() {
			why = w.g.refusal(&one, w.claims, p.Addr(), who)
		}
		if why != "" {
			return fmt.Errorf("%s cannot be used, because %s", text(p), because[why])
		}
	}
	return nil
}

// Allow gives a card addresses, before it is plugged in or the address is used, and
// takes them from everybody who may use all that is free. A card that a feature
// gives an address may use nothing else. It returns *Wakes and does nothing when
// something else would take effect, unless a person agreed.
func Allow(ctx context.Context, k *api.Kit, g Guest, card string, who For, addresses ...netip.Prefix) error {
	d := deskOf(k)
	free, done := d.hold(g)
	defer done()
	w, err := d.open(ctx, g)
	if err != nil {
		return err
	}
	q, err := w.would(card, who, addresses)
	if err != nil {
		return err
	}
	if len(q.Wakes) > 0 && !who.Agreed {
		return &Wakes{q.Wakes}
	}
	n := w.nets[bridgeOf(w.Config, card)]
	if err := w.enlist(ctx, q.Wakes); err != nil {
		return err
	}
	if err := w.claim(ctx, card, who, n.subnet(), addresses...); err != nil {
		return err
	}
	for _, p := range addresses {
		if n.subnet() != "" && p.Addr().Is4() {
			if err := d.makeRoom(ctx, n.Subnet, p.Addr(), w.g, who); err != nil {
				return err
			}
		}
	}
	free()
	return w.finish(ctx, w.put(ctx, w.row.Spoofing, true))
}

// enlist stores a guest without a wall of its own, or what a person has agreed to.
func (w *work) enlist(ctx context.Context, agreed []string) error {
	identity := marked.Identity(w.Config)
	if w.row != nil && w.row.another(w.g.Kind, identity) {
		if err := w.forget(ctx); err != nil {
			return err
		}
	}
	if _, err := w.k.DB.Exec(ctx, `INSERT INTO guest_walls (connection_id, vmid, kind, name, identity, spoofing, agreed, state, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, false, $6, '`+waiting+`', $7, $7)
		ON CONFLICT (connection_id, vmid) DO UPDATE SET name = excluded.name, identity = coalesce(nullif(excluded.identity, ''), guest_walls.identity), agreed = guest_walls.agreed || excluded.agreed, state = excluded.state, gone_at = NULL, updated_at = excluded.updated_at`,
		w.g.Conn.ID, w.g.VMID, w.g.Kind, nameIn(w.g.Kind, w.Config), identity, append([]string{}, agreed...), now()); err != nil {
		return fmt.Errorf("store the wall of a guest: %w", err)
	}
	return w.stored(ctx)
}

// claim replaces what somebody needs at a card. Without an address the card is
// stopped.
func (w *work) claim(ctx context.Context, card string, who For, subnet string, addresses ...netip.Prefix) error {
	tx, err := w.k.DB.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store the addresses of a card: %w", err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx)) //nolint:errcheck // nothing to do after a commit
	_, err = tx.Exec(ctx, `DELETE FROM guest_wall_addresses WHERE connection_id = $1 AND vmid = $2 AND card = $3 AND who_kind = $4 AND who_id = $5`, w.g.Conn.ID, w.g.VMID, card, who.Kind, who.ID)
	add := func(address *string) {
		if err == nil {
			_, err = tx.Exec(ctx, `INSERT INTO guest_wall_addresses (id, connection_id, vmid, card, address, subnet_id, who_kind, who_id, created_at) VALUES ($1, $2, $3, $4, $5, nullif($6, ''), $7, $8, $9)`,
				ids.UUID(), w.g.Conn.ID, w.g.VMID, card, address, subnet, who.Kind, who.ID, now())
		}
	}
	for _, p := range addresses {
		text := p.String()
		add(&text)
	}
	if len(addresses) == 0 && who.feature() {
		add(nil)
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		return fmt.Errorf("store the addresses of a card: %w", err)
	}
	return w.stored(ctx)
}

// Revoke takes back what somebody needed at the cards of a guest. A card of a
// feature may send nothing from then on. Called again when the card is gone, it also
// takes its list away, and the firewall if nobody else needs it. It can be called
// at any time.
func Revoke(ctx context.Context, k *api.Kit, g Guest, who For) error {
	d := deskOf(k)
	defer d.lock(g.Conn.ID, g.VMID)()
	w, err := d.open(ctx, g)
	if errors.Is(err, errGone) {
		_, err := k.DB.Exec(ctx, `DELETE FROM guest_wall_addresses WHERE connection_id = $1 AND vmid = $2 AND who_kind = $3 AND who_id = $4`, g.Conn.ID, g.VMID, who.Kind, who.ID)
		return err
	}
	if err != nil {
		return err
	}
	cards := map[string]string{} // with the network of each
	for _, c := range w.claims {
		if c.of(w.g) && c.Who.is(who) {
			cards[c.Card] = c.Subnet
		}
	}
	if len(cards) == 0 || w.row.another(w.g.Kind, marked.Identity(w.Config)) {
		return nil
	}
	for card, subnet := range cards {
		if w.Config[card] == nil && w.Runs[card] == nil {
			if _, err := k.DB.Exec(ctx, `DELETE FROM guest_wall_addresses WHERE connection_id = $1 AND vmid = $2 AND card = $3 AND who_kind = $4 AND who_id = $5`, g.Conn.ID, g.VMID, card, who.Kind, who.ID); err != nil {
				return fmt.Errorf("take an address back: %w", err)
			}
		} else if err := w.claim(ctx, card, who, subnet); err != nil {
			return err
		}
	}
	if err := w.stored(ctx); err != nil {
		return err
	}
	if !w.row.Spoofing && !w.needed() {
		if err := w.takeAway(ctx); err != nil {
			return err
		}
		return w.forget(ctx)
	}
	return w.put(ctx, w.row.Spoofing, false)
}
