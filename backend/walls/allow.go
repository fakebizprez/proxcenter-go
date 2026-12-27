package walls

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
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
	n := w.nets.of(w.Config, card)
	if err := w.mayHave(n, who, addresses); err != nil {
		return q, err
	}
	w.claims = slices.DeleteFunc(slices.Clone(w.claims), func(c claim) bool { return c.of(w.g) && c.Card == card && c.Who.is(who) })
	for _, p := range addresses {
		w.claims = append(w.claims, claim{Connection: w.g.Conn.ID, VMID: w.g.VMID, Card: card, Subnet: n.subnet(), Who: who, Net: p})
	}
	q.plan = w.plan(w.Config, w.Runs, w.has())
	q.Changes, q.Wakes = w.changes(q.plan, true), append([]string{}, w.wakes(q.plan)...)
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
	w, free, done, err := deskOf(k).enter(ctx, g, nil, func(w *work) []string {
		if subnet := w.nets.of(w.Config, card).subnet(); subnet != "" {
			return []string{subnet}
		}
		return nil
	})
	defer done()
	if err != nil {
		return err
	}
	before, had := w.standing(), w.needed(card, who)
	q, err := w.would(card, who, addresses)
	if err != nil {
		return err
	}
	if len(q.Wakes) > 0 && !who.Agreed {
		return &Wakes{q.Wakes}
	}
	n := w.nets.of(w.Config, card)
	if w.row != nil {
		q.Wakes = append(q.Wakes, w.row.Agreed...)
	}
	if err := w.adopt(ctx, w.has(), q.Wakes); err != nil {
		return err
	}
	err = w.claim(ctx, card, who, n.subnet(), addresses...)
	for _, p := range addresses {
		if err == nil && n.subnet() != "" && p.Addr().Is4() {
			err = w.makeRoom(ctx, n.Subnet, p.Addr(), w.g, who)
		}
	}
	if err != nil {
		// Otherwise the job would give the card an address that another guest has.
		ctx := context.WithoutCancel(ctx)
		return errors.Join(err, w.require(ctx, card, who, had), w.revert(ctx, before))
	}
	free()
	return w.finish(ctx, w.put(ctx, true))
}

// claim replaces what somebody needs at a card. Without an address the card is
// stopped.
func (w *work) claim(ctx context.Context, card string, who For, subnet string, addresses ...netip.Prefix) error {
	all := []claim{}
	for _, p := range addresses {
		all = append(all, claim{Subnet: subnet, Net: p})
	}
	if len(all) == 0 && who.feature() {
		all = append(all, claim{Subnet: subnet})
	}
	return w.require(ctx, card, who, all)
}

// needed returns what somebody needs at a card now.
func (w *work) needed(card string, who For) []claim {
	return slices.DeleteFunc(slices.Clone(w.claims), func(c claim) bool { return !c.of(w.g) || c.Card != card || !c.Who.is(who) })
}

// require stores what somebody needs at a card in the place of what they needed there.
func (w *work) require(ctx context.Context, card string, who For, all []claim) error {
	err := pgx.BeginFunc(ctx, w.k.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM guest_wall_addresses WHERE connection_id = $1 AND vmid = $2 AND card = $3 AND who_kind = $4 AND who_id = $5`, w.g.Conn.ID, w.g.VMID, card, who.Kind, who.ID); err != nil {
			return err
		}
		for _, c := range all {
			if err := w.insert(ctx, tx, card, who, c); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("store the addresses of a card: %w", err)
	}
	return w.stored(ctx)
}

// insert writes what somebody needs at a card.
func (w *work) insert(ctx context.Context, tx pgx.Tx, card string, who For, c claim) error {
	var address *string // none for a card that is stopped
	if c.Net.IsValid() {
		address = new(c.Net.String())
	}
	_, err := tx.Exec(ctx, `INSERT INTO guest_wall_addresses (id, connection_id, vmid, card, address, subnet_id, who_kind, who_id, note, created_at) VALUES ($1, $2, $3, $4, $5, nullif($6, ''), $7, $8, $9, $10)`,
		ids.UUID(), w.g.Conn.ID, w.g.VMID, card, address, c.Subnet, who.Kind, who.ID, c.Note, now())
	return err
}

// Given reports whether somebody still needs an address at a card of a guest, or has not
// cleared up after it: Revoke still has something to do then.
func Given(ctx context.Context, db authz.Querier, g Guest, who For) (is bool, err error) {
	err = db.QueryRow(ctx, `SELECT EXISTS (SELECT FROM guest_wall_addresses WHERE connection_id = $1 AND vmid = $2 AND who_kind = $3 AND who_id = $4)`, g.Conn.ID, g.VMID, who.Kind, who.ID).Scan(&is)
	if err != nil {
		return false, fmt.Errorf("look up who needs an address: %w", err)
	}
	return is, nil
}

// Broken says what is wrong with the wall at the cards of a guest that somebody needs an
// address at, or "". It goes by what the job saw last, and asks no cluster.
func Broken(ctx context.Context, db authz.Querier, g Guest, who For) (string, error) {
	r, err := rowOf(ctx, db, g)
	if err != nil {
		return "", err
	}
	claims, err := claimsOf(ctx, db, g, nil)
	if err != nil {
		return "", err
	}
	switch {
	case r == nil || r.Gone != nil || !slices.ContainsFunc(claims, func(c claim) bool { return c.of(g) && c.Who.is(who) && c.Net.IsValid() }):
		return "The guest has no wall.", nil
	case r.Shown != nil && r.Shown.State == "changed":
		return strings.Join(r.Shown.Problems, " "), nil
	case r.State == waiting:
		return r.Problem, nil // empty while the job has only not come to it yet
	}
	return "", nil
}

// Revoke takes back what somebody needed at the cards of a guest. A card of a
// feature may send nothing from then on. Called again when the card is gone, it also
// takes its list away, and the firewall if nobody else needs it. It can be called
// at any time.
func Revoke(ctx context.Context, k *api.Kit, g Guest, who For) error {
	d := deskOf(k)
	defer d.lock(g)()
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
	// Without a card there is only something left to do when an earlier call failed.
	begun := w.row != nil && w.row.State != listed && w.row.State != paused && !w.has().any() && !w.featured()
	if len(cards) == 0 && !begun || w.row.another(w.g.Kind, marked.Identity(w.Config)) {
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
	if !w.has().any() && !w.featured() {
		return w.lower(ctx)
	}
	// When nothing needs lists any more, the filter goes off before they go.
	return w.put(ctx, !w.has().Spoofing && !w.featured())
}

// Abandon is Revoke for a guest that nobody can reach. Its card may send nothing any more,
// should it come back, and Revoke clears up then.
func Abandon(ctx context.Context, db execer, g Guest, who For) error {
	if _, err := db.Exec(ctx, `UPDATE guest_wall_addresses SET address = NULL WHERE connection_id = $1 AND vmid = $2 AND who_kind = $3 AND who_id = $4`, g.Conn.ID, g.VMID, who.Kind, who.ID); err != nil {
		return fmt.Errorf("take an address back from a guest that cannot be reached: %w", err)
	}
	return nil
}

// execer is the pool or a transaction.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}
