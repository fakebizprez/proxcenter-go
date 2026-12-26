package publicips

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// What does not fit at a card that is attached. Each is an alert, see alerts.go, and
// nothing of it is put right without a person.
const (
	cardGone  = "missing" // the guest does not have the card any more
	rulesGone = "rules"   // the rule that closes the card is not there, or an opening
	wallGone  = "wall"
	guestLeft = "left" // it is not in the virtual datacenter any more
)

const (
	errUnknown = notYet("Nobody can tell whether this is still the same guest, because it has lost what it was known by. Only the provider can settle that.")
	noClosing  = "The rule that closes the card "
	lostCard   = "The guest lost its card, such as by going back to a snapshot. Put the address on it again."
)

// review looks at a card on which nobody works any more: a server stopped in the middle
// of it, a step failed, the guest could not lose the card while it ran, or nothing was
// wrong at all. It changes our row and never the configuration of a guest. An address that
// a person takes off is finished once the card is gone: our rules and our list go too,
// because they would stop the next card with this name.
func (w *work) review(ctx context.Context) error {
	waits := func() error { return w.store(ctx, `holder = '', beat = NULL`) }
	err := w.see(ctx)
	switch off := w.State == detaching; {
	case errors.Is(err, errGone):
		return w.buried(ctx)
	case err != nil:
		return errors.Join(err, waits())
	case !w.known() && w.foreign():
		return w.over(ctx, "", false)
	case !w.known():
		return errUnknown
	case field(w.next, "lock") != "":
		return waits()
	case off && !w.there() && w.done(w.unplugging):
		return w.clear(ctx, "")
	}
	none, err := w.untouched(ctx)
	if err != nil {
		return errors.Join(err, waits())
	}
	if w.State == attached {
		if none {
			return w.over(ctx, lostCard, false)
		}
		seen, err := w.judge(ctx)
		if err != nil {
			return errors.Join(err, waits())
		}
		return w.store(ctx, `identity = $4, name = $5, node = $6, also_open = $7, problem = $8, alerts = $9, seen_at = $10, missing_since = NULL, holder = '', beat = NULL`,
			seen.Identity, seen.Name, w.Node, seen.AlsoOpen, seen.Problem, seen.Alerts, now())
	}
	all, err := w.complete(ctx)
	if err != nil {
		return errors.Join(err, waits())
	}
	if all {
		return w.settle(ctx)
	}
	if !none {
		return waits()
	}
	return w.over(ctx, strings.TrimSuffix(w.Problem, goOn), false)
}

// silent reports whether nobody can ask the node of a guest.
func silent(err error) bool {
	var lost *proxmox.ConnError
	var no *proxmox.StatusError
	return errors.As(err, &lost) || errors.As(err, &no) && no.Status >= 595 && no.Status <= 599
}

// verdict is how a card is that should be at its guest.
type verdict struct {
	Identity, Name, Problem string
	AlsoOpen, Alerts        []string
}

// judge says what does not fit at a card. The guest was read before, and is the one that
// got the card.
func (w *work) judge(ctx context.Context) (v verdict, err error) {
	v = verdict{Identity: cmp.Or(marked.Identity(w.next), w.Identity), Name: nameOf(w.Kind, w.next), AlsoOpen: []string{}, Alerts: []string{}}
	add := func(alert, problem string) {
		if v.Alerts = append(v.Alerts, alert); v.Problem == "" {
			v.Problem = problem
		}
	}
	row, err := w.listed(ctx, w.conn, w.Kind, w.VMID)
	if err != nil {
		return v, err
	}
	if !w.Owned && row != nil && word(row["pool"]) != w.Home {
		add(guestLeft, "") // the page says it by itself
	}
	const again = " Put the address on the guest again, or take it off."
	if !w.ours(w.next) {
		add(cardGone, "The guest does not have the card "+w.Card+" any more, such as after going back to a snapshot."+again)
		return v, nil
	}
	rules, err := w.rules(ctx)
	if err != nil {
		return v, err
	}
	v.AlsoOpen = w.alsoOpen(rules)
	switch {
	case w.closedAt(rules) < 0:
		add(rulesGone, noClosing+w.Card+" is missing in the firewall of the guest."+again)
	case !w.Owned && w.nextRule(rules, w.Open, false) != nil: // the openings of an owner are not stored
		add(rulesGone, "The firewall of the guest does not have the openings of the address as they are here."+again)
	}
	why, err := walls.Broken(ctx, w.DB, w.guest(), w.who(false))
	if err != nil {
		return v, err
	}
	if why == "" && !firewall.HasFilter(loose.Text(w.next[w.Card])) {
		why = "The firewall of " + w.Card + " is off."
	}
	if why != "" {
		add(wallGone, "Nothing holds the card "+w.Card+" to its address: "+why+again)
	}
	return v, nil
}

// isAs reports whether a card is stored as it was seen now.
func (p plug) isAs(v verdict) bool {
	return p.Identity == v.Identity && p.Name == v.Name && p.Problem == v.Problem && p.Missing == nil && slices.Equal(p.Alerts, v.Alerts) && slices.Equal(p.AlsoOpen, v.AlsoOpen)
}

// complete reports whether nothing of an attachment is left to do.
func (w *work) complete(ctx context.Context) (bool, error) {
	if !w.ours(w.next) || !w.done(w.plugging) || !w.done(w.connecting) {
		return false, nil
	}
	rules, err := w.rules(ctx)
	if err != nil || w.nextRule(rules, w.Open, false) != nil {
		return false, err
	}
	if given, err := walls.Given(ctx, w.DB, w.guest(), w.who(false)); err != nil || !given {
		return false, err
	}
	changes, _, _, err := walls.Look(ctx, w.Kit, w.guest(), w.Card, w.who(false), single(w.Address))
	return err == nil && len(changes) == 0, err
}

// untouched reports whether the guest has nothing of an attachment.
func (w *work) untouched(ctx context.Context) (bool, error) {
	if w.there() || !w.done(w.unplugging) || w.left() != "" {
		return false, nil
	}
	rules, err := w.rules(ctx)
	if err != nil || slices.ContainsFunc(rules, isOurs) {
		return false, err
	}
	given, err := walls.Given(ctx, w.DB, w.guest(), w.who(false))
	return err == nil && !given, err
}

// foreign reports whether it is certain that another guest has the number: it is known
// by something else, and has neither our hardware address nor a card on our network. A
// guest with our hardware address is never another one, because a container is known by
// its cards, and those can be replaced.
func (w *work) foreign() bool {
	id := marked.Identity(w.next)
	if id == "" || marked.Same(w.Identity, id) {
		return false
	}
	for _, config := range []object{w.next, w.runs} {
		for _, card := range marked.Cards(config) {
			line := loose.Text(config[card])
			if macOf(w.Kind, line) == w.MAC || w.pool.Behind.Has(line) {
				return false
			}
		}
	}
	return true
}

// sure is how long a number must have been free until its guest is taken for gone.
const sure = 10 * time.Minute

// buried frees the address of a guest that is certainly gone. That it is in no list
// proves nothing: its number must be free, all nodes must be there, and it must have been
// the same some time before.
func (w *work) buried(ctx context.Context) error {
	free, err := w.numberIsFree(ctx)
	switch {
	case err != nil:
		return err
	case !free:
		if err := w.store(ctx, `missing_since = NULL`); err != nil {
			return err
		}
		return errMissing
	case w.Missing == nil:
		if err := w.store(ctx, `missing_since = $4`, now()); err != nil {
			return err
		}
		return errMissing
	case now().Sub(*w.Missing) < sure:
		return errMissing
	}
	if err := walls.Revoke(ctx, w.Kit, w.guest(), w.who(false)); err != nil {
		return err
	}
	return w.over(ctx, "", false)
}

// numberIsFree asks the cluster whether no guest has the number. Only a clear yes counts:
// a cluster without its quorum or with a node that is off does not know.
func (w *work) numberIsFree(ctx context.Context) (bool, error) {
	rows, err := proxmox.Get[[]object](ctx, w.Proxmox, w.conn, "/cluster/status")
	if err != nil {
		return false, err
	}
	nodes := 0
	for _, r := range rows {
		switch word(r["type"]) {
		case "cluster":
			if !isOn(r["quorate"]) {
				return false, nil
			}
		case "node":
			if nodes++; !isOn(r["online"]) {
				return false, nil
			}
		}
	}
	if nodes == 0 {
		return false, nil
	}
	_, err = proxmox.Get[any](ctx, w.Proxmox, w.conn, fmt.Sprintf("/cluster/nextid?vmid=%d", w.VMID))
	var no *proxmox.StatusError
	if errors.As(err, &no) {
		return false, nil // it has a guest, or nobody can tell
	}
	return err == nil, err
}
