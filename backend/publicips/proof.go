package publicips

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// review looks at a card on which nobody works any more: a server stopped in the middle
// of it, a step failed, or the guest could not lose the card while it ran. It changes our
// row and never the configuration of a guest. An address that a person takes off is
// finished once the card is gone: our rules and our list go too, because they would stop
// the next card with this name.
func (w *work) review(ctx context.Context) error {
	waits := func() error { return w.store(ctx, `holder = '', beat = NULL`) }
	err := w.see(ctx)
	switch off := w.State == detaching; {
	case errors.Is(err, errGone) && off:
		return w.buried(ctx)
	case err != nil:
		return errors.Join(err, waits())
	case !w.known() && off && w.foreign():
		return w.over(ctx, "", false)
	case !w.known() || field(w.next, "lock") != "":
		return waits()
	case off && !w.there() && w.done(w.unplugging):
		return w.clear(ctx, "")
	}
	all, err := w.complete(ctx)
	if err != nil {
		return errors.Join(err, waits())
	}
	if all {
		return w.settle(ctx)
	}
	none, err := w.untouched(ctx)
	if err != nil || !none {
		return errors.Join(err, waits())
	}
	return w.over(ctx, strings.TrimSuffix(w.Problem, goOn), false)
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
