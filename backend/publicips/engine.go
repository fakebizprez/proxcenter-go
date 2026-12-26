package publicips

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// engine puts addresses on guests and takes them off. The row of the card says what is
// wanted, and has the name of the piece of work that does it. Every step looks at the
// guest first, so the same work goes on where another one stopped.
type engine struct {
	*api.Kit
	mu      sync.Mutex
	base    context.Context // ends with the server
	workers sync.WaitGroup
}

func engineOf(k *api.Kit) *engine {
	return api.Shared(k, func() *engine {
		return &engine{Kit: k, base: context.Background()}
	})
}

// watch lets the work end with the server.
func (e *engine) watch(ctx context.Context) {
	e.mu.Lock()
	e.base = ctx
	e.mu.Unlock()
	<-ctx.Done()
	e.workers.Wait()
}

// launch does some work on a card after the answer.
func (e *engine) launch(p plug, do func(*work, context.Context) error) {
	e.mu.Lock()
	ctx := e.base
	e.mu.Unlock()
	e.workers.Go(func() {
		if err := e.run(ctx, p, do); err != nil {
			e.Log.Warn("work on a public address stopped", "address", p.Address, "error", err)
		}
	})
}

const (
	goOn    = " Go on, or take the address off."
	stopped = "The server stopped in the middle of it." + goOn
)

// run does some work on a card that hold has given to it. When it cannot be done, the row
// says why, and a person goes on.
func (e *engine) run(ctx context.Context, p plug, do func(*work, context.Context) error) error {
	held, stop := lease.Hold(ctx, e.DB, "public_ip_cards", p.ID, p.Holder)
	defer stop()
	fresh := p.fresh
	p, err := p.again(held, e.DB)
	if err != nil {
		return err
	}
	p.fresh = fresh
	w, err := e.open(held, p)
	if err != nil {
		w = &work{engine: e, plug: p}
	} else {
		err = do(w, held)
	}
	var gone undone
	if err == nil || errors.As(err, &gone) {
		return err
	}
	text := problem(err)
	if held.Err() != nil {
		text = stopped
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return errors.Join(err, w.store(ctx, `problem = $4, node = $5, holder = '', beat = NULL`, text, w.Node))
}

// problem words an error for the tenant.
func problem(err error) string {
	var no *proxmox.StatusError
	if errors.As(err, &no) {
		return firewall.Said(err)
	}
	if text, ok := said(err); ok {
		return text
	}
	var lost *proxmox.ConnError
	if errors.As(err, &lost) {
		return "The cluster did not answer." + goOn
	}
	return firewall.Said(err)
}

// store changes the row of the card while it belongs to this work.
func (w *work) store(ctx context.Context, set string, args ...any) error {
	tag, err := w.DB.Exec(ctx, `UPDATE public_ip_cards SET updated_at = $3, `+set+` WHERE id = $1 AND holder = $2`, append([]any{w.ID, w.Holder, now()}, args...)...)
	if err == nil && tag.RowsAffected() == 0 {
		err = errNotOurs
	}
	if err != nil {
		return fmt.Errorf("store the card of a public address: %w", err)
	}
	return nil
}

// undone is why a card did not come. Nothing of it is left, and neither is its row.
type undone struct{ error }

func (e undone) Unwrap() error { return e.error }

// attach puts the address on the guest. seen is what a person has agreed to, or "" when
// nobody was asked: then nothing else may take effect. What surely was not done is taken
// back.
func (w *work) attach(ctx context.Context, seen string) error {
	err := w.plugIn(ctx, seen)
	if err == nil || ctx.Err() != nil || w.unsure || proxmox.MaybeDone(err) {
		return err
	}
	var left error
	switch {
	case !errors.Is(err, errForeign):
		left = w.clear(ctx, problem(err))
	case w.fresh || w.foreign(): // nothing of ours is at that guest, so nobody touches it
		left = w.over(ctx, problem(err), true)
	default:
		return err
	}
	switch {
	case left == nil:
		return undone{err}
	case errors.Is(left, errStillThere):
		return err
	default:
		return errors.Join(err, left)
	}
}

// looksAgain is how old a look at the cluster may be when an address is put on a guest.
const looksAgain = 10 * time.Minute

func (w *work) plugIn(ctx context.Context, seen string) error {
	if w.pool.LookedAt == nil || now().Sub(*w.pool.LookedAt) > looksAgain {
		err := lookAt(ctx, w.Kit, w.pool.ID)
		if err == nil {
			w.pool, err = poolByID(ctx, w.DB, w.pool.ID, "")
		}
		if err != nil {
			return err
		}
	}
	if err := w.see(ctx); err != nil {
		return err
	}
	// The look can take long, and a number can be given again in the meantime.
	if !w.known() {
		return errForeign
	}
	if err := w.atHome(ctx); err != nil {
		return err
	}
	if err := w.fits(ctx); err != nil {
		return err
	}
	if seen != "" {
		if now, err := w.outlook(ctx); err != nil {
			return err
		} else if now.Seen != seen {
			return errors.New("Something has changed since you looked. Look at it again.") //nolint:staticcheck // shown to people
		}
	}
	if err := walls.Allow(ctx, w.Kit, w.guest(), w.Card, w.who(seen != ""), single(w.Address)); err != nil {
		return err
	}
	if err := w.setRules(ctx, true); err != nil {
		return err
	}
	if err := w.plugged(ctx); err != nil {
		return err
	}
	return w.settle(ctx)
}

// atHome refuses a guest that has left the virtual datacenter since somebody asked.
func (w *work) atHome(ctx context.Context) error {
	if w.Owned {
		return nil
	}
	row, err := w.listed(ctx, w.conn, w.Kind, w.VMID)
	if err == nil && (row == nil || w.Home == "" || word(row["pool"]) != w.Home) {
		err = unfitting(hasLeft)
	}
	return err
}

// plugged writes the card. Its cable goes in only when the nodes have surely taken over
// the firewall.
func (w *work) plugged(ctx context.Context) error {
	if err := w.written(ctx, w.plugging); err != nil {
		return err
	}
	if w.done(w.connecting) {
		return nil
	}
	select {
	case <-time.After(Taking):
	case <-ctx.Done():
		return ctx.Err()
	}
	return w.written(ctx, w.connecting)
}

// written is write for a guest that may say no and have the change all the same: one that
// cannot change its cards while it runs has it after its next start.
func (w *work) written(ctx context.Context, next step) error {
	err := w.write(ctx, next)
	if err == nil {
		return w.see(ctx)
	}
	if ctx.Err() != nil || w.unsure || proxmox.MaybeDone(err) || w.see(ctx) != nil || !w.done(next) {
		return err
	}
	return nil
}

// settle stores that the card is there. A container is known by its cards, so its
// identity is another one now.
func (w *work) settle(ctx context.Context) error {
	if !w.ours(w.next) {
		return errors.New("Proxmox said yes, but the guest does not have the card") //nolint:staticcheck // shown to people
	}
	rules, err := w.rules(ctx)
	if err != nil {
		return err
	}
	effects := w.Effects
	if w.runs != nil && !w.ours(w.runs) && !slices.Contains(effects, needsRestart) {
		effects = append(effects, needsRestart)
	}
	at := now()
	return w.store(ctx, `state = $4, identity = $5, name = $6, node = $7, effects = $8, also_open = $9, plugged_at = CASE WHEN $11 OR plugged_at IS NULL THEN $10 ELSE plugged_at END, seen_at = $10, missing_since = NULL, problem = '', alerts = '{}', holder = '', beat = NULL`,
		attached, marked.Identity(w.next), marked.NameIn(w.Kind, w.next), w.Node, append([]string{}, effects...), w.alsoOpen(rules), at, w.wrote)
}

// reopen brings the rules at the guest to the openings of the address. Rules of others
// stay where they are, also above ours.
func (w *work) reopen(ctx context.Context) error {
	if err := w.see(ctx); err != nil {
		return err
	}
	if !w.known() {
		return errForeign
	}
	if err := w.setRules(ctx, false); err != nil {
		return err
	}
	rules, err := w.rules(ctx)
	if err != nil {
		return err
	}
	return w.store(ctx, `also_open = $4, node = $5, problem = '', holder = '', beat = NULL`, w.alsoOpen(rules), w.Node)
}

// known reports whether the guest with the number is still the one that got the card.
func (w *work) known() bool {
	return w.there() || marked.Same(w.Identity, marked.Identity(w.next))
}

// ErrNotYet is why an address is not off a guest yet although nothing went wrong: the
// guest has to be off first, or it is not certain that it is gone. Detach it again later.
var ErrNotYet = errors.New("the card is not certainly gone yet")

type notYet string

func (e notYet) Error() string     { return string(e) }
func (notYet) Is(other error) bool { return other == ErrNotYet }

const (
	errWaits   = notYet("The guest cannot lose the card while it runs. The card can send nothing any more, and goes when the guest is off.")
	errMissing = notYet("The cluster does not list this guest any more. The address is free for another one when that is certain, which takes ten minutes.")
)

var (
	errStillThere = errors.New("the guest still has the card")
	errForeign    = errors.New("Another guest has this number now, and it was left alone.") //nolint:staticcheck // shown to people
)

// detach takes the address off the guest. First the card is stopped, which holds even
// when it stays.
func (w *work) detach(ctx context.Context) error {
	if err := w.see(ctx); errors.Is(err, errGone) {
		return w.buried(ctx)
	} else if err != nil {
		return err
	}
	if !w.known() {
		if w.foreign() {
			return w.over(ctx, "", false)
		}
		return errForeign
	}
	if err := unlocked(w.next); err != nil {
		return err
	}
	if w.there() {
		if err := walls.Revoke(ctx, w.Kit, w.guest(), w.who(false)); err != nil {
			return err
		}
	}
	if err := w.written(ctx, w.unplugging); err != nil {
		return err
	}
	if err := w.clear(ctx, ""); !errors.Is(err, errStillThere) {
		return err
	}
	return errWaits
}

// clear takes away all that is left of an address at a guest without its card: first the
// rules, then the wall. The address is held again, and says why if there is a reason.
func (w *work) clear(ctx context.Context, why string) error {
	if err := w.see(ctx); err != nil {
		return err
	}
	if w.there() {
		return errStillThere
	}
	if err := w.written(ctx, w.unplugging); err != nil {
		return err
	}
	if err := w.dropRules(ctx); err != nil {
		return err
	}
	if err := walls.Revoke(ctx, w.Kit, w.guest(), w.who(false)); err != nil {
		return err
	}
	return w.over(ctx, cmp.Or(why, w.left()), why != "")
}

// left says what of the guest could not come back, or "".
func (w *work) left() string {
	for _, g := range w.Took.Gateways {
		if why := w.returns(w.next, g); why != "" {
			return why
		}
	}
	return ""
}

// over deletes the row of the card, so that the address is free for another guest.
func (w *work) over(ctx context.Context, left string, failed bool) error {
	told := left
	if w.Owned {
		told = "" // it is about a machine that is not the tenant's, and the owner hears it
	}
	says := told
	if failed && told != "" {
		says = "The address could not be put on the guest " + called(w.VMID, w.Name) + ". " + told
	}
	return pgx.BeginFunc(ctx, w.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE public_ips SET problem = $2 WHERE id = $1`, w.IP, says); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM public_ip_cards WHERE id = $1 AND holder = $2`, w.ID, w.Holder)
		if err == nil && tag.RowsAffected() == 0 {
			err = errNotOurs
		}
		if err != nil || !failed {
			return err
		}
		_, err = w.Audit.RecordTx(ctx, tx, audit.Entry{Action: "attach", Category: "sdn", ResourceType: "public_ip", ResourceID: w.IP, ResourceName: w.Address.String(), Tenant: w.Tenant, Status: audit.Failure, Error: told, Details: w.describe()})
		return err
	})
}
