package held

import (
	"context"
	"fmt"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Claim keeps an address at its guest while Proxmox gives the guest another configuration,
// such as that of a snapshot or a backup. What was checked before is still true afterwards
// then: nobody takes the address off, so nobody else gets it. It is a piece of work on the
// card like any other. A nil one claims nothing.
type Claim struct {
	Card   *Card
	Holder string // the name of this work in the row

	k    *api.Kit
	stop func()
}

// Keep claims the card of a guest until Free. It refuses while the card is on its way, or
// while somebody works on it.
func (c *Card) Keep(ctx context.Context, k *api.Kit, tenant string) (*Claim, error) {
	holder := lease.Name(k.Getenv)
	tag, err := k.DB.Exec(ctx, `UPDATE public_ip_cards SET holder = $2, beat = $3 WHERE id = $1 AND state = 'attached' AND holder = ''`, c.ID, holder, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("claim the public address of a guest: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil, Refuse("Work on %s of this guest goes on, or was not finished. Try again when it has ended, or take the address off first.", c.Called(tenant))
	}
	_, stop := lease.Hold(context.WithoutCancel(ctx), k.DB, "public_ip_cards", c.ID, holder)
	return &Claim{c, holder, k, stop}, nil
}

// Free ends the claim. Once more changes nothing.
func (c *Claim) Free() {
	if c == nil {
		return
	}
	c.stop()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.k.DB.Exec(ctx, `UPDATE public_ip_cards SET holder = '', beat = NULL WHERE id = $1 AND holder = $2`, c.Card.ID, c.Holder); err != nil {
		c.k.Log.Error("a public address stays claimed until the job looks", "address", c.Card.Address, "error", err)
	}
}

// Return is a guest that Proxmox has given the configuration of a snapshot. Claim is on
// its public card, if it had one.
type Return struct {
	Conn       proxmox.Connection
	Kind, Node string
	VMID       int
	Claim      *Claim
}

type watcher struct {
	look func(context.Context, Return) error
}

func watcherOf(k *api.Kit) *watcher { return api.Shared(k, func() *watcher { return &watcher{} }) }

// OnReturn says who looks at guests that have come back. That is package publicips, which
// the package with the rollback cannot import. Call it while the routes are registered.
func OnReturn(k *api.Kit, look func(context.Context, Return) error) { watcherOf(k).look = look }

// Returned has a guest looked at: whatever was checked before, a public card that is not
// its own must go.
func Returned(ctx context.Context, k *api.Kit, r Return) error {
	if look := watcherOf(k).look; look != nil {
		return look(ctx, r)
	}
	return nil
}
