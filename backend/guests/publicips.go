package guests

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

// Some guests have a public address, on a card and with rules that nobody changes here.
// See docs/public-addresses.md. Nothing is asked of a cluster without a pool of them.

func (g guest) number() int { n, _ := strconv.Atoi(g.vmid); return n }

// publicCard returns the public card of the guest, or nil. When the guest cannot be read,
// it is returned beside the error.
func (g guest) publicCard(ctx context.Context, k *api.Kit, conn proxmox.Connection) (*held.Card, error) {
	return held.At(ctx, k, conn, g.kind, g.node, g.number())
}

// claimed keeps the public address at the guest while Proxmox gives it another
// configuration. It is nil when the guest has none.
func (g guest) claimed(c *api.Call, conn proxmox.Connection) (*held.Claim, error) {
	card, err := g.publicCard(c.Context(), c.Kit, conn)
	if card == nil || err != nil {
		return nil, err
	}
	return card.Keep(c.Context(), c.Kit, c.Caller.Tenant)
}

// foreignCards names the cards of a configuration that are on a network of public
// addresses and are not the guest's own.
func (g guest) foreignCards(c *api.Call, conn proxmox.Connection, config object) ([]string, error) {
	stray, err := held.Stray(c.Context(), c.DB, g.conn, g.kind, g.number(), config)
	if err != nil || len(stray) == 0 {
		return nil, err
	}
	pool, err := g.poolOf(c.Context(), c.Proxmox, conn)
	if err != nil {
		return nil, err
	}
	return held.Foreign(c.Context(), c.DB, g.conn, pool, g.kind, g.number(), config)
}

// poolOf returns the resource pool of the guest, or "".
func (g guest) poolOf(ctx context.Context, p *proxmox.Client, conn proxmox.Connection) (string, error) {
	rows, err := proxmox.Get[[]object](ctx, p, conn, "/cluster/resources?type=vm")
	if err != nil {
		return "", err
	}
	for _, r := range rows {
		if sameID(r["vmid"], g.vmid) {
			return loose.Text(either(r["pool"], "")), nil
		}
	}
	return "", api.Refuse(http.StatusNotFound, "Guest not found")
}

// mayRun refuses to start a guest of a virtual datacenter with a public card that has no
// address from here. It would use one that belongs to somebody else.
func (g guest) mayRun(c *api.Call, conn proxmox.Connection) error {
	if public, err := held.Networks(c.Context(), c.DB, g.conn); err != nil || len(public) == 0 {
		return err
	}
	config, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/config"))
	if err != nil {
		return err
	}
	foreign, err := g.foreignCards(c, conn, config)
	if err != nil || len(foreign) == 0 {
		return err
	}
	return held.Refuse("This guest has %s, and did not get that here. Take the card out first.", held.Words(config, foreign))
}

// keepsAddress refuses to bring back a snapshot with a public card that the guest does not
// have now: its address may belong to somebody else by now. Its own card comes back only
// with the firewall that holds it to its address.
func (g guest) keepsAddress(c *api.Call, conn proxmox.Connection, then object) error {
	foreign, err := g.foreignCards(c, conn, then)
	if err != nil {
		return err
	}
	if len(foreign) > 0 {
		return held.Refuse("Rollback refused: the snapshot has %s, and the guest does not have that now.", held.Words(then, foreign))
	}
	own, err := held.Own(c.Context(), c.DB, g.conn, g.kind, g.number(), then)
	if err != nil || own == "" || firewallOn(loose.Text(then[own])) {
		return err
	}
	return held.Refuse("Rollback refused: in the snapshot nothing holds %s to it, because the firewall of the card is off.", held.Words(then, []string{own}))
}

// lacksPublic names the public address of the guest when a node does not have its network.
// Otherwise it is "".
func (m migration) lacksPublic(c *api.Call) (string, error) {
	card, err := m.publicCard(c.Context(), c.Kit, m.cluster)
	if card == nil || err != nil {
		return "", err
	}
	missing, err := held.MissingOn(c.Context(), c.DB, card.Address)
	if err != nil || !slices.Contains(missing, m.target) {
		return "", err
	}
	return card.Called(c.Caller.Tenant), nil
}

// leaves refuses to take a guest with a public address to another cluster.
func (g guest) leaves(c *api.Call, from proxmox.Connection) (*failed, error) {
	card, err := g.publicCard(c.Context(), c.Kit, from)
	if card == nil || err != nil {
		return nil, err
	}
	no := &failed{Code: "PUBLIC_ADDRESS", Message: fmt.Sprintf("The guest has %s, which belongs to this cluster. Take it off first. The virtual datacenter keeps it.", card.Called(c.Caller.Tenant)), Context: map[string]any{}}
	if card.IsFor(c.Caller.Tenant) {
		no.Context["address"] = card.Address
	}
	return no, nil
}
