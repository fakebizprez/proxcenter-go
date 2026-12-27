package provision

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
)

// A guest with a public address has a card that only backend/publicips changes, and one way
// out. A copy and an old backup bring such a card along, and must not keep it. See
// docs/public-addresses.md.

// keepAddress refuses a change of the public card, of its address, and of what a machine is
// known by.
func (e *edit) keepAddress(c *api.Call) (err error) {
	card, err := held.On(c.Context(), c.DB, e.conn.ID, e.kind, e.walled().VMID)
	if err != nil || card == nil || !card.Of(e.now) {
		return err
	}
	e.public = card
	address := "ipconfig" + strings.TrimPrefix(e.public.Card, "net")
	refuse := func(key string) error {
		return held.Refuse("%s belongs to %s of this guest, so it cannot change. Take the address off first.", key, card.Called(c.Caller.Tenant))
	}
	for _, key := range []string{e.public.Card, address} {
		if e.body.Has(key) && text(e.body[key]) != text(e.now[key]) {
			return refuse(key)
		}
	}
	gone := slices.Concat(listed(e.body["delete"]), listed(e.body["revert"]))
	for _, key := range []string{e.public.Card, address, "smbios1"} {
		if has(gone, key) {
			return refuse(key)
		}
	}
	if len(listed(e.body["revert"])) > 0 && e.runs == nil { // it may bring a gateway back
		e.runs, err = e.running(c)
	}
	return err
}

// gateways names the cards that a configuration gives a way out.
func gateways(kind string, config object) (cards []string) {
	for _, key := range pveform.Keys(config) {
		if (kind == "lxc" && isCard(key) || kind == "qemu" && strings.HasPrefix(key, "ipconfig")) && strings.Contains(","+text(config[key]), ",gw=") {
			cards = append(cards, "net"+strings.TrimLeft(key, "abcdefghijklmnopqrstuvwxyz"))
		}
	}
	return cards
}

// keepWay refuses a second way out for a guest with a public address. Answers would leave
// by the wrong one. It looks at what is really sent.
func (e *edit) keepWay(c *api.Call, form proxmox.Form) error {
	if e.public == nil {
		return nil
	}
	had, will := gateways(e.kind, e.now), gateways(e.kind, e.after(form))
	if len(will) > 1 && len(will) > len(had) {
		return held.Refuse("This guest has %s and can have one way out, but %s would have a gateway. Leave out the new one.", e.public.Called(c.Caller.Tenant), strings.Join(will, " and "))
	}
	return nil
}

func withoutGateway(line string) string {
	return strings.Join(slices.DeleteFunc(strings.Split(line, ","), func(part string) bool { return strings.HasPrefix(strings.TrimSpace(part), "gw=") }), ",")
}

// oneWay takes the gateway out of the addresses that ipam works out for a guest whose way
// out is its public card.
func (g guest) oneWay(ctx context.Context, k *api.Kit, config object, fixes map[string]string) error {
	card, err := held.On(ctx, k.DB, g.conn.ID, g.kind, g.walled().VMID)
	if err != nil || card == nil || !card.Of(config) || card.Way != "public" || config[card.Card] == nil {
		return err
	}
	for key, line := range fixes {
		fixes[key] = withoutGateway(line)
	}
	return nil
}

// expectPublic finds out whether the backup brings a public card that the guest does not
// have now. Then the server starts the guest itself, once that is gone. When it has this
// card, nobody takes the address off until the restore has ended.
func (r *restoration) expectPublic(c *api.Call) error {
	networks, err := held.Networks(c.Context(), c.DB, r.conn.ID)
	if err != nil || len(networks) == 0 {
		return err
	}
	r.pools = true
	saved, err := r.read(c)
	if err != nil {
		c.Log.Warn("cannot read the configuration of a backup", "connection", r.conn.ID, "error", err)
		return &api.Refusal{Status: http.StatusServiceUnavailable, Body: object{"error": "The backup cannot be read now, so nobody can tell whether it brings a public address of somebody else", "code": "BACKUP_UNREADABLE"}}
	}
	vmid := r.walled().VMID
	if card, err := held.On(c.Context(), c.DB, r.conn.ID, r.kind, vmid); err != nil {
		return err
	} else if card != nil && card.Of(saved) {
		if r.claim, err = card.Keep(c.Context(), c.Kit, c.Caller.Tenant); err != nil {
			return err
		}
	}
	pool := r.pool
	if r.vdc != nil {
		pool = r.vdc.Pool
	}
	r.brought, err = publicips.Brings(c.Context(), c.Kit, r.conn.ID, pool, r.kind, vmid, loose.Truthy(r.body["unique"]), saved)
	if err != nil {
		return err
	}
	if r.brought != nil && loose.Truthy(r.body["live"]) && r.kind != "lxc" {
		return held.Refuse("The backup has %s, which the guest does not have now. The card has to be taken out before the first start, so restore it without a live start.", held.Words(saved, r.brought.Cards))
	}
	return nil
}

// waits reports whether the guest is not to run before the server has finished it.
func (r *restoration) waits() bool { return r.wall.Keeps() || r.brought != nil || r.claim != nil }

// begin starts the guest when somebody wants that and nothing is wrong. Otherwise people
// hear about it, when it is about a public address.
func (r *restoration) begin(ctx context.Context, k *api.Kit, wrong error) error {
	switch {
	case !r.waits() || !loose.Truthy(r.body["start"]):
		return nil
	case wrong != nil:
		if r.brought != nil || r.claim != nil {
			publicips.NotStarted(ctx, k, r.walled(), wrong)
		}
		return nil
	}
	_, err := k.Proxmox.PVE(ctx, r.conn, proxmox.Request{Method: http.MethodPost, Path: r.path("/status/start")})
	return err
}

// unanswered waits for a restore whose answer was lost, and then sees to the public card.
// Nobody starts the guest, because nobody knows whether the restore did its work.
func (r *restoration) unanswered(ctx context.Context, k *api.Kit) {
	defer r.claim.Free()
	_ = guests.Ended(ctx, k.Proxmox, r.conn, r.kind, r.node, r.vmid, "")
	err := publicips.TakeOut(ctx, k, r.walled(), r.brought)
	if err = errors.Join(err, publicips.Restored(ctx, k, r.claim)); err != nil {
		k.Log.Error("cannot see to the public address after a restore", "connection", r.conn.ID, "vmid", r.vmid, "error", err)
	}
}

// broughtBy finds out whether a copy brings the public card of its source. Where there are
// public addresses it is never nil: the source can get one until Proxmox copies it.
func (g guest) broughtBy(c *api.Call, pool string, source object) (*publicips.Brought, error) {
	networks, err := held.Networks(c.Context(), c.DB, g.conn.ID)
	if err != nil || len(networks) == 0 {
		return nil, err
	}
	b, err := publicips.Brings(c.Context(), c.Kit, g.conn.ID, pool, g.kind, 0, true, source)
	if b == nil && err == nil {
		b = &publicips.Brought{}
	}
	return b, err
}
