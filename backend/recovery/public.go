package recovery

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// This file is about what a copy brings that is only right on its first cluster: a public
// address, and the lists of its wall.

// public names the cards of a machine on the target that have a public address of
// somebody else, or of the first cluster.
func public(ctx context.Context, k *api.Kit, m marked.Machine, config object) ([]string, error) {
	stray, err := held.Stray(ctx, k.DB, m.Conn.ID, m.Kind, m.Number, config)
	if err != nil {
		return nil, err
	}
	pool := ""
	if len(stray) > 0 {
		rows, err := proxmox.Get[[]object](ctx, k.Proxmox, m.Conn, "/cluster/resources?type=vm")
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if n, _ := loose.Whole(row["vmid"]); n == m.Number && row["pool"] != nil {
				pool = loose.Text(row["pool"])
			}
		}
	}
	return held.Carried(ctx, k.DB, m.Conn.ID, pool, m.Kind, m.Number, config)
}

func named(config object, card string) string {
	if ip := held.AddressOf(config, card); ip != "" {
		return "the public address " + ip
	}
	return "the public card " + card
}

// loses says which public addresses stay on the source.
func (p plan) loses(config object, cards []string) (out []string) {
	for _, card := range cards {
		out = append(out, "It loses "+named(config, card)+" when it takes over, because that belongs to "+p.SourceName+".")
	}
	return out
}

// without is a configuration without some cards.
func without(config object, cards []string) object {
	out := maps.Clone(config)
	for _, card := range cards {
		delete(out, card)
	}
	return out
}

var errOnlyCard = errors.New("Its only network card has a public address, which it cannot take along, and without a card nothing tells this container from others. Give it another card on the source and make a new copy")

// parted takes the public cards out of a copy that takes over. They are written down
// first, so that another try finishes what this one began.
func (e *engine) parted(ctx context.Context, r run, s *step, m marked.Machine) error {
	if len(s.Detail.Public) == 0 {
		return nil
	}
	source := walls.Guest{Conn: proxmox.Connection{ID: r.plan.Source}, Kind: m.Kind, VMID: *s.VMID}
	if err := publicips.StayBehind(ctx, e.kit, walls.Guest{Conn: m.Conn, Kind: m.Kind, Node: m.Node, VMID: m.Number}, source, s.Detail.Public); err != nil {
		return fmt.Errorf("Its public address could not be taken out: %w", err)
	}
	return nil
}

// walled says what the wall of a copy keeps from it on the networks of the plan. The
// lists are those of its source, and nobody follows them on the target.
func (p plan) walled(ctx context.Context, client *proxmox.Client, m marked.Machine, config object) (out []string, err error) {
	var cards []string
	for _, card := range marked.Cards(config) {
		if moved := marked.Rewire(object{card: config[card]}, p.wired); len(moved) > 0 && firewall.HasFilter(loose.Text(config[card])) {
			cards = append(cards, card)
		}
	}
	if len(cards) == 0 {
		return nil, nil
	}
	path := firewall.GuestPath(m.Kind, m.Node, fmt.Sprint(m.Number))
	options, err := proxmox.Get[object](ctx, client, m.Conn, path+"/options")
	if err != nil || !firewall.IsOn(options) {
		return nil, err
	}
	sets, err := proxmox.Get[[]object](ctx, client, m.Conn, path+"/ipset")
	if err != nil {
		return nil, err
	}
	for _, card := range cards {
		list := "ipfilter-" + card
		if !slices.ContainsFunc(sets, func(set object) bool { return set["name"] == list }) {
			continue
		}
		entries, err := proxmox.Get[[]object](ctx, client, m.Conn, path+"/ipset/"+list)
		if err != nil {
			return nil, err
		}
		if to := addresses(entries); to != "" {
			out = append(out, "Its wall holds "+card+" to "+to+", so no other address works on the network there. Switch the wall off, or on anew, on its page “Walls” after the takeover.")
		}
	}
	if policy := options["policy_out"]; policy == "DROP" || policy == "REJECT" {
		out = append(out, "Its outbound traffic is blocked, except to the name servers and other places that were allowed on "+p.SourceName+". If they are others there, change that on its page “Walls”.")
	}
	return out, nil
}

// addresses words a list, or returns "" when it lets every address through.
func addresses(entries []object) string {
	const most = 3
	var all []string
	for _, e := range entries {
		text := loose.Text(e["cidr"])
		if net, err := netip.ParsePrefix(text); err == nil && net.Bits() <= 1 {
			return ""
		}
		if n, _ := loose.Numeric(e["nomatch"]); n != 1 {
			all = append(all, text)
		}
	}
	switch n := len(all); {
	case n == 0:
		return "no address"
	case n == 1:
		return "the address " + all[0]
	case n > most:
		return fmt.Sprintf("the addresses %s and %d more", strings.Join(all[:most], ", "), n-most)
	}
	return "the addresses " + strings.Join(all, ", ")
}
