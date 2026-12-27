package publicips

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// This file writes the configuration of a guest: the card with the address, and what the
// other cards give up for it. What is still to be written is worked out from what the
// guest has, so work that stopped anywhere goes on from there.

// Tests make these shorter, also those of who uses this package.
var (
	Settling = firewall.Settling
	// Taking is how long the nodes may need to take over a changed firewall. They look
	// every ten seconds. Until then the cable of a new card is out.
	Taking = 15 * time.Second
)

const cableOut = "link_down=1"

// line is the card as the guest is to have it.
func (w *work) line(config object) string {
	out := "virtio=" + strings.ToUpper(w.MAC)
	if w.Kind == "lxc" {
		out = "name=" + w.device(config) + ",hwaddr=" + strings.ToUpper(w.MAC)
	}
	out += ",bridge=" + w.pool.Network
	if vlan := w.pool.vlan(); vlan != 0 {
		out += ",tag=" + strconv.Itoa(vlan)
	}
	if w.Kind == "lxc" && w.Way != byShared {
		out += "," + w.address()
	}
	return out + ",firewall=1"
}

// address is the address as cloud-init and containers take it.
func (w *work) address() string {
	if w.Way == byPublic {
		return "ip=" + w.onNetwork() + ",gw=" + w.pool.Gateway.String()
	}
	return "ip=" + w.onNetwork()
}

// device is the name of the card inside a container.
func (w *work) device(config object) string {
	var used []string
	for _, card := range marked.Cards(config) {
		name := marked.Option(loose.Text(config[card]), "name")
		if card == w.Card && w.ours(config) {
			return name
		}
		used = append(used, name)
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(w.Card, "net"))
	for ; ; n++ {
		if name := "eth" + strconv.Itoa(n); !slices.Contains(used, name) {
			return name
		}
	}
}

// gives lists the gateways that the other cards still have and give up.
func (w *work) gives(config object) (out []wayOut) {
	if w.Way != byPublic {
		return nil
	}
	for _, card := range marked.Cards(config) {
		if card == w.Card {
			continue
		}
		line := loose.Text(config[w.addressKey(card)])
		if gw := marked.Option(line, "gw"); gw != "" {
			out = append(out, wayOut{Card: card, Bridge: marked.Bridge(config[card]), IP: marked.Option(line, "ip"), Gateway: gw})
		}
	}
	return out
}

// plugging is what is written next to give the guest the card, or nothing when it has
// all of it. A container gives up its old gateway first: the other order would delete the
// new one, because a container has one way out at a time.
func (w *work) plugging(config object) (form proxmox.Form, err error) {
	if config[w.Card] != nil && !w.ours(config) {
		return nil, fmt.Errorf("The guest got another card %s in the meantime. Take the address off, and put it on again", w.Card) //nolint:staticcheck // shown to people
	}
	for _, g := range w.gives(config) {
		key := w.addressKey(g.Card)
		form.Add(key, without(loose.Text(config[key]), "gw"))
	}
	if w.Kind == "lxc" && len(form) > 0 {
		return form, nil
	}
	if w.Kind == "qemu" && w.Way != byShared {
		key, want := w.addressKey(w.Card), w.address()
		if have := loose.Text(config[key]); !holds(have, want) || marked.Option(have, "gw") != marked.Option(want, "gw") {
			form.Add(key, want)
		}
	}
	if names := w.names(); names != "" && w.Way != byShared && loose.Text(config["nameserver"]) == "" {
		form.Add("nameserver", names)
	}
	have, want := loose.Text(config[w.Card]), w.line(config)
	switch {
	case have == "":
		// Also for a guest that is off, because somebody may start it at once.
		form.Add(w.Card, want+","+cableOut)
	case !holds(have, want) && marked.Option(have, "link_down") == "1":
		form.Add(w.Card, want+","+cableOut)
	case !holds(have, want):
		form.Add(w.Card, want)
	}
	return form, nil
}

func (w *work) names() string {
	var out []string
	for _, a := range w.pool.DNS {
		out = append(out, a.String())
	}
	return strings.Join(out, " ")
}

// connecting puts the cable in.
func (w *work) connecting(config object) (form proxmox.Form, err error) {
	if have := loose.Text(config[w.Card]); w.ours(config) && marked.Option(have, "link_down") == "1" {
		form.Add(w.Card, without(have, "link_down"))
	}
	return form, nil
}

// unplugging is what is written next to take the card away and to give back what was
// taken for it.
func (w *work) unplugging(config object) (form proxmox.Form, err error) {
	var gone []string
	if w.ours(config) {
		gone = append(gone, w.Card)
	}
	if key := w.addressKey(w.Card); w.Kind == "qemu" && config[key] != nil && ipam.StaticIP(loose.Text(config[key])) == w.Address.String() {
		gone = append(gone, key)
	}
	if w.Took.DNS != "" && loose.Text(config["nameserver"]) == w.Took.DNS {
		gone = append(gone, "nameserver")
	}
	if len(gone) > 0 {
		form.Add("delete", strings.Join(gone, ","))
	}
	if w.Kind == "lxc" && len(form) > 0 {
		return form, nil
	}
	back, err := w.givingBack(config)
	return append(form, back...), err
}

// givingBack is what the other cards get back of what was taken from them.
func (w *work) givingBack(config object) (form proxmox.Form, err error) {
	for _, g := range w.Took.Gateways {
		if key := w.addressKey(g.Card); w.returns(config, g) == "" && marked.Option(loose.Text(config[key]), "gw") == "" {
			form.Add(key, loose.Text(config[key])+",gw="+g.Gateway)
		}
	}
	return form, nil
}

// returns says why a card cannot get its gateway back, or "". Somebody may have changed
// it since, and then the old one is wrong there.
func (w *work) returns(config object, g wayOut) string {
	line := loose.Text(config[w.addressKey(g.Card)])
	changed := marked.Option(line, "ip") != g.IP || marked.Bridge(config[g.Card]) != g.Bridge || !slices.Contains([]string{"", g.Gateway}, marked.Option(line, "gw"))
	for _, card := range marked.Cards(config) {
		if card != g.Card && card != w.Card && marked.Option(loose.Text(config[w.addressKey(card)]), "gw") != "" {
			changed = changed || !slices.ContainsFunc(w.Took.Gateways, func(o wayOut) bool { return o.Card == card })
		}
	}
	if changed {
		return fmt.Sprintf("The card %s did not get its gateway %s back, because the cards were changed since. Set it there if the guest still needs it.", g.Card, g.Gateway)
	}
	return ""
}

type step = func(config object) (proxmox.Form, error)

// ends works out what a configuration will be when all of a step is written.
func ends(config object, next step) (object, error) {
	for range mostCards {
		form, err := next(config)
		if err != nil || len(form) == 0 {
			return config, err
		}
		config = after(config, form)
	}
	return config, errors.New("this change of a guest does not come to an end")
}

// remember stores what a form takes from the guest, before it is taken. What the guest
// has now is newer than what is stored: it may have gone back to a snapshot since. When it
// has lost our card with that, nothing that was taken before counts any more.
func (w *work) remember(ctx context.Context, form proxmox.Form) error {
	if w.State != attaching {
		return nil
	}
	had := w.Took
	if takes := w.gives(w.next); len(takes) > 0 {
		var others []wayOut
		if w.ours(w.next) {
			others = slices.DeleteFunc(slices.Clone(had.Gateways), func(o wayOut) bool {
				return slices.ContainsFunc(takes, func(g wayOut) bool { return g.Card == o.Card })
			})
		}
		w.Took.Gateways = append(others, takes...)
	}
	if !w.ours(w.next) { // name servers come with the card
		w.Took.DNS = ""
	}
	if at := slices.IndexFunc(form, func(f [2]string) bool { return f[0] == "nameserver" }); at >= 0 {
		w.Took.DNS = form[at][1]
	}
	if w.Took.DNS == had.DNS && slices.Equal(w.Took.Gateways, had.Gateways) {
		return nil
	}
	return w.store(ctx, `took = $4`, w.Took)
}

// write does a step at the guest. The wall of the guest follows, because it goes by the
// cards and the name servers.
func (w *work) write(ctx context.Context, next step) error {
	if err := w.see(ctx); err != nil {
		return err
	}
	end, err := ends(w.next, next)
	if err != nil {
		return err
	}
	wall, err := walls.Begin(ctx, w.Kit, w.guest(), end)
	if err == nil {
		err = w.send(ctx, next)
	}
	wall.End(ctx, w.unsure, err)
	return err
}

func (w *work) send(ctx context.Context, next step) error {
	sent := false
	return firewall.Change(ctx, w.Proxmox, w.conn, Settling, func(ctx context.Context) (*firewall.Write, error) {
		if err := w.see(ctx); err != nil {
			w.unsure = sent
			return nil, err
		}
		form, err := next(w.next)
		if err != nil || len(form) == 0 {
			return nil, err
		}
		if err := w.remember(ctx, form); err != nil {
			return nil, err
		}
		if digest := loose.Text(w.next["digest"]); digest != "" {
			form.Add("digest", digest)
		}
		sent, w.wrote = true, true
		return firewall.Put(w.path("/config"), form, ""), nil
	})
}

// done reports whether nothing of a step is left to write.
func (w *work) done(next step) bool {
	form, err := next(w.next)
	return err == nil && len(form) == 0
}

// asksForLease reports whether another card gets its address by DHCP. cloud-init asks for
// one on each card without an address.
func (w *work) asksForLease() bool {
	return slices.ContainsFunc(marked.Cards(w.next), func(card string) bool {
		ip := marked.Option(loose.Text(w.next[w.addressKey(card)]), "ip")
		_, err := netip.ParsePrefix(ip)
		return card != w.Card && (ip == "dhcp" || w.Kind == "qemu" && err != nil)
	})
}
