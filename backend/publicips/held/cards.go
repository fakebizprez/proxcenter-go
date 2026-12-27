package held

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/marked/known"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Card is the network card of a guest that has a public address from here, from before
// it is plugged in until it is surely gone.
type Card struct {
	ID       string // of the row
	Address  string
	VDC      string // whose address it is
	Tenant   string // of that virtual datacenter
	Owner    string // the kind of thing that has the address, such as "balancer", or ""
	Kind     string // of the guest, qemu or lxc
	Identity string // what the guest is known by, see package known
	Card     string // such as "net1"
	MAC      string
	State    string // attaching, attached or detaching
	Way      string // public, own or shared, see “The way out” in the design

	on Network
}

// On returns the public card that is written down for a guest, or nil. A guest has one at
// most. A number is given again, so Of or At has to say whether it is still this guest.
func On(ctx context.Context, db authz.Querier, connection, kind string, vmid int) (*Card, error) {
	var c Card
	err := db.QueryRow(ctx, `SELECT c.id, i.address, i.vdc_id, i.tenant_id, i.owner_kind, c.kind, c.identity, c.card, c.mac, c.state, c.way, p.name, p.network, p.bridge, p.tag, p.vnets
		FROM public_ip_cards c JOIN public_ips i ON i.id = c.ip_id JOIN public_ip_pools p ON p.id = i.pool_id WHERE c.connection_id = $1 AND c.vmid = $2 AND c.kind = $3`, connection, vmid, kind).
		Scan(&c.ID, &c.Address, &c.VDC, &c.Tenant, &c.Owner, &c.Kind, &c.Identity, &c.Card, &c.MAC, &c.State, &c.Way, &c.on.Pool, &c.on.Name, &c.on.Bridge, &c.on.VLAN, &c.on.VNets)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up the public address of a guest: %w", err)
	}
	return &c, nil
}

// At is On for a guest that can be read. Its cluster is only asked when a card is written
// down for its number. When it cannot be read, the card is returned beside the error.
func At(ctx context.Context, k *api.Kit, conn proxmox.Connection, kind, node string, vmid int) (*Card, error) {
	c, err := On(ctx, k.DB, conn.ID, kind, vmid)
	if c == nil || err != nil {
		return nil, err
	}
	config, err := proxmox.Get[map[string]any](ctx, k.Proxmox, conn, "/nodes/"+proxmox.Escape(node)+"/"+kind+"/"+strconv.Itoa(vmid)+"/config")
	if err == nil && !c.Of(config) {
		return nil, nil
	}
	return c, err
}

// Of reports whether a guest with some configurations may be the one that has the card. It
// is false only when that is certain.
func (c *Card) Of(configs ...map[string]any) bool {
	return !Another(c.Identity, c.MAC, c.on, configs...)
}

// Another reports whether it is certain that a guest of the same kind is not the one that
// got a public card: it is known by something else, and has neither the hardware address of
// the card nor a card on the network. The first configuration is what it is known by. A
// guest with that hardware address is never another one, because a container is known by its
// cards, and those can be replaced.
func Another(identity, mac string, on Network, configs ...map[string]any) bool {
	id := known.Identity(configs[0])
	if id == "" || known.Same(identity, id) {
		return false
	}
	return !slices.ContainsFunc(configs, func(config map[string]any) bool { return Has(mac, on, config) })
}

// Has reports whether a configuration has the hardware address of a public card, or a card
// on its network.
func Has(mac string, on Network, config map[string]any) bool {
	return slices.ContainsFunc(known.Cards(config), func(card string) bool {
		return macOf(line(config, card)) == strings.ToUpper(mac) || on.Has(line(config, card))
	})
}

// Called names the address for the people of a tenant. One that belongs to somebody else
// stays without its number.
func (c *Card) Called(tenant string) string {
	if c.IsFor(tenant) {
		return "the public address " + c.Address
	}
	return "a public address"
}

// IsFor reports whether a tenant may know the address: its own, or the provider.
func (c *Card) IsFor(tenant string) bool { return tenant == authz.DefaultTenant || tenant == c.Tenant }

// Stray names the cards in a configuration that are on a network of public addresses and
// have none from here. The configuration is that of a guest with a number: the one it
// has, or one that it would get from a clone, a backup or a snapshot. A card is the
// guest's own when our row has its name and its hardware address. That one belongs to the
// address while somebody has it, so an old copy of the card does not pass.
func Stray(ctx context.Context, db authz.Querier, connection, kind string, vmid int, config map[string]any) ([]string, error) {
	_, strays, err := split(ctx, db, connection, kind, vmid, config)
	return strays, err
}

// Own names the card in a configuration that Stray takes for the guest's own, or "".
// Everything else in it is not ours, whatever it is called.
func Own(ctx context.Context, db authz.Querier, connection, kind string, vmid int, config map[string]any) (string, error) {
	own, _, err := split(ctx, db, connection, kind, vmid, config)
	return own, err
}

func split(ctx context.Context, db authz.Querier, connection, kind string, vmid int, config map[string]any) (own string, strays []string, err error) {
	all, err := Networks(ctx, db, connection)
	if err != nil || len(all) == 0 {
		return "", nil, err
	}
	has, err := On(ctx, db, connection, kind, vmid)
	if err != nil {
		return "", nil, err
	}
	for _, name := range known.Cards(config) {
		card := line(config, name)
		switch {
		case !slices.ContainsFunc(all, func(n Network) bool { return n.Has(card) }):
		case has != nil && has.Card == name && macOf(card) == strings.ToUpper(has.MAC):
			own = name
		default:
			strays = append(strays, name)
		}
	}
	return own, strays, nil
}

// Foreign is Stray for a guest that is in a resource pool, or in none when that is empty.
// The guests of a virtual datacenter have no cards on a network of public addresses but
// those from here. A guest of the provider can have cards of its own there, such as a
// router, and these are left alone: of them only one counts whose hardware address was
// given out here once, or that has an address which somebody else has now.
func Foreign(ctx context.Context, db authz.Querier, connection, pool, kind string, vmid int, config map[string]any) ([]string, error) {
	all, err := Stray(ctx, db, connection, kind, vmid, config)
	if err != nil || len(all) == 0 {
		return nil, err
	}
	var inside bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT FROM vdcs WHERE connection_id = $1 AND pve_pool_name = $2)`, connection, pool).Scan(&inside); err != nil {
		return nil, fmt.Errorf("look up the virtual datacenter of a guest: %w", err)
	}
	if inside {
		return all, nil
	}
	var out []string
	for _, card := range all {
		var ours bool
		if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT FROM public_ips WHERE upper(mac) = $1 OR address = $2 AND given_back_at IS NULL) OR EXISTS (SELECT FROM public_ip_cards WHERE upper(mac) = $1)`,
			macOf(line(config, card)), AddressOf(config, card)).Scan(&ours); err != nil {
			return nil, fmt.Errorf("look up where a card comes from: %w", err)
		}
		if ours {
			out = append(out, card)
		}
	}
	return out, nil
}

// Carried is Foreign for a guest that took its cards along from another cluster, as a copy
// that takes over does. It names a card whose hardware address was given out here once on
// every network, because the address belongs to the other cluster.
func Carried(ctx context.Context, db authz.Querier, connection, pool, kind string, vmid int, config map[string]any) ([]string, error) {
	out, err := Foreign(ctx, db, connection, pool, kind, vmid, config)
	if err != nil {
		return nil, err
	}
	own, err := Own(ctx, db, connection, kind, vmid, config)
	if err != nil {
		return nil, err
	}
	for _, card := range known.Cards(config) {
		mac := macOf(line(config, card))
		if mac == "" || card == own || slices.Contains(out, card) {
			continue
		}
		var ours bool
		if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT FROM public_ips WHERE upper(mac) = $1)`, mac).Scan(&ours); err != nil {
			return nil, fmt.Errorf("look up where a card comes from: %w", err)
		}
		if ours {
			out = append(out, card)
		}
	}
	return out, nil
}

func line(config map[string]any, key string) string { s, _ := config[key].(string); return s }

// MACOf reads the hardware address of a card in capitals, or "".
func MACOf(card any) string { s, _ := card.(string); return macOf(s) }

var macForm = regexp.MustCompile(`(?i)(?:^|[,=])((?:[0-9a-f]{2}:){5}[0-9a-f]{2})(?:,|$)`)

func macOf(card string) string {
	if m := macForm.FindStringSubmatch(card); m != nil {
		return strings.ToUpper(m[1])
	}
	return ""
}

// AddressOf returns the fixed IPv4 address that a configuration gives a card, or "".
func AddressOf(config map[string]any, card string) string {
	for _, key := range []string{card, "ipconfig" + strings.TrimPrefix(card, "net")} { // of a container, and of a machine
		for part := range strings.SplitSeq(line(config, key), ",") {
			ip, is := strings.CutPrefix(strings.TrimSpace(part), "ip=")
			if address, err := netip.ParsePrefix(ip); is && err == nil {
				return address.Addr().String()
			}
		}
	}
	return ""
}

// Words names some cards of a configuration for people, with their addresses.
func Words(config map[string]any, cards []string) string {
	var out []string
	for _, card := range cards {
		if ip := AddressOf(config, card); ip != "" {
			card += " with the public address " + ip
		} else {
			card += " on the network of public addresses"
		}
		out = append(out, card)
	}
	return strings.Join(out, " and ")
}

// Stays says why a guest with the card cannot go to another cluster, to somebody of a tenant.
func (c *Card) Stays(tenant string) string {
	return fmt.Sprintf("The guest has %s, which belongs to this cluster. Take it off first. The virtual datacenter keeps it.", c.Called(tenant))
}

// Context is what a list of obstacles has besides that: the address, for whom may see it.
func (c *Card) Context(tenant string) map[string]any {
	if c.IsFor(tenant) {
		return map[string]any{"address": c.Address}
	}
	return map[string]any{}
}

// Refuse says no to a change because of a public address.
func Refuse(format string, args ...any) error {
	return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": fmt.Sprintf(format, args...), "code": "PUBLIC_ADDRESS"}}
}
