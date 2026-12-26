package held

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// Card is the network card of a guest that has a public address from here, from before
// it is plugged in until it is surely gone.
type Card struct {
	Address string
	VDC     string // whose address it is
	Owner   string // the kind of thing that has the address, such as "balancer", or ""
	Card    string // such as "net1"
	MAC     string
	State   string // attaching, attached or detaching
	Way     string // public, own or shared, see “The way out” in the design
}

// On returns the public card of a guest, or nil. A guest has one at most.
func On(ctx context.Context, db authz.Querier, connection string, vmid int) (*Card, error) {
	var c Card
	err := db.QueryRow(ctx, `SELECT i.address, i.vdc_id, i.owner_kind, c.card, c.mac, c.state, c.way FROM public_ip_cards c JOIN public_ips i ON i.id = c.ip_id WHERE c.connection_id = $1 AND c.vmid = $2`, connection, vmid).
		Scan(&c.Address, &c.VDC, &c.Owner, &c.Card, &c.MAC, &c.State, &c.Way)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up the public address of a guest: %w", err)
	}
	return &c, nil
}

var netKey = regexp.MustCompile(`^net[0-9]+$`)

// Stray names the cards in a configuration that are on a network of public addresses and
// have none from here. The configuration is that of a guest with a number: the one it
// has, or one that it would get from a clone, a backup or a snapshot. A card is the
// guest's own when our row has its name and its hardware address. That one belongs to the
// address while somebody has it, so an old copy of the card does not pass.
func Stray(ctx context.Context, db authz.Querier, connection string, vmid int, config map[string]any) ([]string, error) {
	_, strays, err := split(ctx, db, connection, vmid, config)
	return strays, err
}

// Own names the card in a configuration that Stray takes for the guest's own, or "".
// Everything else in it is not ours, whatever it is called.
func Own(ctx context.Context, db authz.Querier, connection string, vmid int, config map[string]any) (string, error) {
	own, _, err := split(ctx, db, connection, vmid, config)
	return own, err
}

func split(ctx context.Context, db authz.Querier, connection string, vmid int, config map[string]any) (own string, strays []string, err error) {
	all, err := Networks(ctx, db, connection)
	if err != nil || len(all) == 0 {
		return "", nil, err
	}
	has, err := On(ctx, db, connection, vmid)
	if err != nil {
		return "", nil, err
	}
	for _, name := range slices.Sorted(maps.Keys(config)) {
		card := line(config, name)
		switch {
		case !netKey.MatchString(name) || !slices.ContainsFunc(all, func(n Network) bool { return n.Has(card) }):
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
func Foreign(ctx context.Context, db authz.Querier, connection, pool string, vmid int, config map[string]any) ([]string, error) {
	all, err := Stray(ctx, db, connection, vmid, config)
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

// Refuse says no to a change because of a public address.
func Refuse(format string, args ...any) error {
	return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": fmt.Sprintf(format, args...), "code": "PUBLIC_ADDRESS"}}
}
