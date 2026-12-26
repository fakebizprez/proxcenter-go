package held

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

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
}

// On returns the public card of a guest, or nil. A guest has one at most.
func On(ctx context.Context, db authz.Querier, connection string, vmid int) (*Card, error) {
	var c Card
	err := db.QueryRow(ctx, `SELECT i.address, i.vdc_id, i.owner_kind, c.card, c.mac, c.state FROM public_ip_cards c JOIN public_ips i ON i.id = c.ip_id WHERE c.connection_id = $1 AND c.vmid = $2`, connection, vmid).
		Scan(&c.Address, &c.VDC, &c.Owner, &c.Card, &c.MAC, &c.State)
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
	all, err := Networks(ctx, db, connection)
	if err != nil || len(all) == 0 {
		return nil, err
	}
	own, err := On(ctx, db, connection, vmid)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, name := range slices.Sorted(maps.Keys(config)) {
		line, _ := config[name].(string)
		if !netKey.MatchString(name) || !slices.ContainsFunc(all, func(n Network) bool { return n.Has(line) }) {
			continue
		}
		if own == nil || own.Card != name || !hasMAC(line, own.MAC) {
			out = append(out, name)
		}
	}
	return out, nil
}

// hasMAC reports whether a card has a hardware address. Machines have it behind their
// model, and containers as hwaddr.
func hasMAC(line, mac string) bool {
	return slices.ContainsFunc(strings.Split(line, ","), func(part string) bool {
		_, value, _ := strings.Cut(part, "=")
		return mac != "" && strings.EqualFold(strings.TrimSpace(value), mac)
	})
}
