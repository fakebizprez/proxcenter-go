package publicips

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
)

// The states of a card. An address has that of its card, or one of its own.
const (
	attaching = "attaching"
	attached  = "attached"
	detaching = "detaching"
)

// The ways out of a guest with a public address.
const (
	byPublic = "public" // the public card has the gateway, and the private one gives its up
	byOwn    = "own"    // no gateway is written, and the tenant sees to the answers
	byShared = "shared" // for a pair of an owner: the card has no address in Proxmox
)

// plug is the card of a guest that has an address, with what of the address it takes to
// work on it.
type plug struct {
	ID, IP                          string // of the rows of the card and of the address
	Address                         netip.Addr
	VDC, VDCName, Tenant, Pool      string
	Connection, Kind                string
	VMID                            int
	Name, Node, Identity, Card, MAC string
	State, Way                      string
	Owned                           bool
	Took                            took
	Effects                         []string
	Problem                         string
	Alerts, AlsoOpen                []string // what does not fit, see proof.go, and what else is open
	Missing                         *time.Time
	Open                            []Opening
	Home                            string // the pool of the virtual datacenter
	Holder                          string // the piece of work that has it, also one that ended without a word
	Busy                            bool   // it goes on
	fresh                           bool   // the row was made for this work, so nothing was done before
}

// took is what was taken from a guest for its public card. It is written down before it
// goes, so that it can come back.
type took struct {
	Gateways []wayOut `json:"gateways,omitempty"`
	DNS      string   `json:"dns,omitempty"` // the name servers that were written, because there were none
}

// wayOut is the gateway of a private card, with what the card was then.
type wayOut struct {
	Card    string `json:"card"`
	Bridge  string `json:"bridge"`
	IP      string `json:"ip"`
	Gateway string `json:"gateway"`
}

// plugs reads the cards that what follows the tables in a query leaves. $1 is a time: a
// server that has shown no sign since then works no more.
func plugs(ctx context.Context, db authz.Querier, rest string, args ...any) ([]plug, error) {
	rows, err := db.Query(ctx, `SELECT c.id, c.ip_id, i.address, i.vdc_id, i.vdc_name, i.tenant_id, i.pool_id, c.connection_id, c.kind, c.vmid, c.name, c.node, c.identity, c.card, c.mac, c.state, c.way, c.owned, c.took, c.effects, c.problem, c.alerts, c.also_open, c.missing_since, i.open, coalesce(v.pve_pool_name, ''), c.holder, c.holder <> '' AND c.beat >= $1
		FROM public_ip_cards c JOIN public_ips i ON i.id = c.ip_id LEFT JOIN vdcs v ON v.id = i.vdc_id `+rest, append([]any{now().Add(-lease.Stale)}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("read the cards with public addresses: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (p plug, err error) {
		var address string
		if err := row.Scan(&p.ID, &p.IP, &address, &p.VDC, &p.VDCName, &p.Tenant, &p.Pool, &p.Connection, &p.Kind, &p.VMID, &p.Name, &p.Node, &p.Identity, &p.Card, &p.MAC, &p.State, &p.Way, &p.Owned, &p.Took, &p.Effects, &p.Problem, &p.Alerts, &p.AlsoOpen, &p.Missing, &p.Open, &p.Home, &p.Holder, &p.Busy); err != nil {
			return p, err
		}
		p.Address, err = netip.ParseAddr(address)
		return p, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the cards with public addresses: %w", err)
	}
	return all, nil
}

var errNotOurs = errors.New("other work on this address began")

// again reads a card that somebody works on. It is an error when other work has it now.
func (p plug) again(ctx context.Context, db authz.Querier) (plug, error) {
	all, err := plugs(ctx, db, `WHERE c.id = $2 AND c.holder = $3`, p.ID, p.Holder)
	if err == nil && len(all) == 0 {
		err = errNotOurs
	}
	if err != nil {
		return plug{}, err
	}
	return all[0], nil
}
