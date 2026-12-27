package walls

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
)

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// The states of a row of guest_walls.
const (
	waiting = "waiting" // something is still to be done
	held    = "held"    // all of it was done once
	listed  = "listed"  // it has no wall, and a person should look
	paused  = Resting   // after an import of the configuration
	expects = "expects" // another guest or a backup is about to take its place
)

// Resting is the state of a wall in guest_walls that nobody changes before the provider has
// looked. No other job changes anything at the guest until then.
const Resting = "paused"

// settings is what somebody wants of a wall.
type settings struct {
	Spoofing bool     // it may send only from its own addresses
	Blocked  bool     // it may open no connection
	DNS      []string // name servers that a person typed in, or nil for those of the guest
	Allowed  []way    // what it may open nevertheless
}

func (s settings) any() bool { return s.Spoofing || s.Blocked }

// row is what is stored of a guest. One that is just being made has no identity.
type row struct {
	Connection           string
	VMID                 int
	Kind, Name, Identity string
	settings
	Switched       switched
	Agreed         []string // what else takes effect, as a person has seen it
	Lists          map[string]list
	Servers        []server
	State, Problem string
	Shown          *look
	Up, Gone       *time.Time
	Created        time.Time
}

// begun reports whether there is something to finish.
func (r row) begun() bool { return r.State == waiting || r.State == expects }

// made reports whether the guest was there once. A new one has no identity yet, and a
// machine without an identifier never has one.
func (r row) made() bool { return r.Identity != "" || r.Up != nil }

// look is how a guest was when the job saw it last. A list of many guests goes by it.
type look struct {
	State    string   `json:"state"`
	Spoofing string   `json:"spoofing"` // how each protection is
	Outbound string   `json:"outbound"`
	Problems []string `json:"problems,omitempty"`
	Changes  []string `json:"changes,omitempty"` // while walls rest
}

// switched is what was switched on in Proxmox for a wall, with the value before:
// nil for an option that was not set.
type switched struct {
	Options map[string]any `json:"options,omitempty"`
	Cards   []string       `json:"cards,omitempty"`
}

// list is what a card may use, as it was written last.
type list struct {
	Bridge  string         `json:"bridge"`
	Subnet  string         `json:"subnet,omitempty"` // of a managed network
	How     string         `json:"how"`
	Entries []netip.Prefix `json:"entries"`
	// Old are entries among them that go once the guest was started anew.
	Old []old `json:"old,omitempty"`
	// Still is what goes now. Until that is done the card may use it, and nobody
	// else gets it.
	Still []old `json:"still,omitempty"`
}

type old struct {
	Net    netip.Prefix `json:"net"`
	Subnet string       `json:"subnet,omitempty"` // of the network it is used in
	Since  time.Time    `json:"since"`
}

func (l list) covers(ip netip.Addr) bool { return covers(l.Entries, ip) }

// in reports whether a list has something of a network.
func (l list) in(subnet string) bool {
	return l.Subnet == subnet || slices.ContainsFunc(l.Old, func(o old) bool { return o.Subnet == subnet })
}

const rowColumns = `connection_id, vmid, kind, name, identity, spoofing, blocked, dns, allowed, switched, agreed, lists, servers, state, problem, shown, up_at, gone_at, created_at FROM guest_walls `

func scanRow(r pgx.CollectableRow) (w row, err error) {
	return w, r.Scan(&w.Connection, &w.VMID, &w.Kind, &w.Name, &w.Identity, &w.Spoofing, &w.Blocked, &w.DNS, &w.Allowed, &w.Switched, &w.Agreed, &w.Lists, &w.Servers, &w.State, &w.Problem, &w.Shown, &w.Up, &w.Gone, &w.Created)
}

func rowsOf(ctx context.Context, db authz.Querier, where string, args ...any) ([]row, error) {
	rows, err := db.Query(ctx, `SELECT `+rowColumns+where, args...)
	if err != nil {
		return nil, fmt.Errorf("read the walls of guests: %w", err)
	}
	all, err := pgx.CollectRows(rows, scanRow)
	if err != nil {
		return nil, fmt.Errorf("read the walls of guests: %w", err)
	}
	return all, nil
}

// rowOf returns the row of a guest, or nil.
func rowOf(ctx context.Context, db authz.Querier, g Guest) (*row, error) {
	all, err := rowsOf(ctx, db, `WHERE connection_id = $1 AND vmid = $2`, g.Conn.ID, g.VMID)
	if err != nil || len(all) == 0 {
		return nil, err
	}
	return &all[0], nil
}

// claimsOf returns what is needed at the cards of a guest, and what others need
// in some networks. A guest that was deleted needs nothing any more.
func claimsOf(ctx context.Context, db authz.Querier, g Guest, subnets []string) ([]claim, error) {
	rows, err := db.Query(ctx, `SELECT a.connection_id, a.vmid, a.card, coalesce(a.subnet_id, ''), a.who_kind, a.who_id, a.note, coalesce(a.address, '')
		FROM guest_wall_addresses a JOIN guest_walls w USING (connection_id, vmid)
		WHERE a.connection_id = $1 AND a.vmid = $2 OR a.subnet_id = ANY($3) AND w.gone_at IS NULL ORDER BY a.created_at, a.id`, g.Conn.ID, g.VMID, subnets)
	if err != nil {
		return nil, fmt.Errorf("read the extra addresses of guests: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (c claim, err error) {
		var address string
		if err = r.Scan(&c.Connection, &c.VMID, &c.Card, &c.Subnet, &c.Who.Kind, &c.Who.ID, &c.Note, &address); err == nil && address != "" {
			c.Net, err = netip.ParsePrefix(address)
		}
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the extra addresses of guests: %w", err)
	}
	return all, nil
}

// errTaken means that another guest has the address of a configuration.
var errTaken = errors.New("another guest has this address")

// claimOwn stores the address in the configuration of a card, so that nobody else
// gets it. created is false when it was stored before.
func claimOwn(ctx context.Context, db *pgxpool.Pool, g Guest, card, subnet string, ip netip.Addr) (created bool, err error) {
	// The row of a guest that was deleted stays until its number is free.
	if _, err := db.Exec(ctx, `DELETE FROM guest_wall_addresses a USING guest_walls w WHERE w.connection_id = a.connection_id AND w.vmid = a.vmid AND w.gone_at IS NOT NULL
		AND a.subnet_id = $1 AND a.address = $2 AND a.who_kind = '`+Itself+`'`, subnet, only(ip).String()); err != nil {
		return false, fmt.Errorf("take the address of a deleted guest: %w", err)
	}
	tag, err := db.Exec(ctx, `INSERT INTO guest_wall_addresses (id, connection_id, vmid, card, address, subnet_id, who_kind, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, '`+Itself+`', $7) ON CONFLICT DO NOTHING`, ids.UUID(), g.Conn.ID, g.VMID, card, only(ip).String(), subnet, now())
	if err != nil {
		return false, fmt.Errorf("store the address of a guest: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return true, nil
	}
	var mine bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM guest_wall_addresses WHERE connection_id = $1 AND vmid = $2 AND subnet_id = $3 AND address = $4)`,
		g.Conn.ID, g.VMID, subnet, only(ip).String()).Scan(&mine); err != nil {
		return false, fmt.Errorf("store the address of a guest: %w", err)
	}
	if !mine {
		return false, errTaken
	}
	return false, nil
}
