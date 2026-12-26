package publicips

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/database"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
)

const (
	restsFor     = 24       // hours, unless the provider says so
	restsAtMost  = 365 * 24 // hours
	mostReserved = 256
	mostDNS      = 3 // as many as a system asks
	widest       = 16
	narrowest    = 30
	highestVLAN  = 4094
)

var (
	nameForm    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$`)
	networkForm = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,14}$`) // of a bridge in Linux
)

// settings are what the provider says about a pool.
type settings struct {
	Name       string       `json:"name"`
	Connection string       `json:"connectionId"`
	Network    string       `json:"network"`
	VLAN       *int         `json:"vlan"`
	CIDR       netip.Prefix `json:"cidr"`
	Gateway    netip.Addr   `json:"gateway"`
	First      netip.Addr   `json:"first"`
	Last       netip.Addr   `json:"last"`
	Reserved   []netip.Addr `json:"reserved"`
	DNS        []netip.Addr `json:"dns"`
	RestHours  *int         `json:"restHours"`
}

// unfit are networks no guest can have an address of.
var unfit = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/3")}

// check brings the settings into order, or says what is wrong with them.
func (s *settings) check() error {
	s.Name = strings.TrimSpace(s.Name)
	if s.RestHours == nil {
		hours := restsFor
		s.RestHours = &hours
	}
	for _, list := range []*[]netip.Addr{&s.Reserved, &s.DNS} {
		if *list == nil {
			*list = []netip.Addr{}
		}
	}
	slices.SortFunc(s.Reserved, netip.Addr.Compare)
	s.Reserved = slices.Compact(s.Reserved)
	inside := func(a netip.Addr) bool { return s.CIDR.Contains(a) }
	for _, rule := range []struct {
		ok          bool
		field, text string
	}{
		{nameForm.MatchString(s.Name), "name", "A pool needs a name of up to 63 letters, digits, spaces, dots, lines and underscores"},
		{s.Connection != "", "connectionId", "Name a cluster"},
		{networkForm.MatchString(s.Network), "network", "Name a bridge or a VNet of the cluster"},
		{s.VLAN == nil || *s.VLAN >= 1 && *s.VLAN <= highestVLAN, "vlan", "A VLAN is a number from 1 to 4094"},
		{s.CIDR.IsValid() && s.CIDR.Addr().Is4() && s.CIDR == s.CIDR.Masked(), "cidr", "Write the network as 203.0.113.0/24. Only IPv4 is possible"},
		{s.CIDR.Bits() >= widest && s.CIDR.Bits() <= narrowest, "cidr", "A network has a prefix from /16 to /30"},
		{!slices.ContainsFunc(unfit, s.CIDR.Overlaps), "cidr", "No guest can have an address of this network"},
		{inside(s.Gateway) && !s.isEnd(s.Gateway), "gateway", "The gateway is an address of the network, and neither its first nor its last one"},
		{inside(s.First) && inside(s.Last) && !s.Last.Less(s.First), "first", "The first and the last address for tenants are in the network, in this order"},
		{len(s.Reserved) <= mostReserved && !slices.ContainsFunc(s.Reserved, func(a netip.Addr) bool { return !inside(a) }), "reserved", "Up to 256 addresses of the network can be reserved"},
		{len(s.DNS) <= mostDNS && !slices.ContainsFunc(s.DNS, func(a netip.Addr) bool { return !a.Is4() || a.IsUnspecified() }), "dns", "Name up to three DNS servers by their IPv4 addresses"},
		{*s.RestHours >= 0 && *s.RestHours <= restsAtMost, "restHours", "An address rests between 0 hours and a year"},
	} {
		if !rule.ok {
			return wrong(rule.field, rule.text)
		}
	}
	return nil
}

// isEnd reports whether an address is the first or the last one of the network, which
// no system can have.
func (s *settings) isEnd(a netip.Addr) bool { return a == s.CIDR.Addr() || !s.CIDR.Contains(a.Next()) }

func (s *settings) vlan() int {
	if s.VLAN == nil {
		return 0
	}
	return *s.VLAN
}

func readSettings(c *api.Call) (settings, error) {
	var s settings
	if err := c.DecodeStrict(&s); err != nil {
		return s, err
	}
	return s, s.check()
}

// pool is a row. What stands behind its network is as the last look found it.
type pool struct {
	settings
	ID        string
	Behind    held.Network
	LookedAt  *time.Time
	MissingOn []string
	Found     []finding
	Strays    []finding // cards on its network that did not come from here
	Problem   string
	Updated   time.Time
}

const poolColumns = `p.id, p.name, p.connection_id, p.network, p.vlan, p.bridge, p.tag, p.vnets, p.cidr, p.gateway, p.first, p.last, p.reserved, p.dns, p.rest_hours, p.looked_at, p.missing_on, p.found, p.strays, p.problem, p.updated_at`

// pools reads the pools that what follows the table in a query leaves.
func pools(ctx context.Context, db authz.Querier, rest string, args ...any) ([]pool, error) {
	rows, err := db.Query(ctx, `SELECT `+poolColumns+` FROM public_ip_pools p `+rest, args...)
	if err != nil {
		return nil, fmt.Errorf("read the pools of public addresses: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (p pool, err error) {
		var cidr, gateway, first, last string
		var reserved, dns []string
		if err := row.Scan(&p.ID, &p.Name, &p.Connection, &p.Network, &p.VLAN, &p.Behind.Bridge, &p.Behind.VLAN, &p.Behind.VNets, &cidr, &gateway, &first, &last, &reserved, &dns, &p.RestHours, &p.LookedAt, &p.MissingOn, &p.Found, &p.Strays, &p.Problem, &p.Updated); err != nil {
			return p, err
		}
		p.Behind.Pool, p.Behind.Name = p.Name, p.Network
		if p.CIDR, err = netip.ParsePrefix(cidr); err != nil {
			return p, err
		}
		for _, a := range []struct {
			to   *netip.Addr
			text string
		}{{&p.Gateway, gateway}, {&p.First, first}, {&p.Last, last}} {
			if *a.to, err = netip.ParseAddr(a.text); err != nil {
				return p, err
			}
		}
		if p.Reserved, err = addresses(reserved); err == nil {
			p.DNS, err = addresses(dns)
		}
		return p, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the pools of public addresses: %w", err)
	}
	return all, nil
}

func addresses(all []string) ([]netip.Addr, error) {
	out := []netip.Addr{}
	for _, text := range all {
		a, err := netip.ParseAddr(text)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func texts(all []netip.Addr) []string {
	out := []string{}
	for _, a := range all {
		out = append(out, a.String())
	}
	return out
}

var errNoPool = refuse(http.StatusNotFound, "NOT_FOUND", "There is no such pool of public addresses")

// poolByID finds a pool. lock is "" or how its row is locked, such as " FOR UPDATE".
func poolByID(ctx context.Context, db authz.Querier, id, lock string) (pool, error) {
	all, err := pools(ctx, db, `WHERE p.id = $1`+lock, id)
	if err == nil && len(all) == 0 {
		err = errNoPool
	}
	if err != nil {
		return pool{}, err
	}
	return all[0], nil
}

// write stores the settings of a pool. Until the next look nobody can say who uses its
// addresses when they are others than before.
func (p *pool) write(ctx context.Context, tx pgx.Tx, by string) error {
	_, err := tx.Exec(ctx, `INSERT INTO public_ip_pools (id, name, connection_id, network, vlan, bridge, tag, vnets, cidr, gateway, first, last, reserved, dns, rest_hours, looked_at, missing_on, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, nullif($18, ''), $19, $19)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, network = excluded.network, vlan = excluded.vlan, bridge = excluded.bridge, tag = excluded.tag, vnets = excluded.vnets, cidr = excluded.cidr, gateway = excluded.gateway,
			first = excluded.first, last = excluded.last, reserved = excluded.reserved, dns = excluded.dns, rest_hours = excluded.rest_hours, looked_at = excluded.looked_at, missing_on = excluded.missing_on, updated_at = excluded.updated_at`,
		p.ID, p.Name, p.Connection, p.Network, p.VLAN, p.Behind.Bridge, p.Behind.VLAN, p.Behind.VNets, p.CIDR.String(), p.Gateway.String(), p.First.String(), p.Last.String(), texts(p.Reserved), texts(p.DNS), p.RestHours, p.LookedAt, append([]string{}, p.MissingOn...), by, p.Updated)
	if database.Duplicate(err) {
		return refuse(http.StatusConflict, "NAME_TAKEN", "Another pool has this name")
	}
	return err
}

// overlaps refuses addresses that another pool has, also one on another cluster.
func (p *pool) overlaps(ctx context.Context, db authz.Querier) error {
	var name string
	err := db.QueryRow(ctx, `SELECT name FROM public_ip_pools WHERE id <> $1 AND first::inet <= $3::text::inet AND last::inet >= $2::text::inet ORDER BY name LIMIT 1`, p.ID, p.First.String(), p.Last.String()).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return refuse(http.StatusConflict, "PUBLIC_IP_OVERLAP", `Some of these addresses belong to the pool "`+name+`". An address can be in one pool only, also on another cluster`)
}

// changed tells the log about a change of a pool.
func changed(c *api.Call, tx pgx.Tx, action string, p pool, details object) error {
	_, err := c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: action, Category: "sdn", ResourceType: "public_ip_pool", ResourceID: p.ID, ResourceName: p.Name, Details: details})
	return err
}

func (p *pool) details() object {
	return object{"connectionId": p.Connection, "network": p.Network, "vlan": p.VLAN, "cidr": p.CIDR, "gateway": p.Gateway, "first": p.First, "last": p.Last, "reserved": p.Reserved, "dns": p.DNS, "restHours": p.RestHours}
}

func author(c *api.Call) string {
	if c.Caller.Kind == principal.Session {
		return c.Caller.UserID
	}
	return ""
}

func createPool(c *api.Call) error {
	s, err := readSettings(c)
	if err != nil {
		return err
	}
	c.R = c.R.WithContext(context.WithoutCancel(c.Context()))
	ctx := c.Context()
	var offered bool
	if err := c.DB.QueryRow(ctx, `SELECT EXISTS (SELECT FROM provider_connections WHERE connection_id = $1)`, s.Connection).Scan(&offered); err != nil {
		return err
	}
	if !offered {
		return wrong("connectionId", "Name a cluster of the provider. Virtual datacenters are only there")
	}
	p := pool{ID: ids.UUID(), settings: s, Updated: now()}
	if err := p.place(ctx, c.Kit); err != nil {
		return err
	}
	if err := vdcnet.Alone(ctx, c.Kit, func() error {
		return c.Tx(func(tx pgx.Tx) error {
			if err := apart(ctx, tx, p.Connection, p.Behind); err != nil {
				return err
			}
			if err := p.overlaps(ctx, tx); err != nil {
				return err
			}
			if err := p.write(ctx, tx, author(c)); err != nil {
				return err
			}
			return changed(c, tx, "create", p, p.details())
		})
	}); err != nil {
		return err
	}
	return lookAndAnswer(c, http.StatusCreated, p.ID)
}

// lookAndAnswer looks at the cluster of a pool that was saved. When that fails, the pool
// says why, and gives out nothing until a look succeeds.
func lookAndAnswer(c *api.Call, status int, id string) error {
	if err := lookAt(c.Context(), c.Kit, id); err != nil {
		c.Log.Error("cannot look at the cluster of a pool of public addresses", "pool", id, "error", err)
	}
	return answerPool(c, status, id)
}

var errChanged = refuse(http.StatusConflict, "CHANGED", "Somebody else changed this pool since you opened it. Close it without saving, and open it again.")

// changePool stores all settings of a pool anew. The caller names the time of the change
// that it has seen, so that nobody undoes what somebody else did meanwhile.
func changePool(c *api.Call) error {
	var in struct {
		settings
		Updated time.Time `json:"updatedAt"`
	}
	if err := c.DecodeStrict(&in); err != nil {
		return err
	}
	if err := in.check(); err != nil {
		return err
	}
	if in.Updated.IsZero() {
		return wrong("updatedAt", "Name updatedAt as it was when you read the pool")
	}
	s := in.settings
	c.R = c.R.WithContext(context.WithoutCancel(c.Context()))
	ctx := c.Context()
	old, err := poolByID(ctx, c.DB, c.Param("id"), "")
	if err != nil {
		return err
	}
	if !in.Updated.Equal(old.Updated) {
		return errChanged
	}
	if s.Connection != old.Connection {
		return wrong("connectionId", "A pool stays on its cluster")
	}
	p := old
	p.settings, p.Updated = s, now()
	moved := s.Network != old.Network || s.vlan() != old.vlan()
	if moved {
		if err := p.place(ctx, c.Kit); err != nil {
			return err
		}
	}
	if moved || s.CIDR != old.CIDR || s.First != old.First || s.Last != old.Last {
		p.LookedAt = nil
	}
	if err := vdcnet.Alone(ctx, c.Kit, func() error {
		return c.Tx(func(tx pgx.Tx) error {
			is, err := poolByID(ctx, tx, p.ID, " FOR UPDATE")
			if err != nil {
				return err
			}
			if !is.Updated.Equal(old.Updated) {
				return errChanged
			}
			if err := p.keeps(ctx, tx, old); err != nil {
				return err
			}
			if moved {
				if err := apart(ctx, tx, p.Connection, p.Behind); err != nil {
					return err
				}
			}
			if err := p.overlaps(ctx, tx); err != nil {
				return err
			}
			if err := p.write(ctx, tx, ""); err != nil {
				return err
			}
			return changed(c, tx, "update", p, object{"from": old.details(), "to": p.details()})
		})
	}); err != nil {
		return err
	}
	return lookAndAnswer(c, http.StatusOK, p.ID)
}

// keeps refuses a change that the guests with an address of the pool would not
// survive.
func (p *pool) keeps(ctx context.Context, tx pgx.Tx, old pool) error {
	taken, err := takenOf(ctx, tx, p.ID, "")
	if err != nil || len(taken) == 0 {
		return err
	}
	if p.Network != old.Network || p.vlan() != old.vlan() || p.CIDR != old.CIDR || p.Gateway != old.Gateway {
		return inUse("The network, its VLAN and the gateway cannot change", taken)
	}
	var outside []string
	for _, text := range taken {
		if a, err := netip.ParseAddr(text); err != nil || a.Less(p.First) || p.Last.Less(a) {
			outside = append(outside, text)
		}
	}
	if len(outside) > 0 {
		return inUse("The range cannot leave out an address that is taken", outside)
	}
	return nil
}

// takenOf lists the addresses of a pool that somebody has, those of one virtual
// datacenter or of all.
func takenOf(ctx context.Context, db authz.Querier, pool, vdc string) ([]string, error) {
	rows, err := db.Query(ctx, `SELECT address FROM public_ips WHERE pool_id = $1 AND $2 IN ('', vdc_id) AND given_back_at IS NULL ORDER BY address::inet`, pool, vdc)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func inUse(what string, taken []string) error {
	return &api.Refusal{Status: http.StatusConflict, Body: object{"error": what + ": " + vdc.Shortened(taken) + ".", "code": "IN_USE", "uses": map[string][]string{"publicIps": taken}}}
}

// removePool deletes a pool that nobody has an address of. An address that rests goes
// on resting, also for a new pool with the same range.
func removePool(c *api.Call) error {
	err := c.Tx(func(tx pgx.Tx) error {
		p, err := poolByID(c.Context(), tx, c.Param("id"), " FOR UPDATE")
		if err != nil {
			return err
		}
		taken, err := takenOf(c.Context(), tx, p.ID, "")
		if err != nil {
			return err
		}
		if len(taken) > 0 {
			return inUse("The pool cannot be deleted while somebody has its addresses", taken)
		}
		if _, err := tx.Exec(c.Context(), `DELETE FROM public_ip_pools WHERE id = $1`, p.ID); err != nil {
			return err
		}
		return changed(c, tx, "delete", p, p.details())
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{object{"id": c.Param("id")}})
}
