package publicips

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// This file shows a tenant its addresses.

// The states of an address without a card. A card has its own, see public_ip_cards.
const (
	isHeld  = "held"
	rests   = "resting"
	isOver  = "over" // its rest too, so that it is only history
	stateOf = `CASE WHEN i.given_back_at IS NULL THEN coalesce((SELECT state FROM public_ip_cards c WHERE c.ip_id = i.id ORDER BY c.created_at LIMIT 1), '` + isHeld + `')
		WHEN i.busy AND i.rest_until > $1 THEN '` + rests + `' ELSE '` + isOver + `' END`
)

// address is one that a virtual datacenter has, as its tenant sees it.
type address struct {
	ID       string    `json:"id"`
	Address  string    `json:"address"`
	Pool     string    `json:"pool"`
	PoolName string    `json:"poolName"`
	Note     string    `json:"note"`
	State    string    `json:"state"`
	Guest    *string   `json:"guest"` // its name
	On       *place    `json:"on"`
	Holder   *string   `json:"holder"` // a part of ProxCenter that has it, by its name
	Way      *string   `json:"way"`
	Open     []Opening `json:"open"`
	AlsoOpen []string  `json:"alsoOpen"` // rules of others that let something in too
	Effects  []string  `json:"effects"`  // what the tenant still has to know
	ByHand   *manual   `json:"byHand"`
	Problems []string  `json:"problems"`
	TakenAt  web.Time  `json:"takenAt"`
	Rests    *web.Time `json:"restsUntil"` // once it was given back

	owner, ownerID string
	plugged        *time.Time
}

// place is the card that has an address.
type place struct {
	Type string `json:"type"`
	Node string `json:"node"`
	VMID int    `json:"vmid"`
	Card string `json:"card"`
}

// manual is what a tenant types into a guest that takes nothing from its settings.
type manual struct {
	Address string   `json:"address"`
	Prefix  int      `json:"prefix"`
	Gateway string   `json:"gateway"`
	DNS     []string `json:"dns"`
	MAC     string   `json:"mac"`
	Lines   []string `json:"lines"` // for Linux, when the guest keeps its own way out
}

// typed is what a tenant types in for an address in a network. With a way out of its own
// a guest needs a routing table for what comes from this address. The lines find the card
// by its hardware address, because every system names it in its own way.
func typed(address, way, cidr, gateway string, dns []string, mac string) (*manual, error) {
	net, err := netip.ParsePrefix(cidr)
	m := &manual{Address: address, Prefix: net.Bits(), Gateway: gateway, DNS: append([]string{}, dns...), MAC: mac, Lines: []string{}}
	if way == byOwn {
		const table = "7743" // any number that no system uses by itself
		m.Lines = []string{
			`card=$(ip -br link | awk -F'[@ ]' '/` + strings.ToLower(mac) + `/ {print $1}')`,
			"ip route replace " + net.String() + ` dev "$card" src ` + address + " table " + table,
			"ip route replace default via " + gateway + ` dev "$card" table ` + table,
			"ip rule add from " + address + " table " + table,
		}
	}
	return m, err
}

// addressesOf lists the addresses of a virtual datacenter, also those that rest. id is
// "" for all. The machines of an owner are not for its tenant to see.
func addressesOf(ctx context.Context, db authz.Querier, vdc, id string) ([]address, error) {
	rows, err := db.Query(ctx, `SELECT i.id, i.address, i.pool_id, i.pool_name, i.note, `+stateOf+`, i.taken_at, CASE WHEN i.given_back_at IS NOT NULL THEN i.rest_until END,
			i.owner_kind, i.owner_id, CASE WHEN i.owner_kind = '' THEN i.open ELSE '[]' END, i.problem, i.mac, coalesce(p.cidr, ''), coalesce(p.gateway, ''), p.dns,
			c.id IS NOT NULL, c.name, c.way, coalesce(c.kind, ''), coalesce(c.node, ''), coalesce(c.vmid, 0), coalesce(c.card, ''), coalesce(c.effects, '{}'), coalesce(c.also_open, '{}'), coalesce(c.problem, ''), c.plugged_at
		FROM public_ips i LEFT JOIN public_ip_pools p ON p.id = i.pool_id LEFT JOIN public_ip_cards c ON c.ip_id = i.id AND NOT c.owned
		WHERE i.vdc_id = $2 AND $3 IN ('', i.id) AND i.busy AND (i.given_back_at IS NULL OR i.rest_until > $1) ORDER BY i.address::inet`, now(), vdc, id)
	if err != nil {
		return nil, fmt.Errorf("read the addresses of a virtual datacenter: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (a address, err error) {
		var (
			problems           [2]string
			mac, cidr, gateway string
			dns                []string
			onGuest            bool
			on                 place
		)
		if err := row.Scan(&a.ID, &a.Address, &a.Pool, &a.PoolName, &a.Note, &a.State, &a.TakenAt, &a.Rests, &a.owner, &a.ownerID, &a.Open, &problems[0], &mac, &cidr, &gateway, &dns,
			&onGuest, &a.Guest, &a.Way, &on.Type, &on.Node, &on.VMID, &on.Card, &a.Effects, &a.AlsoOpen, &problems[1], &a.plugged); err != nil {
			return a, err
		}
		a.Problems = slices.DeleteFunc(append([]string{}, problems[:]...), func(text string) bool { return text == "" })
		if onGuest {
			a.On = &on
		}
		if onGuest && cidr != "" && (slices.Contains(a.Effects, byHand) || *a.Way == byOwn) {
			a.ByHand, err = typed(a.Address, *a.Way, cidr, gateway, dns, mac)
		}
		return a, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the addresses of a virtual datacenter: %w", err)
	}
	for i := range all {
		if err := all[i].named(ctx, db); err != nil {
			return nil, err
		}
	}
	return append([]address{}, all...), nil
}

// owners has a query for each kind of owner. It returns the name of one by its id.
var owners = map[string]string{}

// Named says how an owner of one kind is called: the query returns the name of the one
// with the id $1. Call it from an init function.
func Named(kind, sql string) { owners[kind] = sql }

func (a *address) named(ctx context.Context, db authz.Querier) error {
	if a.owner == "" || a.Rests != nil {
		return nil
	}
	name := a.owner
	if sql := owners[a.owner]; sql != "" {
		rows, err := db.Query(ctx, sql, a.ownerID)
		if err != nil {
			return fmt.Errorf("look up who has a public address: %w", err)
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("look up who has a public address: %w", err)
		}
		if len(names) > 0 {
			name = names[0]
		}
	}
	a.Holder = &name
	return nil
}

var errNoAddress = refuse(http.StatusNotFound, "NOT_FOUND", "There is no such public address")

func addressByID(ctx context.Context, db authz.Querier, vdc, id string) (address, error) {
	all, err := addressesOf(ctx, db, vdc, id)
	if err == nil && (id == "" || len(all) == 0) {
		err = errNoAddress
	}
	if err != nil {
		return address{}, err
	}
	return all[0], nil
}

const (
	asLastSeen = "The cluster does not answer now, so this is as it was seen last."
	hasLeft    = "The guest is not in this virtual datacenter any more."
	askThem    = " Ask the provider to take the address off."
)

// today looks how the guests with some addresses are now. It asks for all guests once,
// and for the rules of a guest only when there is a single address.
func (e *engine) today(ctx context.Context, v vdc.Place, all []address) {
	if !slices.ContainsFunc(all, func(a address) bool { return a.On != nil }) {
		return
	}
	ctx, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	conn, err := connection(ctx, e.Kit, v.Connection)
	var rows []object
	if err == nil {
		rows, err = proxmox.Get[[]object](ctx, e.Proxmox, conn, "/cluster/resources?type=vm")
	}
	for i := range all {
		a := &all[i]
		at := slices.IndexFunc(rows, func(r object) bool {
			n, ok := loose.Whole(r["vmid"])
			return a.On != nil && ok && n == a.On.VMID && word(r["type"]) == a.On.Type
		})
		if a.On == nil || err == nil && at < 0 {
			continue // who is not in the list may be there all the same
		}
		if err != nil {
			a.Problems = append(a.Problems, asLastSeen)
			continue
		}
		row := rows[at]
		if word(row["pool"]) != v.Pool {
			// It may be somebody else's by now, so nothing more is said about it.
			a.Problems = append(a.Problems, hasLeft+askThem)
			continue
		}
		a.On.Node = word(row["node"])
		if name := word(row["name"]); name != "" {
			a.Guest = &name
		}
		up, _ := loose.Numeric(row["uptime"])
		if since := time.Now().Add(-time.Duration(up) * time.Second); row["status"] == "running" && a.plugged != nil && since.After(a.plugged.Add(slack)) {
			a.Effects = slices.DeleteFunc(a.Effects, func(code string) bool { return code == needsRestart || code == newHostKeys })
		}
		if len(all) > 1 || a.State != attached {
			continue
		}
		w := &work{engine: e, conn: conn, plug: plug{Kind: a.On.Type, Node: a.On.Node, VMID: a.On.VMID, Card: a.On.Card}}
		rules, err := w.rules(ctx)
		if err != nil {
			a.Problems = append(a.Problems, asLastSeen)
			continue
		}
		known := slices.ContainsFunc(a.Problems, func(text string) bool { return strings.HasPrefix(text, noClosing) })
		if a.AlsoOpen = w.alsoOpen(rules); w.closedAt(rules) < 0 && !known {
			a.Problems = append(a.Problems, noClosing+a.On.Card+" is missing in the firewall of the guest. Put the address on the guest "+strconv.Itoa(a.On.VMID)+" again.")
		}
	}
}

// slack is what the uptime of a guest may be wrong by. Proxmox counts whole seconds.
const slack = 3 * time.Second

// offer is a pool that a virtual datacenter may use. It does not say how many addresses
// are left, because that is the business of the provider.
type offer struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Free bool   `json:"free"`
	Most int    `json:"most"`
	Used int    `json:"used"`
}

func offers(ctx context.Context, db authz.Querier, vdc string) ([]offer, error) {
	out := []offer{}
	all, err := pools(ctx, db, `JOIN public_ip_grants g ON g.pool_id = p.id WHERE g.vdc_id = $1 ORDER BY p.name`, vdc)
	if err != nil {
		return nil, err
	}
	for _, p := range all {
		o := offer{ID: p.ID, Name: p.Name}
		if err := db.QueryRow(ctx, `SELECT g.most, (SELECT count(*) FROM public_ips i WHERE i.pool_id = g.pool_id AND i.vdc_id = g.vdc_id AND `+counted+`) FROM public_ip_grants g WHERE g.pool_id = $2 AND g.vdc_id = $3`,
			now(), p.ID, vdc).Scan(&o.Most, &o.Used); err != nil {
			return nil, err
		}
		if p.fresh() {
			taken, err := p.holdings(ctx, db)
			if err != nil {
				return nil, err
			}
			_, o.Free = p.pick(taken, vdc)
		}
		out = append(out, o)
	}
	return out, nil
}

func (e *engine) list(c *api.Call, v vdc.Place) error {
	may, err := offers(c.Context(), c.DB, v.ID)
	if err != nil {
		return err
	}
	has, err := addressesOf(c.Context(), c.DB, v.ID, "")
	if err != nil {
		return err
	}
	told, err := notices(c.Context(), c.DB, v)
	if err != nil {
		return err
	}
	e.today(c.Context(), v, has)
	return c.JSON(http.StatusOK, data{object{"pools": may, "addresses": has, "notes": told}})
}

func (e *engine) show(c *api.Call, v vdc.Place) error {
	return e.answer(c, v, c.Param("ipId"))
}

func (e *engine) answer(c *api.Call, v vdc.Place, id string) error {
	all, err := addressesOf(c.Context(), c.DB, v.ID, id)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return errNoAddress
	}
	e.today(c.Context(), v, all)
	return c.JSON(http.StatusOK, data{all[0]})
}
