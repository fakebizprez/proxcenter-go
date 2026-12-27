package publicips

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/database"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	// goodFor is how long nothing else is known about the addresses of a pool after a
	// look. After that nobody gets one.
	goodFor     = 24 * time.Hour
	longestNote = 200
)

// fresh reports whether the last look at the cluster is young enough.
func (p *pool) fresh() bool { return p.LookedAt != nil && now().Sub(*p.LookedAt) < goodFor }

// pick chooses the address for whoever has no wish: one of its own that rests, or else
// the lowest free one.
func (p *pool) pick(taken map[netip.Addr]holding, vdc string) (netip.Addr, bool) {
	closed := p.closed()
	var own netip.Addr
	for a, h := range taken {
		if h.VDC == vdc && h.Rests != nil && !closed[a] && (!own.IsValid() || a.Less(own)) {
			own = a
		}
	}
	if own.IsValid() {
		return own, true
	}
	for a := range p.free(taken) {
		return a, true
	}
	return netip.Addr{}, false
}

// wish is what somebody asks for. Without an address any will do.
type wish struct {
	VDC, Pool string
	IP        netip.Addr
	Note, By  string
}

// The refusals. None says who has an address, or why nobody gets it.
var (
	errNotNow  = refuse(http.StatusServiceUnavailable, "PUBLIC_IP_PAUSED", "No public address can be taken at the moment. Ask the provider.")
	errNoneFor = refuse(http.StatusConflict, "PUBLIC_IP_NONE_LEFT", "There is no public address left. Ask the provider.")
	errNotFree = refuse(http.StatusConflict, "PUBLIC_IP_NOT_FREE", "This address is not available. Take another one, or let one be chosen.")
)

// take gives an address to a virtual datacenter. It asks no cluster: the pool is locked,
// so that two never count at the same time, and the index is the last guard. It returns
// the id of the new row.
func take(ctx context.Context, tx pgx.Tx, w wish) (id string, err error) {
	var tenant, tenantName, name string
	err = tx.QueryRow(ctx, `SELECT v.name, t.id, t.name FROM vdcs v JOIN tenants t ON t.id = v.tenant_id WHERE v.id = $1 FOR KEY SHARE OF v`, w.VDC).Scan(&name, &tenant, &tenantName)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", refuse(http.StatusNotFound, "NOT_FOUND", "vDC not found")
	}
	if err != nil {
		return "", err
	}
	p, err := poolByID(ctx, tx, w.Pool, " FOR UPDATE")
	if err != nil {
		return "", err
	}
	var most int
	err = tx.QueryRow(ctx, `SELECT most FROM public_ip_grants WHERE pool_id = $1 AND vdc_id = $2 FOR SHARE`, p.ID, w.VDC).Scan(&most)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errNoPool
	}
	if err != nil {
		return "", err
	}
	if !p.fresh() {
		return "", errNotNow
	}
	at := now()
	// Those whose rest is over. Ranges do not overlap, so nobody else waits for these rows.
	if _, err := tx.Exec(ctx, `UPDATE public_ips SET busy = false WHERE id IN (SELECT id FROM public_ips WHERE busy AND given_back_at IS NOT NULL AND rest_until <= $1 AND address::inet BETWEEN $2::text::inet AND $3::text::inet ORDER BY id FOR UPDATE)`,
		at, p.First.String(), p.Last.String()); err != nil {
		return "", err
	}
	taken, err := p.holdings(ctx, tx)
	if err != nil {
		return "", err
	}
	ip := w.IP
	if !ip.IsValid() {
		var some bool
		if ip, some = p.pick(taken, w.VDC); !some {
			return "", cmp.Or(p.full(ctx, tx, w.VDC, most, holding{}), errNoneFor)
		}
	}
	was := taken[ip]
	if !p.has(ip) || p.isEnd(ip) || p.closed()[ip] || was.ID != "" && (was.VDC != w.VDC || was.Rests == nil) {
		return "", errNotFree
	}
	if err := p.full(ctx, tx, w.VDC, most, was); err != nil {
		return "", err
	}
	mac := cmp.Or(was.MAC, ipam.NewMAC())
	if was.ID != "" { // back from its rest
		if _, err := tx.Exec(ctx, `UPDATE public_ips SET busy = false, rest_until = $2 WHERE id = $1`, was.ID, at); err != nil {
			return "", err
		}
	}
	id = ids.UUID()
	_, err = tx.Exec(ctx, `INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, note, taken_at, taken_by, busy) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, nullif($12, ''), true)`,
		id, ip.String(), p.ID, p.Name, w.VDC, name, tenant, tenantName, mac, w.Note, at, w.By)
	if database.Duplicate(err) {
		return "", errNotFree
	}
	return id, err
}

// full refuses when a virtual datacenter has all addresses it may have. again is one of
// its own that it takes back from its rest, which counts already.
func (p *pool) full(ctx context.Context, tx pgx.Tx, vdc string, most int, again holding) error {
	var (
		used  int
		until *time.Time
	)
	if err := tx.QueryRow(ctx, `SELECT count(*), min(rest_until) FILTER (WHERE given_back_at IS NOT NULL) FROM public_ips WHERE pool_id = $2 AND vdc_id = $3 AND id <> $4 AND `+counted, now(), p.ID, vdc, again.ID).Scan(&used, &until); err != nil {
		return err
	}
	if used < most {
		return nil
	}
	text := fmt.Sprintf("This virtual datacenter may have %d addresses of this pool, and has them all.", most)
	if most == 1 {
		text = "This virtual datacenter may have one address of this pool, and has it."
	}
	body := object{"code": "PUBLIC_IP_LIMIT", "most": most, "used": used}
	if until != nil && used == most { // otherwise the end of one rest does not help
		text += " One that was given back still counts until " + until.Format("2006-01-02 15:04") + " UTC. You can take it back."
		body["until"] = shown(until)
	}
	body["error"] = text
	return &api.Refusal{Status: http.StatusConflict, Body: body}
}

// noted checks a note of a tenant.
func noted(text string) error {
	for _, r := range text {
		if unicode.IsControl(r) {
			return wrong("note", "A note is one line of text")
		}
	}
	if !utf8.ValidString(text) || utf8.RuneCountInString(text) > longestNote {
		return wrong("note", "A note has up to 200 characters")
	}
	return nil
}

func logged(c *api.Call, tx pgx.Tx, action string, a address, v vdc.Place) error {
	return c.Audit.RecordFor(c.Context(), tx, v.Tenant, audit.Entry{Action: action, Category: "sdn", ResourceType: "public_ip", ResourceID: a.ID, ResourceName: a.Address, Details: object{"vdcId": v.ID, "vdc": v.Name, "pool": a.PoolName}})
}

func takeAddress(c *api.Call, v vdc.Place) error {
	var in struct {
		Pool    string `json:"pool"`
		Address string `json:"address"`
		Note    string `json:"note"`
	}
	if err := c.DecodeStrict(&in); err != nil {
		return err
	}
	if in.Pool == "" {
		return wrong("pool", "Name a pool")
	}
	if err := noted(in.Note); err != nil {
		return err
	}
	var ip netip.Addr
	if in.Address != "" {
		var err error
		if ip, err = netip.ParseAddr(in.Address); err != nil {
			return wrong("address", "Name an address such as 203.0.113.10")
		}
	}
	var a address
	if err := c.Tx(func(tx pgx.Tx) error {
		id, err := take(c.Context(), tx, wish{VDC: v.ID, Pool: in.Pool, IP: ip, Note: in.Note, By: author(c)})
		if err != nil {
			return err
		}
		if a, err = addressByID(c.Context(), tx, v.ID, id); err != nil {
			return err
		}
		return logged(c, tx, "take", a, v)
	}); err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, data{a})
}

// rest ends the time of an address, and says until when nobody else gets it. The DNS
// records that follow it are due to go then, so call tenantdns.Settle after the transaction.
func rest(ctx context.Context, tx pgx.Tx, id, by string) (until *web.Time, state string, err error) {
	at := now()
	if err := tx.QueryRow(ctx, `UPDATE public_ips i SET given_back_at = $2, given_back_by = nullif($3, ''), rest_until = r.until, busy = r.until > $2
		FROM (SELECT $2::timestamp + make_interval(hours => coalesce((SELECT p.rest_hours FROM public_ip_pools p JOIN public_ips i ON i.pool_id = p.id WHERE i.id = $1), $4)) AS until) r WHERE i.id = $1 RETURNING i.rest_until`,
		id, at, by, restsFor).Scan(&until); err != nil {
		return nil, "", err
	}
	if err := tenantdns.Changed(ctx, tx, tenantdns.PublicIP, id); err != nil {
		return nil, "", err
	}
	if until.After(at) {
		return until, rests, nil
	}
	return until, isOver, nil
}

// giveBack ends the time of an address. It rests then, because records and neighbors
// still point to its old holder. Sent again, it changes nothing.
func giveBack(c *api.Call, v vdc.Place) error {
	id := c.Param("ipId")
	var a address
	if err := c.Tx(func(tx pgx.Tx) (err error) {
		// Whoever stores something that needs the address locks this row too.
		if _, err := tx.Exec(c.Context(), `SELECT FROM public_ips WHERE id = $1 AND vdc_id = $2 FOR UPDATE`, id, v.ID); err != nil {
			return err
		}
		if a, err = addressByID(c.Context(), tx, v.ID, id); err != nil || a.State == rests {
			return err
		}
		var owned, hasCard bool
		if err := tx.QueryRow(c.Context(), `SELECT owner_kind <> '', EXISTS (SELECT FROM public_ip_cards WHERE ip_id = i.id) FROM public_ips i WHERE id = $1`, id).Scan(&owned, &hasCard); err != nil {
			return err
		}
		if owned {
			return refuse(http.StatusConflict, "PUBLIC_IP_OWNED", "Something else uses this address, such as a load balancer. It goes back when that is deleted.")
		}
		if hasCard {
			return refuse(http.StatusConflict, "PUBLIC_IP_ON_GUEST", "A guest has this address. Take it off first.")
		}
		if err := vdc.Free(c.Context(), tx, "address", id); err != nil {
			return err
		}
		if a.Rests, a.State, err = rest(c.Context(), tx, id, author(c)); err != nil {
			return err
		}
		return logged(c, tx, "give_back", a, v)
	}); err != nil {
		return err
	}
	tenantdns.Settle(c.Kit)
	return c.JSON(http.StatusOK, data{a})
}
