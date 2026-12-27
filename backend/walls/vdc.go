package walls

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// This file lists the guests of a virtual datacenter with their walls. A list goes by
// what the job saw last, so it asks Proxmox only once, for the guests that are there.

const (
	ownList = "/api/v1/vdcs/{id}/walls"
	anyList = "/api/v1/admin/vdcs/{id}/walls"
	settle  = "admin.settings.vdcs"
)

var errNoVDC = api.Refuse(http.StatusNotFound, "vDC not found")

// listing is the list of a vDC.
type listing struct {
	ID        string      `json:"id"`
	Automatic bool        `json:"automatic"` // new guests are held by themselves
	Guests    []guestView `json:"guests"`
	// Seen is only for the provider. It goes back with resume, and covers what
	// would change at the guests whose walls rest since an import.
	Seen string `json:"seen,omitempty"`

	rests, looked []int // whose walls rest, and those of them that the job has seen
}

type guestView struct {
	VMID     int    `json:"vmid"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Node     string `json:"node"`
	Status   string `json:"status"`
	State    string `json:"state"` // as in the answer for one guest
	Spoofing bool   `json:"spoofing"`
	Blocked  bool   `json:"blocked"`
	// AddressState and OutboundState are how each of the two protections is.
	AddressState  string   `json:"addressState"`
	OutboundState string   `json:"outboundState"`
	Problems      []string `json:"problems"`
	// Changes is what the server would change if walls did not rest. Unseen says that
	// nobody knows it yet. Such a wall rests on when the others go on.
	Changes   []string `json:"changes"`
	Unseen    bool     `json:"unseen"`
	MayChange bool     `json:"mayChange"`
}

// list reads the guests of a vDC: those in its pool, and others whose wall has to do
// with its networks, such as the machines of a balancer. more goes to the end of the
// query for the rows.
func (d *desk) list(ctx context.Context, db authz.Querier, p vdc.Place, there census, more string) (listing, error) {
	out := listing{ID: p.ID, Guests: []guestView{}}
	var subnets []string
	var needing, featured []int // with an address of the vDC, and with one that a feature gave
	err := db.QueryRow(ctx, `WITH nets AS (SELECT coalesce(shared.id, s.id) AS id FROM vdc_vnets n JOIN vdc_subnets s ON s.vnet_id = n.id
			LEFT JOIN tenant_network_members m ON m.vnet_id = n.id LEFT JOIN vdc_subnets shared ON shared.tenant_network_id = m.tenant_network_id WHERE n.vdc_id = $1)
		SELECT coalesce((SELECT automatic FROM vdc_walls WHERE vdc_id = $1), true), ARRAY(SELECT id FROM nets),
			ARRAY(SELECT DISTINCT vmid FROM guest_wall_addresses WHERE connection_id = $2 AND subnet_id IN (SELECT id FROM nets)),
			ARRAY(SELECT DISTINCT vmid FROM guest_wall_addresses WHERE connection_id = $2 AND who_kind NOT IN ('`+Person+`', '`+Itself+`'))`, p.ID, p.Connection).Scan(&out.Automatic, &subnets, &needing, &featured)
	if err != nil {
		return out, fmt.Errorf("read the walls of a vDC: %w", err)
	}
	rows, err := rowsOf(ctx, db, `WHERE connection_id = $1 AND gone_at IS NULL `+more, p.Connection)
	if err != nil {
		return out, err
	}
	stored := map[int]*row{}
	for _, r := range rows {
		if there.guests[r.VMID].Kind == r.Kind {
			stored[r.VMID] = &r
		}
	}
	resting := []guestView{}
	for _, vmid := range slices.Sorted(maps.Keys(there.guests)) {
		at, r := there.guests[vmid], stored[vmid]
		if at.Pool != p.Pool && (r == nil || !slices.Contains(needing, vmid) && !r.in(subnets)) || at.Template && r == nil {
			continue
		}
		v := guestView{VMID: vmid, Type: at.Kind, Name: at.Name, State: Open, AddressState: Open, OutboundState: Open, Problems: []string{}, Changes: []string{}}
		if r != nil {
			r.fill(&v, there.online[at.Node], slices.Contains(featured, vmid))
			if r.State == paused {
				resting = append(resting, v)
				out.rests = append(out.rests, vmid)
				if r.Shown != nil {
					out.looked = append(out.looked, vmid)
				}
			}
		}
		v.Node, v.Status = at.Node, at.Status
		out.Guests = append(out.Guests, v)
	}
	raw, _ := json.Marshal([]any{resting, out.looked})
	sum := sha256.Sum256(raw)
	out.Seen = hex.EncodeToString(sum[:])
	return out, nil
}

// in reports whether a card of the guest was held in one of some networks.
func (r *row) in(subnets []string) bool {
	for _, l := range r.Lists {
		if slices.ContainsFunc(subnets, l.in) {
			return true
		}
	}
	return false
}

// fill says how a guest is, by what is stored. featured says that a feature gave one of
// its cards an address.
func (r *row) fill(v *guestView, online, featured bool) {
	v.Spoofing, v.Blocked = r.Spoofing, r.Blocked
	add := func(problems ...string) {
		for _, p := range problems {
			if p != "" && !slices.Contains(v.Problems, p) {
				v.Problems = append(v.Problems, p)
			}
		}
	}
	is := func(s states) { v.State, v.AddressState, v.OutboundState = s.Whole, s.Spoofing, s.Outbound }
	idle := r.made() && !r.any() && !featured
	switch {
	case r.Shown != nil:
		is(states{r.Shown.State, r.Shown.Spoofing, r.Shown.Outbound})
		v.Changes = append(v.Changes, r.Shown.Changes...)
		add(r.Shown.Problems...)
	case r.State == paused:
		add("The server has not looked at this guest since the import. It does so within a few minutes.")
		if !idle {
			v.Unseen = true
			is(r.all(paused))
		}
	case r.begun():
		is(r.all(waiting))
	case r.any():
		s := r.all(plan{Lists: r.Lists}.hold())
		if s.Outbound = Open; r.Blocked {
			s.Outbound = blocked
		}
		if !r.Spoofing {
			s.Whole = Open
		}
		is(s)
	}
	if add(r.Problem); !online && !idle && r.State != paused {
		is(r.all(waiting))
		add(nodeIsOff)
	}
}

// ownList shows a tenant the guests of its vDC that the caller may see. A right on
// one guest is enough to see that one.
func (d *desk) ownList(c *api.Call) error {
	p, err := vdc.Own(c)
	if p.Tenant != c.Caller.Tenant && p.ID != "" {
		return errNoVDC // whether somebody else has one is nobody's business
	}
	if err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	grants, err := c.Grants()
	if err != nil {
		return err
	}
	var conn proxmox.Connection
	var there census
	scope, masked := infra.Mask()
	if !masked || scope.Has(p.Connection) { // and not only by vDCs that are disabled
		if conn, err = c.PVE(p.Connection); err != nil {
			return err
		}
		if there, err = d.census(c.Context(), conn); err != nil {
			return err
		}
	}
	l, err := d.list(c.Context(), c.DB, p, there, "")
	if err != nil {
		return err
	}
	may := func(permission string, v guestView) bool {
		at := there.guests[v.VMID]
		return tenant.CanGuest(grants, permission, p.Connection, at.Node, tenant.Row{"type": at.Kind, "vmid": v.VMID, "tags": at.Tags, "pool": at.Pool})
	}
	l.Seen = ""
	l.Guests = slices.DeleteFunc(l.Guests, func(v guestView) bool {
		at := there.guests[v.VMID]
		return at.Pool != p.Pool || masked && !scope.On(p.Connection).ShowsGuest(at.Node, at.Pool) || !may(view, v)
	})
	for i, v := range l.Guests {
		l.Guests[i].MayChange = may(manage, v)
		for j, text := range v.Problems {
			v.Problems[j] = proxmox.HideHosts(text, conn.HideHosts)
		}
	}
	return c.JSON(http.StatusOK, data{l})
}

// provided finds the vDC of a request of the provider, and the guests of its cluster.
func (d *desk) provided(c *api.Call) (p vdc.Place, there census, err error) {
	if err := c.ProviderAdmin(settle); err != nil {
		return p, there, err
	}
	if p, err = vdc.ByID(c.Context(), c.DB, c.Param("id")); err == nil && p.Gone {
		err = errNoVDC
	}
	if err != nil {
		return p, there, err
	}
	conn, err := d.connection(c.Context(), p.Connection)
	if err != nil {
		return p, there, err
	}
	there, err = d.census(c.Context(), conn)
	return p, there, err
}

func (d *desk) anyList(c *api.Call) error {
	p, there, err := d.provided(c)
	if err != nil {
		return err
	}
	l, err := d.list(c.Context(), c.DB, p, there, "")
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{l.changeable()})
}

// changeable says that the provider may change every wall.
func (l listing) changeable() listing {
	for i := range l.Guests {
		l.Guests[i].MayChange = true
	}
	return l
}

// changeList switches whether new guests of a vDC are held, and lets the walls that
// rest since an import go on.
func (d *desk) changeList(c *api.Call) error {
	p, there, err := d.provided(c)
	if err != nil {
		return err
	}
	var o struct {
		Automatic *bool  `json:"automatic"`
		Resume    bool   `json:"resume"`
		Seen      string `json:"seen"`
	}
	in := json.NewDecoder(c.R.Body)
	in.DisallowUnknownFields()
	if err := in.Decode(&o); err != nil || in.More() || o.Automatic == nil && !o.Resume {
		return bad("Say whether new guests are held (automatic), or that walls go on (resume)")
	}
	ctx := c.Context()
	var l listing
	err = c.Tx(func(tx pgx.Tx) error {
		if l, err = d.list(ctx, tx, p, there, "FOR UPDATE"); err != nil {
			return err
		}
		if o.Resume {
			if err := l.resume(ctx, c, tx, p, o.Seen); err != nil {
				return err
			}
		}
		if o.Automatic != nil {
			if _, err := tx.Exec(ctx, `INSERT INTO vdc_walls (vdc_id, automatic) VALUES ($1, $2) ON CONFLICT (vdc_id) DO UPDATE SET automatic = excluded.automatic`, p.ID, *o.Automatic); err != nil {
				return fmt.Errorf("store whether new guests are held: %w", err)
			}
			if err := record(ctx, c, tx, "walls.automatic", p, map[string]any{"automatic": *o.Automatic}); err != nil {
				return err
			}
		}
		l, err = d.list(ctx, tx, p, there, "")
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{l.changeable()})
}

func record(ctx context.Context, c *api.Call, tx pgx.Tx, action string, p vdc.Place, details map[string]any) error {
	details["tenantId"] = p.Tenant
	_, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: action, Category: "firewall", ResourceType: "vdc", ResourceID: p.ID, ResourceName: p.Name, Details: details})
	return err
}

// resume lets the job go on with exactly the guests that somebody has seen in the
// list. Those the job has not looked at rest on.
func (l listing) resume(ctx context.Context, c *api.Call, tx pgx.Tx, p vdc.Place, seen string) error {
	switch {
	case len(l.rests) == 0:
		return nil
	case len(l.looked) == 0:
		return conflict("NOT_LOOKED_YET", "The server has not looked at the guests since the import. It does so within a few minutes. Then look at the list again", l.changeable())
	case seen != l.Seen:
		return conflict("LOOK_FIRST", "Look at the list first. It says what changes when walls go on", l.changeable())
	}
	names := []string{}
	for _, v := range l.Guests {
		if slices.Contains(l.looked, v.VMID) {
			names = append(names, Guest{VMID: v.VMID}.called(v.Name))
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE guest_walls w SET shown = NULL, updated_at = $3, state = CASE WHEN identity = '' AND up_at IS NULL THEN '`+waiting+`'
			WHEN NOT spoofing AND NOT blocked AND NOT EXISTS (SELECT 1 FROM guest_wall_addresses a WHERE a.connection_id = w.connection_id AND a.vmid = w.vmid AND a.who_kind NOT IN ('`+Person+`', '`+Itself+`')) THEN '`+listed+`'
			WHEN up_at IS NULL THEN '`+waiting+`' ELSE '`+held+`' END
		WHERE connection_id = $1 AND vmid = ANY($2) AND state = '`+paused+`'`, p.Connection, l.looked, now()); err != nil {
		return fmt.Errorf("let walls go on: %w", err)
	}
	return record(ctx, c, tx, "walls.resume", p, map[string]any{"guests": names})
}
