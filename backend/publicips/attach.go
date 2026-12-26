package publicips

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// changesCards is the permission on a guest that its public card needs too.
const changesCards = "vm.config.nic"

// What a tenant hears before an address is put on a guest, see “The way out” in the
// design.
const (
	usedNow      = "NOW"
	needsRestart = "RESTART"
	newHostKeys  = "NEW_HOST_KEYS"
	byHand       = "BY_HAND"
	losesWay     = "PRIVATE_WAY_GOES"
	hasLease     = "PRIVATE_DHCP"
	firewallOn   = "FIREWALL_GOES_ON"
)

// outlook is what an attachment would do besides putting the address there.
type outlook struct {
	Effects []string `json:"effects"`
	Wakes   []string `json:"wakes"`
	Seen    string   `json:"seen"`
}

// outlook works it out. It changes nothing.
func (w *work) outlook(ctx context.Context) (o outlook, err error) {
	_, wakes, wall, err := walls.Look(ctx, w.Kit, w.guest(), w.Card, w.who(true), single(w.Address))
	if walls.ByHand(err) {
		return o, refuse(http.StatusConflict, "LIST_IN_THE_WAY", err.Error()+".")
	}
	if err != nil {
		return o, err
	}
	options, err := proxmox.Get[object](ctx, w.Proxmox, w.conn, w.wall("/options"))
	if err != nil {
		return o, err
	}
	end, err := ends(w.next, w.plugging)
	if err != nil {
		return o, unfitting(err.Error() + ".")
	}
	o = outlook{Effects: w.effects(), Wakes: append([]string{}, wakes...)}
	if !firewall.IsOn(options) {
		o.Effects = append(o.Effects, firewallOn)
	}
	raw, err := json.Marshal([]any{w.IP, w.Address, w.Kind, w.VMID, w.Card, w.Way, wall, o.Effects, o.Wakes, end})
	sum := sha256.Sum256(raw)
	o.Seen = hex.EncodeToString(sum[:])
	return o, err
}

// effects says what the guest makes of the change of its configuration.
func (w *work) effects() []string {
	out := []string{}
	if w.done(w.plugging) {
		return out
	}
	drive := w.Kind == "qemu" && hasDrive(w.next)
	switch {
	case w.Kind == "lxc" && w.runs != nil:
		out = append(out, usedNow)
	case drive && w.runs != nil:
		out = append(out, needsRestart, newHostKeys)
	case drive:
		out = append(out, newHostKeys)
	case w.Kind == "qemu":
		out = append(out, byHand)
	}
	if w.Way == byPublic && (w.Kind == "lxc" || drive) {
		if len(w.gives(w.next)) > 0 {
			out = append(out, losesWay)
		}
		if w.asksForLease() {
			out = append(out, hasLease)
		}
	}
	return out
}

// target is the guest that somebody names.
type target struct {
	Type string `json:"type"`
	VMID int    `json:"vmid"`
	Way  string `json:"way"`
}

func (t target) check() error {
	switch {
	case t.Type != "qemu" && t.Type != "lxc":
		return wrong("type", "A guest is of the type qemu or lxc")
	case t.VMID <= 0:
		return wrong("vmid", "Name a guest by its number")
	case t.Way != byPublic && t.Way != byOwn:
		return wrong("way", "The way out is public or own")
	}
	return nil
}

// listed finds a guest in the list of a cluster, or nil.
func (e *engine) listed(ctx context.Context, conn proxmox.Connection, kind string, vmid int) (object, error) {
	rows, err := proxmox.Get[[]object](ctx, e.Proxmox, conn, "/cluster/resources?type=vm")
	if err == nil && rows == nil {
		err = errors.New("the cluster returned no guest list")
	}
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if n, ok := loose.Whole(r["vmid"]); ok && n == vmid && word(r["type"]) == kind {
			return r, nil
		}
	}
	return nil, nil
}

// mayChange refuses a caller who may not change the cards of a guest.
func mayChange(c *api.Call, connection string, row object) error {
	on := authz.VM(connection, word(row["node"]), word(row["type"]), loose.Text(row["vmid"]))
	on.Pool, on.Tags = word(row["pool"]), tenant.Tags(row["tags"])
	return c.Can(changesCards, on)
}

// aim is the work that somebody asks for with an address of a virtual datacenter and one
// of its guests. A number that is not of this vDC gets the answer of one that does not
// exist, before anything about it is read.
func (e *engine) aim(c *api.Call, v vdc.Place, t target) (*work, error) {
	ctx := c.Context()
	if err := t.check(); err != nil {
		return nil, err
	}
	now, err := e.address(ctx, c.DB, v.ID, c.Param("ipId"))
	if err != nil {
		return nil, err
	}
	if err := now.takes(t); err != nil {
		return nil, err
	}
	conn, err := connection(ctx, c.Kit, v.Connection)
	if err != nil {
		return nil, err
	}
	row, err := e.listed(ctx, conn, t.Type, t.VMID)
	if err != nil {
		return nil, err
	}
	if row == nil || v.Pool == "" || word(row["pool"]) != v.Pool {
		return nil, noGuest
	}
	if err := mayChange(c, v.Connection, row); err != nil {
		return nil, err
	}
	p := now.plug
	if p.ID == "" {
		if other, err := held.On(ctx, c.DB, v.Connection, t.VMID); err != nil {
			return nil, err
		} else if other != nil {
			return nil, errHasOne
		}
		p.Connection, p.Kind, p.VMID, p.Way = v.Connection, t.Type, t.VMID, t.Way
	}
	p.Node = word(row["node"])
	w, err := e.open(ctx, p)
	if err != nil {
		return nil, err
	}
	if err := w.see(ctx); errors.Is(err, errGone) {
		return nil, noGuest
	} else if err != nil {
		return nil, err
	}
	w.Name = nameOf(w.Kind, w.next)
	if err := w.fits(ctx); err != nil {
		return nil, err
	}
	if w.ID == "" {
		w.Identity = marked.Identity(w.next)
		var free bool
		if w.Card, free = w.freeCard(); !free {
			return nil, unfitting("This guest has all the network cards it can have.")
		}
	}
	return w, nil
}

// owns is an address as it is stored, with its card when it has one.
type owns struct {
	plug
	rests bool
	owner string
}

// address reads an address of a virtual datacenter that somebody wants to work on.
func (e *engine) address(ctx context.Context, db authz.Querier, vdc, id string) (o owns, err error) {
	a, err := addressByID(ctx, db, vdc, id)
	if err != nil {
		return o, err
	}
	all, err := plugs(ctx, db, `WHERE c.ip_id = $2 ORDER BY c.created_at LIMIT 1`, id)
	if err != nil {
		return o, err
	}
	if len(all) > 0 {
		o.plug = all[0]
	}
	o.rests = a.State == rests
	var address string
	err = db.QueryRow(ctx, `SELECT id, address, vdc_id, vdc_name, tenant_id, pool_id, open, owner_kind, mac FROM public_ips WHERE id = $1`, id).
		Scan(&o.IP, &address, &o.VDC, &o.VDCName, &o.Tenant, &o.Pool, &o.Open, &o.owner, &o.MAC)
	if err == nil {
		err = o.Address.UnmarshalText([]byte(address))
	}
	return o, err
}

var errOwned = refuse(http.StatusConflict, "PUBLIC_IP_OWNED", "Something else uses this address, such as a load balancer. It is changed there.")

// takes refuses to put an address on a guest while it is somewhere else.
func (o owns) takes(t target) error {
	switch {
	case o.rests:
		return refuse(http.StatusConflict, "PUBLIC_IP_RESTS", "This address was given back. Take it again first.")
	case o.owner != "":
		return errOwned
	case o.ID == "":
		return nil
	case o.Kind != t.Type || o.VMID != t.VMID:
		return refuse(http.StatusConflict, "PUBLIC_IP_ON_GUEST", "Another guest has this address. Take it off first.")
	case o.Way != t.Way:
		return refuse(http.StatusConflict, "PUBLIC_IP_ON_GUEST", "The guest has this address with another way out. Take it off first.")
	case o.Busy:
		return errBusy
	}
	return nil
}

var errHasOne = unfitting("This guest has a public address already, and can have one at most.")

// hold writes down that this server works on a card, or that there is one now. From here
// on nobody else can have the address.
func (e *engine) hold(ctx context.Context, tx pgx.Tx, p *plug, effects []string) error {
	at := now()
	if p.ID != "" {
		tag, err := tx.Exec(ctx, `UPDATE public_ip_cards SET state = $2, node = $3, effects = $4, problem = '', holder = $5, beat = $6, updated_at = $6 WHERE id = $1`, p.ID, p.State, p.Node, append([]string{}, effects...), e.holder, at)
		if err == nil && tag.RowsAffected() == 0 {
			err = errBusy
		}
		return err
	}
	p.ID = ids.UUID()
	_, err := tx.Exec(ctx, `INSERT INTO public_ip_cards (id, ip_id, connection_id, vmid, kind, name, node, identity, card, mac, state, way, owned, effects, holder, beat, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $16, $16)`,
		p.ID, p.IP, p.Connection, p.VMID, p.Kind, p.Name, p.Node, p.Identity, p.Card, p.MAC, p.State, p.Way, p.Owned, append([]string{}, effects...), e.holder, at)
	var exists *pgconn.PgError
	if errors.As(err, &exists) && exists.Code == "23505" {
		if exists.ConstraintName == "public_ip_cards_connection_id_vmid_key" {
			return errHasOne
		}
		return errBusy
	}
	return err
}

// lock locks an address, so that nobody gives it back or puts it elsewhere.
func lock(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `SELECT FROM public_ips WHERE id = $1 FOR UPDATE`, id)
	return err
}

func lookFirst(text string, o outlook) error {
	return &api.Refusal{Status: http.StatusConflict, Body: object{"error": text, "code": "LOOK_FIRST", "data": o}}
}

// putOn answers POST attach. It puts the address on a guest after the answer.
func (e *engine) putOn(c *api.Call, v vdc.Place) error {
	var in struct {
		target
		Open *[]opening `json:"open"`
		Seen string     `json:"seen"`
	}
	if err := read(c, &in); err != nil {
		return err
	}
	var open []opening
	if in.Open != nil {
		var err error
		if open, err = opened(*in.Open); err != nil {
			return err
		}
	}
	w, err := e.aim(c, v, in.target)
	if err != nil {
		return err
	}
	o, err := w.outlook(c.Context())
	if err != nil {
		return err
	}
	switch in.Seen {
	case o.Seen:
	case "":
		return lookFirst("Look first at what this does to the guest.", o)
	default:
		return lookFirst("Something has changed since you looked. Look at it again.", o)
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		if err := lock(c.Context(), tx, w.IP); err != nil {
			return err
		}
		now, err := e.address(c.Context(), tx, v.ID, w.IP)
		if err == nil {
			err = now.takes(in.target)
		}
		if err == nil && now.ID != w.ID {
			err = errBusy
		}
		if err != nil {
			return err
		}
		if in.Open != nil {
			if _, err := tx.Exec(c.Context(), `UPDATE public_ips SET open = $2 WHERE id = $1`, w.IP, open); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(c.Context(), `UPDATE public_ips SET problem = '' WHERE id = $1`, w.IP); err != nil {
			return err
		}
		w.State = attaching
		if err := e.hold(c.Context(), tx, &w.plug, union(now.Effects, o.Effects)); err != nil {
			return err
		}
		return w.logged(c, tx, "attach", object{"wakes": o.Wakes})
	}); err != nil {
		return err
	}
	e.launch(w.ID, func(w *work, ctx context.Context) error { return w.attach(ctx, in.Seen) })
	return e.accepted(c, v, w.IP)
}

func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, s := range b {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// logged writes the audit row of what somebody does with a card.
func (p plug) logged(c *api.Call, tx pgx.Tx, action string, more object) error {
	details := p.describe()
	for key, v := range more {
		details[key] = v
	}
	_, err := c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: action, Category: "sdn", ResourceType: "public_ip", ResourceID: p.IP, ResourceName: p.Address.String(), Details: details})
	return err
}

// accepted answers with the address while the work goes on.
func (e *engine) accepted(c *api.Call, v vdc.Place, id string) error {
	a, err := addressByID(c.Context(), c.DB, v.ID, id)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusAccepted, data{a})
}

// takeOff answers POST detach. Sent again, it does nothing to an address that no guest
// has.
func (e *engine) takeOff(c *api.Call, v vdc.Place) error {
	ctx, id := c.Context(), c.Param("ipId")
	now, err := e.address(ctx, c.DB, v.ID, id)
	if err != nil {
		return err
	}
	if now.owner != "" {
		return errOwned
	}
	if now.ID == "" {
		return e.accepted(c, v, id)
	}
	if err := e.reaches(c, v, now.plug); err != nil {
		return err
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		if err := lock(ctx, tx, id); err != nil {
			return err
		}
		now, err = e.address(ctx, tx, v.ID, id)
		if err != nil || now.ID == "" {
			return err
		}
		if now.Busy {
			return errBusy
		}
		now.State = detaching
		if err := e.hold(ctx, tx, &now.plug, nil); err != nil {
			return err
		}
		return now.logged(c, tx, "detach", nil)
	}); err != nil {
		return err
	}
	if now.ID != "" {
		e.launch(now.ID, (*work).detach)
	}
	return e.accepted(c, v, id)
}

// reaches refuses a caller who may not take the card from its guest. One that has left
// the virtual datacenter is for the provider. One that is gone is only a matter of our
// rows, so a right on the whole vDC is enough.
func (e *engine) reaches(c *api.Call, v vdc.Place, p plug) error {
	conn, err := connection(c.Context(), c.Kit, p.Connection)
	if err != nil {
		return err
	}
	row, err := e.listed(c.Context(), conn, p.Kind, p.VMID)
	switch {
	case err != nil:
		return err
	case row == nil:
		return c.Can(changesCards, authz.Resource{Kind: authz.KindConnection, ID: v.Connection, Pool: v.Pool})
	case word(row["pool"]) != v.Pool && c.Caller.Tenant != authz.DefaultTenant:
		return refuse(http.StatusConflict, "PUBLIC_IP_GUEST_LEFT", fmt.Sprintf("The guest %s is not in this virtual datacenter any more. Ask the provider to take the address off.", strconv.Itoa(p.VMID)))
	}
	return mayChange(c, v.Connection, row)
}
