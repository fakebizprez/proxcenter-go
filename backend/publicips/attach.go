package publicips

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	"github.com/fakebizprez/proxcenter-go/backend/lease"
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
	Address string   `json:"address"`
	Guest   string   `json:"guest"` // its name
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
	o = outlook{Address: w.Address.String(), Guest: w.Name, Effects: w.effects(), Wakes: append([]string{}, wakes...)}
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
	rows, err := e.residents(ctx, conn)
	return in(rows, kind, vmid), err
}

// residents reads the list of the guests of a cluster.
func (e *engine) residents(ctx context.Context, conn proxmox.Connection) ([]object, error) {
	rows, err := proxmox.Get[[]object](ctx, e.Proxmox, conn, "/cluster/resources?type=vm")
	if err == nil && rows == nil {
		err = errors.New("the cluster returned no guest list")
	}
	return rows, err
}

func in(rows []object, kind string, vmid int) object {
	for _, r := range rows {
		if n, ok := loose.Whole(r["vmid"]); ok && n == vmid && word(r["type"]) == kind {
			return r
		}
	}
	return nil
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
	now, err := stored(ctx, c.DB, v.ID, c.Param("ipId"))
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
	if w.ID != "" && w.foreign() { // it was at the guest that had the number before
		w.plug = p.anew()
	}
	if other, err := held.On(ctx, c.DB, w.Connection, w.Kind, w.VMID); err != nil {
		return nil, err
	} else if other != nil && other.ID != w.ID && other.Of(w.next, w.runs) {
		return nil, errHasOne
	}
	w.Name = marked.NameIn(w.Kind, w.next)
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

// foresee answers GET plan. It asks for the same rights as the attachment, because it
// shows rules of the guest.
func (e *engine) foresee(c *api.Call, v vdc.Place) error {
	q := c.R.URL.Query()
	vmid, err := strconv.Atoi(q.Get("vmid"))
	if err != nil {
		return wrong("vmid", "Name a guest by its number")
	}
	w, err := e.aim(c, v, target{Type: q.Get("type"), VMID: vmid, Way: q.Get("way")})
	if err != nil {
		return err
	}
	o, err := w.outlook(c.Context())
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{o})
}

// owns is an address as it is stored, with its card when it has one.
type owns struct {
	plug
	rests bool
	owner Owner
}

// stored reads an address of a virtual datacenter that somebody wants to work on. One of
// a tenant has one card at most.
func stored(ctx context.Context, db authz.Querier, vdc, id string) (o owns, err error) {
	all, err := plugs(ctx, db, `WHERE c.ip_id = $2 AND NOT c.owned`, id)
	if err != nil {
		return o, err
	}
	if len(all) > 0 {
		o.plug = all[0]
	}
	var address string
	err = db.QueryRow(ctx, `SELECT id, address, vdc_id, vdc_name, tenant_id, pool_id, open, owner_kind, owner_id, mac, given_back_at IS NOT NULL FROM public_ips
		WHERE vdc_id = $2 AND id = $3 AND busy AND (given_back_at IS NULL OR rest_until > $1)`, now(), vdc, id).
		Scan(&o.IP, &address, &o.VDC, &o.VDCName, &o.Tenant, &o.Pool, &o.Open, &o.owner.Kind, &o.owner.ID, &o.MAC, &o.rests)
	if errors.Is(err, pgx.ErrNoRows) {
		return o, errNoAddress
	}
	if err == nil {
		err = o.Address.UnmarshalText([]byte(address))
	}
	return o, err
}

var (
	errOwned = refuse(http.StatusConflict, "PUBLIC_IP_OWNED", "Something else uses this address, such as a load balancer. It is changed there.")
	errRests = refuse(http.StatusConflict, "PUBLIC_IP_RESTS", "This address was given back. Take it again first.")
)

// takes refuses to put an address on a guest while it is somewhere else.
func (o owns) takes(t target) error {
	switch {
	case o.rests:
		return errRests
	case o.owner.Kind != "":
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

var (
	errHasOne = unfitting("This guest has a public address already, and can have one at most.")
	errNumber = unfitting("The number of this guest belonged to another one, and that is not settled yet. Try again later, or ask the provider.")
)

// anew is the card of an address for the same guest, as if nobody had written it down yet.
func (p plug) anew() plug {
	return plug{IP: p.IP, Address: p.Address, VDC: p.VDC, VDCName: p.VDCName, Tenant: p.Tenant, Pool: p.Pool, Connection: p.Connection, Kind: p.Kind, VMID: p.VMID, Node: p.Node, MAC: p.MAC, Way: p.Way, Open: p.Open, Home: p.Home, Owned: p.Owned}
}

// makeRoom frees the number of a guest from the card of another one that had it before. That
// is as certain as the job wants it, or the guest has to wait.
func (w *work) makeRoom(ctx context.Context) error {
	if w.ID != "" {
		return nil
	}
	all, err := plugs(ctx, w.DB, `WHERE c.connection_id = $2 AND c.vmid = $3`, w.Connection, w.VMID)
	if err != nil || len(all) == 0 {
		return err
	}
	p := all[0]
	if p.Owned {
		return errNumber // only its owner takes it off
	}
	if mine, err := w.claim(ctx, &p); err != nil {
		return err
	} else if !mine {
		return errNumber
	}
	if err := w.run(ctx, p, (*work).review); err != nil && !errors.Is(err, ErrNotYet) {
		return err
	}
	if all, err = plugs(ctx, w.DB, `WHERE c.id = $2`, p.ID); err == nil && len(all) > 0 {
		err = errNumber
	}
	return err
}

// hold gives a card to a new piece of work, and writes it down when there is none yet. From
// here on nobody else can have the address.
func (e *engine) hold(ctx context.Context, tx pgx.Tx, p *plug, effects []string) error {
	at := now()
	p.Holder = lease.Name(e.Getenv)
	if p.ID != "" {
		tag, err := tx.Exec(ctx, `UPDATE public_ip_cards SET state = $2, node = $3, effects = $4, problem = '', holder = $5, beat = $6, updated_at = $6 WHERE id = $1 AND (holder = '' OR beat < $7)`,
			p.ID, p.State, p.Node, append([]string{}, effects...), p.Holder, at, at.Add(-lease.Stale))
		if err == nil && tag.RowsAffected() == 0 {
			err = errBusy
		}
		return err
	}
	p.ID, p.fresh = ids.UUID(), true
	_, err := tx.Exec(ctx, `INSERT INTO public_ip_cards (id, ip_id, connection_id, vmid, kind, name, node, identity, card, mac, state, way, owned, effects, holder, beat, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $16, $16)`,
		p.ID, p.IP, p.Connection, p.VMID, p.Kind, p.Name, p.Node, p.Identity, p.Card, p.MAC, p.State, p.Way, p.Owned, append([]string{}, effects...), p.Holder, at)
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
		Open *[]Opening `json:"open"`
		Seen string     `json:"seen"`
	}
	if err := c.DecodeStrict(&in); err != nil {
		return err
	}
	var open []Opening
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
	if err := w.makeRoom(c.Context()); err != nil {
		return err
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		if err := lock(c.Context(), tx, w.IP); err != nil {
			return err
		}
		now, err := stored(c.Context(), tx, v.ID, w.IP)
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
	e.launch(w.plug, func(w *work, ctx context.Context) error { return w.attach(ctx, in.Seen) })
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
	return c.Audit.RecordFor(c.Context(), tx, p.Tenant, audit.Entry{Action: action, Category: "sdn", ResourceType: "public_ip", ResourceID: p.IP, ResourceName: p.Address.String(), Details: details})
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
	now, err := stored(ctx, c.DB, v.ID, id)
	if err != nil {
		return err
	}
	if now.owner.Kind != "" {
		return errOwned
	}
	if now.ID == "" {
		return e.accepted(c, v, id)
	}
	was := now.ID
	if err := e.reaches(c, v, now.plug); err != nil {
		return err
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		if err := lock(ctx, tx, id); err != nil {
			return err
		}
		now, err = stored(ctx, tx, v.ID, id)
		if err != nil || now.ID == "" {
			return err
		}
		if now.Busy || now.ID != was {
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
		e.launch(now.plug, (*work).detach)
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
	}
	if err := stays(c, v, row); err != nil {
		return err
	}
	if err := mayChange(c, v.Connection, row); err != nil {
		return err
	}
	return unlocked(row)
}

// stays refuses a tenant whose guest has left the virtual datacenter.
func stays(c *api.Call, v vdc.Place, row object) error {
	if word(row["pool"]) == v.Pool || c.Caller.Tenant == authz.DefaultTenant {
		return nil
	}
	return refuse(http.StatusConflict, "PUBLIC_IP_GUEST_LEFT", hasLeft+askThem)
}

// change answers PUT for an address: its note and its openings. A part that is missing
// stays as it is. Openings are written at the guest before the answer, so that nobody
// takes a port for closed that is not.
func (e *engine) change(c *api.Call, v vdc.Place) error {
	var in struct {
		Note *string    `json:"note"`
		Open *[]Opening `json:"open"`
	}
	if err := c.DecodeStrict(&in); err != nil {
		return err
	}
	if in.Note == nil && in.Open == nil {
		return wrong("", "Say what should change")
	}
	if in.Note != nil {
		if err := noted(*in.Note); err != nil {
			return err
		}
	}
	var open []Opening
	if in.Open != nil {
		var err error
		if open, err = opened(*in.Open); err != nil {
			return err
		}
	}
	ctx, id := c.Context(), c.Param("ipId")
	was, err := stored(ctx, c.DB, v.ID, id)
	if err != nil {
		return err
	}
	if in.Open != nil && was.ID != "" && was.owner.Kind == "" {
		conn, err := connection(ctx, c.Kit, was.Connection)
		if err != nil {
			return err
		}
		row, err := e.listed(ctx, conn, was.Kind, was.VMID)
		if err == nil && row != nil {
			err = stays(c, v, row)
		}
		if err != nil {
			return err
		}
	}
	var now owns
	if err := c.Tx(func(tx pgx.Tx) error {
		if err := lock(ctx, tx, id); err != nil {
			return err
		}
		if now, err = stored(ctx, tx, v.ID, id); err != nil {
			return err
		}
		details := object{"vdcId": v.ID, "vdc": v.Name}
		if in.Note != nil {
			details["note"] = *in.Note
			if _, err := tx.Exec(ctx, `UPDATE public_ips SET note = $2 WHERE id = $1`, id, *in.Note); err != nil {
				return err
			}
		}
		if in.Open != nil {
			switch {
			case now.rests:
				return errRests
			case now.owner.Kind != "":
				return errOwned
			case now.ID != was.ID || now.Busy:
				return errBusy
			}
			details["open"] = open
			if _, err := tx.Exec(ctx, `UPDATE public_ips SET open = $2 WHERE id = $1`, id, open); err != nil {
				return err
			}
			if now.State == attached {
				if err := e.hold(ctx, tx, &now.plug, now.Effects); err != nil {
					return err
				}
			}
		}
		return c.Audit.RecordFor(ctx, tx, v.Tenant, audit.Entry{Action: "update", Category: "sdn", ResourceType: "public_ip", ResourceID: id, ResourceName: now.Address.String(), Details: details})
	}); err != nil {
		return err
	}
	if in.Open != nil && now.State == attached {
		if err := e.run(context.WithoutCancel(ctx), now.plug, (*work).reopen); err != nil {
			e.Log.Warn("the openings of a public address could not be written", "address", now.Address, "error", err)
			return refuse(http.StatusBadGateway, "PUBLIC_IP_RULES", "The openings are stored, but the firewall of the guest does not have them all. Save them once more. "+problem(err))
		}
	}
	return e.answer(c, v, id)
}
