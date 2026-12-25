// Package zones keeps guests of a cluster apart with the firewall of Proxmox:
// who may talk to which zone, watched first and enforced later. A person sees
// every change before it is made. docs/zones.md has the design.
package zones

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

type object = map[string]any

const (
	view   = "node.view"
	manage = "node.manage"
)

// Register adds the routes, and the jobs that keep the sets up to date and find
// runs nobody follows.
func Register(k *api.Kit) {
	e := engineOf(k)
	for path, methods := range e.routes() {
		k.Path(path, methods)
	}
	k.Background(e.watch)
	k.Background(e.refresh)
	alerts.Also(k, "zones", e.waits)
}

func (e *engine) routes() map[string]map[string]api.Route {
	const (
		root = "/api/v1/zones"
		one  = root + "/{connection}"
	)
	zone := func(action string) *audit.Route {
		return &audit.Route{Category: "firewall", ResourceType: "zone", ResourceParam: "zone", ResourceNameBodyField: "name", Action: action}
	}
	cluster := func(action string) *audit.Route {
		return &audit.Route{Category: "firewall", ResourceType: "connection", ResourceParam: "connection", Action: action}
	}
	return map[string]map[string]api.Route{
		root:                         {"GET": {Do: clusters}},
		one:                          {"GET": {Do: with(view, show)}, "POST": {Do: with(manage, save), Audit: zone("create")}},
		one + "/list/{zone}":         {"PUT": {Do: with(manage, save), Audit: zone("update")}, "DELETE": {Do: with(manage, remove), Audit: zone("delete")}},
		one + "/plan":                {"GET": {Do: with(view, e.showPlan)}},
		one + "/refused":             {"GET": {Do: with(view, refused)}},
		one + "/runs":                {"GET": {Do: with(view, history)}, "POST": {Do: with(manage, e.start), Audit: cluster("zones.apply")}},
		one + "/runs/{run}":          {"GET": {Do: with(view, showRun)}},
		one + "/runs/{run}/continue": {"POST": {Do: with(manage, e.goOn), Audit: cluster("zones.continue")}},
		one + "/runs/{run}/stop":     {"POST": {Do: with(manage, e.stop), Audit: cluster("zones.stop")}},
		one + "/runs/{run}/end":      {"POST": {Do: with(manage, e.end), Audit: cluster("zones.end")}},
	}
}

func bad(message string) error      { return api.Refuse(http.StatusBadRequest, message) }
func conflict(message string) error { return api.Refuse(http.StatusConflict, message) }

// request is a call about a cluster the caller may use as a whole.
type request struct {
	*api.Call
	id string
}

// with checks who may do it. The firewall of a cluster belongs to who owns the
// cluster, so a tenant of virtual datacenters never gets here.
func with(permission string, do func(request) error) func(*api.Call) error {
	return func(c *api.Call) error {
		id := c.Param("connection")
		if err := c.NotIaaS(); err != nil {
			return err
		}
		if err := c.Tenants.CheckConnection(c.Context(), c.Caller.Tenant, id); err != nil {
			return err
		}
		if err := c.Can(permission, authz.Connection(id)); err != nil {
			return err
		}
		if _, err := c.PVE(id); err != nil {
			return err
		}
		return do(request{c, id})
	}
}

// The modes of a zone.
const (
	off      = "off"
	watched  = "watched"
	enforced = "enforced"
)

type zone struct {
	ID      string    `json:"id"`
	Tag     string    `json:"tag"` // the name of its set and its group in Proxmox
	Name    string    `json:"name"`
	Note    string    `json:"note"`
	Mode    string    `json:"mode"`
	Applied string    `json:"applied"` // the mode the last finished run gave it
	Since   *web.Time `json:"watchedSince"`
	Made    bool      `json:"made"` // something of it may be in Proxmox
	Rules   []allowed `json:"rules"`
	Guests  []member  `json:"guests"`
}

// allowed is a line that lets something into a zone.
type allowed struct {
	ID     string `json:"id"`
	Source string `json:"source"` // zone, net or any
	Zone   string `json:"zone,omitempty"`
	Net    string `json:"net,omitempty"`
	Proto  string `json:"proto,omitempty"` // tcp, udp, icmp or "" for all
	Ports  string `json:"ports,omitempty"`
	Note   string `json:"note,omitempty"`
}

// member is a guest that is in a zone, or was and has something of ours left.
type member struct {
	VMID     int       `json:"vmid"`
	Kind     string    `json:"kind"`
	Name     string    `json:"name"`
	Typed    []string  `json:"typed"` // addresses that a person typed in
	Found    []address `json:"found"`
	Gone     bool      `json:"gone"` // deleted in Proxmox
	Zone     string    `json:"-"`
	Sets     []string  `json:"-"` // the sets that hold its addresses
	Applied  []string  `json:"-"` // the typed addresses, as the last run had them
	Switched *switched `json:"-"`
}

func (m member) called() string { return strings.TrimSpace(strconv.Itoa(m.VMID) + " " + m.Name) }

// switched is what was switched on for a guest.
type switched struct {
	Options bool     `json:"options"`
	Cards   []string `json:"cards"`
}

// and joins two of them. Nil is nothing.
func (s *switched) and(o *switched) *switched {
	if s == nil || o == nil {
		return cmp.Or(s, o)
	}
	out := &switched{s.Options || o.Options, slices.Clone(s.Cards)}
	for _, card := range o.Cards {
		if !slices.Contains(out.Cards, card) {
			out.Cards = append(out.Cards, card)
		}
	}
	slices.Sort(out.Cards)
	return out
}

// book is all that a person set for a cluster.
type book struct {
	zones  []zone
	guests []member // also those that left their zone
}

func (b book) zone(id string) *zone {
	for i := range b.zones {
		if b.zones[i].ID == id {
			return &b.zones[i]
		}
	}
	return nil
}

func (b book) tags() []string {
	out := []string{}
	for _, z := range b.zones {
		out = append(out, z.Tag)
	}
	return out
}

func read(ctx context.Context, db authz.Querier, connection string) (b book, err error) {
	fail := func(err error) (book, error) { return b, fmt.Errorf("read the zones: %w", err) }
	rows, err := db.Query(ctx, `SELECT id, tag, name, note, mode, applied, watched_since, made FROM zones WHERE connection_id = $1 ORDER BY lower(name), id`, connection)
	if err != nil {
		return fail(err)
	}
	if b.zones, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (z zone, err error) {
		z.Rules, z.Guests = []allowed{}, []member{}
		return z, row.Scan(&z.ID, &z.Tag, &z.Name, &z.Note, &z.Mode, &z.Applied, &z.Since, &z.Made)
	}); err != nil {
		return fail(err)
	}
	rows, err = db.Query(ctx, `SELECT r.zone_id, r.id, r.source, coalesce(r.source_zone, ''), r.net, r.proto, r.ports, r.note FROM zone_rules r JOIN zones z ON z.id = r.zone_id WHERE z.connection_id = $1 ORDER BY r.position, r.id`, connection)
	if err != nil {
		return fail(err)
	}
	var of string
	var a allowed
	if _, err = pgx.ForEachRow(rows, []any{&of, &a.ID, &a.Source, &a.Zone, &a.Net, &a.Proto, &a.Ports, &a.Note}, func() error {
		z := b.zone(of)
		z.Rules = append(z.Rules, a)
		return nil
	}); err != nil {
		return fail(err)
	}
	rows, err = db.Query(ctx, `SELECT vmid, kind, name, typed, found, gone, coalesce(zone_id, ''), sets, applied_typed, switched FROM zone_guests WHERE connection_id = $1 ORDER BY vmid`, connection)
	if err != nil {
		return fail(err)
	}
	if b.guests, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (m member, err error) {
		return m, row.Scan(&m.VMID, &m.Kind, &m.Name, &m.Typed, &m.Found, &m.Gone, &m.Zone, &m.Sets, &m.Applied, &m.Switched)
	}); err != nil {
		return fail(err)
	}
	for _, m := range b.guests {
		if z := b.zone(m.Zone); z != nil {
			z.Guests = append(z.Guests, m)
		}
	}
	return b, nil
}

// clusters lists where the caller may see zones.
func clusters(c *api.Call) error {
	names, err := c.WholeClusters(view)
	if err != nil {
		return err
	}
	type cluster struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Changes bool   `json:"mayChange"`
		Zones   int    `json:"zones"`
	}
	counts := map[string]int{}
	rows, err := c.DB.Query(c.Context(), `SELECT connection_id, count(*) FROM zones GROUP BY 1`)
	if err != nil {
		return fmt.Errorf("count the zones: %w", err)
	}
	var id string
	var n int
	if _, err := pgx.ForEachRow(rows, []any{&id, &n}, func() error { counts[id] = n; return nil }); err != nil {
		return fmt.Errorf("count the zones: %w", err)
	}
	out := []cluster{}
	for id, name := range names {
		out = append(out, cluster{id, name, c.Can(manage, authz.Connection(id)) == nil, counts[id]})
	}
	slices.SortFunc(out, func(a, b cluster) int { return cmp.Or(loose.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
	return c.JSON(http.StatusOK, object{"data": out})
}

func show(r request) error {
	b, err := read(r.Context(), r.DB, r.id)
	if err != nil {
		return err
	}
	out := struct {
		Zones   []zone    `json:"zones"`
		Looked  *web.Time `json:"lookedAt"` // at the addresses
		Problem string    `json:"lookProblem"`
		Run     *run      `json:"run"` // the last one
	}{Zones: b.zones}
	if out.Zones == nil {
		out.Zones = []zone{}
	}
	if err := r.DB.QueryRow(r.Context(), `SELECT at, problem FROM zone_looks WHERE connection_id = $1`, r.id).Scan(&out.Looked, &out.Problem); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("read when the addresses were looked at: %w", err)
	}
	runs, err := runsOf(r.Context(), r.DB, r.id, 1)
	if err != nil {
		return err
	}
	if len(runs) > 0 {
		out.Run = &runs[0]
	}
	return r.JSON(http.StatusOK, object{"data": out})
}

type wish struct {
	Name   string `json:"name"`
	Note   string `json:"note"`
	Mode   string `json:"mode"`
	Guests []struct {
		VMID  int      `json:"vmid"`
		Typed []string `json:"typed"`
	} `json:"guests"`
	Rules []allowed `json:"rules"`
}

func plain(s string) bool { return !strings.ContainsFunc(s, unicode.IsControl) }

const (
	maxGuests = 1000
	maxRules  = 100
)

// check reads a wish. The zones it names are checked later.
func (w *wish) check() error {
	w.Name, w.Note = strings.TrimSpace(w.Name), strings.TrimSpace(w.Note)
	switch {
	case w.Name == "" || utf8.RuneCountInString(w.Name) > 60 || !plain(w.Name):
		return bad("The zone needs a name of 60 characters at most")
	case utf8.RuneCountInString(w.Note) > 500:
		return bad("The note is longer than 500 characters")
	case !slices.Contains([]string{off, watched, enforced}, w.Mode):
		return bad("A zone is off, watched or enforced")
	case len(w.Guests) > maxGuests:
		return bad(fmt.Sprintf("A zone holds %d guests at most", maxGuests))
	case len(w.Rules) > maxRules:
		return bad(fmt.Sprintf("A zone has %d lines at most", maxRules))
	}
	seen := map[int]bool{}
	for i := range w.Guests {
		g := &w.Guests[i]
		if g.VMID < 100 || g.VMID > 999_999_999 || seen[g.VMID] {
			return bad(fmt.Sprintf("%d is no guest, or is there twice", g.VMID))
		}
		seen[g.VMID] = true
		typed := []string{}
		for _, text := range g.Typed {
			ip, ok := usable(text)
			if !ok {
				return bad(fmt.Sprintf("“%s” is not the address of a guest", text))
			}
			if !slices.Contains(typed, ip) {
				typed = append(typed, ip)
			}
		}
		if g.Typed = typed; len(typed) > maxAddresses {
			return bad(fmt.Sprintf("A guest has %d addresses at most", maxAddresses))
		}
	}
	for i := range w.Rules {
		if err := w.Rules[i].check(); err != nil {
			return err
		}
	}
	return nil
}

func (a *allowed) check() error {
	a.Note = strings.TrimSpace(a.Note)
	switch a.Source {
	case "zone":
		a.Net = ""
	case "any":
		a.Net, a.Zone = "", ""
	case "net":
		text := strings.TrimSpace(a.Net)
		p, err := netip.ParsePrefix(text)
		if err != nil {
			ip, err := netip.ParseAddr(text)
			if err != nil || ip.Zone() != "" {
				return bad(fmt.Sprintf("“%s” is no network. Write one such as 10.0.0.0/24", text))
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		if p.Bits() == 0 {
			return bad("A network of all addresses is the source “anywhere”")
		}
		if p.Addr().Is4In6() {
			return bad(fmt.Sprintf("“%s” is no network. Write one such as 10.0.0.0/24", text))
		}
		if a.Net, a.Zone = p.Masked().String(), ""; p.IsSingleIP() {
			a.Net = p.Addr().String()
		}
	default:
		return bad("A line needs a zone, a network or anywhere as its source")
	}
	a.Ports = strings.ReplaceAll(strings.ReplaceAll(a.Ports, " ", ""), "-", ":")
	switch a.Proto {
	case "tcp", "udp":
		if err := checkPorts(a.Ports); err != nil {
			return err
		}
	case "icmp", "":
		if a.Ports != "" {
			return bad("Ports need the protocol tcp or udp")
		}
	default:
		return bad("The protocol is tcp, udp, icmp or any")
	}
	if utf8.RuneCountInString(a.Note) > 200 || !plain(a.Note) {
		return bad("The note of a line is longer than 200 characters")
	}
	return nil
}

var portForm = regexp.MustCompile(`^([0-9]{1,5})(?::([0-9]{1,5}))?$`)

// checkPorts takes a list such as "80,443,8000:8100". Proxmox counts a range as
// two, and takes 15.
func checkPorts(list string) error {
	if list == "" {
		return nil
	}
	n := 0
	for part := range strings.SplitSeq(list, ",") {
		m := portForm.FindStringSubmatch(part)
		if m == nil {
			return bad(fmt.Sprintf("“%s” is no port. Write them as 80,443,8000:8100", part))
		}
		from, _ := strconv.Atoi(m[1])
		to := from
		if n++; m[2] != "" {
			n++
			to, _ = strconv.Atoi(m[2])
		}
		if from < 1 || to > 65535 || from > to {
			return bad(fmt.Sprintf("“%s” is no port", part))
		}
	}
	if n > 15 {
		return bad("Proxmox takes 15 ports in one line, and a range counts as two. Make another line")
	}
	return nil
}

var slugForm = regexp.MustCompile(`[^a-z0-9]+`)

// newTag makes the name of a zone in Proxmox, which takes 18 characters.
func newTag(name string) string {
	slug := slugForm.ReplaceAllString(strings.ToLower(name), "")
	return firewall.Prefix + cmp.Or(slug[:min(len(slug), 8)], "zone") + "-" + ids.UUID()[:4]
}

// alone lets one change or start of a run go on for each cluster, and none while
// a run is open.
func alone(ctx context.Context, tx pgx.Tx, connection string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('zones:' || $1))`, connection); err != nil {
		return err
	}
	var open bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM zone_runs WHERE connection_id = $1 AND `+isOpen+`)`, connection).Scan(&open); err != nil {
		return err
	}
	if open {
		return stillOpen
	}
	return nil
}

// save makes or changes a zone. Nothing in Proxmox changes.
func save(r request) error {
	var w wish
	d := json.NewDecoder(r.R.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&w); err != nil {
		return bad("The request is not in the right form: " + err.Error())
	}
	if err := w.check(); err != nil {
		return err
	}
	ctx, id := r.Context(), r.Param("zone")
	conn, err := r.PVE(r.id)
	if err != nil {
		return err
	}
	there, err := listGuests(ctx, r.Kit, conn)
	if err != nil {
		return err
	}
	fresh := id == ""
	if fresh {
		id = ids.CUID()
	}
	err = r.Tx(func(tx pgx.Tx) error {
		if err := alone(ctx, tx, r.id); err != nil {
			return err
		}
		b, err := read(ctx, tx, r.id)
		if err != nil {
			return err
		}
		at := now()
		if fresh {
			_, err = tx.Exec(ctx, `INSERT INTO zones (id, connection_id, tag, name, note, mode, created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)`, id, r.id, newTag(w.Name), w.Name, w.Note, w.Mode, r.Caller.Email, at)
			b.zones = append(b.zones, zone{ID: id, Name: w.Name})
		} else if b.zone(id) == nil {
			return api.Refuse(http.StatusNotFound, "There is no such zone")
		} else {
			_, err = tx.Exec(ctx, `UPDATE zones SET name = $2, note = $3, mode = $4, updated_at = $5 WHERE id = $1`, id, w.Name, w.Note, w.Mode, at)
		}
		if no := (*pgconn.PgError)(nil); errors.As(err, &no) && no.ConstraintName == "zones_connection_id_name_key" {
			return conflict("There is a zone with this name already")
		}
		if err != nil {
			return err
		}
		if err := w.storeGuests(ctx, tx, r.id, id, b, there); err != nil {
			return err
		}
		return w.storeRules(ctx, tx, id, b)
	})
	if err != nil {
		return err
	}
	return r.JSON(http.StatusOK, object{"data": object{"id": id}})
}

func (w wish) storeGuests(ctx context.Context, tx pgx.Tx, connection, id string, b book, there map[int]*guest) error {
	keep := []int{}
	for _, g := range w.Guests {
		keep = append(keep, g.VMID)
		known := slices.IndexFunc(b.guests, func(m member) bool { return m.VMID == g.VMID })
		if known >= 0 {
			if of := b.zone(b.guests[known].Zone); of != nil && of.ID != id {
				return conflict(fmt.Sprintf("%s is in the zone “%s” already. Take it out there first", b.guests[known].called(), of.Name))
			}
		}
		now := there[g.VMID]
		mine := known >= 0 && b.guests[known].Zone == id
		switch {
		case now == nil && !mine:
			return bad(fmt.Sprintf("The cluster has no guest %d", g.VMID))
		case now != nil && now.Template:
			return bad(fmt.Sprintf("%d is a template, which never runs", g.VMID))
		case now == nil: // deleted since, and still in the list
			if _, err := tx.Exec(ctx, `UPDATE zone_guests SET typed = $3 WHERE connection_id = $1 AND vmid = $2`, connection, g.VMID, g.Typed); err != nil {
				return err
			}
			continue
		}
		// Who puts a guest in again after it was deleted means the new one.
		if _, err := tx.Exec(ctx, `INSERT INTO zone_guests (connection_id, vmid, zone_id, kind, name, typed) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (connection_id, vmid) DO UPDATE SET zone_id = excluded.zone_id, kind = excluded.kind, name = excluded.name, typed = excluded.typed, gone = zone_guests.gone AND $7`,
			connection, g.VMID, id, now.Kind, now.Name, g.Typed, mine); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE zone_guests SET zone_id = NULL WHERE connection_id = $1 AND zone_id = $2 AND NOT vmid = ANY($3)`, connection, id, keep); err != nil {
		return err
	}
	return forget(ctx, tx, connection)
}

// forget deletes the guests that are in no zone and have nothing of ours left.
func forget(ctx context.Context, tx pgx.Tx, connection string) error {
	_, err := tx.Exec(ctx, `DELETE FROM zone_guests WHERE connection_id = $1 AND zone_id IS NULL AND sets = '{}' AND switched IS NULL`, connection)
	return err
}

func (w wish) storeRules(ctx context.Context, tx pgx.Tx, id string, b book) error {
	var old []allowed
	if z := b.zone(id); z != nil {
		old = z.Rules
	}
	if _, err := tx.Exec(ctx, `DELETE FROM zone_rules WHERE zone_id = $1`, id); err != nil {
		return err
	}
	used := map[string]bool{}
	for i, a := range w.Rules {
		if a.Source == "zone" {
			// A new zone does not know its own id yet.
			if a.Zone == "self" {
				a.Zone = id
			}
			if b.zone(a.Zone) == nil {
				return bad("A line names a zone that is not there")
			}
		}
		// A line keeps its id, so that its rule in Proxmox stays.
		known := slices.IndexFunc(old, func(o allowed) bool {
			if a.ID != "" {
				return o.ID == a.ID && !used[o.ID]
			}
			return !used[o.ID] && o.Source == a.Source && o.Zone == a.Zone && o.Net == a.Net && o.Proto == a.Proto && o.Ports == a.Ports
		})
		if a.ID = ids.CUID(); known >= 0 {
			a.ID = old[known].ID
		}
		used[a.ID] = true
		if _, err := tx.Exec(ctx, `INSERT INTO zone_rules (id, zone_id, position, source, source_zone, net, proto, ports, note) VALUES ($1, $2, $3, $4, nullif($5, ''), $6, $7, $8, $9)`,
			a.ID, id, i, a.Source, a.Zone, a.Net, a.Proto, a.Ports, a.Note); err != nil {
			return err
		}
	}
	return nil
}

func remove(r request) error {
	ctx, id := r.Context(), r.Param("zone")
	err := r.Tx(func(tx pgx.Tx) error {
		if err := alone(ctx, tx, r.id); err != nil {
			return err
		}
		b, err := read(ctx, tx, r.id)
		if err != nil {
			return err
		}
		z := b.zone(id)
		if z == nil {
			return api.Refuse(http.StatusNotFound, "There is no such zone")
		}
		for _, o := range b.zones {
			if o.ID != id && slices.ContainsFunc(o.Rules, func(a allowed) bool { return a.Zone == id }) {
				return conflict("The zone “" + o.Name + "” allows this zone. Take that line out first")
			}
		}
		if z.Made {
			return conflict("Something of this zone may still be in Proxmox. Switch it off, apply that, and delete it then")
		}
		if _, err := tx.Exec(ctx, `DELETE FROM zones WHERE id = $1`, id); err != nil {
			return err
		}
		return forget(ctx, tx, r.id)
	})
	if err != nil {
		return err
	}
	return r.JSON(http.StatusOK, object{"data": object{"id": id}})
}

func open(ctx context.Context, k *api.Kit, id string) (proxmox.Connection, error) {
	return k.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), id)
}
