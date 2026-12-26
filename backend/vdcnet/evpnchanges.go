package vdcnet

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/netguard"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

var errVNIsUnknown = api.Refuse(http.StatusServiceUnavailable, "Cannot check that the VNIs are free, because a cluster does not say which ones it uses. Try again later.")

// controllerWish is the EVPN controller a cluster binds a zone to: one that
// exists, or a simple one to create.
type controllerWish struct {
	name, peers string
	create      bool
	asn         int
}

type memberWish struct {
	connection string
	controller controllerWish
}

func between(v any, label string, low, high int) (int, error) {
	n, ok := loose.Whole(v)
	if text, isText := v.(string); isText && strings.TrimSpace(text) == "" {
		ok = false
	}
	if !ok || n < low || n > high {
		return 0, evpnf("%s must be an integer between %d and %d.", label, low, high)
	}
	return n, nil
}

func evpnName(v any) (string, error) {
	const longest = 40
	name := strings.TrimSpace(loose.Text(v))
	if name == "" || len(utf16.Encode([]rune(name))) > longest {
		return "", evpnf("the name is required, %d characters at most.", longest)
	}
	return name, nil
}

func evpnDescription(v any) *string {
	text := strings.TrimSpace(loose.Text(v))
	if !loose.Truthy(v) || text == "" {
		return nil
	}
	return &text
}

func evpnRange(start, end any) (low, high int, err error) {
	if low, err = between(start, "the first VNI of the range", 1, vdc.MaxVNI); err != nil {
		return 0, 0, err
	}
	if high, err = between(end, "the last VNI of the range", 1, vdc.MaxVNI); err != nil {
		return 0, 0, err
	}
	if low > high {
		return 0, 0, evpnf("the VNI range starts at %d, above its end %d.", low, high)
	}
	return low, high, nil
}

func parseController(v any) (controllerWish, error) {
	o, _ := v.(map[string]any)
	c := controllerWish{name: strings.TrimSpace(loose.Text(o["name"]))}
	if !evpnControllerID.MatchString(c.name) {
		return c, evpnf(`a controller id must be lowercase letters, digits, "-" or "_", and start with a letter.`)
	}
	switch o["mode"] {
	case "existing":
		return c, nil
	case "create":
		c.create = true
	default:
		return c, evpnf("each cluster needs an EVPN controller, existing or to create.")
	}
	var err error
	if c.asn, err = between(o["asn"], "the AS number", 1, 1<<32-1); err != nil {
		return c, err
	}
	peers := []string{}
	for _, p := range parsePeers(o["peers"]) {
		text, ok := vdc.Address(p)
		if !ok {
			return c, evpnf(`"%s" is not a valid IPv4 or IPv6 address.`, p)
		}
		peers = unique(peers, []string{text})
	}
	if len(peers) == 0 {
		return c, evpnf("a new controller needs at least one peer address.")
	}
	c.peers = strings.Join(peers, ",")
	return c, nil
}

func parseMembers(v any) ([]memberWish, error) {
	list, _ := v.([]any)
	if len(list) == 0 {
		return nil, evpnf("select at least one cluster.")
	}
	var out []memberWish
	for _, one := range list {
		o, _ := one.(map[string]any)
		m := memberWish{connection: strings.TrimSpace(loose.Text(o["connectionId"]))}
		if m.connection == "" {
			return nil, evpnf("a cluster is missing its id.")
		}
		if slices.ContainsFunc(out, func(other memberWish) bool { return other.connection == m.connection }) {
			return nil, evpnf("a cluster is listed twice.")
		}
		var err error
		if m.controller, err = parseController(o["controller"]); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// free checks the range and the VRF of a zone against everything that has a
// VNI: the other zones, the ranges of the vDCs, and every network on any
// cluster. Networks of the zone itself may be in its range, and a new range
// must still hold them.
func (w networks) free(z evpnRow) error {
	reach := reserved{start: z.Start, end: z.End}
	if reach.holds(z.VRF) {
		return evpnf("the VRF VNI %d must stay outside the VNI range of the zone.", z.VRF)
	}
	others, err := w.evpnRows(`WHERE z.id <> $1 ORDER BY z.created_at`, z.ID)
	if err != nil {
		return err
	}
	overlaps := func(r reserved) bool { return reach.start <= r.end && r.start <= reach.end }
	for _, o := range others {
		r := reserved{start: o.Start, end: o.End}
		switch {
		case overlaps(r):
			return evpnf(`the VNI range overlaps the range %d-%d of EVPN zone "%s".`, o.Start, o.End, o.Name)
		case o.VRF == z.VRF, r.holds(z.VRF):
			return evpnf(`the VRF VNI %d is already reserved by EVPN zone "%s".`, z.VRF, o.Name)
		case reach.holds(o.VRF):
			return evpnf(`the VNI range contains the VRF VNI %d of EVPN zone "%s".`, o.VRF, o.Name)
		}
	}
	rows, err := w.DB.Query(w.ctx, `SELECT vni_range_start, vni_range_end, name FROM vdcs WHERE vni_range_start IS NOT NULL AND vni_range_end IS NOT NULL ORDER BY created_at`)
	if err != nil {
		return err
	}
	ranges, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (r reserved, err error) { return r, row.Scan(&r.start, &r.end, &r.zone) })
	if err != nil {
		return err
	}
	for _, r := range ranges {
		if overlaps(r) {
			return evpnf(`the VNI range overlaps the range %d-%d of vDC "%s".`, r.start, r.end, r.zone)
		}
		if r.holds(z.VRF) {
			return evpnf(`the VRF VNI %d is inside the range %d-%d of vDC "%s".`, z.VRF, r.start, r.end, r.zone)
		}
	}

	own := map[int]bool{}
	check := func(vni int, by string) error {
		switch {
		case own[vni]:
		case vni == z.VRF:
			return evpnf("the VRF VNI %d is already used by %s.", vni, by)
		case reach.holds(vni):
			return evpnf("VNI %d of the range is already used by %s. Choose a free range.", vni, by)
		}
		return nil
	}
	rows, err = w.DB.Query(w.ctx, `SELECT vni, name FROM tenant_networks WHERE evpn_zone_id = $1 ORDER BY created_at`, z.ID)
	if err != nil {
		return err
	}
	var (
		vni int
		by  string
	)
	if _, err := pgx.ForEachRow(rows, []any{&vni, &by}, func() error {
		own[vni] = true
		if !reach.holds(vni) {
			return evpnf(`the VNI range must still hold VNI %d of network "%s", already created in the zone.`, vni, by)
		}
		return nil
	}); err != nil {
		return err
	}
	live, err := w.overlays("", cluster.overlay)
	if errors.Is(err, errNoNumber) {
		return errVNIsUnknown
	}
	if err != nil {
		return err
	}
	rows, err = w.DB.Query(w.ctx, `SELECT vni, by FROM (SELECT 1 AS part, n.created_at, n.vxlan_tag AS vni, format('network "%s" of vDC "%s"', coalesce(n.display_name, n.pve_name), v.name) AS by
		FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE n.type = 'vxlan' UNION ALL SELECT 2, created_at, vni, format('tenant network "%s"', name) FROM tenant_networks) u ORDER BY part, created_at`)
	if err != nil {
		return err
	}
	written := map[int]bool{}
	if _, err := pgx.ForEachRow(rows, []any{&vni, &by}, func() error { written[vni] = true; return check(vni, by) }); err != nil {
		return err
	}
	for _, o := range live {
		for _, v := range append(o.vnets, o.vrfs...) {
			if written[v.tag] || v.zone == z.Zone && o.evpn[v.zone] {
				continue
			}
			by := fmt.Sprintf(`VNet "%s" of zone "%s" on cluster "%s"`, v.name, v.zone, o.name)
			if v.name == "" {
				by = fmt.Sprintf(`the VRF of EVPN zone "%s" on cluster "%s"`, v.zone, o.name)
			}
			if err := check(v.tag, by); err != nil {
				return err
			}
		}
	}
	return nil
}

// evpnPlan is what one cluster needs to carry a zone.
type evpnPlan struct {
	memberWish
	pve   cluster
	adopt bool // the zone runs there already, with the same settings
}

func (w networks) plan(z evpnRow, m memberWish) (evpnPlan, error) {
	plan := evpnPlan{memberWish: m}
	pve, err := w.pveCluster(m.connection)
	if err != nil {
		return plan, err
	}
	plan.pve = pve
	var (
		controllers []liveController
		running     []liveEVPN
		all         []liveZone
	)
	err = together(
		func() (err error) { controllers, err = pve.controllers(); return err },
		func() (err error) { running, err = pve.evpnZonesLive(); return err },
		func() (err error) { all, err = pve.zones(); return err })
	if err != nil {
		return plan, failed(fmt.Sprintf(`EVPN zone: cluster "%s" cannot be read`, pve.name), err)
	}
	known := slices.ContainsFunc(controllers, func(c liveController) bool { return c.Name == m.controller.name })
	if !m.controller.create && !known {
		return plan, evpnf(`cluster "%s" has no EVPN controller "%s".`, pve.name, m.controller.name)
	}
	if m.controller.create && known {
		return plan, evpnf(`cluster "%s" already has a controller "%s": select it instead of creating it.`, pve.name, m.controller.name)
	}
	// One that waits to be deleted is gone with the next apply, so it is made anew.
	at := slices.IndexFunc(running, func(l liveEVPN) bool { return l.Zone == z.Zone && orNull(l.State) != "deleted" })
	if at < 0 {
		for _, other := range all {
			if kind := loose.Text(other.Type); loose.Text(other.Zone) == z.Zone && kind != "" {
				return plan, evpnf(`cluster "%s" already has a %s zone "%s".`, pve.name, kind, z.Zone)
			}
		}
		if missing := pve.withoutFRR(); len(missing) > 0 {
			return plan, evpnf(`the frr packages are missing on %s of cluster "%s": install frr and frr-pythontools on these nodes first.`, strings.Join(missing, ", "), pve.name)
		}
		return plan, nil
	}
	live := running[at]
	switch {
	case live.VRF == nil || *live.VRF != z.VRF:
		return plan, evpnf(`zone "%s" of cluster "%s" uses VRF VNI %s, not %d.`, z.Zone, pve.name, orNull(live.VRF), z.VRF)
	case live.Controller == nil || *live.Controller != m.controller.name:
		return plan, evpnf(`zone "%s" of cluster "%s" is bound to controller "%s".`, z.Zone, pve.name, orNull(live.Controller))
	case mtuOr(live.MTU) != mtuOr(z.MTU):
		return plan, evpnf(`zone "%s" of cluster "%s" has MTU %s, not %s.`, z.Zone, pve.name, mtuOr(live.MTU), mtuOr(z.MTU))
	}
	plan.adopt = true
	return plan, nil
}

func (p cluster) createEVPNZone(z evpnRow, controller string) error {
	form := proxmox.Form{{"type", "evpn"}, {"zone", z.Zone}, {"controller", controller}, {"vrf-vxlan", strconv.Itoa(z.VRF)}}
	if z.MTU != nil {
		form.Add("mtu", strconv.Itoa(*z.MTU))
	}
	if _, err := p.send("POST", "/cluster/sdn/zones", form); err != nil {
		return failed(`Failed to create SDN zone "`+z.Zone+`"`, err)
	}
	return nil
}

func (p cluster) deleteEVPNZone(zone string) error {
	if _, err := p.send("DELETE", zonePath(zone), nil); err != nil && !gone(err) {
		return failed(`Failed to delete SDN zone "`+zone+`"`, err)
	}
	return nil
}

// stage makes the controller and the zone on one cluster, without applying
// them. When that fails it takes back what it made.
func (p evpnPlan) stage(z evpnRow) error {
	if c := p.controller; c.create {
		form := proxmox.Form{{"type", "evpn"}, {"controller", c.name}, {"asn", strconv.Itoa(c.asn)}, {"peers", c.peers}}
		if _, err := p.pve.send("POST", "/cluster/sdn/controllers", form); err != nil {
			return failed(`Failed to create SDN controller "`+c.name+`"`, err)
		}
	}
	if p.adopt {
		return nil
	}
	err := p.pve.createEVPNZone(z, p.controller.name)
	if err != nil {
		p.dropController()
	}
	return err
}

func (p evpnPlan) dropController() {
	if !p.controller.create {
		return
	}
	if _, err := p.pve.send("DELETE", "/cluster/sdn/controllers/"+proxmox.Escape(p.controller.name), nil); err != nil {
		p.pve.Log.Error("an EVPN controller stays in Proxmox that nothing uses", "connection", p.connection, "controller", p.controller.name, "error", err)
	}
}

// undo takes back what stage made.
func (p evpnPlan) undo(z evpnRow) {
	if !p.adopt {
		if err := p.pve.deleteEVPNZone(z.Zone); err != nil {
			p.pve.Log.Error("an EVPN zone stays in Proxmox that is not in the database", "connection", p.connection, "zone", z.Zone, "error", err)
		}
	}
	p.dropController()
}

// notApplied names a cluster that has a change but does not use it yet.
type notApplied struct {
	Name  string `json:"connectionName"`
	Error string `json:"error"`
}

func (p cluster) applyZone() *notApplied {
	err := p.apply()
	if err == nil {
		return nil
	}
	p.Log.Warn("cannot apply the change of an EVPN zone", "cluster", p.name, "error", err)
	return &notApplied{p.name, reason(err)}
}

// carry makes the zone on more clusters and writes them down. Every cluster is
// checked before the first change, and a failure undoes them all.
func (w networks) carry(z evpnRow, wishes []memberWish, write func(pgx.Tx) error) ([]evpnPlan, error) {
	plans, jobs := make([]evpnPlan, len(wishes)), []func() error{}
	for i, m := range wishes {
		jobs = append(jobs, func() (err error) { plans[i], err = w.plan(z, m); return err })
	}
	if err := together(jobs...); err != nil {
		return nil, err
	}
	var touched []cluster
	for _, p := range plans {
		if p.changes() {
			touched = append(touched, p.pve)
		}
	}
	if err := w.clear(touched...); err != nil {
		return nil, err
	}
	undo := func(made []evpnPlan) {
		for _, p := range slices.Backward(made) {
			p.undo(z)
		}
	}
	for i, p := range plans {
		if err := p.stage(z); err != nil {
			undo(plans[:i])
			return nil, err
		}
	}
	err := w.tx(func(tx pgx.Tx) error {
		if err := write(tx); err != nil {
			return err
		}
		for _, p := range plans {
			if _, err := tx.Exec(w.ctx, `INSERT INTO sdn_evpn_zone_members (id, zone_id, connection_id, controller, controller_created, adopted, created_at) VALUES ($1, $2, $3, $4, $5, $6, now())`,
				ids.UUID(), z.ID, p.connection, p.controller.name, p.controller.create, p.adopt); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		undo(plans)
	}
	return plans, err
}

// changes reports whether a cluster gets anything new. One that ran it all
// before needs nothing.
func (p evpnPlan) changes() bool { return !p.adopt || p.controller.create }

// applyPlans makes the clusters that were changed use the change, and returns
// those that could not.
func applyPlans(plans []evpnPlan) []notApplied {
	results, jobs := make([]*notApplied, len(plans)), []func() error{}
	for i, p := range plans {
		if p.changes() {
			jobs = append(jobs, func() error { results[i] = p.pve.applyZone(); return nil })
		}
	}
	_ = together(jobs...)
	out := []notApplied{}
	for _, r := range results {
		if r != nil {
			out = append(out, *r)
		}
	}
	return out
}

type zoneAnswer struct {
	Data   any          `json:"data"`
	Failed []notApplied `json:"applyErrors"`
}

func createZone(c *api.Call) error {
	o, err := body(c)
	if err != nil {
		return err
	}
	z := evpnRow{ID: ids.UUID(), Description: evpnDescription(o["description"])}
	if z.Name, err = evpnName(o["name"]); err != nil {
		return err
	}
	if z.Zone = strings.TrimSpace(loose.Text(o["zoneName"])); !evpnZoneID.MatchString(z.Zone) {
		return evpnf("the Proxmox zone id must be 2 to 8 lowercase letters or digits and start with a letter.")
	}
	if z.VRF, err = between(o["vrfVxlan"], "the VRF VNI", 1, vdc.MaxVNI); err != nil {
		return err
	}
	if v := o["mtu"]; v != nil && strings.TrimSpace(loose.Text(v)) != "" {
		mtu, err := between(v, "MTU", 1280, 65520)
		if err != nil {
			return err
		}
		z.MTU = &mtu
	}
	if z.Start, z.End, err = evpnRange(o["vniStart"], o["vniEnd"]); err != nil {
		return err
	}
	members, err := parseMembers(o["members"])
	if err != nil {
		return err
	}

	w := changes(c)
	var plans []evpnPlan
	err = w.alone(func() error {
		clash, err := w.evpnRows(`WHERE z.name = $1 OR z.zone_name = $2 LIMIT 1`, z.Name, z.Zone)
		if err != nil {
			return err
		}
		if len(clash) > 0 && clash[0].Name == z.Name {
			return evpnf(`a zone named "%s" already exists.`, z.Name)
		}
		if len(clash) > 0 {
			return evpnf(`the Proxmox zone id "%s" is already declared by zone "%s".`, z.Zone, clash[0].Name)
		}
		if err := w.free(z); err != nil {
			return err
		}
		plans, err = w.carry(z, members, func(tx pgx.Tx) error {
			_, err := tx.Exec(w.ctx, `INSERT INTO sdn_evpn_zones (id, name, description, zone_name, vrf_vxlan, mtu, vni_start, vni_end, created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now(), now())`,
				z.ID, z.Name, z.Description, z.Zone, z.VRF, z.MTU, z.Start, z.End, optional(c.Caller.UserID))
			return err
		})
		return err
	})
	if err != nil {
		return err
	}
	late := applyPlans(plans)
	if z, err = w.evpnRow(z.ID); err != nil {
		return err
	}
	controllers := []string{}
	for _, m := range z.Members {
		if m.ControllerCreated {
			controllers = append(controllers, m.Controller)
		}
	}
	if _, err := c.Audit.Record(w.ctx, z.record("create", map[string]any{"zoneName": z.Zone, "vrfVxlan": z.VRF, "vniRange": fmt.Sprintf("%d-%d", z.Start, z.End),
		"clusters": z.clusters(), "controllersCreated": controllers, "applyErrors": len(late)})); err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, zoneAnswer{z, late})
}

// changeZone changes the name, the description and the range. The rest is what
// Proxmox runs.
func changeZone(c *api.Call) error {
	o, err := body(c)
	if err != nil {
		return err
	}
	w := changes(c)
	var z evpnRow
	err = w.alone(func() error {
		if z, err = w.evpnRow(c.Param("id")); err != nil {
			return err
		}
		if o.Has("name") {
			if z.Name, err = evpnName(o["name"]); err != nil {
				return err
			}
			clash, err := w.evpnRows(`WHERE z.name = $1 AND z.id <> $2`, z.Name, z.ID)
			if err != nil {
				return err
			}
			if len(clash) > 0 {
				return evpnf(`a zone named "%s" already exists.`, z.Name)
			}
		}
		if o.Has("description") {
			z.Description = evpnDescription(o["description"])
		}
		if o.Has("vniStart") || o.Has("vniEnd") {
			start, end := o["vniStart"], o["vniEnd"]
			if start == nil {
				start = float64(z.Start)
			}
			if end == nil {
				end = float64(z.End)
			}
			low, high, err := evpnRange(start, end)
			if err != nil {
				return err
			}
			if low != z.Start || high != z.End {
				z.Start, z.End = low, high
				if err := w.free(z); err != nil {
					return err
				}
			}
		}
		_, err := c.DB.Exec(w.ctx, `UPDATE sdn_evpn_zones SET name = $1, description = $2, vni_start = $3, vni_end = $4, updated_at = now() WHERE id = $5`, z.Name, z.Description, z.Start, z.End, z.ID)
		return err
	})
	if err != nil {
		return err
	}
	if _, err := c.Audit.Record(w.ctx, z.record("update", map[string]any{"vniRange": fmt.Sprintf("%d-%d", z.Start, z.End)})); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{z})
}

func extendZone(c *api.Call) error {
	o, err := body(c)
	if err != nil {
		return err
	}
	w := changes(c)
	var z evpnRow
	var plans []evpnPlan
	// Not while the zone is deleted: that would leave it in this cluster alone.
	err = w.alone(func() error {
		if z, err = w.evpnRow(c.Param("id")); err != nil {
			return err
		}
		members, err := parseMembers([]any{map[string]any(o)})
		if err != nil {
			return err
		}
		if _, err := z.member(members[0].connection); err == nil {
			return evpnf("this cluster already carries the zone.")
		}
		plans, err = w.carry(z, members, func(pgx.Tx) error { return nil })
		return err
	})
	if err != nil {
		return err
	}
	late := applyPlans(plans)
	if z, err = w.evpnRow(z.ID); err != nil {
		return err
	}
	if _, err := c.Audit.Record(w.ctx, z.record("update", map[string]any{"added": o["connectionId"], "clusters": z.clusters()})); err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, zoneAnswer{z, late})
}

// attachedVDCs refuses while a vDC may use the zone, on one cluster or on any.
func (w networks) attachedVDCs(z evpnRow, connection, where string) error {
	var count int
	if err := w.DB.QueryRow(w.ctx, `SELECT count(*) FROM vdcs WHERE evpn_zone_id = $1 AND $2 IN ('', connection_id)`, z.ID, connection).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return evpnf(`%d vDC(s)%s are still attached to "%s". Detach them first.`, count, where, z.Name)
	}
	return nil
}

// removeZone takes a zone away from clusters, once it may go from all of them. It
// is deleted there when ProxCenter made it and it is empty, and left alone when it
// was adopted. The controller always stays, because other zones may use it.
func (w networks) removeZone(z evpnRow, members []evpnMember) ([]notApplied, error) {
	late, clusters, touched := []notApplied{}, make([]cluster, len(members)), []cluster{}
	for i, m := range members {
		if err := w.attachedVDCs(z, m.Connection, " of this cluster"); err != nil {
			return late, err
		}
		if m.Adopted {
			continue
		}
		pve, err := w.pveCluster(m.Connection)
		if err != nil {
			return late, err
		}
		count, err := pve.vnetCount(z.Zone)
		if err != nil {
			return late, err
		}
		if count > 0 {
			return late, evpnf(`zone "%s" still holds %d VNet(s) on cluster "%s".`, z.Zone, count, pve.name)
		}
		clusters[i], touched = pve, append(touched, pve)
	}
	if err := w.clear(touched...); err != nil {
		return late, err
	}
	for i, m := range members {
		if !m.Adopted {
			if err := clusters[i].deleteEVPNZone(z.Zone); err != nil {
				return late, err
			}
			if one := clusters[i].applyZone(); one != nil {
				late = append(late, *one)
			}
		}
		if _, err := w.DB.Exec(w.ctx, `DELETE FROM sdn_evpn_zone_members WHERE id = $1`, m.ID); err != nil {
			return late, err
		}
	}
	return late, nil
}

func shrinkZone(c *api.Call) error {
	connection := c.R.URL.Query().Get("connectionId")
	if connection == "" {
		return api.Refuse(http.StatusBadRequest, "connectionId is required")
	}
	w := changes(c)
	var z evpnRow
	var late []notApplied
	err := w.alone(func() (err error) {
		if z, err = w.evpnRow(c.Param("id")); err != nil {
			return err
		}
		m, err := z.member(connection)
		if err == nil {
			late, err = w.removeZone(z, []evpnMember{m})
		}
		return err
	})
	if err != nil {
		return err
	}
	if z, err = w.evpnRow(z.ID); err != nil {
		return err
	}
	if _, err := c.Audit.Record(w.ctx, z.record("update", map[string]any{"removed": connection, "clusters": z.clusters()})); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, zoneAnswer{z, late})
}

func deleteZone(c *api.Call) error {
	w := changes(c)
	var z evpnRow
	var late []notApplied
	err := w.alone(func() (err error) {
		if z, err = w.evpnRow(c.Param("id")); err != nil {
			return err
		}
		if err := w.attachedVDCs(z, "", ""); err != nil {
			return err
		}
		// Node finds out after it has emptied the clusters, when the database refuses.
		if z.Networks > 0 {
			return evpnf(`"%s" still holds %d network(s) of tenants. Delete them first.`, z.Name, z.Networks)
		}
		if late, err = w.removeZone(z, z.Members); err != nil {
			return err
		}
		_, err = c.DB.Exec(w.ctx, `DELETE FROM sdn_evpn_zones WHERE id = $1`, z.ID)
		return err
	})
	if err != nil {
		return err
	}
	if _, err := c.Audit.Record(w.ctx, z.record("delete", map[string]any{"zoneName": z.Zone, "clusters": z.clusters(), "applyErrors": len(late)})); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, zoneAnswer{map[string]bool{"success": true}, late})
}

// resyncZone makes a zone again that is gone from a cluster, and applies a
// change that waits. A zone that differs stays as someone made it in Proxmox.
func resyncZone(c *api.Call) error {
	o, err := body(c)
	if err != nil {
		return err
	}
	connection := o.String("connectionId")
	if connection == "" {
		return api.Refuse(http.StatusBadRequest, "connectionId is required")
	}
	w := changes(c)
	z, err := w.evpnRow(c.Param("id"))
	if err != nil {
		return err
	}
	m, err := z.member(connection)
	if err != nil {
		return err
	}
	before := w.evpnState(z, m)
	switch before.State {
	case "unreachable":
		return evpnf(`cluster "%s" cannot be reached.`, before.Name)
	case "drift":
		return evpnf(`zone "%s" differs on cluster "%s" (%s): fix it in Proxmox.`, z.Zone, before.Name, *before.Detail)
	case "controller-missing":
		return evpnf(`controller "%s" no longer exists on cluster "%s".`, m.Controller, before.Name)
	}
	if before.State != "ok" {
		pve, err := w.pveCluster(connection)
		if err != nil {
			return err
		}
		if err := pve.resync(z, m, before.State); err != nil {
			return err
		}
	}
	return c.JSON(http.StatusOK, data{w.evpnState(z, m)})
}

func (p cluster) resync(z evpnRow, m evpnMember, state string) (err error) {
	if state == "pending" {
		// It is what the database wants, so it is ours whoever put it aside.
		wanted := map[string]any{"vrf-vxlan": strconv.Itoa(z.VRF), "controller": m.Controller, "mtu": "deleted"}
		if z.MTU != nil {
			wanted["mtu"] = strconv.Itoa(*z.MTU)
		}
		drop := netguard.Of(p.Kit).Claim(p.conn, netguard.Zone, z.Zone, wanted)
		defer func() {
			if err != nil {
				drop()
			}
		}()
	}
	if err := p.clear(); err != nil {
		return err
	}
	if state == "missing" {
		if err := p.createEVPNZone(z, m.Controller); err != nil {
			return err
		}
	}
	return p.apply()
}
