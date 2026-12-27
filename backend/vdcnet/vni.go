package vdcnet

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

const firstVNI = 10000

// blank reports whether a number was left out.
func blank(v any) bool { return v == nil || v == "" }

func parseVNI(v any) (*int, error) {
	if s, isText := v.(string); v == nil || isText && strings.TrimSpace(s) == "" {
		return nil, nil
	}
	n, ok := loose.Whole(v)
	if !ok || n < 1 || n > vdc.MaxVNI {
		return nil, api.Refuse(http.StatusBadRequest, fmt.Sprintf("VNI must be an integer between 1 and %d.", vdc.MaxVNI))
	}
	return &n, nil
}

// overlay is what one cluster uses.
type overlay struct {
	name  string
	vnets []liveVNet
	vrfs  []liveVNet      // the VRF of each EVPN zone, which has no name
	evpn  map[string]bool // its EVPN zones
}

// overlay reads the VNIs of a cluster.
func (p cluster) overlay() (overlay, error) {
	zones, err := p.zones()
	if err != nil {
		return overlay{}, err
	}
	uses := map[string]bool{}
	out := overlay{evpn: map[string]bool{}}
	for _, z := range zones {
		kind, name := loose.Text(z.Type), loose.Text(z.Zone)
		uses[name] = kind == "vxlan" || kind == "evpn"
		out.evpn[name] = kind == "evpn"
		if n, ok := loose.Whole(z.VRF); ok && kind == "evpn" {
			out.vrfs = append(out.vrfs, liveVNet{zone: name, tag: n})
		}
	}
	vnets, err := p.vnets()
	if err != nil {
		return overlay{}, err
	}
	for _, v := range vnets {
		if v.tag >= 0 && uses[v.zone] {
			out.vnets = append(out.vnets, v)
		}
	}
	return out, nil
}

// overlays reads every cluster but one at the same time. It fails when one of
// them does not answer.
func (w networks) overlays(except string, read func(cluster) (overlay, error)) ([]overlay, error) {
	rows, err := w.DB.Query(w.ctx, `SELECT id, name FROM "Connection" WHERE type = 'pve' AND id <> $1`, except)
	if err != nil {
		return nil, err
	}
	type server struct{ ID, Name string }
	servers, err := pgx.CollectRows(rows, pgx.RowToStructByPos[server])
	if err != nil {
		return nil, err
	}
	out, failed := make([]overlay, len(servers)), make([]bool, len(servers))
	var work sync.WaitGroup
	for i, s := range servers {
		work.Go(func() {
			p, err := w.cluster(s.ID)
			if err == nil {
				out[i], err = read(p)
			}
			if err != nil {
				w.Log.Warn("cannot read which VNIs a cluster uses", "connection", s.ID, "error", err)
				failed[i] = true
			}
			out[i].name = s.Name
		})
	}
	work.Wait()
	if slices.Contains(failed, true) {
		return nil, errNoNumber
	}
	return out, nil
}

// holder is the vDC and the network that use a VNI. Both are empty for a use
// that a tenant may not know about.
type holder struct{ vdc, network string }

type reserved struct {
	start, end int
	zone       string
}

func (r reserved) holds(vni int) bool { return vni >= r.start && vni <= r.end }

func inside(vni int, ranges []reserved) bool {
	for _, r := range ranges {
		if r.holds(vni) {
			return true
		}
	}
	return false
}

type evpnZone struct {
	Name            string
	VRF, Start, End int
}

func (w networks) evpnZones() ([]evpnZone, error) {
	rows, err := w.DB.Query(w.ctx, `SELECT zone_name, vrf_vxlan, vni_start, vni_end FROM sdn_evpn_zones`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[evpnZone])
}

// taken returns every VNI in use, on any cluster: the VXLAN port of the nodes
// is shared, so one VNI must not mean two networks. With p nil no cluster comes
// first.
func (w networks) taken(p *cluster, connection string) (map[int]holder, error) {
	taken := map[int]holder{}
	add := func(vni int, h holder) {
		if _, ok := taken[vni]; !ok {
			taken[vni] = h
		}
	}
	rows, err := w.DB.Query(w.ctx, `SELECT n.vxlan_tag, n.vdc_id, coalesce(n.display_name, n.pve_name) FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id
		WHERE n.type = 'vxlan' ORDER BY v.connection_id = $1 DESC, n.created_at`, connection)
	if err != nil {
		return nil, err
	}
	var (
		vni int
		h   holder
	)
	if _, err := pgx.ForEachRow(rows, []any{&vni, &h.vdc, &h.network}, func() error { add(vni, h); return nil }); err != nil {
		return nil, err
	}
	rows, err = w.DB.Query(w.ctx, `SELECT vni FROM tenant_networks UNION ALL SELECT vrf_vxlan FROM sdn_evpn_zones`)
	if err != nil {
		return nil, err
	}
	if _, err := pgx.ForEachRow(rows, []any{&vni}, func() error { add(vni, holder{}); return nil }); err != nil {
		return nil, err
	}
	var live []overlay
	if p != nil {
		own, err := p.overlay()
		if err != nil {
			w.Log.Warn("cannot read which VNIs a cluster uses", "connection", connection, "error", err)
			return nil, errNoNumber
		}
		live = append(live, own)
	}
	others, err := w.overlays(connection, cluster.overlay)
	if err != nil {
		return nil, err
	}
	for _, o := range append(live, others...) {
		for _, v := range o.vnets {
			add(v.tag, holder{})
		}
		for _, n := range o.vrfs {
			add(n.tag, holder{})
		}
	}
	return taken, nil
}

// kept returns the ranges a vDC must stay out of.
func (w networks) kept(connection, vdcID string) ([]reserved, error) {
	rows, err := w.DB.Query(w.ctx, `SELECT vni_range_start, vni_range_end, name FROM vdcs WHERE connection_id = $1 AND id <> $2 AND vni_range_start IS NOT NULL AND vni_range_end IS NOT NULL
		UNION ALL SELECT vni_start, vni_end, zone_name FROM sdn_evpn_zones`, connection, vdcID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (r reserved, err error) { return r, row.Scan(&r.start, &r.end, &r.zone) })
}

// pickVNI returns the VNI of a new network: the one asked for, or a free one.
func (p cluster) pickVNI(v target, wanted *int) (int, error) {
	hasRange := v.transport.Sharing != "dedicated" && v.transport.VNIStart != nil
	limits, rangeText := reserved{}, ""
	if hasRange {
		limits.start, limits.end = *v.transport.VNIStart, *v.transport.VNIEnd
		rangeText = fmt.Sprintf("%d-%d", limits.start, limits.end)
	}
	refuse := func(status int, format string, args ...any) (int, error) {
		return 0, api.Refuse(status, fmt.Sprintf(format, args...))
	}
	if wanted != nil {
		if !hasRange && v.transport.Sharing != "dedicated" {
			return refuse(http.StatusBadRequest, "Your provider has not assigned a VNI range to this vDC: the VNI is allocated automatically, leave it empty.")
		}
		if hasRange && !limits.holds(*wanted) {
			return refuse(http.StatusBadRequest, "VNI %d is outside the range %s assigned to your vDC on this transport.", *wanted, rangeText)
		}
	}
	taken, err := p.taken(&p, v.connection)
	if err != nil {
		return 0, err
	}
	if wanted == nil && hasRange {
		for vni := limits.start; vni <= limits.end; vni++ {
			if _, ok := taken[vni]; !ok {
				return vni, nil
			}
		}
		return refuse(http.StatusConflict, "No free VNI left in the range %s assigned to your vDC.", rangeText)
	}
	kept, err := p.kept(v.connection, v.id)
	if err != nil {
		return 0, err
	}
	if wanted != nil {
		h, used := taken[*wanted]
		if used && h.vdc == v.id {
			return refuse(http.StatusConflict, `VNI %d is already used by your network "%s".`, *wanted, h.network)
		}
		if used || inside(*wanted, kept) {
			return refuse(http.StatusConflict, "VNI %d is already in use on this transport.", *wanted)
		}
		return *wanted, nil
	}

	// Above every number the cluster uses, VLAN tags included.
	var highest *int
	if err := p.DB.QueryRow(p.ctx, `SELECT max(n.vxlan_tag) FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE n.type = 'vxlan' AND v.connection_id = $1`, v.connection).Scan(&highest); err != nil {
		return 0, err
	}
	vni := firstVNI
	if highest != nil {
		vni = max(vni, *highest+1)
	}
	live, err := p.vnets()
	if err != nil {
		p.Log.Warn("cannot list the networks of a cluster", "connection", v.connection, "error", err)
		return 0, errNoNumber
	}
	for _, n := range live {
		vni = max(vni, n.tag+1)
	}
	for ; vni <= vdc.MaxVNI; vni++ {
		if _, used := taken[vni]; !used && !inside(vni, kept) {
			return vni, nil
		}
	}
	return refuse(http.StatusConflict, "No free VNI left below %d on this transport.", vdc.MaxVNI)
}

// pickVLAN returns the tag of a new VLAN network on a bridge. That of public addresses
// counts as taken, for the provider too.
func (p cluster) pickVLAN(v target, bridge string, wanted *int) (int, error) {
	rows, err := p.DB.Query(p.ctx, `SELECT range_start, range_end, '' FROM vdc_vlan_pools WHERE vdc_id = $1 AND bridge = $2 ORDER BY range_start`, v.id, bridge)
	if err != nil {
		return 0, err
	}
	pools, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (r reserved, err error) { return r, row.Scan(&r.start, &r.end, &r.zone) })
	if err != nil {
		return 0, err
	}
	if len(pools) == 0 {
		return 0, problemf(`Bridge "%s" has no VLAN pool in this vDC`, bridge)
	}
	rows, err = p.DB.Query(p.ctx, `SELECT n.vxlan_tag FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE n.type = 'vlan' AND n.bridge = $1 AND v.connection_id = $2`, bridge, v.connection)
	if err != nil {
		return 0, err
	}
	used, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		return 0, err
	}
	taken := map[int]bool{}
	for _, tag := range used {
		taken[tag] = true
	}
	if err := p.liveVLANs(bridge, taken); err != nil {
		p.Log.Warn("cannot read which VLAN tags a cluster uses", "connection", v.connection, "error", err)
		return 0, errNoNumber
	}
	public, err := held.Networks(p.ctx, p.DB, v.connection)
	if err != nil {
		return 0, err
	}
	for _, n := range public {
		for _, pool := range pools {
			for tag := pool.start; tag <= pool.end; tag++ {
				taken[tag] = taken[tag] || n.Meets(bridge, tag, tag)
			}
		}
	}
	if wanted != nil {
		if !inside(*wanted, pools) {
			return 0, problemf(`VLAN tag %d is outside the vDC pools for bridge "%s"`, *wanted, bridge)
		}
		if taken[*wanted] {
			return 0, problemf(`VLAN tag %d is already in use on bridge "%s"`, *wanted, bridge)
		}
		return *wanted, nil
	}
	for _, pool := range pools {
		for tag := pool.start; tag <= pool.end; tag++ {
			if !taken[tag] {
				return tag, nil
			}
		}
	}
	return 0, problemf(`No free VLAN tag left in the vDC pools for bridge "%s"`, bridge)
}

func (p cluster) liveVLANs(bridge string, taken map[int]bool) error {
	zones, err := p.zones()
	if err != nil {
		return err
	}
	on := map[string]bool{}
	for _, z := range zones {
		if loose.Text(z.Type) == "vlan" && loose.Text(z.Bridge) == bridge {
			on[loose.Text(z.Zone)] = true
		}
	}
	if len(on) == 0 {
		return nil
	}
	vnets, err := p.vnets()
	for _, n := range vnets {
		if on[n.zone] {
			taken[n.tag] = true
		}
	}
	return err
}

// vlanZone returns the zone of the VLAN networks on a bridge, and makes it the
// first time.
func (p cluster) vlanZone(connection, bridge string) (string, error) {
	find := func() (name string, err error) {
		return name, p.DB.QueryRow(p.ctx, `SELECT zone_name FROM sdn_vlan_zones WHERE connection_id = $1 AND bridge = $2`, connection, bridge).Scan(&name)
	}
	name, err := find()
	if !errors.Is(err, pgx.ErrNoRows) {
		return name, err
	}
	sum := sha1.Sum([]byte(connection + ":" + bridge))
	name = "vl" + hex.EncodeToString(sum[:])[:6]
	if err := p.createVLANZone(name, bridge); err != nil {
		return "", err
	}
	_, err = p.DB.Exec(p.ctx, `INSERT INTO sdn_vlan_zones (id, connection_id, bridge, zone_name, created_at) VALUES ($1, $2, $3, $4, now())`, ids.UUID(), connection, bridge, name)
	if duplicate(err) {
		return find() // made by another request
	}
	return name, err
}

// named makes the name of a network in Proxmox, which allows eight characters.
func named(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "v" + hex.EncodeToString(sum[:])[:7]
}

// freeName tries names until one is free. The first seed has no number.
func freeName(seed string, used func(name string) (bool, error)) (string, error) {
	for i := range 16 {
		name := named(seed)
		if i > 0 {
			name = named(fmt.Sprintf("%s#%d", seed, i))
		}
		if taken, err := used(name); err != nil || !taken {
			return name, err
		}
	}
	return "", problemf("Cannot generate a unique PVE VNet ID for %s after 16 retries — extreme collision rate suggests a bug.", seed)
}
