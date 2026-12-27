package vdcnet

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// RegisterEVPN adds the routes for the EVPN zones the provider runs over
// several clusters.
func RegisterEVPN(k *api.Kit) {
	const path = "/api/v1/admin/evpn-zones"
	zone := func(param string) *audit.Route {
		return &audit.Route{Category: "sdn", ResourceType: "evpn_zone", ResourceParam: param}
	}
	k.Path(path, map[string]api.Route{
		"GET":  {Do: evpn("admin.settings.view", listZones), Token: "evpn-zones-list"},
		"POST": {Do: evpn("admin.settings.vdcs", createZone), Token: "evpn-zone-create", Audit: zone("")},
	})
	k.Path(path+"/{id}", map[string]api.Route{
		"GET":    {Do: evpn("admin.settings.view", readZoneRoute), Token: "evpn-zone-get"},
		"PUT":    {Do: evpn("admin.settings.vdcs", changeZone), Token: "evpn-zone-update", Audit: zone("id")},
		"DELETE": {Do: evpn("admin.settings.vdcs", deleteZone), Token: "evpn-zone-delete", Audit: zone("id")},
	})
	k.Path(path+"/{id}/members", map[string]api.Route{
		"POST":   {Do: evpn("admin.settings.vdcs", extendZone), Token: "evpn-zone-member-add", Audit: zone("id")},
		"PUT":    {Do: evpn("admin.settings.vdcs", resyncZone), Audit: zone("id")},
		"DELETE": {Do: evpn("admin.settings.vdcs", shrinkZone), Token: "evpn-zone-member-remove", Audit: zone("id")},
	})
	k.Path(path+"/discover", map[string]api.Route{"GET": {Do: evpn("admin.settings.vdcs", discover)}})
	k.Path(path+"/collisions", map[string]api.Route{
		"GET":  {Do: evpn("admin.settings.vdcs", listCollisions)},
		"POST": {Do: evpn("admin.settings.vdcs", renumber), Audit: &audit.Route{Category: "sdn", ResourceType: "vdc_vnet"}},
	})
}

// evpn lets only an administrator of the provider in. A token limited to some
// connections may read, and sees only what it reaches.
func evpn(permission string, do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.ProviderOnly(); err != nil {
			return err
		}
		reader := permission == "admin.settings.view" && c.Caller.Kind != principal.Session && c.Caller.Holds(permission)
		if !reader {
			if err := c.CanGlobally(permission); err != nil {
				return err
			}
		}
		err := do(c)
		if duplicate(err) {
			return api.Refuse(http.StatusConflict, "An EVPN zone with this name, Proxmox zone id or VRF VNI already exists.")
		}
		return mapped(err, evpnStatus)
	}
}

func evpnStatus(text string) int {
	about := strings.HasPrefix(text, "EVPN zone:")
	switch {
	case strings.HasPrefix(text, "EVPN zone: not found"), strings.HasPrefix(text, "VNI collision: network not found"):
		return http.StatusNotFound
	case about && has(text, "already", "still holds", "overlaps", "differs", "still carries", "still attached"):
		return http.StatusConflict
	case sdnFailure.MatchString(text):
		return http.StatusBadGateway
	case about, strings.HasPrefix(text, "VNI collision:"):
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func evpnf(format string, args ...any) error { return problemf("EVPN zone: "+format, args...) }

// evpnRow is a zone as the database has it.
type evpnRow struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Description *string      `json:"description"`
	Zone        string       `json:"zoneName"`
	VRF         int          `json:"vrfVxlan"`
	MTU         *int         `json:"mtu"`
	Start       int          `json:"vniStart"`
	End         int          `json:"vniEnd"`
	CreatedAt   web.Time     `json:"createdAt"`
	Members     []evpnMember `json:"members"`
	VDCs        int          `json:"vdcCount"`
	Networks    int          `json:"networkCount"`
}

// evpnMember is a cluster that carries a zone. The zone was adopted when it ran
// there before ProxCenter knew it.
type evpnMember struct {
	ID                string `json:"id"`
	Connection        string `json:"connectionId"`
	ConnectionName    string `json:"connectionName"`
	Controller        string `json:"controller"`
	ControllerCreated bool   `json:"controllerCreated"`
	Adopted           bool   `json:"adopted"`
}

func (z evpnRow) clusters() []string {
	out := []string{}
	for _, m := range z.Members {
		out = append(out, m.ConnectionName)
	}
	return out
}

func (z evpnRow) member(connection string) (evpnMember, error) {
	for _, m := range z.Members {
		if m.Connection == connection {
			return m, nil
		}
	}
	return evpnMember{}, evpnf("this cluster does not carry the zone.")
}

// record is the audit row of a change that was made. Its category differs from
// that of a refused change, as in Node.
func (z evpnRow) record(action string, details map[string]any) audit.Entry {
	return audit.Entry{Action: action, Category: "settings", ResourceType: "evpn-zone", ResourceID: z.ID, ResourceName: z.Name, Details: details, Status: audit.Success}
}

func (w networks) evpnRows(where string, args ...any) ([]evpnRow, error) {
	rows, err := w.DB.Query(w.ctx, `SELECT z.id, z.name, z.description, z.zone_name, z.vrf_vxlan, z.mtu, z.vni_start, z.vni_end, z.created_at,
		coalesce((SELECT json_agg(json_build_object('id', m.id, 'connectionId', m.connection_id, 'connectionName', c.name, 'controller', m.controller, 'controllerCreated', m.controller_created, 'adopted', m.adopted) ORDER BY m.created_at)
			FROM sdn_evpn_zone_members m JOIN "Connection" c ON c.id = m.connection_id WHERE m.zone_id = z.id), '[]'),
		(SELECT count(*) FROM vdcs WHERE evpn_zone_id = z.id), (SELECT count(*) FROM tenant_networks WHERE evpn_zone_id = z.id)
		FROM sdn_evpn_zones z `+where, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[evpnRow])
}

func (w networks) evpnRow(id string) (evpnRow, error) {
	found, err := w.evpnRows(`WHERE z.id = $1`, id)
	if err == nil && len(found) == 0 {
		err = evpnf("not found.")
	}
	if err != nil {
		return evpnRow{}, err
	}
	return found[0], nil
}

// reached keeps the zones whose every cluster a token may see.
func reached(c *api.Call, zones []evpnRow) ([]evpnRow, error) {
	return apitoken.Filter(c.Context(), c.Tokens, c.Caller, zones, func(z evpnRow) []string {
		out := []string{}
		for _, m := range z.Members {
			out = append(out, m.Connection)
		}
		return out
	})
}

func listZones(c *api.Call) error {
	zones, err := reads(c).evpnRows(`ORDER BY z.name`)
	if err != nil {
		return err
	}
	if zones, err = reached(c, zones); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{zones})
}

func readZoneRoute(c *api.Call) error {
	w := reads(c)
	z, err := w.evpnRow(c.Param("id"))
	if err != nil {
		return err
	}
	seen, err := reached(c, []evpnRow{z})
	if err != nil {
		return err
	}
	if len(seen) == 0 {
		return api.Refuse(http.StatusNotFound, "EVPN zone not found")
	}
	status := make([]evpnState, len(z.Members))
	var work sync.WaitGroup
	for i, m := range z.Members {
		work.Go(func() { status[i] = w.evpnState(z, m) })
	}
	work.Wait()
	return c.JSON(http.StatusOK, data{struct {
		evpnRow
		Status []evpnState `json:"status"`
	}{z, status}})
}

// What Proxmox runs.
type (
	liveController struct {
		Name  string   `json:"controller"`
		ASN   *float64 `json:"asn"`
		Peers []string `json:"peers"`
	}
	liveEVPN struct {
		Zone       string  `json:"zone"`
		Controller *string `json:"controller"`
		VRF        *int    `json:"vrfVxlan"`
		MTU        *int    `json:"mtu"`
		State      *string `json:"state"` // set while a change waits to be applied

		next *liveEVPN // once that change is applied, nil without one
	}
)

func optional(v any) *string {
	if !loose.Truthy(v) {
		return nil
	}
	text := loose.Text(v)
	return &text
}

func whole(v any) *int {
	if n, ok := loose.Whole(v); ok && !blank(v) {
		return &n
	}
	return nil
}

func (p cluster) controllers() ([]liveController, error) {
	rows, err := get[[]struct{ Controller, Type, ASN, Peers any }](p, "/cluster/sdn/controllers")
	out := []liveController{}
	for _, r := range rows {
		if r.Type != "evpn" {
			continue
		}
		one := liveController{Name: loose.Text(r.Controller), Peers: []string{}}
		if n, ok := loose.Numeric(r.ASN); ok && !blank(r.ASN) {
			one.ASN = &n
		}
		for _, peer := range betweenPeers.Split(loose.Text(r.Peers), -1) {
			if peer != "" {
				one.Peers = append(one.Peers, peer)
			}
		}
		out = append(out, one)
	}
	return out, err
}

func (p cluster) evpnZonesLive() ([]liveEVPN, error) {
	rows, err := get[[]struct {
		liveZone
		Controller, MTU, State any
		Pending                any
	}](p, "/cluster/sdn/zones?pending=1")
	out := []liveEVPN{}
	for _, r := range rows {
		if r.Type != "evpn" {
			continue
		}
		one := liveEVPN{Zone: loose.Text(r.Zone), Controller: optional(r.Controller), VRF: whole(r.VRF), MTU: whole(r.MTU), State: optional(r.State)}
		if changes, _ := r.Pending.(map[string]any); len(changes) > 0 {
			after := func(key string, now any) any {
				if v, ok := changes[key]; ok && v != "deleted" {
					return v
				} else if ok {
					return nil
				}
				return now
			}
			next := one
			next.Controller, next.VRF, next.MTU = optional(after("controller", r.Controller)), whole(after("vrf-vxlan", r.VRF)), whole(after("mtu", r.MTU))
			one.next = &next
		}
		out = append(out, one)
	}
	return out, err
}

func (p cluster) vnetCount(zone string) (int, error) {
	vnets, err := p.vnets()
	count := 0
	for _, v := range vnets {
		if v.zone == zone {
			count++
		}
	}
	return count, err
}

// together runs functions at the same time and returns the first error.
func together(jobs ...func() error) error {
	errs := make([]error, len(jobs))
	var work sync.WaitGroup
	for i, job := range jobs {
		work.Go(func() { errs[i] = job() })
	}
	work.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// withoutFRR lists the nodes that lack the packages EVPN needs. Proxmox cannot
// install them through its API. A node that does not answer is left out.
func (p cluster) withoutFRR() []string {
	nodes, err := get[[]struct{ Node string }](p, "/nodes")
	if err != nil {
		p.Log.Warn("cannot list the nodes of a cluster", "error", err)
	}
	missing := make([]bool, len(nodes))
	var work sync.WaitGroup
	for i, n := range nodes {
		work.Go(func() {
			packages, err := get[[]struct{ Package, CurrentState any }](p, "/nodes/"+proxmox.Escape(n.Node)+"/apt/versions")
			if err != nil {
				p.Log.Warn("cannot list the packages of a node", "node", n.Node, "error", err)
			}
			for _, one := range packages {
				if one.Package == "frr" || one.Package == "frr-pythontools" {
					missing[i] = one.CurrentState != "Installed"
					return
				}
			}
		})
	}
	work.Wait()
	out := []string{}
	for i, n := range nodes {
		if missing[i] {
			out = append(out, n.Node)
		}
	}
	return out
}

// found is what a cluster already runs, for the form that declares a zone.
type found struct {
	Connection  string           `json:"connectionId"`
	Name        string           `json:"connectionName"`
	Reachable   bool             `json:"reachable"`
	Controllers []liveController `json:"controllers"`
	Zones       []liveEVPN       `json:"zones"`
	NodeIPs     []string         `json:"nodeIps"`
	WithoutFRR  []string         `json:"nodesWithoutFrr"`
}

func discover(c *api.Call) error {
	const most = 50
	wanted := []string{}
	for id := range strings.SplitSeq(c.R.URL.Query().Get("connectionIds"), ",") {
		if id = strings.TrimSpace(id); id != "" && len(wanted) < most {
			wanted = append(wanted, id)
		}
	}
	w := reads(c)
	rows, err := c.DB.Query(w.ctx, `SELECT id, name FROM "Connection" WHERE type = 'pve' AND id = ANY($1) ORDER BY name`, wanted)
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (f found, err error) { return f, row.Scan(&f.Connection, &f.Name) })
	if err != nil {
		return err
	}
	var work sync.WaitGroup
	for i := range out {
		work.Go(func() { out[i] = w.discover(out[i]) })
	}
	work.Wait()
	return c.JSON(http.StatusOK, data{out})
}

func (w networks) discover(f found) found {
	empty := found{Connection: f.Connection, Name: f.Name, Controllers: []liveController{}, Zones: []liveEVPN{}, NodeIPs: []string{}, WithoutFRR: []string{}}
	p, err := w.cluster(f.Connection)
	if err == nil {
		err = together(
			func() (err error) { f.Controllers, err = p.controllers(); return err },
			func() (err error) { f.Zones, err = p.evpnZonesLive(); return err },
			func() error {
				ips, err := p.nodeIPs()
				if err != nil {
					w.Log.Warn("cannot read the addresses of the nodes", "connection", f.Connection, "error", err)
				}
				f.NodeIPs = append([]string{}, ips...)
				return nil
			},
			func() error { f.WithoutFRR = p.withoutFRR(); return nil })
	}
	if err != nil {
		w.Log.Warn("cannot read the EVPN zones of a cluster", "connection", f.Connection, "error", err)
		return empty
	}
	f.Reachable = true
	return f
}

// evpnState is a zone as one cluster runs it.
type evpnState struct {
	Connection string  `json:"connectionId"`
	Name       string  `json:"connectionName"`
	State      string  `json:"state"` // ok, pending, missing, drift, controller-missing or unreachable
	Detail     *string `json:"detail"`
	VNets      int     `json:"vnetCount"`
}

func (w networks) evpnState(z evpnRow, m evpnMember) evpnState {
	s := evpnState{Connection: m.Connection, Name: m.ConnectionName, State: "unreachable"}
	var (
		controllers []liveController
		zones       []liveEVPN
		vnets       int
	)
	p, err := w.pveCluster(m.Connection)
	if err == nil {
		err = together(
			func() (err error) { controllers, err = p.controllers(); return err },
			func() (err error) { zones, err = p.evpnZonesLive(); return err },
			func() (err error) { vnets, err = p.vnetCount(z.Zone); return err })
	}
	if err != nil {
		w.Log.Warn("cannot read how a cluster runs an EVPN zone", "connection", m.Connection, "zone", z.Zone, "error", err)
		return s
	}
	s.VNets = vnets
	at := slices.IndexFunc(zones, func(l liveEVPN) bool { return l.Zone == z.Zone })
	if at < 0 || zones[at].State != nil && *zones[at].State == "deleted" {
		s.State = "missing"
		return s
	}
	live := zones[at]
	if live.next != nil {
		live = *live.next // or a sync would apply a change that parts the zone from the database
	}
	if !slices.ContainsFunc(controllers, func(c liveController) bool { return c.Name == m.Controller }) {
		s.State, s.Detail = "controller-missing", &m.Controller
		return s
	}
	var differs []string
	if live.VRF == nil || *live.VRF != z.VRF {
		differs = append(differs, "VRF VNI "+orNull(live.VRF))
	}
	if live.Controller == nil || *live.Controller != m.Controller {
		differs = append(differs, "controller "+orNull(live.Controller))
	}
	if mtuOr(live.MTU) != mtuOr(z.MTU) {
		differs = append(differs, "MTU "+mtuOr(live.MTU))
	}
	switch {
	case len(differs) > 0:
		detail := strings.Join(differs, ", ")
		s.State, s.Detail = "drift", &detail
	case live.State != nil:
		s.State = "pending"
	default:
		s.State = "ok"
	}
	return s
}

// orNull writes a value as JavaScript does.
func orNull[T any](v *T) string {
	if v == nil {
		return "null"
	}
	return fmt.Sprint(*v)
}

func mtuOr(mtu *int) string {
	if mtu == nil {
		return "default"
	}
	return fmt.Sprint(*mtu)
}

// pveCluster is cluster for an id that may name nothing, or a Backup Server.
func (w networks) pveCluster(id string) (cluster, error) {
	var name string
	err := w.DB.QueryRow(w.ctx, `SELECT name FROM "Connection" WHERE id = $1 AND type = 'pve'`, id).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return cluster{}, evpnf("cluster not found.")
	}
	if err != nil {
		return cluster{}, err
	}
	p, err := w.cluster(id)
	p.name = name
	return p, err
}

var (
	evpnZoneID       = regexp.MustCompile(`^[a-z][a-z0-9]{1,7}$`)
	evpnControllerID = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}[a-z0-9]$`)
)
