// Package gpu has the graphics cards of the clusters: which there are and which
// guests have them, giving one to a guest and taking it away, for the provider
// and for the tenant of a virtual datacenter, and what their use costs. Ported
// from legacy/frontend/src/lib/gpu and its routes.
//
// The limits on cards of a virtual datacenter are kept here too, for the routes
// that clone and restore guests.
//
// Intended differences from Node:
//
//   - The license check is gone.
//   - Without the closed orchestrator nobody knows which parts a card can split
//     into. So a part never matches a line of a quota, and where a quota counts,
//     a request for one is refused as not verifiable, as Node does then.
//   - The cards of a cluster are read each time. Node keeps them for a minute.
//   - The bill needs reports.view everywhere, because it covers every tenant.
package gpu

import (
	"cmp"
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Register adds the routes and the job that counts the hours of use.
func Register(k *api.Kit) {
	k.Path("/api/v1/gpu", map[string]api.Route{"GET": {Do: show}})
	k.Path("/api/v1/gpu/actions", map[string]api.Route{"POST": {Do: act, Audit: &audit.Route{Category: "vms", ResourceType: "gpu"}}})
	k.Path("/api/v1/gpu/actions/candidates", map[string]api.Route{"GET": {Do: candidates}})
	k.Path("/api/v1/gpu/actions/profiles", map[string]api.Route{"GET": {Do: profiles}})
	k.Path("/api/v1/gpu/billing", map[string]api.Route{"GET": {Do: showBill}})
	k.Path("/api/v1/gpu/billing/export", map[string]api.Route{"GET": {Do: exportBill}})
	k.Path("/api/v1/gpu/billing/settings", map[string]api.Route{
		"GET": {Do: showSettings},
		"PUT": {Do: saveSettings, Audit: &audit.Route{Category: "settings", ResourceType: "gpu_billing_settings"}},
	})
	k.Path("/api/v1/vdcs/{id}/gpu", map[string]api.Route{
		"GET":  {Do: showOwn},
		"POST": {Do: actOwn, Audit: &audit.Route{Category: "vms", ResourceType: "gpu"}},
	})
	k.Background(func(ctx context.Context) { sample(ctx, k) })
	registerLoad(k)
}

type data struct {
	Data any `json:"data"`
}

func code(status int, name string) error { return api.Refuse(status, name) }

var (
	errNotFound = code(http.StatusNotFound, "not_found")
	errBody     = code(http.StatusBadRequest, "invalid_body")
	errDevice   = code(http.StatusBadRequest, "invalid_device")
	errNoDevice = code(http.StatusNotFound, "device_not_found")
	errRefused  = code(http.StatusBadGateway, "pve_refused")
	errUnclear  = code(http.StatusServiceUnavailable, "gpu_check_unavailable")
	errNoSlot   = code(http.StatusConflict, "no_free_slot")
)

// provider refuses other tenants as if there were no such route.
func provider(c *api.Call) error {
	if c.Caller.Tenant != authz.DefaultTenant {
		return errNotFound
	}
	return nil
}

// use is what the report says of a card that a guest has. The guest is left out
// when the caller may not see it.
type use struct {
	Connection     string   `json:"connId"`
	ConnectionName string   `json:"connectionName"`
	Node           string   `json:"node"`
	VMID           *string  `json:"vmid"`
	Name           *string  `json:"vmName"`
	Status         *string  `json:"vmStatus"`
	Template       bool     `json:"template"`
	Hidden         bool     `json:"hidden"`
	Slot           *string  `json:"hostpci"`
	Via            string   `json:"via"`
	Mapping        *string  `json:"mapping"`
	Mdev           *string  `json:"mdev"`
	Pooled         bool     `json:"pooled"`
	Pool           *string  `json:"pool"`
	Uptime         *float64 `json:"uptime"`
	UUID           *string  `json:"smbiosUuid"`
	Leaving        bool     `json:"pendingRemoval"`
	Kind           string   `json:"kind"`
	VendorName     *string  `json:"vendorName"`
	CardName       *string  `json:"deviceName"`
	Vendor         *string  `json:"vendorId"`
	Device         *string  `json:"deviceId"`
	CardKey        string   `json:"deviceKey"`
	CardID         string   `json:"pciId"`
}

type cardUser struct {
	VMID     *string `json:"vmid"`
	Name     *string `json:"vmName"`
	Status   *string `json:"vmStatus"`
	Hidden   bool    `json:"hidden"`
	Template bool    `json:"template"`
	Slot     *string `json:"hostpci"`
	Via      string  `json:"via"`
	Mdev     *string `json:"mdev"`
	Pooled   bool    `json:"pooled"`
}

type shownCard struct {
	Card
	ConnectionName string     `json:"connectionName"`
	Users          []cardUser `json:"vms"`
}

type capacity struct {
	Total     int `json:"total"`
	Allocated int `json:"allocated"`
	Free      int `json:"free"`
	InUse     int `json:"inUse"`
	Consoles  int `json:"consoles"`
}

func (c *capacity) add(o capacity) {
	c.Total += o.Total
	c.Allocated += o.Allocated
	c.Free += o.Free
	c.InUse += o.InUse
	c.Consoles += o.Consoles
}

type shownNode struct {
	NodeState
	Connection     string   `json:"connId"`
	ConnectionName string   `json:"connectionName"`
	Capacity       capacity `json:"capacity"`
}

type shownConnection struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Error    *string  `json:"error"`
	Capacity capacity `json:"capacity"`
}

type report struct {
	Scope       string            `json:"scope"`
	Generated   string            `json:"generatedAt"`
	Connections []shownConnection `json:"connections"`
	Nodes       []shownNode       `json:"nodes"`
	Cards       []shownCard       `json:"devices"`
	Uses        []use             `json:"allocations"`
	Capacity    capacity          `json:"capacity"`
}

func isoTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// sight is what a caller may see. A card needs the node, and the name of its
// guest needs the guest.
type sight struct {
	grants authz.Grants
	node   string // "" for every node
}

func (s sight) sees(connection, node string) bool {
	return (s.node == "" || s.node == node) && s.grants.Can("node.view", authz.Node(connection, node))
}

func (h Held) may(g authz.Grants, permission, connection string) bool {
	row := tenant.Row{"type": "qemu", "vmid": h.VMID, "pool": orElse(h.Pool, ""), "tags": strings.Join(h.Tags, ";")}
	return tenant.CanGuest(g, permission, connection, h.Card.Node, row)
}

// build makes the report of some clusters for a caller.
func build(list []*Inventory, s sight) report {
	out := report{Scope: "infrastructure", Connections: []shownConnection{}, Nodes: []shownNode{}, Cards: []shownCard{}, Uses: []use{}}
	oldest := time.Now()
	for _, inv := range list {
		if inv.Read.Before(oldest) {
			oldest = inv.Read
		}
		first := len(out.Uses)
		for _, h := range inv.Held {
			d, shown := h.Card, h.may(s.grants, "vm.view", inv.Connection)
			if !s.sees(inv.Connection, d.Node) && !(shown && (s.node == "" || s.node == d.Node)) {
				continue
			}
			u := use{Connection: inv.Connection, ConnectionName: inv.Name, Node: d.Node, Hidden: !shown, Via: "address", Mapping: h.Mapping, Mdev: h.Mdev, Pooled: h.Pooled,
				Kind: d.Kind, VendorName: d.VendorName, CardName: d.Name, Vendor: d.Vendor, Device: d.Device, CardKey: d.Key, CardID: d.ID}
			if h.Mapped {
				u.Via = "mapping"
			}
			if shown {
				u.VMID, u.Name, u.Status, u.Slot = &h.VMID, &h.Name, &h.Status, &h.Slot
				u.Template, u.Pool, u.Uptime, u.UUID, u.Leaving = h.Template, h.Pool, h.Uptime, h.UUID, h.Leaving
			}
			out.Uses = append(out.Uses, u)
		}
		perNode := map[string]*capacity{}
		for _, d := range inv.Cards {
			if !s.sees(inv.Connection, d.Node) {
				continue
			}
			card := shownCard{Card: d, ConnectionName: inv.Name, Users: []cardUser{}}
			for _, u := range out.Uses[first:] {
				if u.CardKey == d.Key {
					card.Users = append(card.Users, cardUser{u.VMID, u.Name, u.Status, u.Hidden, u.Template, u.Slot, u.Via, u.Mdev, u.Pooled})
				}
			}
			out.Cards = append(out.Cards, card)
			if perNode[d.Node] == nil {
				perNode[d.Node] = &capacity{}
			}
			perNode[d.Node].add(inv.capacityOf(d.Key))
		}
		shown := shownConnection{ID: inv.Connection, Name: inv.Name, Error: inv.Failed}
		nodes := 0
		for _, n := range inv.Nodes {
			if !s.sees(inv.Connection, n.Node) {
				continue
			}
			nodes++
			node := shownNode{NodeState: n, Connection: inv.Connection, ConnectionName: inv.Name}
			if has := perNode[n.Node]; has != nil {
				node.Capacity = *has
			}
			shown.Capacity.add(node.Capacity)
			out.Nodes = append(out.Nodes, node)
		}
		if nodes > 0 || inv.Failed != nil {
			out.Connections = append(out.Connections, shown)
			out.Capacity.add(shown.Capacity)
		}
	}
	out.Generated = isoTime(oldest)
	return out
}

// capacityOf counts one card.
func (i *Inventory) capacityOf(key string) capacity {
	if !i.card(key).IsGPU() {
		return capacity{Consoles: 1}
	}
	out := capacity{Total: 1}
	for _, h := range i.Held {
		if h.Card.Key == key {
			out.Allocated = 1
			if h.Status == "running" {
				out.InUse = 1
			}
		}
	}
	out.Free = 1 - out.Allocated
	return out
}

// open loads a cluster as the server, because the owner of the cards may be the
// provider or an MSP tenant. The caller has checked the right to it.
func open(c *api.Call, id string) (proxmox.Connection, error) {
	return c.Loader.PVE(c.Context(), proxmox.System(authz.DefaultTenant), id)
}

// inventories reads the clusters the tenant of the caller may see, or one of
// them.
func inventories(c *api.Call, only string) ([]*Inventory, error) {
	infra, err := c.Infra()
	if err != nil {
		return nil, err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT id, name FROM "Connection" WHERE type = 'pve' AND ($1 = '' OR id = $1) ORDER BY "createdAt" DESC`, only)
	if err != nil {
		return nil, err
	}
	type cluster struct{ ID, Name string }
	clusters, err := pgx.CollectRows(rows, pgx.RowToStructByPos[cluster])
	if err != nil {
		return nil, err
	}
	ids, all := infra.Connections()
	clusters = slices.DeleteFunc(clusters, func(one cluster) bool { return !all && !ids.Has(one.ID) })
	out := make([]*Inventory, len(clusters))
	Each(len(clusters), func(i int) {
		conn, err := open(c, clusters[i].ID)
		if err != nil {
			out[i] = &Inventory{Connection: clusters[i].ID, Name: clusters[i].Name, Failed: problem(err), Read: time.Now()}
			return
		}
		out[i] = Read(c.Context(), c.Kit, conn)
	})
	return out, nil
}

// show answers with every card the caller may see. A tenant that only has
// virtual datacenters has no such page.
func show(c *api.Call) error {
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	if infra.Kind == tenant.IaaS {
		return errNotFound
	}
	if _, refused := c.Scope("vm.view"); refused != nil {
		if _, err := c.Scope("node.view"); err != nil {
			return refused
		}
	}
	g, err := c.Grants()
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	list, err := inventories(c, q.Get("connId"))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{build(list, sight{g, q.Get("node")})})
}

var cardKey = regexp.MustCompile(`(?i)^([^:]+):([A-Za-z0-9.-]{1,63}):[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}$`)

func candidates(c *api.Call) error {
	if err := provider(c); err != nil {
		return err
	}
	m := cardKey.FindStringSubmatch(c.R.URL.Query().Get("deviceKey"))
	if m == nil {
		return errDevice
	}
	g, err := c.Grants()
	if err != nil {
		return err
	}
	var known bool
	if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT FROM "Connection" WHERE id = $1 AND type = 'pve')`, m[1]).Scan(&known); err != nil {
		return err
	} else if !known {
		return errDevice
	}
	conn, err := open(c, m[1])
	if err != nil {
		return err
	}
	rows, err := proxmox.Get[[]tenant.Row](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		c.Log.Warn("cannot read the guests for a card", "connection", conn.ID, "error", err)
		return code(http.StatusBadGateway, "pve_unreachable")
	}
	type vm struct {
		Connection string  `json:"connId"`
		Node       string  `json:"node"`
		VMID       string  `json:"vmid"`
		Name       string  `json:"name"`
		Status     string  `json:"status"`
		Pool       *string `json:"pool"`
	}
	out := []vm{}
	for _, r := range rows {
		if r["type"] != "qemu" || loose.Text(r["node"]) != m[2] || r["template"] == true || r["template"] == 1.0 || !tenant.CanGuest(g, "vm.config.hardware", conn.ID, m[2], r) {
			continue
		}
		vmid := loose.Text(r["vmid"])
		out = append(out, vm{conn.ID, m[2], vmid, cmp.Or(loose.Text(r["name"]), "VM "+vmid), cmp.Or(loose.Text(r["status"]), "unknown"), text(r["pool"])})
	}
	slices.SortStableFunc(out, func(a, b vm) int {
		if x, y := a.Status == "stopped", b.Status == "stopped"; x != y {
			if x {
				return -1
			}
			return 1
		}
		return loose.Compare(a.Name, b.Name)
	})
	return c.JSON(http.StatusOK, data{out})
}

// shownCardOf reads the cluster of a card and finds it, if the caller may see
// its node.
func shownCardOf(c *api.Call, key string) (*Inventory, *Card, error) {
	g, err := c.Grants()
	if err != nil {
		return nil, nil, err
	}
	connection, _, _ := strings.Cut(key, ":")
	if connection == "" {
		return nil, nil, errNoDevice
	}
	list, err := inventories(c, connection)
	if err != nil {
		return nil, nil, err
	}
	if len(list) == 0 {
		return nil, nil, errNoDevice
	}
	d := list[0].card(key)
	if d == nil || !d.IsGPU() || !g.Can("node.view", authz.Node(connection, d.Node)) {
		return nil, nil, errNoDevice
	}
	return list[0], d, nil
}

var partForm = regexp.MustCompile(`^nvidia-\d{1,5}$`)

// profiles lists the parts a card can still hand out.
func profiles(c *api.Call) error {
	if err := provider(c); err != nil {
		return err
	}
	key := c.R.URL.Query().Get("deviceKey")
	if !cardKey.MatchString(key) {
		return errDevice
	}
	_, d, err := shownCardOf(c, key)
	if err != nil {
		return err
	}
	if !d.Splits() {
		return code(http.StatusConflict, "not_vgpu_capable")
	}
	// A guest starts on the first function that is free, so without a mapping
	// the last one is the most likely to be.
	source := d.Split.Functions[len(d.Split.Functions)-1]
	if len(d.SplitMappings) > 0 {
		source = d.SplitMappings[0]
	}
	conn, err := open(c, d.Connection)
	if err != nil {
		return err
	}
	types, err := partsOf(c, conn, d.Node, source)
	if err != nil {
		c.Log.Warn("cannot read what a card can split into", "connection", conn.ID, "card", key, "error", err)
		return code(http.StatusBadGateway, "pve_unreachable")
	}
	type part struct {
		Type      string  `json:"type"`
		Name      string  `json:"name"`
		Available float64 `json:"available"`
	}
	out := []part{}
	for _, t := range types {
		kind, _ := t["type"].(string)
		if !partForm.MatchString(kind) {
			continue
		}
		name := kind
		if t["name"] != nil {
			name = loose.Text(t["name"])
		}
		free, _ := loose.Numeric(t["available"])
		out = append(out, part{kind, strings.TrimPrefix(name, "NVIDIA "), free})
	}
	return c.JSON(http.StatusOK, data{out})
}

func partsOf(c *api.Call, conn proxmox.Connection, node, source string) ([]map[string]any, error) {
	return proxmox.Get[[]map[string]any](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(node)+"/hardware/pci/"+proxmox.Escape(source)+"/mdev")
}
