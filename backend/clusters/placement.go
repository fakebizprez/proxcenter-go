package clusters

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

var errNoHost = &api.Refusal{Status: http.StatusServiceUnavailable, Body: row{"error": "No host of this virtual datacenter can take a new guest right now. Please retry in a moment.", "code": "VDC_PLACEMENT_UNAVAILABLE"}}

// placement picks the host of a new guest for a tenant that sees no hosts.
func placement(c *api.Call) error {
	id := c.Param("id")
	roles, err := c.Scope(viewNode)
	if err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	scope, masked := infra.Mask()
	if !masked {
		return api.Refuse(http.StatusForbidden, "Placement is chosen by the caller outside a vDC")
	}
	if !scope.Has(id) {
		return api.Refuse(http.StatusNotFound, "Not found")
	}
	if !roles.MayShowGuests(id) {
		return api.Refuse(http.StatusForbidden, "Permission denied: "+viewNode)
	}
	node, err := pickNode(c, scope.On(id))
	if err != nil || node == "" {
		if err != nil {
			c.Log.Warn("cannot choose a host for a new guest", "connection", id, "error", err)
		}
		return errNoHost
	}
	return c.JSON(http.StatusOK, data{row{"node": node}})
}

type storageAt struct {
	kind  string
	nodes tenant.Set
}

// pickNode returns the least loaded node that can take a guest, or "". It must
// have the primary storage. Of those, the ones inside the network zone of the
// virtual datacenter are preferred, then those with its backup storages, then
// those with its other storages.
func pickNode(c *api.Call, mine *tenant.Cluster) (string, error) {
	k, err := load(c)
	if err != nil {
		return "", err
	}
	var primary, zone string
	err = c.DB.QueryRow(k.ctx, `SELECT coalesce(primary_storage, ''), coalesce(sdn_zone_name, '') FROM vdcs WHERE tenant_id = $1 AND connection_id = $2 AND enabled ORDER BY id LIMIT 1`, c.Caller.Tenant, k.id).Scan(&primary, &zone)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	var (
		work           sync.WaitGroup
		nodes, volumes []row
		peers          tenant.Set
		errs           [2]error
	)
	read := func(kind string, rows *[]row, err *error) {
		var ok bool
		*rows, ok, *err = k.rows("/cluster/resources?type=" + kind)
		if *err == nil && !ok {
			*err = errors.New("the cluster returned no list of its " + kind + "s")
		}
	}
	work.Go(func() { read("node", &nodes, &errs[0]) })
	work.Go(func() { read("storage", &volumes, &errs[1]) })
	work.Go(func() { peers = k.zoneNodes(zone) })
	work.Wait()
	if err := errors.Join(errs[:]...); err != nil {
		return "", err
	}

	storages := map[string]storageAt{}
	for _, r := range volumes {
		name, node := text(r["storage"]), text(r["node"])
		s, ok := storages[name]
		if !ok {
			s = storageAt{loose.Text(r["plugintype"]), tenant.Set{}}
			storages[name] = s
		}
		if r["status"] == "available" {
			s.nodes[node] = struct{}{}
		}
	}
	nodes = slices.DeleteFunc(nodes, func(n row) bool {
		name := text(n["node"])
		return name == "" || n["status"] != "online" || n["hastate"] == "maintenance" || len(mine.Nodes) > 0 && !mine.Nodes.Has(name) || primary != "" && !storages[primary].nodes.Has(name)
	})
	var backups, others []tenant.Set
	for _, name := range mine.Writable.Sorted() {
		if s, ok := storages[name]; ok && name != primary {
			if s.kind == "pbs" {
				backups = append(backups, s.nodes)
			} else {
				others = append(others, s.nodes)
			}
		}
	}
	for _, wanted := range slices.Concat([]tenant.Set{peers}, backups, others) {
		has := func(n row) bool { return wanted.Has(text(n["node"])) }
		if slices.ContainsFunc(nodes, has) {
			nodes = slices.DeleteFunc(nodes, func(n row) bool { return !has(n) })
		}
	}
	if len(nodes) == 0 {
		return "", nil
	}
	best := slices.MinFunc(nodes, func(a, b row) int {
		return cmp.Or(cmp.Compare(busy(a), busy(b)), loose.Compare(text(a["node"]), text(b["node"])))
	})
	return text(best["node"]), nil
}

// busy is how busy a node is. Memory counts more, because it runs out first.
func busy(n row) float64 {
	cpu, _ := loose.Numeric(n["cpu"])
	mem, _ := loose.Numeric(n["mem"])
	most, _ := loose.Numeric(n["maxmem"])
	if most <= 0 {
		mem, most = 0, 1
	}
	return cpu*100 + 1.5*(mem/most*100)
}

// zoneNodes returns the nodes inside a VXLAN zone, or none when that is not
// known: a node that joined the cluster later is not a peer of the zone.
func (k cluster) zoneNodes(zone string) tenant.Set {
	if zone == "" {
		return nil
	}
	v, err := k.get("/cluster/sdn/zones/" + proxmox.Escape(zone))
	z, _ := v.(row)
	if err != nil || z["type"] != "vxlan" {
		return nil
	}
	rows, _, err := k.rows("/cluster/status")
	if err != nil {
		return nil
	}
	peers, out := peerList(z["peers"]), tenant.Set{}
	for _, r := range rows {
		if r["type"] == "node" && slices.Contains(peers, text(r["ip"])) {
			out[text(r["name"])] = struct{}{}
		}
	}
	return out
}
