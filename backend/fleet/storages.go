package fleet

import (
	"cmp"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Usage is how full a storage is on one node.
type Usage struct {
	Node      string  `json:"node"`
	Used      float64 `json:"used"`
	Total     float64 `json:"total"`
	Percent   float64 `json:"usedPct"`
	UsedText  string  `json:"usedFormatted"`
	TotalText string  `json:"totalFormatted"`
}

func usage(node string, used, total float64) Usage {
	return Usage{node, used, total, share(used, total), loose.Bytes(used), loose.Bytes(total)}
}

func share(used, total float64) float64 {
	if total <= 0 {
		return 0
	}
	return math.Floor(used/total*100*10+0.5) / 10
}

// Storage is one storage of a cluster, over all its nodes.
type Storage struct {
	ID             string              `json:"id"`
	Name           string              `json:"storage"`
	Type           string              `json:"type"`
	Shared         bool                `json:"shared"`
	Connection     string              `json:"connId"`
	ShortName      string              `json:"connName"`
	Tenant         string              `json:"tenantId,omitempty"`
	TenantName     *string             `json:"tenantName"`
	ConnectionName string              `json:"connectionName"`
	Connections    []map[string]string `json:"connections"`
	Node           string              `json:"node"`
	Nodes          []string            `json:"allNodes"`
	Used           float64             `json:"used"`
	Total          float64             `json:"total"`
	Percent        float64             `json:"usedPct"`
	Free           float64             `json:"free"`
	UsedText       string              `json:"usedFormatted"`
	TotalText      string              `json:"totalFormatted"`
	FreeText       string              `json:"freeFormatted"`
	ByNode         []Usage             `json:"nodeBreakdown"`
	Content        []string            `json:"content"`
	Enabled        bool                `json:"enabled"`
	Status         string              `json:"status"`
	Path           any                 `json:"path"`
	Server         any                 `json:"server"`
	Export         any                 `json:"export"`
	Pool           any                 `json:"pool"`
	Monitors       any                 `json:"monhost"`
	Filesystem     any                 `json:"fsName"`
	Datastore      any                 `json:"datastore"`
}

// sharedTypes are the storages every node reaches, whether or not Proxmox says
// so at the moment.
var sharedTypes = []string{"rbd", "cephfs", "nfs", "cifs", "glusterfs", "iscsi", "iscsidirect", "zfs", "pbs"}

// IsShared reports whether every node reaches a storage. flag is what Proxmox
// says.
func IsShared(kind string, flag any) bool {
	return flag == 1.0 || flag == true || slices.Contains(sharedTypes, kind)
}

// Storages makes one entry of the entries each node has for a storage. rows
// are the storages in /cluster/resources and configs those in /storage.
func Storages(conn Connection, rows, configs []Row) []Storage {
	config := map[string]Row{}
	for _, c := range configs {
		config[Text(c["storage"])] = c
	}
	var names []string
	byName := map[string][]Row{}
	for _, r := range rows {
		if name := Text(r["storage"]); r["type"] == "storage" && name != "" {
			if byName[name] == nil {
				names = append(names, name)
			}
			byName[name] = append(byName[name], r)
		}
	}
	out := make([]Storage, 0, len(names))
	for _, name := range names {
		out = append(out, newStorage(conn, name, byName[name], config[name]))
	}
	return out
}

func newStorage(conn Connection, name string, entries []Row, config Row) Storage {
	optional := func(key string) any {
		if loose.Truthy(config[key]) {
			return config[key]
		}
		return nil
	}
	s := Storage{
		ID: conn.ID + ":" + name, Name: name, Type: cmp.Or(Text(config["type"]), "unknown"), Connection: conn.ID, ShortName: conn.Name, ConnectionName: conn.Name, Tenant: conn.Tenant,
		Connections: []map[string]string{{"id": conn.ID, "name": conn.Name}}, Nodes: []string{}, ByNode: []Usage{}, Content: []string{}, Enabled: config["disable"] != 1.0,
		Path: optional("path"), Server: optional("server"), Export: optional("export"), Pool: optional("pool"), Monitors: optional("monhost"), Filesystem: optional("fs-name"), Datastore: optional("datastore"),
	}
	s.Shared = IsShared(s.Type, config["shared"])
	if content := loose.Text(config["content"]); content != "" {
		s.Content = strings.Split(content, ",")
	}
	for i, e := range entries {
		node := Text(e["node"])
		status := Text(e["status"])
		if status == "" {
			status = "unknown"
			if _, measured := e["disk"]; measured {
				status = "available"
			}
		}
		if i == 0 || status == "available" || status == "active" {
			s.Status = status
		}
		if s.Status == "active" {
			s.Status = "available"
		}
		if node == "" || slices.Contains(s.Nodes, node) {
			continue
		}
		s.Nodes = append(s.Nodes, node)
		if !s.Shared {
			u := usage(node, Number(e["disk"]), Number(e["maxdisk"]))
			s.ByNode, s.Used, s.Total = append(s.ByNode, u), s.Used+u.Used, s.Total+u.Total
		}
	}
	if len(s.Nodes) > 0 {
		s.Node = s.Nodes[0]
	}
	if s.Shared {
		// Every node reports the same space. One that cannot say reports none.
		at := s.Node
		if i := slices.IndexFunc(entries, func(e Row) bool { return Number(e["maxdisk"]) > 0 }); i >= 0 {
			at, s.Used, s.Total = Text(entries[i]["node"]), Number(entries[i]["disk"]), Number(entries[i]["maxdisk"])
		}
		s.ByNode = append(s.ByNode, usage(at, s.Used, s.Total))
	}
	s.Percent, s.Free = share(s.Used, s.Total), max(0, s.Total-s.Used)
	s.UsedText, s.TotalText, s.FreeText = loose.Bytes(s.Used), loose.Bytes(s.Total), loose.Bytes(s.Free)
	return s
}

// OwnStorages drops the storages a role does not reach. One that is not shared
// also loses its other nodes.
func OwnStorages(scope tenant.RoleScope, connection string, rows, configs []Row) []Row {
	shared, nodes := map[string]bool{}, map[string][]string{}
	for _, c := range configs {
		shared[Text(c["storage"])] = loose.Truthy(c["shared"]) || slices.Contains(sharedTypes, Text(c["type"]))
	}
	for _, r := range rows {
		nodes[Text(r["storage"])] = append(nodes[Text(r["storage"])], Text(r["node"]))
	}
	return slices.DeleteFunc(slices.Clone(rows), func(r Row) bool {
		name := Text(r["storage"])
		return !scope.ShowsStorage(connection, tenant.Storage{Name: name, Shared: shared[name], Node: Text(r["node"]), Mounts: nodes[name]})
	})
}

func notStorage(r Row) bool { return r["type"] != "storage" }

// facet is a tenant in the list from which the provider chooses.
type facet struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Connections int    `json:"connectionCount"`
	Storages    int    `json:"storageCount"`
}

// facets lists the enabled tenants, the provider first. One that only has a
// virtual datacenter owns no storage, so it is left out.
func facets(c *api.Call) ([]facet, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT id, name, 0, 0 FROM tenants t WHERE enabled AND (EXISTS (SELECT 1 FROM "Connection" WHERE type = 'pve' AND tenant_id = t.id)
		OR NOT EXISTS (SELECT 1 FROM vdcs WHERE enabled AND tenant_id = t.id))`)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[facet])
	slices.SortFunc(all, func(a, b facet) int {
		if a.ID == authz.DefaultTenant || b.ID == authz.DefaultTenant {
			return cmp.Compare(count(b.ID == authz.DefaultTenant), count(a.ID == authz.DefaultTenant))
		}
		return loose.Compare(a.Name, b.Name)
	})
	return all, err
}

func count(b bool) int {
	if b {
		return 1
	}
	return 0
}

type unavailable struct {
	ID         string  `json:"connId"`
	Name       string  `json:"connName"`
	Tenant     string  `json:"tenantId"`
	TenantName *string `json:"tenantName"`
}

// storages lists the storages of the tenant, and for a super admin of the
// provider those of every tenant.
func storages(c *api.Call) error {
	scope, err := c.Scope("storage.view")
	if err != nil {
		return err
	}
	grants, err := c.Grants()
	if err != nil {
		return err
	}
	whole := c.Caller.Kind == principal.Session && c.Caller.Tenant == authz.DefaultTenant && grants.IsSuperAdmin()
	var (
		conns   []Connection
		tenants []facet
	)
	if whole {
		if conns, err = query(c, `true ORDER BY "createdAt" DESC, id`); err == nil {
			tenants, err = facets(c)
		}
	} else {
		conns, err = Owned(c)
	}
	if err != nil {
		return err
	}
	conns = slices.DeleteFunc(conns, func(conn Connection) bool { return !scope.HasInfraGrant(conn.ID) && !scope.HasStorageGrant(conn.ID) })
	name := func(id string) *string {
		if i := slices.IndexFunc(tenants, func(t facet) bool { return t.ID == id }); i >= 0 {
			return &tenants[i].Name
		}
		return nil
	}

	read, failed := make([][]Storage, len(conns)), make([]bool, len(conns))
	Each(conns, func(i int, conn Connection) {
		open, err := Open(c.Context(), c.Kit, conn.ID)
		var rows, configs []Row
		if err == nil {
			var both sync.WaitGroup
			both.Go(func() { configs, _ = Rows(c.Context(), c.Kit, open, "/storage") })
			rows, err = Rows(c.Context(), c.Kit, open, "/cluster/resources")
			both.Wait()
		}
		if failed[i] = err != nil; failed[i] {
			c.Log.Warn("cannot list the storages of a cluster", "connection", conn.ID, "error", err)
			return
		}
		rows = slices.DeleteFunc(rows, notStorage)
		if !scope.All() {
			rows = OwnStorages(scope, conn.ID, rows, configs)
		}
		read[i] = Storages(conn, rows, configs)
	})

	out, missing := []Storage{}, []unavailable{}
	for i, conn := range conns {
		if failed[i] {
			missing = append(missing, unavailable{conn.ID, conn.Name, conn.Tenant, name(conn.Tenant)})
		}
		for _, s := range read[i] {
			s.TenantName = name(conn.Tenant)
			out = append(out, s)
		}
	}
	slices.SortStableFunc(out, func(a, b Storage) int {
		if a.Shared != b.Shared {
			return count(b.Shared) - count(a.Shared)
		}
		return cmp.Compare(b.Percent, a.Percent)
	})
	answer := map[string]any{"data": out, "connections": append([]Connection{}, conns...), "unavailable": missing}
	if len(conns) > 0 {
		var shared int
		var used, total float64
		types := map[string]int{}
		for _, s := range out {
			shared, used, total = shared+count(s.Shared), used+s.Used, total+s.Total
			types[s.Type]++
		}
		answer["stats"] = map[string]any{"total": len(out), "shared": shared, "local": len(out) - shared, "byType": types, "totalCapacity": total, "usedCapacity": used}
	}
	if whole {
		for i := range tenants {
			for _, conn := range conns {
				tenants[i].Connections += count(conn.Tenant == tenants[i].ID)
			}
			for _, s := range out {
				tenants[i].Storages += count(s.Tenant == tenants[i].ID)
			}
		}
		answer["tenants"] = tenants
	}
	return c.JSON(http.StatusOK, answer)
}
