package clusters

import (
	"cmp"
	"math"
	"net/http"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// sharedTypes are the storages every node reaches, whether or not Proxmox says
// so at the moment.
var sharedTypes = []string{"rbd", "cephfs", "nfs", "cifs", "glusterfs", "iscsi", "iscsidirect", "zfs", "pbs"}

func isShared(config row) bool {
	return loose.Truthy(config["shared"]) || slices.Contains(sharedTypes, text(config["type"]))
}

// diskFormats returns the formats a storage takes for the disk of a VM, and the
// one it uses by itself.
func diskFormats(config row) (formats []string, usual string) {
	raw := []string{"raw"}
	switch text(config["type"]) {
	case "lvm":
		if v := config["snapshot-as-volume-chain"]; v == 1.0 || v == "1" || v == true {
			return []string{"raw", "qcow2"}, "qcow2"
		}
	case "dir", "nfs", "cifs":
		all := []string{"raw", "qcow2", "vmdk"}
		if f := text(config["format"]); slices.Contains(all, f) {
			return all, f
		}
		return all, "raw"
	}
	return raw, "raw"
}

// seer is what a caller may see of the storages of a cluster.
type seer struct {
	scopes []tenant.RoleScope // nil when the whole cluster is granted
	guests tenant.Set         // the nodes of the caller's guests, for one who gets in by those
	byNode bool               // guests counts
	vdc    *tenant.Cluster    // nil for a tenant that owns the cluster
}

// storageAccess says how a caller gets at the storages of a cluster: with a
// grant on it, with one on a node or storage of it, or through guests of theirs
// on it, to choose where a new guest goes.
func storageAccess(c *api.Call) (cluster, []row, seer, error) {
	id := c.Param("id")
	var s seer
	fail := func(err error) (cluster, []row, seer, error) { return cluster{}, nil, s, err }
	refusal := c.Can(view, authz.Connection(id))
	holds := false
	if refusal != nil {
		for _, p := range []string{view, "storage.view"} {
			if scope, err := c.Scope(p); err == nil {
				s.scopes = append(s.scopes, scope)
			}
		}
		if !slices.ContainsFunc(s.scopes, func(r tenant.RoleScope) bool { return r.HasInfraGrant(id) || r.HasStorageGrant(id) }) ||
			slices.ContainsFunc(s.scopes, tenant.RoleScope.All) {
			s.scopes = nil
		}
		g, err := c.Grants()
		if err != nil {
			return fail(err)
		}
		on := g.ScopesFor(view)
		holds = len(on) > 0
		s.byNode = !slices.ContainsFunc(on, func(g authz.Scope) bool {
			return slices.Contains([]string{authz.ScopeGlobal, authz.ScopeConnection, authz.ScopeNode}, g.Type)
		}) && c.Caller.TokenID == ""
		holds = holds && s.byNode
		if s.scopes == nil && !holds {
			return fail(refusal)
		}
	}
	k, err := load(c)
	if err != nil {
		if refusal != nil && s.scopes == nil {
			err = refusal // it may be a connection they must not know about
		}
		return fail(err)
	}
	infra, err := c.Infra()
	if err != nil {
		return fail(err)
	}
	if scope, masked := infra.Mask(); masked {
		s.vdc = scope.On(id)
	}
	resources, _, err := k.rows("/cluster/resources")
	if err != nil {
		return fail(err)
	}
	if s.byNode {
		s.guests = tenant.Set{}
		guests, err := allowed(c, id, visible(infra, id, resources))
		if err != nil {
			return fail(err)
		}
		if len(guests) == 0 && s.scopes == nil {
			return fail(refusal)
		}
		for _, g := range guests {
			s.guests[text(g["node"])] = struct{}{}
		}
	}
	return k, resources, s, nil
}

func (s seer) sees(connection string, st storage) bool {
	if s.vdc != nil {
		if !s.vdc.Storages.Has(st.name) {
			return false
		}
		// The content of a shared storage would show the files of other tenants.
		// A Backup Server keeps those apart by namespace.
		if st.kind != "pbs" && (st.shared || !s.vdc.Nodes.Has(st.node)) || st.kind == "pbs" && !slices.ContainsFunc(st.nodes, s.vdc.Nodes.Has) {
			return false
		}
	}
	if s.byNode && !st.shared && !slices.ContainsFunc(st.nodes, s.guests.Has) {
		return false
	}
	return s.scopes == nil || slices.ContainsFunc(s.scopes, func(r tenant.RoleScope) bool {
		return r.ShowsStorage(connection, tenant.Storage{Name: st.name, Shared: st.shared, Node: st.node, Mounts: st.nodes})
	})
}

// storage is a storage in the list: a shared one once, a local one per node.
type storage struct {
	name, node, kind string
	shared           bool
	nodes            []string
	used, total, pct float64
	shown            row
}

func (s *storage) setUsed(n float64) {
	s.used, s.shown["used"], s.shown["usedFormatted"] = n, n, formatBytes(n)
}

func (s *storage) setTotal(n float64) {
	s.total, s.shown["total"], s.shown["totalFormatted"] = n, n, formatBytes(n)
}

func (s *storage) setPct(n float64) { s.pct, s.shown["usedPct"] = n, n }

func newStorage(connection string, r, config row) *storage {
	s := &storage{name: loose.Text(r["storage"]), node: text(r["node"]), kind: text(or(config["type"], "unknown")), shared: isShared(config)}
	s.nodes = []string{s.node}
	status := or(r["status"], "unknown")
	if _, ok := r["disk"]; ok {
		status = or(r["status"], "available")
	}
	content := []string{}
	if v := loose.Text(config["content"]); v != "" {
		content = strings.Split(v, ",")
	}
	formats, usual := diskFormats(config)
	id := connection + ":" + s.name
	if !s.shared {
		id += ":" + s.node
	}
	s.shown = row{
		"id": id, "storage": r["storage"], "node": r["node"], "type": s.kind, "status": status,
		"enabled": config["disable"] != 1.0, "shared": s.shared, "content": content, "formats": formats, "defaultFormat": usual,
	}
	for name, key := range map[string]string{"path": "path", "server": "server", "export": "export", "pool": "pool", "monhost": "monhost", "fsName": "fs-name", "datastore": "datastore", "fingerprint": "fingerprint"} {
		s.shown[name] = or(config[key], nil)
	}
	used, _ := loose.Numeric(r["disk"])
	total, _ := loose.Numeric(r["maxdisk"])
	s.setUsed(used)
	s.setTotal(total)
	s.setPct(0)
	if total > 0 {
		s.setPct(math.Round(used/total*100*10) / 10)
	}
	// The space left is that of the first node, even when another one fills in
	// the rest below.
	s.shown["free"], s.shown["freeFormatted"] = total-used, formatBytes(total-used)
	return s
}

// merge lists each shared storage once, with the nodes it is on.
func merge(connection string, resources []row, configs map[string]row) []*storage {
	var out []*storage
	at := map[string]*storage{}
	for _, r := range resources {
		if r["type"] != "storage" {
			continue
		}
		s := newStorage(connection, r, configs[loose.Text(r["storage"])])
		id := text(s.shown["id"])
		known := at[id]
		switch {
		case known == nil:
			at[id] = s
			out = append(out, s)
		case !s.shared:
			*known = *s
		default:
			if !slices.Contains(known.nodes, s.node) {
				known.nodes = append(known.nodes, s.node)
			}
			if s.used > 0 && known.used == 0 {
				known.setUsed(s.used)
			}
			if s.total > 0 && known.total == 0 {
				known.setTotal(s.total)
			}
			if s.pct > 0 && known.pct == 0 {
				known.setPct(s.pct)
			}
		}
	}
	return out
}

func listStorages(c *api.Call) error {
	k, resources, may, err := storageAccess(c)
	if err != nil {
		return err
	}
	configs := map[string]row{}
	rows, _, err := k.rows("/storage")
	if err != nil {
		c.Log.Warn("cannot read the storage configuration", "connection", k.id, "error", err)
	}
	for _, r := range rows {
		configs[loose.Text(r["storage"])] = r
	}
	storages := slices.DeleteFunc(merge(k.id, resources, configs), func(s *storage) bool { return !may.sees(k.id, *s) })
	slices.SortStableFunc(storages, func(a, b *storage) int {
		if a.shared != b.shared {
			if a.shared {
				return -1
			}
			return 1
		}
		return cmp.Compare(b.pct, a.pct)
	})
	out := []row{}
	for _, s := range storages {
		s.shown["nodes"] = s.nodes
		if may.vdc != nil {
			s.shown = tenant.ViewStorage(s.shown)
		}
		out = append(out, s.shown)
	}
	return c.JSON(http.StatusOK, data{out})
}
