package nodes

import (
	"errors"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// guestNodes is for someone who holds a permission only through grants on
// guests, tags or pools, which match no node or storage. To create a guest they
// still need some facts about the cluster. ok means they hold it that way and
// see a guest there, and nodes are the nodes of those guests.
func (r *request) guestNodes(permission string) (nodes tenant.Set, ok bool, err error) {
	if r.Caller.Kind != principal.Session {
		return nil, false, nil
	}
	g, err := r.Grants()
	if err != nil {
		return nil, false, err
	}
	scopes := g.ScopesFor(permission)
	if len(scopes) == 0 || slices.ContainsFunc(scopes, func(s authz.Scope) bool {
		return s.Type == authz.ScopeGlobal || s.Type == authz.ScopeConnection || s.Type == authz.ScopeNode
	}) {
		return nil, false, nil
	}
	infra, err := r.Infra()
	if err != nil {
		return nil, false, err
	}
	all, err := r.get("/cluster/resources?type=vm")
	if err != nil {
		return nil, false, err
	}
	mask, masked := infra.Mask()
	nodes = tenant.Set{}
	for _, guest := range rows(all) {
		node, _ := guest["node"].(string)
		pool, _ := guest["pool"].(string)
		if masked && !mask.On(r.id).ShowsGuest(node, pool) || !tenant.CanGuest(g, "vm.view", r.id, node, guest) {
			continue
		}
		nodes[node] = struct{}{}
	}
	return nodes, len(nodes) > 0, nil
}

// orByGuest loads the connection for someone who holds the permission on it, or
// only on guests there.
func orByGuest(c *api.Call, permission string, on authz.Resource) (*request, error) {
	denied := c.Can(permission, on)
	if denied != nil && !refused(denied) {
		return nil, denied
	}
	r, err := open(c)
	if denied == nil {
		return r, err
	}
	if errors.Is(err, proxmox.ErrNotFound) {
		return nil, denied
	}
	if err != nil {
		return nil, err
	}
	return r, r.asGuestOwner(permission, denied)
}

// asGuestOwner returns a refusal, unless the caller holds the permission on
// guests of the cluster and sees one.
func (r *request) asGuestOwner(permission string, denied error) error {
	if _, ok, err := r.guestNodes(permission); ok || err != nil {
		return err
	}
	return denied
}

// vdc is what the virtual datacenter of a tenant says about its guests.
type vdc struct {
	id, pool     string
	mode         string
	models       []string
	defaultModel *string
	advanced     bool
	maxBackups   *int
}

// vdcOf returns the vDC of the caller's tenant on the connection, or nil.
func (r *request) vdcOf() (*vdc, error) {
	if r.Caller.Tenant == authz.DefaultTenant {
		return nil, nil
	}
	var v vdc
	err := r.DB.QueryRow(r.Context(), `SELECT v.id, v.pve_pool_name, v.cpu_model_mode, v.cpu_allowed_models, v.cpu_default_model, v.cpu_advanced_settings, q.max_backups
		FROM vdcs v LEFT JOIN vdc_quotas q ON q.vdc_id = v.id WHERE v.tenant_id = $1 AND v.connection_id = $2 AND v.enabled`, r.Caller.Tenant, r.id).
		Scan(&v.id, &v.pool, &v.mode, &v.models, &v.defaultModel, &v.advanced, &v.maxBackups)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &v, err
}

// inVDC refuses a node that is not in the vDC of the tenant.
func (r *request) inVDC(v *vdc) error {
	if v == nil {
		return nil
	}
	var outside bool
	err := r.DB.QueryRow(r.Context(), `SELECT count(*) > 0 AND NOT coalesce(bool_or(node_name = $2), false) FROM vdc_nodes WHERE vdc_id = $1`, v.id, r.node).Scan(&outside)
	if err == nil && outside {
		return api.Refuse(http.StatusForbidden, "This node is not authorized for your vDC")
	}
	return err
}

func machines(c *api.Call) error {
	r, err := orByGuest(c, "node.view", authz.Node(c.Param("id"), c.Param("node")))
	if err != nil {
		return err
	}
	v, err := r.vdcOf()
	if err != nil {
		return err
	}
	if err := r.inVDC(v); err != nil {
		return err
	}
	raw, err := r.get(r.at("/capabilities/qemu/machines"))
	if err != nil {
		return err
	}
	out := []Row{}
	for _, m := range rows(raw) {
		id, ok := m["id"].(string)
		if !ok || m["type"] != "i440fx" && m["type"] != "q35" {
			continue
		}
		row := Row{"id": id, "type": m["type"], "version": id, "changes": nil}
		for _, key := range []string{"version", "changes"} {
			if s, _ := m[key].(string); s != "" {
				row[key] = s
			}
		}
		out = append(out, row)
	}
	return r.data(out)
}

func cpuModels(c *api.Call) error {
	r, err := orByGuest(c, "node.view", authz.Node(c.Param("id"), c.Param("node")))
	if err != nil {
		return err
	}
	raw, err := r.get(r.at("/capabilities/qemu/cpu"))
	if err != nil {
		return err
	}
	v, err := r.vdcOf()
	if err != nil {
		return err
	}
	if err := r.inVDC(v); err != nil {
		return err
	}
	models := list(raw)
	if v == nil {
		return c.JSON(http.StatusOK, map[string]any{"data": models, "policy": nil})
	}
	mode, allowed := allowedModels(v, models)
	if allowed != nil {
		models = slices.DeleteFunc(models, func(m any) bool {
			name, _ := modelName(m)
			return name == "" || !slices.Contains(allowed, name)
		})
	}
	var preferred *string
	if v.defaultModel != nil {
		if name := strings.TrimSpace(*v.defaultModel); modelPattern.MatchString(name) {
			preferred = &name
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"data": models, "policy": map[string]any{
		"cpuModelMode": mode, "cpuAdvancedSettings": v.advanced, "cpuDefaultModel": preferred, "allowedModels": allowed,
	}})
}

var modelPattern = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)

// allowedModels lists the processor models a vDC may use, nil for all.
func allowedModels(v *vdc, models []any) (mode string, allowed []string) {
	switch v.mode {
	case "custom":
		allowed = []string{}
		for _, m := range models {
			if name, custom := modelName(m); custom {
				allowed = append(allowed, name)
			}
		}
	case "selected":
		allowed = []string{}
		for _, m := range v.models {
			if m = strings.TrimSpace(m); modelPattern.MatchString(m) {
				allowed = append(allowed, m)
			}
		}
	default:
		return "unrestricted", nil
	}
	slices.SortFunc(allowed, func(a, b string) int {
		if c := loose.Compare(a, b); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	return v.mode, slices.Compact(allowed)
}

// modelName is the name a guest configuration uses for a processor model. A
// model of the cluster's own starts with "custom-" there.
func modelName(model any) (name string, custom bool) {
	m, _ := model.(Row)
	name, _ = m["name"].(string)
	if name = strings.TrimSpace(name); name == "" {
		return "", false
	}
	prefixed := strings.HasPrefix(name, "custom-")
	if m["custom"] != true && m["custom"] != 1.0 {
		return name, prefixed
	}
	if !prefixed {
		name = "custom-" + name
	}
	return name, true
}

var sharedTypes = []string{"rbd", "cephfs", "nfs", "cifs", "glusterfs", "iscsi", "iscsidirect", "zfs", "pbs"}

func shared(storage Row) bool {
	kind, _ := storage["type"].(string)
	return loose.Truthy(storage["shared"]) || slices.Contains(sharedTypes, kind)
}

type localGuest struct {
	VMID           any      `json:"vmid"`
	Name           any      `json:"name"`
	Type           string   `json:"type"`
	Status         any      `json:"status,omitempty"`
	LocalDisks     []string `json:"localDisks"`
	HasReplication bool     `json:"hasReplication"`
}

// localGuests finds the guests with a disk on this node only. They cannot move
// away while they run.
func localGuests(r *request) error {
	empty := map[string]any{"localVms": []any{}, "summary": localSummary(nil)}
	all, err := r.get(r.at("/storage"))
	if err != nil {
		return beside(err, empty)
	}
	local := []string{}
	for _, s := range rows(all) {
		if name, ok := s["storage"].(string); ok && !shared(s) && s["active"] == 1.0 && !slices.Contains(local, name) {
			local = append(local, name)
		}
	}
	lists := map[string][]Row{}
	for _, kind := range []string{"qemu", "lxc"} {
		guests, err := r.get(r.at("/" + kind))
		if err != nil {
			return beside(err, empty)
		}
		lists[kind] = rows(guests)
	}

	out := []localGuest{}
	for _, kind := range []string{"qemu", "lxc"} {
		for _, g := range lists[kind] {
			if g["template"] == 1.0 {
				continue
			}
			vmid := text(g["vmid"])
			config, err := fetch[Row](r, proxmox.Request{Path: r.at("/" + kind + "/" + proxmox.Escape(vmid) + "/config")})
			if err != nil {
				r.Log.Warn("cannot read the configuration of a guest", "connection", r.id, "vmid", vmid, "error", err)
				continue
			}
			disks := localDisks(kind, config, local)
			if len(disks) == 0 {
				continue
			}
			found := localGuest{VMID: g["vmid"], Name: or(g["name"], map[string]string{"qemu": "VM ", "lxc": "CT "}[kind]+vmid), Type: kind, Status: g["status"], LocalDisks: disks}
			if kind == "qemu" { // Proxmox may replicate a container too, but Node says it never does
				jobs, _ := r.get(r.at("/replication"))
				found.HasReplication = slices.ContainsFunc(rows(jobs), func(j Row) bool { return j["guest"] == g["vmid"] })
			}
			out = append(out, found)
		}
	}
	return r.data(map[string]any{"localStorages": local, "localVms": out, "summary": localSummary(out)})
}

func localSummary(guests []localGuest) map[string]any {
	running, replicated, blocking := 0, 0, 0
	for _, g := range guests {
		if g.HasReplication {
			replicated++
		}
		if g.Status == "running" {
			running++
			if !g.HasReplication {
				blocking++
			}
		}
	}
	return map[string]any{"total": len(guests), "running": running, "withReplication": replicated, "blockingMigration": blocking, "canMigrate": blocking == 0}
}

func localDisks(kind string, config Row, local []string) []string {
	out := []string{}
	for _, key := range slices.Sorted(maps.Keys(config)) {
		value, ok := config[key].(string)
		disk := key == "rootfs" || strings.HasPrefix(key, "mp")
		if kind == "qemu" {
			disk = slices.ContainsFunc([]string{"scsi", "virtio", "ide", "sata", "efidisk", "tpmstate"}, func(p string) bool { return strings.HasPrefix(key, p) })
		}
		if storage, _, _ := strings.Cut(value, ":"); ok && disk && slices.Contains(local, storage) {
			out = append(out, key+": "+storage)
		}
	}
	return out
}
