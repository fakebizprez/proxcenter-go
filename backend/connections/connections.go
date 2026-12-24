// Package connections has the routes of connections themselves: Proxmox VE
// clusters, Proxmox Backup Servers and the hypervisors guests are moved from.
//
// Intended differences from Node:
//
//   - Creating a connection needs a global grant. In Node a grant on any one
//     object is enough.
//   - There is no orchestrator, so it is not told of a change, and what only it
//     knows does not keep a connection from being deleted.
//   - The stored password of a hypervisor is not kept for a new address, and a
//     login for a hypervisor is ignored for Proxmox servers.
//   - Two changes at once cannot mix the secret of one with the address of the
//     other: the later one gets 409.
//   - The migration settings are stored without a license.
package connections

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	view   = "connection.view"
	manage = "connection.manage"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const path = "/api/v1/connections"
	changes := func(resource string) *audit.Route {
		return &audit.Route{Category: "connections", ResourceType: resource, ResourceParam: "id"}
	}
	k.Path(path, map[string]api.Route{"GET": {Do: list}, "POST": {Do: create, Audit: &audit.Route{Category: "connections", ResourceType: "connection"}}})
	k.Path(path+"/{id}", map[string]api.Route{"GET": {Do: get}, "PATCH": {Do: change, Audit: changes("connection")}, "DELETE": {Do: remove, Audit: changes("connection")}})
	k.Path(path+"/{id}/usage", map[string]api.Route{"GET": {Do: usage}})
	k.Path(path+"/{id}/owner", map[string]api.Route{"PUT": {Do: give, Audit: changes("owner")}})
	k.Path(path+"/{id}/detect-ceph", map[string]api.Route{"POST": {Do: findCeph, Audit: changes("detect_ceph")}})
	k.Path(path+"/{id}/check", map[string]api.Route{"POST": {Do: check, NoAudit: "Connection health check, read-only"}})
	k.Path(path+"/{id}/diagnostics", map[string]api.Route{"GET": {Do: diagnose}})
	k.Path(path+"/{id}/test-ssh", map[string]api.Route{"POST": {Do: testSSH, NoAudit: "SSH connectivity test"}})
	k.Path(path+"/{id}/tls", map[string]api.Route{"GET": {Do: certificate}, "POST": {Do: confirm, Audit: changes("connection")}})
}

type data struct {
	Data any `json:"data"`
}

// now is the time in the precision Node stores.
func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

type host struct {
	ID      string  `json:"id"`
	Node    string  `json:"node"`
	IP      *string `json:"ip"`
	Enabled bool    `json:"enabled"`
}

func list(c *api.Call) error {
	scope, err := c.Scope(view)
	if err != nil {
		return err
	}
	// The chosen vDC narrows this list.
	infra, err := c.Tenants.CallerInfra(c.Context(), c.TenantCaller(), tenant.Chosen(c.R))
	if err != nil {
		return err
	}
	query := c.R.URL.Query()
	kind, onlyCeph := query.Get("type"), query.Get("hasCeph") == "true"
	owner, among := "", []string(nil)
	switch infra.Kind {
	case tenant.MSP:
		owner = c.Caller.Tenant
	case tenant.IaaS:
		among = []string{}
		if kind != "pbs" {
			for id := range infra.VDC.Clusters {
				among = append(among, id)
			}
		}
		if kind != "pve" {
			for id := range infra.VDC.Backups {
				among = append(among, id)
			}
		}
	}
	rows, err := c.DB.Query(c.Context(), `SELECT `+columns+` FROM "Connection"
		WHERE ($1 = '' OR type = $1) AND (NOT $2 OR "hasCeph") AND ($3 = '' OR tenant_id = $3) AND ($4::text[] IS NULL OR id = ANY($4)) ORDER BY "createdAt" DESC`, kind, onlyCeph, owner, among)
	if err != nil {
		return err
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return err
	}
	hosts, err := hostsOf(c.Context(), c, found)
	if err != nil {
		return err
	}
	shown := make([]bool, len(found))
	for i, r := range found {
		shown[i] = scope.ShowsConnection(r.ID)
	}
	if query.Get("includeGuestScoped") == "1" && scope.ByGuest() {
		if err := addHosting(c, scope, found, shown); err != nil {
			return err
		}
	}
	out := []object{}
	for i, r := range found {
		if !shown[i] || infra.Kind == tenant.IaaS && onlyCeph { // Ceph is the provider's business
			continue
		}
		o := without(r.fields(), "vmwareDatacenter", "hypervShareName", "accessProfile", "licenseExcluded", "tags")
		o["hosts"], o["apiUser"] = hosts[r.ID], apiUser(c, r)
		if infra.Kind == tenant.IaaS {
			o = tenant.ViewConnection(o)
		}
		out = append(out, o)
	}
	return c.JSON(http.StatusOK, data{out})
}

func hostsOf(ctx context.Context, c *api.Call, found []row) (map[string][]host, error) {
	out := map[string][]host{}
	names := []string{}
	for _, r := range found {
		out[r.ID], names = []host{}, append(names, r.ID)
	}
	rows, err := c.DB.Query(ctx, `SELECT "connectionId", id, node, ip, enabled FROM "ManagedHost" WHERE "connectionId" = ANY($1) ORDER BY node`, names)
	if err != nil {
		return nil, err
	}
	var (
		id string
		h  host
	)
	_, err = pgx.ForEachRow(rows, []any{&id, &h.ID, &h.Node, &h.IP, &h.Enabled}, func() error { out[id] = append(out[id], h); return nil })
	return out, err
}

// apiUser is the user of another hypervisor, whose secret is "user:password".
// The form to change the connection shows it. A secret that cannot be read
// shows none.
func apiUser(c *api.Call, r row) *string {
	if !slices.Contains([]string{"vmware", "xcpng", "hyperv", "nutanix"}, r.Type) {
		return nil
	}
	secret, err := c.Keys.Decrypt(r.Token)
	user, _, ok := strings.Cut(secret, ":")
	if err != nil || !ok || user == "" {
		return nil
	}
	return &user
}

// addHosting shows a caller with a grant on a tag or a pool the clusters that
// have one of their guests, so that they can make another one there. Node looks
// in its inventory cache. A cluster that does not answer stays hidden.
func addHosting(c *api.Call, scope tenant.RoleScope, found []row, shown []bool) error {
	grants, err := c.Grants()
	if err != nil {
		return err
	}
	var work sync.WaitGroup
	for i, r := range found {
		if shown[i] || r.Type != "pve" || !scope.MayShowGuests(r.ID) {
			continue
		}
		work.Go(func() {
			conn, err := c.PVE(r.ID)
			if err != nil {
				c.Log.Warn("cannot look for guests on a connection", "connection", r.ID, "error", err)
				return
			}
			guests, err := proxmox.Get[[]tenant.Row](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm")
			if err != nil {
				c.Log.Warn("cannot look for guests on a connection", "connection", r.ID, "error", err)
				return
			}
			shown[i] = slices.ContainsFunc(guests, func(g tenant.Row) bool {
				node, _ := g["node"].(string)
				return tenant.CanGuest(grants, "vm.view", r.ID, node, g)
			})
		})
	}
	work.Wait()
	return nil
}

func get(c *api.Call) error {
	id := c.Param("id")
	if err := c.Can(view, authz.Connection(id)); err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	r, err := find(c.Context(), c.DB, id, "")
	if err != nil && err != proxmox.ErrNotFound {
		return err
	}
	allowed := infra.Kind == tenant.Provider || r.Tenant == c.Caller.Tenant
	if scope, masked := infra.Mask(); masked {
		_, backups := scope.Backups[id]
		allowed = scope.Has(id) || backups
	}
	if err != nil || !allowed {
		return api.Refuse(http.StatusNotFound, "Connection not found")
	}
	if infra.Kind == tenant.IaaS {
		return c.JSON(http.StatusOK, data{tenant.ViewConnection(r.fields())})
	}
	return c.JSON(http.StatusOK, data{r.fields()})
}
