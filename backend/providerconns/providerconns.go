// Package providerconns has what the provider sees of the connections of every
// tenant when it cuts virtual datacenters out of them: the list, what a cluster
// has to give, the energy figures of its nodes, and the datastores and the
// certificate of a Backup Server. Ported from
// legacy/frontend/src/app/api/v1/admin/connections and admin/pbs-connections.
//
// Intended differences from Node:
//
//   - The routes for Backup Servers ask for the provider tenant, not only for a
//     super admin.
//   - The datastores of a Backup Server that does not answer are an error, and
//     not an empty list.
//   - A captured fingerprint is not stored when the address or the confirmed
//     certificate of the connection changed meanwhile.
package providerconns

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const path = "/api/v1/admin/connections"
	k.Path(path, map[string]api.Route{"GET": {Do: admin(list)}})
	k.Path(path+"/{id}/available-resources", map[string]api.Route{"GET": {Do: admin(resources)}})
	k.Path(path+"/{id}/provider-bridges", map[string]api.Route{"GET": {Do: admin(bridges)}})
	k.Path(path+"/{id}/node-addresses", map[string]api.Route{"GET": {Do: admin(addresses)}})
	k.Path(path+"/{id}/green-config", map[string]api.Route{
		"GET": {Do: admin(energy)},
		"PUT": {Do: admin(setEnergy), Audit: &audit.Route{Category: "connections", ResourceType: "green_config", ResourceParam: "id"}},
	})
	node := &audit.Route{Category: "connections", ResourceType: "node", ResourceParam: "node"}
	k.Path(path+"/{id}/nodes/{node}/green-config", map[string]api.Route{
		"PUT":    {Do: admin(setNodeEnergy), Audit: node},
		"DELETE": {Do: admin(clearNodeEnergy), Audit: node},
	})
	k.Path("/api/v1/admin/pbs-connections/{id}/datastores", map[string]api.Route{"GET": {Do: super(datastores)}})
	k.Path("/api/v1/admin/pbs-connections/{id}/fingerprint", map[string]api.Route{
		"POST": {Do: super(capture), Audit: &audit.Route{Category: "connections", ResourceType: "pbs_connection", ResourceParam: "id"}},
	})
}

type data struct {
	Data any `json:"data"`
}

func admin(do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.ProviderAdmin("admin.settings"); err != nil {
			return err
		}
		return do(c)
	}
}

func super(do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := SuperAdmin(c); err != nil {
			return err
		}
		return do(c)
	}
}

// SuperAdmin refuses everyone but a super admin who works in the provider
// tenant.
func SuperAdmin(c *api.Call) error {
	g, err := c.Grants()
	if err != nil {
		return err
	}
	if !g.IsSuperAdmin() {
		return api.Refuse(http.StatusForbidden, "Forbidden")
	}
	return c.ProviderOnly()
}

// connection is one line of the list. Pool says that vDCs may be made on it.
type connection struct {
	ID          string   `json:"id"`
	Tenant      string   `json:"tenantId"`
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	BaseURL     string   `json:"baseUrl"`
	HasCeph     bool     `json:"hasCeph"`
	SSH         bool     `json:"sshEnabled"`
	Fingerprint *string  `json:"fingerprint"`
	CreatedAt   web.Time `json:"createdAt"`
	Pool        bool     `json:"inProviderPool"`
}

func list(c *api.Call) error {
	rows, _ := c.DB.Query(c.Context(), `SELECT id, tenant_id, name, type, "baseUrl", "hasCeph", "sshEnabled", fingerprint, "createdAt", EXISTS (SELECT FROM provider_connections p WHERE p.connection_id = c.id)
		FROM "Connection" c WHERE $1 IN ('', type) ORDER BY "createdAt" DESC`, c.R.URL.Query().Get("type"))
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[connection])
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{all})
}
