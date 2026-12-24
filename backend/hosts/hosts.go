// Package hosts keeps what ProxCenter knows about nodes beyond what Proxmox
// says: a name, notes, tags and where SSH finds them.
package hosts

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes.
func Register(k *api.Kit) {
	one := audit.Route{Category: "nodes", ResourceType: "host", ResourceParam: "id"}
	k.Path("/api/v1/hosts/{id}", map[string]api.Route{
		"PATCH":  {Do: change, Audit: &one},
		"DELETE": {Do: remove, Audit: &one},
	})
	k.Path("/api/v1/hosts/tags", map[string]api.Route{
		"PATCH": {Do: tag, Audit: &audit.Route{Category: "nodes", ResourceType: "tag"}},
	})
	k.Path("/api/v1/tags", map[string]api.Route{"GET": {Do: tags}})
	k.Path("/api/v1/tags/entities", map[string]api.Route{"GET": {Do: tagged}})
}

var errNoHost = api.Refuse(http.StatusNotFound, "Host not found")

// The SSH address of a node is where the credentials of its connection go, so
// only the owner of the connection may change the row.
const reachable = `id = $1 AND tenant_id = $2 AND ("connectionId" IS NULL OR "connectionId" IN (SELECT id FROM "Connection" WHERE tenant_id = $2))`

func remove(c *api.Call) error {
	if err := c.CanGlobally("admin.settings"); err != nil {
		return err
	}
	gone, err := c.DB.Exec(c.Context(), `DELETE FROM "ManagedHost" WHERE `+reachable, c.Param("id"), c.Caller.Tenant)
	if err != nil {
		return err
	}
	if gone.RowsAffected() == 0 {
		return errNoHost
	}
	return c.JSON(http.StatusOK, map[string]bool{"ok": true})
}

type host struct {
	ID             string   `json:"id"`
	Connection     *string  `json:"connectionId"`
	ConnectionName *string  `json:"connectionName"`
	Node           string   `json:"node"`
	DisplayName    *string  `json:"displayName"`
	SSHAddress     *string  `json:"sshAddress"`
	SSHPort        *int     `json:"sshPort"`
	Enabled        bool     `json:"enabled"`
	Notes          *string  `json:"notes"`
	Tags           *string  `json:"tags"`
	Created        web.Time `json:"createdAt"`
	Updated        web.Time `json:"updatedAt"`
}

func change(c *api.Call) error {
	if err := c.CanGlobally("admin.settings"); err != nil {
		return err
	}
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return api.Refuse(http.StatusBadRequest, "Invalid JSON")
	}
	var set []string
	args := []any{c.Param("id"), c.Caller.Tenant}
	put := func(column string, value any) {
		args = append(args, value)
		set = append(set, fmt.Sprintf(`%q = $%d`, column, len(args)))
	}
	if body.Has("displayName") {
		name := optional(body["displayName"])
		if name != nil {
			*name = strings.TrimSpace(*name)
		}
		put("displayName", name)
	}
	if body.Has("enabled") {
		put("enabled", loose.Truthy(body["enabled"]))
	}
	if body.Has("notes") {
		put("notes", optional(body["notes"]))
	}
	if v := body["sshAddress"]; body.Has("sshAddress") {
		var address *string
		if s := strings.TrimSpace(text(v)); v != nil && s != "" {
			address = &s
		}
		if address != nil && !nodessh.ValidAddress(*address) {
			return api.Refuse(http.StatusBadRequest, "sshAddress must be a host name or an IP address")
		}
		put("sshAddress", address)
	}
	if v := body["sshPort"]; body.Has("sshPort") {
		var port *int
		if v != nil && v != "" {
			n, ok := loose.Whole(v)
			if _, flag := v.(bool); flag || !ok || n < 1 || n > 65535 {
				return api.Refuse(http.StatusBadRequest, "sshPort must be an integer between 1 and 65535")
			}
			port = &n
		}
		put("sshPort", port)
	}
	if body.Has("tags") {
		put("tags", optional(body["tags"]))
	}

	if len(set) > 0 {
		put("updatedAt", now())
	} else {
		set = []string{`node = node`} // the answer still shows the row
	}

	var h host
	err = c.DB.QueryRow(c.Context(), `UPDATE "ManagedHost" h SET `+strings.Join(set, ", ")+` WHERE `+reachable+`
		RETURNING id, "connectionId", (SELECT name FROM "Connection" WHERE id = h."connectionId"), node, "displayName", "sshAddress", "sshPort", enabled, notes, tags, "createdAt", "updatedAt"`, args...).
		Scan(&h.ID, &h.Connection, &h.ConnectionName, &h.Node, &h.DisplayName, &h.SSHAddress, &h.SSHPort, &h.Enabled, &h.Notes, &h.Tags, &h.Created, &h.Updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNoHost
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]host{"data": h})
}

// tag sets the tags of a node, which may not have a row yet.
func tag(c *api.Call) error {
	if err := c.CanGlobally("admin.settings"); err != nil {
		return err
	}
	body, _ := loose.Read(c.R.Body) // one that cannot be read names no node
	if !loose.Truthy(body["connectionId"]) || !loose.Truthy(body["node"]) {
		return api.Refuse(http.StatusBadRequest, "Missing connectionId or node")
	}
	var owned bool
	err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM "Connection" WHERE id = $1 AND tenant_id = $2)`, text(body["connectionId"]), c.Caller.Tenant).Scan(&owned)
	if err != nil {
		return err
	}
	if !owned {
		return api.Refuse(http.StatusNotFound, "Connection not found")
	}
	connection, node := body.String("connectionId"), body.String("node")
	if connection == "" || node == "" {
		return api.Refuse(http.StatusInternalServerError, "connectionId and node must be text")
	}
	var h struct {
		ID   string  `json:"id"`
		Tags *string `json:"tags"`
	}
	err = c.DB.QueryRow(c.Context(), `INSERT INTO "ManagedHost" (id, tenant_id, "connectionId", node, tags, "createdAt", "updatedAt") VALUES ($1, $2, $3, $4, $5, $6, $6)
		ON CONFLICT ("connectionId", node) DO UPDATE SET tags = excluded.tags, "updatedAt" = excluded."updatedAt" RETURNING id, tags`,
		ids.CUID(), c.Caller.Tenant, connection, node, optional(body["tags"]), now()).Scan(&h.ID, &h.Tags)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": h})
}

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// optional is the text of a value, or nil for one JavaScript takes as false.
func optional(v any) *string {
	if !loose.Truthy(v) {
		return nil
	}
	s := text(v)
	return &s
}

// text writes a value as String(value) does.
func text(v any) string {
	switch v.(type) {
	case map[string]any, []any:
		return "[object Object]"
	}
	return loose.Text(v)
}
