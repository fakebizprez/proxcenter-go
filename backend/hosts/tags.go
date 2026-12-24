package hosts

import (
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// entity is a cluster or a node with tags.
type entity struct {
	Kind, ID, Name string
	Connection     *string
	Node, Tags     string
}

// entities lists the clusters and nodes with tags the caller may see.
func entities(c *api.Call) ([]entity, error) {
	scope, err := c.Scope("connection.view")
	if err != nil {
		return nil, err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT kind, id, name, connection, node, tags FROM (
			SELECT 'cluster' AS kind, id, name, NULL AS connection, '' AS node, tags, "createdAt" AS created FROM "Connection" WHERE tags <> '' AND tenant_id = $1
			UNION ALL SELECT 'node', id, '', "connectionId", node, tags, "createdAt" FROM "ManagedHost" WHERE tags <> '' AND tenant_id = $1) e ORDER BY kind, created, id`, c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[entity])
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(e entity) bool {
		switch {
		case e.Kind == "cluster":
			return !scope.ShowsConnection(e.ID)
		case e.Connection == nil:
			return !scope.All()
		}
		return !scope.ShowsNode(*e.Connection, e.Node)
	}), nil
}

func tagged(c *api.Call) error {
	found, err := entities(c)
	if err != nil {
		return err
	}
	out := make([]map[string]any, len(found))
	for i, e := range found {
		out[i] = map[string]any{"entityType": e.Kind, "id": e.ID, "tags": e.Tags}
		if e.Kind == "cluster" {
			out[i]["name"] = e.Name
		} else {
			out[i]["connectionId"], out[i]["node"] = e.Connection, e.Node
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"data": out})
}

func tags(c *api.Call) error {
	found, err := entities(c)
	if err != nil {
		return err
	}
	all := []string{}
	for _, e := range found {
		for tag := range strings.SplitSeq(e.Tags, ";") {
			if tag = strings.TrimSpace(tag); tag != "" {
				all = append(all, tag)
			}
		}
	}
	slices.SortFunc(all, loose.Compare)
	return c.JSON(http.StatusOK, map[string][]string{"data": slices.Compact(all)})
}
