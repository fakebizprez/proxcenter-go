package datacenter

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

type node struct {
	Connection string `json:"connectionId"`
	Name       string `json:"nodeName"`
}

func assignments(c *api.Call) error {
	d, err := existing(c)
	if err != nil {
		return err
	}
	var out struct {
		Clusters []string `json:"clusters"`
		Nodes    []node   `json:"nodes"`
	}
	rows, _ := c.DB.Query(c.Context(), `SELECT connection_id FROM connection_green_config WHERE datacenter_id = $1`, d.ID)
	if out.Clusters, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return err
	}
	rows, _ = c.DB.Query(c.Context(), `SELECT connection_id, node_name FROM node_green_config WHERE datacenter_id = $1`, d.ID)
	if out.Nodes, err = pgx.CollectRows(rows, pgx.RowToStructByPos[node]); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{out})
}

// allAssignments shows which cluster and node names a datacenter by itself.
func allAssignments(c *api.Call) error {
	type at struct {
		ID   string `json:"datacenterId"`
		Name string `json:"datacenterName"`
	}
	read := func(sql string) (map[string]at, error) {
		out := map[string]at{}
		rows, err := c.DB.Query(c.Context(), sql)
		if err != nil {
			return nil, err
		}
		var key string
		var d at
		_, err = pgx.ForEachRow(rows, []any{&key, &d.ID, &d.Name}, func() error { out[key] = d; return nil })
		return out, err
	}
	clusters, err := read(`SELECT g.connection_id, d.id, d.name FROM connection_green_config g JOIN datacenters d ON d.id = g.datacenter_id`)
	if err != nil {
		return err
	}
	nodes, err := read(`SELECT g.connection_id || '|' || g.node_name, d.id, d.name FROM node_green_config g JOIN datacenters d ON d.id = g.datacenter_id`)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{map[string]any{"clusters": clusters, "nodes": nodes}})
}

// assigned reads the wanted assignments. Empty entries are dropped.
func assigned(body loose.Object) (clusters, nodeClusters, nodeNames []string, ok bool) {
	clusters, nodeClusters, nodeNames = []string{}, []string{}, []string{}
	named, ok1 := body["clusters"].([]any)
	nodes, ok2 := body["nodes"].([]any)
	if !ok1 && body["clusters"] != nil || !ok2 && body["nodes"] != nil {
		return nil, nil, nil, false
	}
	inCluster := map[string]bool{}
	for _, v := range named {
		id, isText := v.(string)
		if !isText && loose.Truthy(v) {
			return nil, nil, nil, false
		}
		if id != "" && !inCluster[id] {
			inCluster[id] = true
			clusters = append(clusters, id)
		}
	}
	seen := map[node]bool{}
	for _, v := range nodes {
		n, _ := v.(map[string]any)
		id, name := loose.Object(n).String("connectionId"), loose.Object(n).String("nodeName")
		// A cluster's choice counts for all its nodes.
		if id == "" || name == "" || inCluster[id] || seen[node{id, name}] {
			continue
		}
		seen[node{id, name}] = true
		nodeClusters, nodeNames = append(nodeClusters, id), append(nodeNames, name)
	}
	return clusters, nodeClusters, nodeNames, true
}

// assign makes the clusters and nodes of the request, and only those, belong to
// a datacenter. The others go back to what the level above says.
func assign(c *api.Call) error {
	d, err := existing(c)
	if err != nil {
		return err
	}
	body, err := loose.ReadOr(c.R.Body)
	clusters, nodeClusters, nodeNames, ok := assigned(body)
	if err != nil || !ok {
		return api.Refuse(http.StatusInternalServerError, "clusters must be a list of ids and nodes a list of nodes")
	}
	at := now()
	err = c.Tx(func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE connection_green_config SET datacenter_id = NULL, updated_at = $1 WHERE datacenter_id = $2 AND connection_id <> ALL ($3::text[])`, []any{at, d.ID, clusters}},
			{`INSERT INTO connection_green_config (connection_id, datacenter_id, updated_at) SELECT id, $2, $1 FROM unnest($3::text[]) id
				ON CONFLICT (connection_id) DO UPDATE SET datacenter_id = excluded.datacenter_id, updated_at = excluded.updated_at`, []any{at, d.ID, clusters}},
			{`UPDATE node_green_config SET datacenter_id = NULL, updated_at = $1 WHERE connection_id = ANY ($2::text[])`, []any{at, clusters}},
			{`UPDATE node_green_config SET datacenter_id = NULL, updated_at = $1 WHERE datacenter_id = $2
				AND (connection_id, node_name) NOT IN (SELECT * FROM unnest($3::text[], $4::text[]))`, []any{at, d.ID, nodeClusters, nodeNames}},
			{`INSERT INTO node_green_config (connection_id, node_name, datacenter_id, updated_at) SELECT id, name, $2, $1 FROM unnest($3::text[], $4::text[]) n (id, name)
				ON CONFLICT (connection_id, node_name) DO UPDATE SET datacenter_id = excluded.datacenter_id, updated_at = excluded.updated_at`, []any{at, d.ID, nodeClusters, nodeNames}},
		} {
			if _, err := tx.Exec(c.Context(), q.sql, q.args...); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]bool{"success": true})
}
