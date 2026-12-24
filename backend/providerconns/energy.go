package providerconns

import (
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// figures are what the energy use of a cluster or a node is worked out from.
// Null leaves a figure to the level above.
type figures struct {
	Datacenter *string  `json:"datacenterId"`
	PerCore    *float64 `json:"tdpPerCoreW"`
	PerGB      *float64 `json:"wattsPerGbRam"`
	PerNode    *float64 `json:"overheadPerNodeW"`
}

const figureColumns = `datacenter_id, tdp_per_core_w, watts_per_gb_ram, overhead_per_node_w`

type clusterEnergy struct {
	Connection string `json:"connectionId"`
	figures
	UpdatedAt web.Time `json:"updatedAt"`
}

type nodeEnergy struct {
	Connection string `json:"connectionId"`
	Node       string `json:"nodeName"`
	figures
	UpdatedAt any `json:"updatedAt"` // "" when nothing is stored
}

func energy(c *api.Call) error {
	id := c.Param("id")
	rows, _ := c.DB.Query(c.Context(), `SELECT `+figureColumns+`, updated_at FROM connection_green_config WHERE connection_id = $1`, id)
	var (
		f  figures
		at web.Time
		of *clusterEnergy
	)
	if _, err := pgx.ForEachRow(rows, []any{&f.Datacenter, &f.PerCore, &f.PerGB, &f.PerNode, &at}, func() error {
		of = &clusterEnergy{id, f, at}
		return nil
	}); err != nil {
		return err
	}
	// The nodes the cluster has now, and those something is stored for.
	status := map[string]string{}
	conn, err := c.PVE(id)
	if err == nil {
		var found []row
		found, err = read(c, conn, "/nodes")
		for _, n := range found {
			status[loose.Text(n["node"])] = loose.Text(n["status"])
		}
	}
	if err != nil {
		c.Log.Warn("cannot list the nodes", "connection", id, "error", err)
	}
	delete(status, "")

	type line struct {
		nodeEnergy
		Status *string `json:"status"`
	}
	nodes, stored := []line{}, map[string]bool{}
	add := func(e nodeEnergy) {
		at := line{nodeEnergy: e}
		if s := status[e.Node]; s != "" {
			at.Status = &s
		}
		nodes = append(nodes, at)
	}
	var name string
	rows, _ = c.DB.Query(c.Context(), `SELECT node_name, `+figureColumns+`, updated_at FROM node_green_config WHERE connection_id = $1`, id)
	if _, err := pgx.ForEachRow(rows, []any{&name, &f.Datacenter, &f.PerCore, &f.PerGB, &f.PerNode, &at}, func() error {
		stored[name] = true
		add(nodeEnergy{Connection: id, Node: name, figures: f, UpdatedAt: at})
		return nil
	}); err != nil {
		return err
	}
	for name := range status {
		if !stored[name] {
			add(nodeEnergy{Connection: id, Node: name, UpdatedAt: ""})
		}
	}
	slices.SortFunc(nodes, func(a, b line) int { return loose.Compare(a.Node, b.Node) })
	return c.JSON(http.StatusOK, data{map[string]any{"cluster": of, "nodes": nodes}})
}

// wantedFigures reads a request. As in Node, a body that is not JSON is an
// empty one, and clears everything.
func wantedFigures(c *api.Call) (f figures, body loose.Object, err error) {
	body, err = loose.ReadOr(c.R.Body)
	ok := err == nil
	var fine [4]bool
	f.Datacenter, fine[0] = body.Text("datacenterId")
	f.PerCore, fine[1] = body.Number("tdpPerCoreW")
	f.PerGB, fine[2] = body.Number("wattsPerGbRam")
	f.PerNode, fine[3] = body.Number("overheadPerNodeW")
	if !ok || slices.Contains(fine[:], false) {
		return f, body, api.Refuse(http.StatusInternalServerError, "datacenterId must be a text and the figures numbers")
	}
	return f, body, nil
}

func setEnergy(c *api.Call) error {
	f, body, err := wantedFigures(c)
	if err != nil {
		return err
	}
	id, at := c.Param("id"), time.Now().UTC().Truncate(time.Millisecond)
	err = c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(c.Context(), `INSERT INTO connection_green_config (connection_id, `+figureColumns+`, updated_at) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (connection_id) DO UPDATE SET (`+figureColumns+`, updated_at) = ($2, $3, $4, $5, $6)`, id, f.Datacenter, f.PerCore, f.PerGB, f.PerNode, at); err != nil {
			return err
		}
		if body["applyToAllNodes"] != true {
			return nil
		}
		_, err := tx.Exec(c.Context(), `UPDATE node_green_config SET datacenter_id = NULL, updated_at = $2 WHERE connection_id = $1`, id, at)
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{clusterEnergy{id, f, web.Time{Time: at}}})
}

func setNodeEnergy(c *api.Call) error {
	f, _, err := wantedFigures(c)
	if err != nil {
		return err
	}
	id, node, at := c.Param("id"), c.Param("node"), time.Now().UTC().Truncate(time.Millisecond)
	if _, err := c.DB.Exec(c.Context(), `INSERT INTO node_green_config (connection_id, node_name, `+figureColumns+`, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (connection_id, node_name) DO UPDATE SET (`+figureColumns+`, updated_at) = ($3, $4, $5, $6, $7)`, id, node, f.Datacenter, f.PerCore, f.PerGB, f.PerNode, at); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{nodeEnergy{Connection: id, Node: node, figures: f, UpdatedAt: web.Time{Time: at}}})
}

func clearNodeEnergy(c *api.Call) error {
	if _, err := c.DB.Exec(c.Context(), `DELETE FROM node_green_config WHERE connection_id = $1 AND node_name = $2`, c.Param("id"), c.Param("node")); err != nil {
		return err
	}
	c.W.WriteHeader(http.StatusNoContent)
	return nil
}
