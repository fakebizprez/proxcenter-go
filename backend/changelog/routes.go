package changelog

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	usual = 200
	most  = 500
)

// Register adds the route and the job that compares.
func Register(k *api.Kit) {
	k.Background((&watch{kit: k}).run)
	k.Path("/api/v1/change-log", map[string]api.Route{"GET": {Do: list}})
}

// Change is a line of the log.
type Change struct {
	ID         int64    `json:"id"`
	Connection string   `json:"connection"`
	Cluster    string   `json:"cluster"` // its name
	At         web.Time `json:"at"`
	Since      web.Time `json:"since"`
	Kind       string   `json:"kind"`
	Object     string   `json:"object"`
	Name       string   `json:"name"`
	Node       string   `json:"node"`
	Action     string   `json:"action"` // added, changed or removed
	Fields     []field  `json:"fields"`
	Who        []string `json:"who"`
}

// Find lists the newest changes of some clusters, whose names are given by
// id. kind and object may be empty. before is the id of the line that the page
// before ended with, or 0.
func Find(ctx context.Context, k *api.Kit, clusters map[string]string, from, to time.Time, kind, object string, before int64, limit int) ([]Change, error) {
	ids := []string{}
	for id := range clusters {
		ids = append(ids, id)
	}
	rows, err := k.DB.Query(ctx, `SELECT id, connection_id, at, since, kind, object, name, node, action, fields, who FROM change_log
		WHERE connection_id = ANY($1) AND at >= $2 AND since <= $3 AND ($4 = '' OR kind = $4) AND ($5 = '' OR object = $5) AND ($6 = 0 OR id < $6) ORDER BY id DESC LIMIT $7`,
		ids, from.UTC(), to.UTC(), kind, object, before, limit)
	if err != nil {
		return nil, fmt.Errorf("read the change log: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c Change, err error) {
		err = row.Scan(&c.ID, &c.Connection, &c.At, &c.Since, &c.Kind, &c.Object, &c.Name, &c.Node, &c.Action, &c.Fields, &c.Who)
		c.Cluster = clusters[c.Connection]
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the change log: %w", err)
	}
	return append([]Change{}, all...), nil
}

func list(c *api.Call) error {
	clusters, err := c.WholeClusters("connection.view")
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	if only := q.Get("connection"); only != "" {
		name, there := clusters[only]
		if !there {
			return api.Refuse(http.StatusNotFound, "No such cluster")
		}
		clusters = map[string]string{only: name}
	}
	limit, before := usual, int64(0)
	if text := q.Get("limit"); text != "" {
		if limit, err = strconv.Atoi(text); err != nil || limit < 1 || limit > most {
			return api.Refuse(http.StatusBadRequest, "limit must be from 1 to 500")
		}
	}
	if text := q.Get("before"); text != "" {
		if before, err = strconv.ParseInt(text, 10, 64); err != nil || before < 1 {
			return api.Refuse(http.StatusBadRequest, "before must be the id of a line")
		}
	}
	now := time.Now()
	all, err := Find(c.Context(), c.Kit, clusters, now.Add(-keep), now, q.Get("kind"), q.Get("object"), before, limit+1)
	if err != nil {
		return err
	}
	more := len(all) > limit
	return c.JSON(http.StatusOK, map[string]any{"data": slices.Clip(all[:min(limit, len(all))]), "more": more})
}
