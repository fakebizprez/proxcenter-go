// Package dashboard answers the start page: the layouts a user keeps and the
// figures the widgets show.
package dashboard

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	mostLayouts = 20
	first       = "Default" // the layout every user has, stored or not
	oldFirst    = "custom"  // its name in old versions
)

// usual is the layout a new one starts with.
var usual = json.RawMessage(`[
	{"id":"sec-1","type":"section-header","x":0,"y":0,"w":12,"h":1,"settings":{"title":"General"}},
	{"id":"kpi-1","type":"kpi-clusters","x":0,"y":1,"w":1,"h":7},
	{"id":"kpi-2","type":"kpi-vms","x":1,"y":4,"w":1,"h":4},
	{"id":"kpi-3","type":"kpi-lxc","x":1,"y":1,"w":1,"h":3},
	{"id":"kpi-4","type":"kpi-alerts","x":11,"y":1,"w":1,"h":7},
	{"id":"clusters-g","type":"clusters-gauges","x":2,"y":1,"w":4,"h":7},
	{"id":"resources-1","type":"resources-gauges","x":6,"y":1,"w":3,"h":7},
	{"id":"drs-1","type":"drs-status","x":9,"y":1,"w":2,"h":7},
	{"id":"sec-2","type":"section-header","x":0,"y":18,"w":12,"h":1,"settings":{"title":"Cluster / Ceph"}},
	{"id":"ceph-1","type":"ceph-status","x":0,"y":8,"w":3,"h":10},
	{"id":"infra-1","type":"infra-global-chart","x":3,"y":8,"w":6,"h":10},
	{"id":"heatmap-1","type":"vm-heatmap","x":9,"y":8,"w":3,"h":10}
]`)

// Register adds the routes.
func Register(k *api.Kit) {
	const own = "Per-user dashboard layout, no infrastructure or security effect"
	k.Path("/api/v1/dashboard", map[string]api.Route{"GET": {Do: show}})
	k.Path("/api/v1/dashboard/layout", map[string]api.Route{
		"GET":    {Do: read},
		"PUT":    {Do: save, NoAudit: own},
		"POST":   {Do: add, NoAudit: own},
		"PATCH":  {Do: sort, NoAudit: own},
		"DELETE": {Do: remove, NoAudit: own},
	})
}

type layout struct {
	ID      *string         `json:"id"`
	Name    string          `json:"name"`
	Widgets json.RawMessage `json:"widgets"`
	Active  bool            `json:"isActive"`
	Updated *web.Time       `json:"updatedAt"`
}

const (
	mine    = ` "userId" = $1 AND tenant_id = $2 `
	columns = ` id, name, widgets, "isActive", "updatedAt" `
)

func scan(row pgx.Row) (l layout, found bool, err error) {
	err = row.Scan(&l.ID, &l.Name, &l.Widgets, &l.Active, &l.Updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return l, false, nil
	}
	return l, err == nil, err
}

func answer(c *api.Call, l layout) error {
	return c.JSON(http.StatusOK, map[string]layout{"data": l})
}

var errNone = api.Refuse(http.StatusNotFound, "Dashboard not found")

func read(c *api.Call) error {
	user, tenant, query := c.Caller.UserID, c.Caller.Tenant, c.R.URL.Query()
	if query.Get("list") == "true" {
		rows, err := c.DB.Query(c.Context(), `SELECT id, CASE name WHEN 'custom' THEN 'Default' ELSE name END, "isActive", sort_order, "updatedAt"
			FROM "DashboardLayout" WHERE`+mine+`ORDER BY sort_order, "createdAt"`, user, tenant)
		if err != nil {
			return err
		}
		type entry struct {
			ID      string   `json:"id"`
			Name    string   `json:"name"`
			Active  bool     `json:"isActive"`
			Order   int      `json:"sortOrder"`
			Updated web.Time `json:"updatedAt"`
		}
		all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[entry])
		if err != nil {
			return err
		}
		return c.JSON(http.StatusOK, map[string][]entry{"data": all})
	}
	if name := query.Get("name"); name != "" {
		l, found, err := scan(c.DB.QueryRow(c.Context(), `SELECT`+columns+`FROM "DashboardLayout" WHERE`+mine+`AND name = $3`, user, tenant, name))
		if err != nil {
			return err
		}
		if !found {
			return errNone
		}
		return answer(c, l)
	}

	l, found, err := scan(c.DB.QueryRow(c.Context(), `SELECT`+columns+`FROM "DashboardLayout" WHERE`+mine+`AND "isActive" ORDER BY "updatedAt" DESC LIMIT 1`, user, tenant))
	if err != nil {
		return err
	}
	if found {
		if l.Name == oldFirst {
			l.Name = first
			if _, err := c.DB.Exec(c.Context(), `UPDATE "DashboardLayout" SET name = $2, "updatedAt" = $3 WHERE id = $1`, l.ID, first, now()); err != nil {
				c.Log.Warn("cannot rename an old dashboard", "error", err) // there may be one of this name
			}
		}
		return answer(c, l)
	}
	// An IaaS tenant may not see most widgets, and the provider starts empty.
	var model string
	err = c.DB.QueryRow(c.Context(), `SELECT coalesce(operating_model, '') FROM tenants WHERE id = $1`, tenant).Scan(&model)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	l = layout{Name: first, Widgets: json.RawMessage(`[]`), Active: true}
	if model == "msp" {
		l.Widgets = usual
	}
	return answer(c, l)
}

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

func body(c *api.Call) (loose.Object, error) {
	o, err := loose.Read(c.R.Body)
	if err != nil {
		return nil, api.Refuse(http.StatusInternalServerError, err.Error())
	}
	return o, nil
}

// hide makes sure that only the layout about to be stored is shown.
func hide(c *api.Call, tx pgx.Tx) error {
	_, err := tx.Exec(c.Context(), `UPDATE "DashboardLayout" SET "isActive" = false, "updatedAt" = $3 WHERE`+mine, c.Caller.UserID, c.Caller.Tenant, now())
	return err
}

func save(c *api.Call) error {
	o, err := body(c)
	if err != nil {
		return err
	}
	widgets, ok := o["widgets"].([]any)
	if !ok {
		return api.Refuse(http.StatusBadRequest, "widgets array is required")
	}
	name := first
	if o.Has("name") {
		if name, ok = o["name"].(string); !ok {
			return api.Refuse(http.StatusInternalServerError, "name must be text")
		}
	}
	var l layout
	err = c.Tx(func(tx pgx.Tx) error {
		if err := hide(c, tx); err != nil {
			return err
		}
		l, _, err = scan(tx.QueryRow(c.Context(), `INSERT INTO "DashboardLayout" (id, "userId", tenant_id, name, widgets, "isActive", "createdAt", "updatedAt") VALUES ($1, $2, $3, $4, $5, true, $6, $6)
			ON CONFLICT (tenant_id, "userId", name) DO UPDATE SET widgets = excluded.widgets, "isActive" = true, "updatedAt" = excluded."updatedAt" RETURNING`+columns,
			ids.CUID(), c.Caller.UserID, c.Caller.Tenant, name, widgets, now()))
		return err
	})
	if err != nil {
		return err
	}
	return answer(c, l)
}

func add(c *api.Call) error {
	o, err := body(c)
	if err != nil {
		return err
	}
	name := strings.TrimSpace(o.String("name"))
	if name == "" {
		return api.Refuse(http.StatusBadRequest, "name is required")
	}
	var widgets any = usual
	if loose.Truthy(o["widgets"]) {
		widgets = o["widgets"]
	}
	var l layout
	err = c.Tx(func(tx pgx.Tx) error {
		var (
			count, last int
			taken       bool
		)
		if err := tx.QueryRow(c.Context(), `SELECT count(*), coalesce(max(sort_order), -1), coalesce(bool_or(name = $3), false) FROM "DashboardLayout" WHERE`+mine,
			c.Caller.UserID, c.Caller.Tenant, name).Scan(&count, &last, &taken); err != nil {
			return err
		}
		if count >= mostLayouts {
			return api.Refuse(http.StatusBadRequest, "Maximum 20 dashboards reached")
		}
		if taken {
			return api.Refuse(http.StatusConflict, "A dashboard with this name already exists")
		}
		if err := hide(c, tx); err != nil {
			return err
		}
		l, _, err = scan(tx.QueryRow(c.Context(), `INSERT INTO "DashboardLayout" (id, "userId", tenant_id, name, widgets, "isActive", sort_order, "createdAt", "updatedAt")
			VALUES ($1, $2, $3, $4, $5, true, $6, $7, $7) RETURNING`+columns, ids.CUID(), c.Caller.UserID, c.Caller.Tenant, name, widgets, last+1, now()))
		return err
	})
	if err != nil {
		return err
	}
	return answer(c, l)
}

func sort(c *api.Call) error {
	o, err := body(c)
	if err != nil {
		return err
	}
	order, ok := o["order"].([]any)
	if !ok {
		return api.Refuse(http.StatusBadRequest, "order array is required")
	}
	names := make([]string, len(order))
	for i, v := range order {
		if names[i], ok = v.(string); !ok {
			return api.Refuse(http.StatusInternalServerError, "order must be a list of names")
		}
	}
	_, err = c.DB.Exec(c.Context(), `UPDATE "DashboardLayout" SET sort_order = o.n - 1, "updatedAt" = $4 FROM unnest($3::text[]) WITH ORDINALITY o (name, n)
		WHERE`+mine+`AND "DashboardLayout".name = o.name`, c.Caller.UserID, c.Caller.Tenant, names, now())
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]string{"message": "Order updated"}})
}

func remove(c *api.Call) error {
	name := c.R.URL.Query().Get("name")
	if name == first {
		return api.Refuse(http.StatusBadRequest, "Cannot delete the Default dashboard")
	}
	user, tenant := c.Caller.UserID, c.Caller.Tenant
	if name == "" {
		if _, err := c.DB.Exec(c.Context(), `DELETE FROM "DashboardLayout" WHERE`+mine, user, tenant); err != nil {
			return err
		}
		return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"message": "All dashboards reset", "widgets": usual}})
	}
	err := c.Tx(func(tx pgx.Tx) error {
		var shown bool
		err := tx.QueryRow(c.Context(), `DELETE FROM "DashboardLayout" WHERE`+mine+`AND name = $3 RETURNING "isActive"`, user, tenant, name).Scan(&shown)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNone
		}
		if err != nil || !shown {
			return err
		}
		_, err = tx.Exec(c.Context(), `UPDATE "DashboardLayout" SET "isActive" = true, "updatedAt" = $3
			WHERE id = (SELECT id FROM "DashboardLayout" WHERE`+mine+`ORDER BY "updatedAt" DESC LIMIT 1)`, user, tenant, now())
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]string{"message": "Dashboard deleted", "deletedName": name}})
}
