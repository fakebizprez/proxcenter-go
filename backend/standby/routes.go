package standby

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes of the page and the alert for a server that is gone.
func Register(k *api.Kit) {
	alerts.Also(k, "servers", func(ctx context.Context) (map[string][]alerts.Finding, error) { return gone(ctx, k) })
	k.Path("/api/v1/servers", map[string]api.Route{"GET": {Do: list}})
	k.Path("/api/v1/servers/addresses", map[string]api.Route{"GET": {Do: addresses}})
	k.Path("/api/v1/servers/{name}", map[string]api.Route{"DELETE": {Do: forget, Audit: &audit.Route{Category: "settings", Action: "server.forget", ResourceType: "server", ResourceParam: "name"}}})
	k.Path("/api/v1/servers/{name}/charge", map[string]api.Route{"POST": {Do: want, Audit: &audit.Route{Category: "settings", Action: "server.handover", ResourceType: "server", ResourceParam: "name"}}})
}

// Server is one of those that share the database.
type Server struct {
	Name    string   `json:"name"`
	Address string   `json:"address"`
	Version string   `json:"version"`
	Started web.Time `json:"started"`
	Beat    web.Time `json:"beat"`
	Lives   bool     `json:"lives"`
	Leads   bool     `json:"leads"`
}

func read(ctx context.Context, db authz.Querier) ([]Server, error) {
	rows, err := db.Query(ctx, `SELECT s.name, s.address, s.version, s.started, s.beat, s.beat > now() - $2 * interval '1 millisecond', l.holder IS NOT NULL
		FROM servers s LEFT JOIN scheduler_leases l ON l.name = $1 AND l.holder = s.holder AND l.expires_at > now() AT TIME ZONE 'UTC' ORDER BY s.name`, charge, usualHold.Milliseconds())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (s Server, err error) {
		err = row.Scan(&s.Name, &s.Address, &s.Version, &s.Started, &s.Beat, &s.Lives, &s.Leads)
		return s, err
	})
}

func list(c *api.Call) error {
	if err := c.ProviderAdmin("admin.settings"); err != nil {
		return err
	}
	all, err := read(c.Context(), c.DB)
	if err != nil {
		return fmt.Errorf("read the servers: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": all})
}

// addresses tells everyone who is signed in where the servers are, so that
// their app finds the one in charge.
func addresses(c *api.Call) error {
	if c.Caller.UserID == "" {
		return api.Refuse(http.StatusForbidden, "Only for people who are signed in")
	}
	all, err := read(c.Context(), c.DB)
	if err != nil {
		return fmt.Errorf("read the servers: %w", err)
	}
	out := []string{}
	for _, s := range all {
		if s.Address != "" {
			out = append(out, s.Address)
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"data": out})
}

// want asks for a server to be in charge.
func want(c *api.Call) error {
	if err := c.ProviderAdmin("admin.settings"); err != nil {
		return err
	}
	var name string
	err := c.DB.QueryRow(c.Context(), `UPDATE servers s SET wanted = now() WHERE name = $1 AND beat > now() - $3 * interval '1 millisecond'
		AND NOT EXISTS (SELECT 1 FROM scheduler_leases l WHERE l.name = $2 AND l.holder = s.holder) RETURNING name`, c.Param("name"), charge, usualHold.Milliseconds()).Scan(&name)
	if err == pgx.ErrNoRows {
		return api.Refuse(http.StatusConflict, "This server does not stand by")
	}
	if err != nil {
		return fmt.Errorf("ask for another server: %w", err)
	}
	return c.JSON(http.StatusAccepted, map[string]any{"success": true})
}

// forget removes a server that is gone from the list.
func forget(c *api.Call) error {
	if err := c.ProviderAdmin("admin.settings"); err != nil {
		return err
	}
	tag, err := c.DB.Exec(c.Context(), `DELETE FROM servers WHERE name = $1 AND beat <= now() - $2 * interval '1 millisecond'`, c.Param("name"), usualHold.Milliseconds())
	if err != nil {
		return fmt.Errorf("forget a server: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return api.Refuse(http.StatusConflict, "This server is still there")
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true})
}

// goneFor is how long a server is away before there is an alert.
const goneFor = 3 * time.Minute

func gone(ctx context.Context, k *api.Kit) (map[string][]alerts.Finding, error) {
	all, err := read(ctx, k.DB)
	if err != nil {
		return nil, err
	}
	out := map[string][]alerts.Finding{}
	for _, s := range all {
		if !s.Leads && time.Since(s.Beat.Time) > goneFor {
			out[authz.DefaultTenant] = append(out[authz.DefaultTenant], alerts.Finding{Key: s.Name, Severity: "warn", Source: "ProxCenter", Kind: "server", ID: s.Name, Name: s.Name,
				Message: "The ProxCenter server " + s.Name + " does not answer. It cannot take over until it is back."})
		}
	}
	return out, nil
}
