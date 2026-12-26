package tenantdns

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// listOnServer shows the provider all zones: those on the server and those in the
// database, with what does not fit, and the names that are held.
func listOnServer(c *api.Call) error {
	s, err := serverByID(c.Context(), c.DB, c.Param("id"))
	if err != nil {
		return err
	}
	type entry struct {
		Name       string   `json:"name" db:"name"`
		ID         string   `json:"id" db:"id"`
		VDC        string   `json:"vdcId" db:"vdc_id"`
		VDCName    string   `json:"vdcName" db:"vdc_name"`
		Tenant     string   `json:"tenantId" db:"tenant_id"`
		TenantName string   `json:"tenantName" db:"tenant_name"`
		State      string   `json:"state" db:"state"`
		Basis      string   `json:"basis" db:"basis"`
		OnServer   bool     `json:"onServer" db:"-"`
		Account    string   `json:"account" db:"-"`
		Problems   []string `json:"problems" db:"-"`
	}
	type hold struct {
		Name       string   `json:"name"`
		Tenant     string   `json:"tenantId"`
		TenantName string   `json:"tenantName"` // empty when it was deleted
		VDC        string   `json:"vdcId"`
		VDCName    string   `json:"vdcName"`
		Until      web.Time `json:"until"`
	}
	cl, err := s.client(c.Kit)
	if err != nil {
		return err
	}
	there, found, failed := compare(c.Context(), c.Kit, cl, s)
	if failed != nil && c.Context().Err() != nil {
		return failed
	}
	rows, err := c.DB.Query(c.Context(), `SELECT z.name, z.id, z.vdc_id, v.name AS vdc_name, v.tenant_id, t.name AS tenant_name, z.state, z.basis
		FROM dns_zones z JOIN vdcs v ON v.id = z.vdc_id JOIN tenants t ON t.id = v.tenant_id WHERE z.server_id = $1 ORDER BY z.name, z.id`, s.ID)
	if err != nil {
		return fmt.Errorf("list the DNS zones: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByNameLax[entry])
	if err != nil {
		return fmt.Errorf("list the DNS zones: %w", err)
	}
	for _, r := range there {
		// Two rows can wait for one name, and neither has the zone.
		if i := slices.IndexFunc(all, func(e entry) bool { return e.Name == r.Name && e.State != waiting && !e.OnServer }); i >= 0 {
			all[i].OnServer, all[i].Account = true, r.Account
		} else {
			all = append(all, entry{Name: r.Name, OnServer: true, Account: r.Account})
		}
	}
	for i := range all {
		all[i].Problems = []string{}
		for _, f := range found {
			if f.Name == all[i].Name && f.Row == all[i].ID {
				all[i].Problems = append(all[i].Problems, f.text())
			}
		}
	}
	slices.SortStableFunc(all, func(a, b entry) int { return strings.Compare(a.Name, b.Name) })
	rows, err = c.DB.Query(c.Context(), `SELECT f.name, f.tenant_id, coalesce(t.name, ''), f.vdc_id, coalesce(v.name, ''), f.until FROM dns_freed f LEFT JOIN tenants t ON t.id = f.tenant_id LEFT JOIN vdcs v ON v.id = f.vdc_id
		WHERE f.until > $2 AND (f.server_id = $1 OR NOT EXISTS (SELECT FROM dns_servers s WHERE s.id = f.server_id)) ORDER BY f.name`, s.ID, now())
	if err != nil {
		return fmt.Errorf("list the names that are held: %w", err)
	}
	held, err := pgx.CollectRows(rows, pgx.RowToStructByPos[hold])
	if err != nil {
		return fmt.Errorf("list the names that are held: %w", err)
	}
	out := map[string]any{"zones": append([]entry{}, all...), "held": append([]hold{}, held...), "problem": ""}
	if failed != nil {
		out["problem"] = failed.Error()
	}
	return c.JSON(http.StatusOK, out)
}
