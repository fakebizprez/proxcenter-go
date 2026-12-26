// Package auditlog has the routes that read the audit log.
package auditlog

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const (
	defaultLimit = 100
	maxLimit     = 500
	// minRetention is the least number of days Node's cleanup keeps rows,
	// whatever is stored.
	minRetention     = 30
	defaultRetention = 90
)

// Register adds the routes.
func Register(k *api.Kit) {
	k.Path("/api/v1/audit", map[string]api.Route{"GET": {Do: list}})
	k.Path("/api/v1/audit/retention", map[string]api.Route{"GET": {Do: retention}})
}

func list(c *api.Call) error {
	if err := c.CanGlobally("admin.audit"); err != nil {
		return err
	}
	q := c.R.URL.Query()
	page, err := c.Audit.List(c.Context(), audit.Filter{
		Tenant: c.Caller.Tenant, Limit: limit(q.Get("limit")), Offset: max(leadingInt(q.Get("offset")), 0),
		Category: q.Get("category"), Action: q.Get("action"), Status: q.Get("status"), UserID: q.Get("userId"),
		ResourceType: q.Get("resourceType"), ResourceID: q.Get("resourceId"),
		Start: q.Get("startDate"), End: q.Get("endDate"), Search: q.Get("search"), Loose: true,
	})
	if err != nil {
		return err
	}
	if c.Caller.Tenant != authz.DefaultTenant {
		// A tenant with virtual datacenters does not know the hosts behind them.
		hosts, err := c.Loader.HiddenHosts(c.Context(), c.Caller.Tenant)
		if err != nil {
			return err
		}
		for i := range page.Data {
			for _, text := range []*string{page.Data[i].Details, page.Data[i].Error, page.Data[i].ResourceID} {
				if text != nil {
					*text = proxmox.HideHosts(*text, hosts)
				}
			}
		}
	}
	return c.JSON(http.StatusOK, page)
}

func limit(s string) int {
	n := leadingInt(s)
	if n < 1 {
		return defaultLimit
	}
	return min(n, maxLimit)
}

var leading = regexp.MustCompile(`^\s*([+-]?\d+)`)

// leadingInt reads the number a text starts with, as JavaScript's parseInt
// does. It is 0 when there is none.
func leadingInt(s string) int {
	found := leading.FindStringSubmatch(s)
	if found == nil {
		return 0
	}
	n, _ := strconv.ParseFloat(found[1], 64)
	const most = 1 << 53
	return int(max(min(n, most), -most))
}

// retention answers how long rows are kept, for the note on the audit page. The
// policy of the provider holds for every tenant.
func retention(c *api.Call) error {
	if err := c.CanGlobally("admin.audit"); err != nil {
		return err
	}
	var policy struct {
		Cleanup bool `json:"autoCleanup"`
		Days    int  `json:"retentionDays"`
	}
	err := c.DB.QueryRow(c.Context(), `SELECT audit_auto_cleanup, audit_retention_days FROM security_policies WHERE id = 'default' AND tenant_id = 'default'`).Scan(&policy.Cleanup, &policy.Days)
	if errors.Is(err, pgx.ErrNoRows) {
		policy.Days = defaultRetention
	} else if err != nil {
		return err
	}
	policy.Days = max(policy.Days, minRetention)
	return c.JSON(http.StatusOK, map[string]any{"data": policy})
}
