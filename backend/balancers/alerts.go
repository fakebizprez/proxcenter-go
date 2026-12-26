package balancers

import (
	"cmp"
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

const (
	// alarming is how long something has to be down until people hear of it. The job looks
	// every minute, and one look may go wrong.
	alarming = 3 * time.Minute
	// expiring is how long before its end a certificate is an alert.
	expiring = 14 * 24 * time.Hour
)

func addAlerts(k *api.Kit) {
	alerts.Also(k, "balancers", func(ctx context.Context) (map[string][]alerts.Finding, error) { return findings(ctx, k.DB, now()) })
}

// findings makes alerts of what the job saw last. The provider hears of a machine that does
// not serve. The tenant hears of a balancer that does not, and of a certificate that ends,
// and nothing about machines.
func findings(ctx context.Context, db authz.Querier, at time.Time) (map[string][]alerts.Finding, error) {
	out := map[string][]alerts.Finding{}
	long := func(since *time.Time) bool { return since != nil && at.Sub(*since) >= alarming }

	rows, err := db.Query(ctx, `SELECT b.id, b.name, b.seen, v.name, t.id, t.name, c.name, coalesce(m.id, ''), coalesce(m.place, ''), coalesce(m.node, ''), coalesce(m.vmid, 0), coalesce(m.name, '')
		FROM balancers b JOIN vdcs v ON v.id = b.vdc_id JOIN tenants t ON t.id = v.tenant_id JOIN "Connection" c ON c.id = v.connection_id LEFT JOIN balancer_machines m ON m.balancer_id = b.id
		WHERE b.served_at IS NOT NULL AND b.deleting_at IS NULL ORDER BY t.name, b.name, b.id, m.place`)
	if err != nil {
		return nil, fmt.Errorf("look for balancers that are down: %w", err)
	}
	var id, name, vdc, tenant, tenantName, cluster, machine, corner, node, machineName string
	var vmid int
	var s seen
	last := ""
	if _, err := pgx.ForEachRow(rows, []any{&id, &name, &s, &vdc, &tenant, &tenantName, &cluster, &machine, &corner, &node, &vmid, &machineName}, func() error {
		severity := "warn"
		if long(s.Down) {
			severity = "crit"
			if id != last {
				out[tenant] = append(out[tenant], alerts.Finding{Key: "down:" + id, Severity: severity, Message: fmt.Sprintf("The load balancer “%s” does not serve.", name), Source: vdc, Kind: "balancer", ID: id, Name: name})
			}
		}
		last = id
		if g := s.Machines[corner]; long(g.Since) {
			out[authz.DefaultTenant] = append(out[authz.DefaultTenant], alerts.Finding{Key: "machine:" + machine, Severity: severity, Message: fmt.Sprintf("The machine %d on %s of the load balancer “%s” (%s) is %s", vmid, node, name, tenantName, g),
				Source: cluster, Kind: "qemu", ID: strconv.Itoa(vmid), Name: cmp.Or(machineName, strconv.Itoa(vmid))})
		}
		s = seen{} // what the next row does not have must not be left from this one
		return nil
	}); err != nil {
		return nil, fmt.Errorf("look for balancers that are down: %w", err)
	}

	// Nobody misses a certificate that no balancer uses.
	rows, err = db.Query(ctx, `SELECT * FROM (SELECT c.id, c.name, c.ends_at, v.name, v.tenant_id, ARRAY(SELECT b.name FROM balancers b WHERE b.deleting_at IS NULL AND `+usesOf+` ORDER BY b.name) AS used
		FROM balancer_certificates c JOIN vdcs v ON v.id = c.vdc_id WHERE c.ends_at < $1) c WHERE cardinality(used) > 0 ORDER BY 3, 1`, at.Add(expiring))
	if err != nil {
		return nil, fmt.Errorf("look for certificates that end: %w", err)
	}
	var ends time.Time
	var used []string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name, &ends, &vdc, &tenant, &used}, func() error {
		f := alerts.Finding{Key: "certificate:" + id, Severity: "warn", Source: vdc, Kind: "balancer_certificate", ID: id, Name: name}
		verb, who := "ends", "The load balancer “"+used[0]+"” uses it."
		if !ends.After(at) {
			verb, f.Severity = "ended", "crit"
		}
		if len(used) > 1 {
			who = "The load balancers “" + strings.Join(used, "”, “") + "” use it."
		}
		f.Message = fmt.Sprintf("The certificate “%s” %s on %s. %s", name, verb, ends.Format(time.DateOnly), who)
		out[tenant] = append(out[tenant], f)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("look for certificates that end: %w", err)
	}
	return out, nil
}
