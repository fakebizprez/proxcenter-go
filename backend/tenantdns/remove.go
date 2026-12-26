package tenantdns

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// removeZone deletes a zone from the DNS server and forgets its row. It takes the
// domain off the net, so its name has to be typed. A zone on the server with
// another mark is not the one of the row and is never deleted.
func removeZone(d desk, z zone) error {
	if typed, err := ascii(d.R.URL.Query().Get("name")); err != nil || typed != z.Name {
		return coded(http.StatusBadRequest, "DNS_NAME_DIFFERS", "Type the name of the zone to delete it.")
	}
	defer workshopOf(d.Kit).turn(z.ID)()
	found, err := zones(d.Context(), d.DB, `id = $1`, z.ID)
	if err != nil {
		return err
	}
	if len(found) == 0 {
		return missing("DNS zone")
	}
	z = found[0]
	if z.State == making || z.State == removing && z.SentAt != nil && now().Sub(z.SentAt.Time) < mayArrive {
		return errBusy
	}
	s, err := serverByID(d.Context(), d.DB, z.Server)
	if err != nil {
		return err
	}
	if s.Paused && z.State != waiting {
		return errPaused
	}
	c, err := s.client(d.Kit)
	if err != nil {
		return err
	}
	there, err := c.zone(d.Context(), z.Name)
	problem := z.compare(there)
	switch {
	case z.State == waiting && (err == nil && problem != "" || err != nil && z.SentAt == nil):
		return d.forgotten(z) // nothing of it was ever there
	case err != nil:
		return d.away(s, err)
	case problem == zoneForeign && d.Caller.Tenant == authz.DefaultTenant:
		return d.forgotten(z) // the provider lets go of it, and the zone stays
	case problem == zoneForeign:
		if err := setProblem(d.Context(), d.Kit, z, problem); err != nil {
			return err
		}
		return coded(http.StatusConflict, problem, problems[problem])
	case problem == zoneMissing:
		return d.forgotten(z)
	case s.Paused:
		return errPaused // the request to make it came after everybody had given it up
	}
	was, at := z.State, now()
	tag, err := d.DB.Exec(d.Context(), `UPDATE dns_zones SET state = 'removing', sent_at = $3, problem = '' WHERE id = $1 AND state = $2`, z.ID, was, at)
	if isTaken(err) {
		return errBusy
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errBusy
	}
	z.State = removing
	if err := c.send(d.Context(), http.MethodDelete, c.at(z.Name), nil, nil); err != nil && answered(err) != http.StatusNotFound {
		d.Log.Warn("a DNS zone may not be deleted", "name", z.Name, "error", err)
		there, looked := c.zone(d.Context(), z.Name)
		switch {
		case looked == nil && there == nil:
		case maybeDone(err):
			return errUnsure // the job looks again
		default:
			if _, err := d.DB.Exec(d.Context(), `UPDATE dns_zones SET state = 'active', problem = $2 WHERE id = $1 AND state = 'removing'`, z.ID, notRemoved); err != nil {
				return err
			}
			return coded(http.StatusBadGateway, notRemoved, problems[notRemoved])
		}
	}
	return d.forgotten(z)
}

func (d desk) forgotten(z zone) error {
	if err := forget(d.Context(), d.Kit, z); err != nil {
		return err
	}
	return d.JSON(http.StatusOK, map[string]any{"success": true})
}

// forget deletes the row of a zone that is not on the server, or not the one of
// the row. A name below a parent domain is held for its tenant from then on,
// because visitors and their cookies still go there.
func forget(ctx context.Context, k *api.Kit, z zone) error {
	return pgx.BeginFunc(ctx, k.DB, func(tx pgx.Tx) error {
		if err := alone(ctx, tx); err != nil {
			return err
		}
		var tenant string
		if err := tx.QueryRow(ctx, `SELECT tenant_id FROM vdcs WHERE id = $1`, z.VDC).Scan(&tenant); err != nil {
			return fmt.Errorf("look up the tenant of a DNS zone: %w", err)
		}
		s, err := serverByID(ctx, tx, z.Server)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM dns_zones WHERE id = $1 AND state = $2`, z.ID, z.State)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errBusy
		}
		more := map[string]any{"state": z.State}
		if z.State != waiting && (z.Basis == byParent || slices.ContainsFunc(s.Parents, func(p string) bool { return within(z.Name, p) })) {
			until := now().Add(time.Duration(s.HoldDays) * 24 * time.Hour)
			if _, err := tx.Exec(ctx, `INSERT INTO dns_freed (name, server_id, tenant_id, vdc_id, until, created_at) VALUES ($1, $2, $3, $4, $5, $6)
				ON CONFLICT (name) DO UPDATE SET server_id = excluded.server_id, tenant_id = excluded.tenant_id, vdc_id = excluded.vdc_id, until = excluded.until, created_at = excluded.created_at`,
				z.Name, z.Server, tenant, z.VDC, until, now()); err != nil {
				return err
			}
			more["heldUntil"] = until
		}
		_, err = k.Audit.RecordTx(ctx, tx, z.entry("delete", tenant, more))
		return err
	})
}

// endHold gives a name free before its time.
func endHold(c *api.Call) error {
	name, err := ascii(c.Param("name"))
	if err != nil {
		return missing("name that is held")
	}
	var tenant string
	rows, err := c.DB.Query(c.Context(), `DELETE FROM dns_freed f WHERE f.name = $1 AND (f.server_id = $2 OR NOT EXISTS (SELECT FROM dns_servers s WHERE s.id = f.server_id)) RETURNING f.tenant_id`, name, c.Param("id"))
	if err != nil {
		return err
	}
	ended, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if len(ended) == 0 {
		return missing("name that is held")
	}
	tenant = ended[0]
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "release", Category: "dns", ResourceType: "dns_zone", ResourceName: name, Details: map[string]any{"tenantId": tenant}}); err != nil {
		c.Log.Error("cannot write the audit row of a name that was held", "name", name, "error", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true})
}
