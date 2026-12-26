package gpu

import (
	"cmp"
	"context"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

const samplerTick = time.Minute

// sample counts the hours guests have cards, once a minute at most. One process
// does it at a time, the one that holds the lease.
func sample(ctx context.Context, k *api.Kit) {
	held := lease.New(k.DB, k.Getenv, "gpu-usage-sampler", 3*time.Minute)
	defer held.Release()
	for wait := 30 * time.Second; ; wait = samplerTick {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		mine, err := held.Take(ctx)
		if err == nil && mine {
			err = samplePass(ctx, k, time.Now())
		}
		if err != nil && ctx.Err() == nil {
			k.Log.Error("cannot count the hours of cards", "error", err)
		}
	}
}

// samplePass adds the time since the last pass to the hour of every card that a
// guest has. It counts at most two intervals, so a time when nothing was read is
// not billed.
func samplePass(ctx context.Context, k *api.Kit, now time.Time) error {
	s, err := loadSettings(ctx, k)
	if err != nil {
		return err
	}
	if _, err := vdc.Purge(ctx, k.DB, "gpu_usage_hours", "hour", now.UTC().AddDate(0, 0, -s.Retention), 0); err != nil {
		return err
	}
	if !s.Enabled {
		return nil
	}
	interval := time.Duration(s.Interval) * time.Minute
	elapsed := interval
	v, _, err := settings.Get(ctx, k.DB, lastPassKey, authz.DefaultTenant)
	if err != nil {
		return err
	}
	if last, err := time.Parse(time.RFC3339, loose.Text(v)); err == nil {
		// A pass that is a few seconds early still counts.
		if elapsed = now.Sub(last); elapsed < interval-samplerTick/2 {
			return nil
		}
	}
	seconds := int(math.Round(min(elapsed, 2*interval).Seconds()))
	rows, err := k.DB.Query(ctx, `SELECT c.id, c.name, c.tenant_id, t.name FROM "Connection" c LEFT JOIN tenants t ON t.id = c.tenant_id WHERE c.type = 'pve'`)
	if err != nil {
		return err
	}
	type cluster struct {
		ID, Name, Tenant string
		TenantName       *string
	}
	clusters, err := pgx.CollectRows(rows, pgx.RowToStructByPos[cluster])
	if err != nil {
		return err
	}
	rows, err = k.DB.Query(ctx, `SELECT v.connection_id, v.pve_pool_name, v.id, v.name, v.tenant_id, coalesce(t.name, v.tenant_id) FROM vdcs v LEFT JOIN tenants t ON t.id = v.tenant_id`)
	if err != nil {
		return err
	}
	type pool struct{ connection, name string }
	type owner struct{ vdc, vdcName, tenant, tenantName *string }
	owners := map[pool]owner{}
	var p pool
	var id, name, tenant, tenantName string
	if _, err := pgx.ForEachRow(rows, []any{&p.connection, &p.name, &id, &name, &tenant, &tenantName}, func() error {
		id, name, tenant, tenantName := id, name, tenant, tenantName
		owners[p] = owner{&id, &name, &tenant, &tenantName}
		return nil
	}); err != nil {
		return err
	}
	var batch pgx.Batch
	for _, one := range clusters {
		// A cluster that does not answer leaves a gap, never a guess.
		conn, err := k.Loader.PVE(ctx, proxmox.System(cmp.Or(one.Tenant, authz.DefaultTenant)), one.ID)
		if err == nil {
			inv := Read(ctx, k, conn)
			if inv.Failed != nil {
				err = errors.New(*inv.Failed)
			}
			for _, h := range inv.Held {
				if h.Template || !h.Card.IsGPU() {
					continue
				}
				who, ok := owners[pool{one.ID, orElse(h.Pool, "")}]
				if !ok {
					tenantName := cmp.Or(orElse(one.TenantName, ""), one.Tenant)
					who = owner{tenant: &one.Tenant, tenantName: &tenantName}
				}
				running, reserved := 0, seconds
				if h.Status == "running" {
					running, reserved = seconds, 0
				}
				name := cmp.Or(orElse(h.Card.Name, ""), strings.TrimSpace(orElse(h.Card.VendorName, "")+" "+orElse(h.Card.Device, "")), "?")
				batch.Queue(`INSERT INTO gpu_usage_hours (id, hour, connection_id, connection_name, node, vmid, vm_name, device_key, model_key, model_name, mdev, pool, vdc_id, vdc_name, tenant_id, tenant_name, running_seconds, reserved_seconds)
					VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
					ON CONFLICT (hour, connection_id, vmid, device_key) DO UPDATE SET vm_name = excluded.vm_name, pool = excluded.pool, vdc_id = excluded.vdc_id, vdc_name = excluded.vdc_name,
						tenant_id = excluded.tenant_id, tenant_name = excluded.tenant_name, running_seconds = gpu_usage_hours.running_seconds + excluded.running_seconds, reserved_seconds = gpu_usage_hours.reserved_seconds + excluded.reserved_seconds`,
					ids.CUID(), now.UTC().Truncate(time.Hour), one.ID, one.Name, h.Card.Node, int(number(h.VMID)), h.Name, h.Card.Key, h.Card.priceKey(), name, h.Mdev, h.Pool,
					who.vdc, who.vdcName, who.tenant, who.tenantName, running, reserved)
			}
		}
		if err != nil {
			k.Log.Warn("cannot count the hours of cards of a cluster", "connection", one.ID, "error", err)
		}
	}
	return pgx.BeginFunc(ctx, k.DB, func(tx pgx.Tx) error {
		if seconds > 0 && batch.Len() > 0 {
			if err := tx.SendBatch(ctx, &batch).Close(); err != nil {
				return err
			}
		}
		return settings.Set(ctx, tx, lastPassKey, authz.DefaultTenant, isoTime(now))
	})
}
