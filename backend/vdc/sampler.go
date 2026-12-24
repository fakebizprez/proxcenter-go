package vdc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
)

// The sampler counts the use of every vDC again and again and keeps each count,
// also of a vDC nobody looks at. Ported from lib/vdc/usageHistory/sampler.ts.
//
// Intended difference from Node: it does not take guests that no longer exist
// out of the pool in Proxmox. They count for nothing either way.
const (
	samplerTick  = time.Minute
	samplerLease = 3 * time.Minute
	purgeRows    = 5000 // at once
	purgeTimes   = 50   // in one pass
)

type sampler struct {
	kit *api.Kit
	// take takes or keeps the lease, and tells whether this process has it.
	take func(context.Context) (bool, error)
	mine bool // at the last pass
}

// Sample runs the sampler until ctx ends. One process of an install samples.
func Sample(ctx context.Context, k *api.Kit) {
	l := lease.New(k.DB, k.Getenv, "vdc-usage-sampler", samplerLease)
	defer l.Release()
	s := &sampler{kit: k, take: l.Take}
	lease.Every(ctx, 20*time.Second, samplerTick, func(ctx context.Context) {
		if err := s.pass(ctx); err != nil && ctx.Err() == nil {
			k.Log.Error("cannot sample the use of the vDCs", "error", err)
		}
	})
}

func (s *sampler) pass(ctx context.Context) error {
	mine, err := s.take(ctx)
	if err != nil {
		return err
	}
	if mine != s.mine {
		s.kit.Log.Info("sampling the use of the vDCs", "here", mine)
		s.mine = mine
	}
	if !mine {
		return nil
	}
	c, err := LoadSampling(ctx, s.kit.DB)
	if err != nil {
		return err
	}
	// How long samples stay counts even when none are added.
	if err := s.purge(ctx, time.Now().UTC().Add(-time.Duration(c.RetentionDays)*day)); err != nil {
		return err
	}
	if !c.Enabled {
		return nil
	}
	due, err := s.due(ctx, time.Duration(c.IntervalMinutes)*time.Minute)
	if err != nil {
		return err
	}
	for _, v := range due {
		// A pass can take longer than the lease.
		if mine, err := s.take(ctx); err != nil || !mine {
			s.mine = false
			return err
		}
		if err := s.sample(ctx, v, c.IntervalMinutes); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			s.kit.Log.Warn("a vDC has no sample this time", "vdc", v.ID, "error", err)
		}
	}
	return nil
}

// due lists the vDCs without a recent sample. Half a tick is given away, or a
// sample a second late would skip a turn.
func (s *sampler) due(ctx context.Context, interval time.Duration) ([]Details, error) {
	since := time.Now().UTC().Add(min(samplerTick, interval)/2 - interval)
	return List(ctx, s.kit.DB, `NOT EXISTS (SELECT FROM vdc_usage_history h WHERE h.vdc_id = v.id AND h.sampled_at > $1)`, since)
}

// sample counts the use of a vDC and keeps it. A cluster that is away leaves a
// gap, never a sample that says nothing was used.
func (s *sampler) sample(ctx context.Context, v Details, minutes int) error {
	if err := refreshUsage(ctx, s.kit, v, true); err != nil {
		return err
	}
	tag, err := s.kit.DB.Exec(ctx, `INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at, used_vcpus, used_ram_mb, used_storage_mb, used_vms,
			used_snapshots, used_backups, used_storage_by_storage, interval_minutes)
		SELECT $1, v.id, v.name, v.tenant_id, t.name, v.connection_id, v.pve_pool_name, u.last_synced_at, u.used_vcpus, u.used_ram_mb, u.used_storage_mb, u.used_vms,
			u.used_snapshots, u.used_backups, nullif(u.used_storage_by_storage, '{}'), $3
		FROM vdcs v JOIN tenants t ON t.id = v.tenant_id JOIN vdc_usage_cache u ON u.vdc_id = v.id WHERE v.id = $2`, ids.UUID(), v.ID, minutes)
	if err == nil && tag.RowsAffected() == 0 {
		err = errors.New("it was deleted meanwhile")
	}
	return err
}

// purge deletes samples from before a time, a part at once.
func (s *sampler) purge(ctx context.Context, before time.Time) error {
	total := int64(0)
	for range purgeTimes {
		tag, err := s.kit.DB.Exec(ctx, `DELETE FROM vdc_usage_history WHERE id IN (SELECT id FROM vdc_usage_history WHERE sampled_at < $1 LIMIT $2)`, before, purgeRows)
		if err != nil {
			return fmt.Errorf("delete old samples: %w", err)
		}
		if total += tag.RowsAffected(); tag.RowsAffected() < purgeRows {
			break
		}
	}
	if total > 0 {
		s.kit.Log.Info("deleted old samples of the vDCs", "samples", total)
	}
	return nil
}
