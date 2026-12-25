// Package loadlog keeps how busy nodes, guests and storages were, by the hour.
// docs/load.md has the design.
package loadlog

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	tick      = 5 * time.Minute
	leaseTime = 12 * time.Minute
	readTime  = 30 * time.Second
	keep      = 400 * 24 * time.Hour
)

// The kinds of a row.
const (
	Node    = "node"
	Guest   = "guest"
	Storage = "storage"
)

// Register adds the routes and the job that reads the clusters.
func Register(k *api.Kit) {
	r := &recorder{kit: k, last: map[string]counters{}}
	k.Background(func(ctx context.Context) {
		l := lease.New(k.DB, k.Getenv, "load-log", leaseTime)
		defer l.Release()
		lease.Every(ctx, time.Minute, tick, func(ctx context.Context) {
			mine, err := l.Take(ctx)
			if err == nil && !mine {
				clear(r.last) // it is old by the time this process reads again
				return
			}
			if err == nil {
				err = r.pass(ctx, time.Now().UTC())
			}
			if err != nil && ctx.Err() == nil {
				k.Log.Error("cannot record the load of the clusters", "error", err)
			}
		})
	})
	k.Path("/api/v1/load/top", map[string]api.Route{"GET": {Do: top}})
	k.Path("/api/v1/load/ceph", map[string]api.Route{"GET": {Do: pastCeph}})
	k.Path("/api/v1/load/history", map[string]api.Route{"GET": {Do: past}})
}

// counters are the bytes since something started.
type counters struct{ in, out, read, written float64 }

type recorder struct {
	kit     *api.Kit
	last    map[string]counters
	cleaned time.Time
}

// reading is what goes into a row.
type reading struct {
	kind, object                               string
	cores, cpu, memory, memorySize, used, size float64
	bytes                                      counters
}

func (r *recorder) pass(ctx context.Context, at time.Time) error {
	rows, err := r.kit.DB.Query(ctx, `SELECT id FROM "Connection" WHERE type = 'pve' ORDER BY id`)
	if err != nil {
		return fmt.Errorf("list the clusters: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("list the clusters: %w", err)
	}
	read, cephs := make([][]tenant.Row, len(ids)), make([]error, len(ids))
	var work sync.WaitGroup
	for i, id := range ids {
		work.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, readTime)
			defer cancel()
			conn, err := r.kit.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), id)
			if err == nil {
				read[i], err = proxmox.Get[[]tenant.Row](ctx, r.kit.Proxmox, conn, "/cluster/resources")
			}
			if err == nil {
				cephs[i] = r.ceph(ctx, conn, at.Truncate(time.Hour))
			}
			if err != nil {
				r.kit.Log.Warn("the load of a cluster is not recorded", "connection", id, "error", err)
			}
		})
	}
	work.Wait()
	failed := errors.Join(cephs...)
	next := map[string]counters{}
	for i, id := range ids {
		var all []reading
		for _, row := range read[i] {
			one, ok := measure(row)
			if !ok {
				continue
			}
			key := id + " " + one.kind + " " + one.object
			now := one.bytes
			before, known := r.last[key]
			one.bytes = since(before, now, known)
			next[key] = now
			all = append(all, one)
		}
		if err := r.store(ctx, id, at.Truncate(time.Hour), all); err != nil {
			failed = errors.Join(failed, fmt.Errorf("store the load of %s: %w", id, err))
		}
	}
	r.last = next
	if failed == nil && at.Sub(r.cleaned) > 24*time.Hour {
		if _, err := r.kit.DB.Exec(ctx, `DELETE FROM load_hours WHERE at < $1`, at.Add(-keep)); err != nil {
			return fmt.Errorf("delete the old load: %w", err)
		}
		if _, err := r.kit.DB.Exec(ctx, `DELETE FROM ceph_hours WHERE at < $1`, at.Add(-keep)); err != nil {
			return fmt.Errorf("delete the old load of Ceph: %w", err)
		}
		r.cleaned = at
	}
	return failed
}

func num(row tenant.Row, key string) float64 {
	n, _ := row[key].(float64)
	return max(n, 0)
}

// measure reads a row of /cluster/resources. It is false for what is off, for
// templates and for anything that has no load.
func measure(row tenant.Row) (reading, bool) {
	out := reading{cores: num(row, "maxcpu"), cpu: num(row, "cpu"), memory: num(row, "mem"), memorySize: num(row, "maxmem"), used: num(row, "disk"), size: num(row, "maxdisk")}
	node := loose.Text(row["node"])
	switch row["type"] {
	case "node":
		out.kind, out.object = Node, node
		return out, node != "" && row["status"] == "online"
	case "qemu", "lxc":
		if row["status"] != "running" || row["template"] == 1.0 || row["template"] == true {
			return out, false
		}
		out.kind, out.object = Guest, loose.Text(row["vmid"])
		out.bytes = counters{num(row, "netin"), num(row, "netout"), num(row, "diskread"), num(row, "diskwrite")}
		return out, out.object != ""
	case "storage":
		out = reading{kind: Storage, object: node + "/" + loose.Text(row["storage"]), used: out.used, size: out.size}
		if row["shared"] == 1.0 || row["shared"] == true {
			out.object = "/" + loose.Text(row["storage"])
		}
		return out, out.size > 0
	}
	return out, false
}

// since is what was added to counters between two readings.
func since(before, now counters, known bool) counters {
	if !known {
		return counters{}
	}
	added := func(before, now float64) float64 {
		if now < before {
			return now // it started again
		}
		return now - before
	}
	return counters{added(before.in, now.in), added(before.out, now.out), added(before.read, now.read), added(before.written, now.written)}
}

func (r *recorder) store(ctx context.Context, connection string, hour time.Time, all []reading) error {
	seen := map[string]bool{}
	b := &pgx.Batch{}
	for _, v := range all {
		// Each node names a shared storage.
		if key := v.kind + " " + v.object; seen[key] {
			continue
		} else {
			seen[key] = true
		}
		b.Queue(`INSERT INTO load_hours AS l (connection_id, kind, object, at, readings, cores, cpu_sum, cpu_peak, memory_sum, memory_peak, memory_size, disk_used, disk_size, net_in, net_out, disk_read, disk_written)
			SELECT c.id, $2, $3, $4, 1, $5, $6, $6, $7, $7, $8, $9, $10, $11, $12, $13, $14 FROM "Connection" c WHERE c.id = $1
			ON CONFLICT (connection_id, kind, object, at) DO UPDATE SET readings = l.readings + 1, cores = excluded.cores,
				cpu_sum = l.cpu_sum + excluded.cpu_sum, cpu_peak = greatest(l.cpu_peak, excluded.cpu_peak),
				memory_sum = l.memory_sum + excluded.memory_sum, memory_peak = greatest(l.memory_peak, excluded.memory_peak), memory_size = excluded.memory_size,
				disk_used = excluded.disk_used, disk_size = excluded.disk_size,
				net_in = l.net_in + excluded.net_in, net_out = l.net_out + excluded.net_out,
				disk_read = l.disk_read + excluded.disk_read, disk_written = l.disk_written + excluded.disk_written`,
			connection, v.kind, v.object, hour, v.cores, v.cpu, v.memory, v.memorySize, v.used, v.size, v.bytes.in, v.bytes.out, v.bytes.read, v.bytes.written)
	}
	return r.kit.DB.SendBatch(ctx, b).Close()
}

// Load is an average over some hours. CPU is a share of the cores and Memory is
// in bytes.
type Load struct {
	Readings                       int
	Cores, CPU, Memory, MemorySize float64
}

// Average returns the load of the nodes and guests of a connection since a
// time, by kind and name.
func Average(ctx context.Context, k *api.Kit, connection string, since time.Time) (map[[2]string]Load, error) {
	rows, err := k.DB.Query(ctx, `SELECT kind, object, sum(readings)::int, max(cores), sum(cpu_sum) / sum(readings), sum(memory_sum) / sum(readings), max(memory_size)
		FROM load_hours WHERE connection_id = $1 AND kind IN ('node', 'guest') AND at >= $2 GROUP BY kind, object`, connection, since)
	if err != nil {
		return nil, fmt.Errorf("read the average load: %w", err)
	}
	out := map[[2]string]Load{}
	var (
		key [2]string
		l   Load
	)
	_, err = pgx.ForEachRow(rows, []any{&key[0], &key[1], &l.Readings, &l.Cores, &l.CPU, &l.Memory, &l.MemorySize}, func() error {
		out[key] = l
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read the average load: %w", err)
	}
	return out, nil
}
