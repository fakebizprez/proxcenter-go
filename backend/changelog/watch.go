// Package changelog finds out what was changed in the clusters, also by hand
// in Proxmox. docs/changes.md has the design.
package changelog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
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
	tick      = 10 * time.Minute
	leaseTime = 25 * time.Minute
	readTime  = 8 * time.Minute
	keep      = 180 * 24 * time.Hour
)

type watch struct {
	kit     *api.Kit
	cleaned time.Time
}

func (w *watch) run(ctx context.Context) {
	l := lease.New(w.kit.DB, w.kit.Getenv, "change-log", leaseTime)
	defer l.Release()
	lease.Every(ctx, 90*time.Second, tick, func(ctx context.Context) {
		mine, err := l.Take(ctx)
		if err == nil && mine {
			err = w.pass(ctx, time.Now().UTC())
		}
		if err != nil && ctx.Err() == nil {
			w.kit.Log.Error("cannot look for changes in the clusters", "error", err)
		}
	})
}

func (w *watch) pass(ctx context.Context, at time.Time) error {
	rows, err := w.kit.DB.Query(ctx, `SELECT id FROM "Connection" WHERE type = 'pve' ORDER BY id`)
	if err != nil {
		return fmt.Errorf("list the clusters: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("list the clusters: %w", err)
	}
	failed := make([]error, len(all))
	var work sync.WaitGroup
	for i, id := range all {
		work.Go(func() {
			found, err := w.read(ctx, id)
			if err != nil {
				w.kit.Log.Warn("a cluster is not compared now", "connection", id, "error", err)
				return
			}
			if err := w.store(ctx, id, at, found); err != nil {
				failed[i] = fmt.Errorf("store the changes of %s: %w", id, err)
			}
		})
	}
	work.Wait()
	if err := errors.Join(failed...); err != nil {
		return err
	}
	if at.Sub(w.cleaned) > 24*time.Hour {
		if _, err := w.kit.DB.Exec(ctx, `DELETE FROM change_log WHERE at < $1`, at.Add(-keep)); err != nil {
			return fmt.Errorf("delete old changes: %w", err)
		}
		w.cleaned = at
	}
	return nil
}

func (w *watch) read(ctx context.Context, id string) (*reading, error) {
	ctx, stop := context.WithTimeout(ctx, readTime)
	defer stop()
	conn, err := w.kit.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), id)
	if err != nil {
		return nil, err
	}
	return reader{w.kit.Proxmox, conn}.read(ctx)
}

// The actions of a line.
const (
	added   = "added"
	changed = "changed"
	removed = "removed"
)

// stub is the only field of an object that is known to be there but was never
// read. Its first reading only remembers it.
const stub = "?"

func isStub(o object) bool { _, yes := o.Fields[stub]; return yes }

// store compares a reading with the one before and writes what is different.
func (w *watch) store(ctx context.Context, connection string, at time.Time, now *reading) error {
	return pgx.BeginFunc(ctx, w.kit.DB, func(tx pgx.Tx) error {
		seen := map[string]time.Time{}
		rows, err := tx.Query(ctx, `SELECT kind, at FROM change_seen WHERE connection_id = $1 FOR UPDATE`, connection)
		if err != nil {
			return err
		}
		var (
			kind string
			when time.Time
		)
		if _, err := pgx.ForEachRow(rows, []any{&kind, &when}, func() error { seen[kind] = when; return nil }); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT kind, object, name, node, fields FROM change_objects WHERE connection_id = $1`, connection)
		if err != nil {
			return err
		}
		before := map[key]object{}
		if _, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (o object, err error) {
			err = row.Scan(&o.Kind, &o.ID, &o.Name, &o.Node, &o.Fields)
			before[key{o.Kind, o.ID}] = o
			return o, err
		}); err != nil {
			return err
		}

		var batch pgx.Batch
		log := func(o object, action string, fields []field) error {
			since, known := seen[o.Kind]
			if !known {
				return nil // the first reading only remembers
			}
			raw, err := json.Marshal(fields)
			if err != nil {
				return err
			}
			batch.Queue(`INSERT INTO change_log (connection_id, at, since, kind, object, name, node, action, fields, who) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
				connection, at, since, o.Kind, o.ID, o.Name, o.Node, action, raw, who(now.tasks, o, since))
			return nil
		}
		for k, o := range now.objects {
			old, there := before[k]
			delete(before, k)
			fields := compare(old.Fields, o.Fields)
			_, node := before[key{"network", o.Node + "/"}] // the stub of its node
			first := isStub(old) || !there && node && o.Kind == "network"
			if there && len(fields) == 0 && old.Name == o.Name && old.Node == o.Node {
				continue
			}
			action := changed
			if !there {
				action = added
			}
			if !first && (!there || len(fields) > 0) {
				if err := log(o, action, fields); err != nil {
					return err
				}
			}
			batch.Queue(`INSERT INTO change_objects (connection_id, kind, object, name, node, fields) VALUES ($1, $2, $3, $4, $5, $6)
				ON CONFLICT (connection_id, kind, object) DO UPDATE SET name = $4, node = $5, fields = $6`, connection, o.Kind, o.ID, o.Name, o.Node, o.Fields)
		}
		for k := range now.unread {
			if _, there := before[k]; !there && !(k.kind == "network" && slices.ContainsFunc(slices.Collect(maps.Keys(before)), func(b key) bool { return b.kind == k.kind && strings.HasPrefix(b.id, k.id) })) {
				batch.Queue(`INSERT INTO change_objects (connection_id, kind, object, fields) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, connection, k.kind, k.id, map[string]string{stub: ""})
			}
		}
		for k, o := range before {
			if !now.kinds[k.kind] || now.unread[k] || k.kind == "network" && now.unread[key{"network", o.Node + "/"}] {
				continue
			}
			if !isStub(o) {
				if err := log(o, removed, compare(o.Fields, nil)); err != nil {
					return err
				}
			}
			batch.Queue(`DELETE FROM change_objects WHERE connection_id = $1 AND kind = $2 AND object = $3`, connection, o.Kind, o.ID)
		}
		for kind := range now.kinds {
			batch.Queue(`INSERT INTO change_seen (connection_id, kind, at) VALUES ($1, $2, $3) ON CONFLICT (connection_id, kind) DO UPDATE SET at = $3`, connection, kind, at)
		}
		if batch.Len() == 0 {
			return nil
		}
		return tx.SendBatch(ctx, &batch).Close()
	})
}

// watching are tasks that change nothing.
var watching = []string{"vncproxy", "vncshell", "spiceproxy", "spiceshell", "termproxy", "vzdump", "qmstart", "vzstart", "qmstop", "vzstop", "qmshutdown", "vzshutdown", "qmreboot", "vzreboot", "qmsuspend", "qmresume", "vzsuspend", "vzresume", "qmreset"}

// who lists the users whose tasks ran on a guest since the last reading.
func who(tasks []tenant.Row, o object, since time.Time) []string {
	out := []string{}
	if o.Kind != "guest" {
		return out
	}
	for _, t := range tasks {
		end, ended := loose.Numeric(t["endtime"])
		user := loose.Text(t["user"])
		if loose.Text(t["id"]) != o.ID || slices.Contains(watching, loose.Text(t["type"])) || ended && t["endtime"] != nil && int64(end) < since.Unix() || t["user"] == nil {
			continue
		}
		// A task of a token has its user and its name.
		if id := t["tokenid"]; id != nil && !strings.Contains(user, "!") {
			user += "!" + loose.Text(id)
		}
		if !slices.Contains(out, user) {
			out = append(out, user)
		}
	}
	slices.Sort(out)
	return out
}
