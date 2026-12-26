package alerts

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// Finding is something that another part of the server wants people to know,
// such as a copy that is too old.
type Finding struct {
	Key            string // names it within that part
	Severity       string // "crit" or "warn"
	Message        string
	Source         string // the name of the cluster
	Kind, ID, Name string // what it is about, such as "qemu", "100" and "web"
	// Unsure is for what nobody can tell at the moment, or what did not last long enough
	// yet, such as after a restart. It opens nothing, and an alert that is open stays as it
	// is. Only the key counts then.
	Unsure bool
}

type finder struct {
	name string
	find func(context.Context) (map[string][]Finding, error)
}

type finders struct{ all []finder }

// Also makes alerts of what find returns, by tenant, each time the rules are
// checked. An alert ends when it is not returned any more, also not as Unsure. After an
// error all stay as they are. name is the source type of these alerts. Call it while the
// routes are registered.
func Also(k *api.Kit, name string, find func(context.Context) (map[string][]Finding, error)) {
	f := api.Shared(k, func() *finders { return &finders{} })
	f.all = append(f.all, finder{name, find})
}

// lasting lists the source types of the alerts that only the watch ends.
func lasting(k *api.Kit) []string {
	out := []string{fromRule}
	for _, f := range api.Shared(k, func() *finders { return &finders{} }).all {
		out = append(out, f.name)
	}
	return out
}

func (w *watch) others(ctx context.Context, at time.Time) {
	for _, f := range api.Shared(w.kit, func() *finders { return &finders{} }).all {
		if err := w.other(ctx, f, at); err != nil && ctx.Err() == nil {
			w.kit.Log.Error("cannot check for alerts", "about", f.name, "error", err)
		}
	}
}

func (w *watch) other(ctx context.Context, f finder, at time.Time) error {
	found, err := f.find(ctx)
	if err != nil {
		return err
	}
	rows, err := w.kit.DB.Query(ctx, `SELECT t.id FROM tenants t WHERE t.enabled AND (t.id = ANY($2) OR EXISTS (
		SELECT 1 FROM frontend_alerts a WHERE a.tenant_id = t.id AND a.source_type = $1 AND a.status IN ('active', 'acknowledged'))) ORDER BY t.id`, f.name, slices.Collect(maps.Keys(found)))
	if err != nil {
		return err
	}
	tenants, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, t := range tenants {
		holds, ripe, unsure := map[string]input{}, map[string]bool{}, map[string]bool{}
		for _, v := range found[t] {
			print := f.name + ":" + v.Key
			if v.Unsure {
				unsure[print] = true
				continue
			}
			holds[print] = input{severity: v.Severity, message: v.Message, source: v.Source, sourceType: f.name, entityType: &v.Kind, entityID: &v.ID, entityName: &v.Name}
			ripe[print] = true
		}
		opened, ended, err := w.store(ctx, t, f.name, at, holds, ripe, func(print string) bool { return unsure[print] })
		if err != nil {
			return fmt.Errorf("store the alerts of the tenant %s: %w", t, err)
		}
		w.post.tell(ctx, t, opened, ended)
	}
	return nil
}
