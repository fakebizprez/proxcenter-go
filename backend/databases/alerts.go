package databases

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// When people hear of something.
const (
	patient     = 10 * time.Minute // a restart is over by then
	nearlyFull  = 85               // percent
	unprotected = 48 * time.Hour   // two nights without a backup
)

// watch looks for what people should know about databases, each time the rules of the
// alerts are checked. It is the only work here that nobody asked for, and it only reads.
// One pass comes after the other, on one server.
type watch struct {
	kit  *api.Kit
	now  func() time.Time
	away map[string]time.Time // since when a database or the cluster of a platform does not answer
}

// clusterTells are the alerts about a database that only its cluster can tell of.
var clusterTells = []string{"down", "disk", "backup", "log"}

// found is something about a database of a tenant. Without a tenant only the provider
// hears of it.
type found struct {
	tenant string
	alerts.Finding
}

func watching(k *api.Kit) *watch {
	return &watch{kit: k, now: time.Now, away: map[string]time.Time{}}
}

// findings returns them by the tenant that hears of them.
func (w *watch) findings(ctx context.Context) (map[string][]alerts.Finding, error) {
	names := map[string]string{}
	rows, err := w.kit.DB.Query(ctx, `SELECT id, name FROM tenants`)
	if err != nil {
		return nil, fmt.Errorf("look up the tenants of databases: %w", err)
	}
	var id, name string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error { names[id] = name; return nil }); err != nil {
		return nil, fmt.Errorf("look up the tenants of databases: %w", err)
	}
	all, err := serve(ctx, w.kit)
	if err != nil {
		return nil, fmt.Errorf("look up the databases: %w", err)
	}
	on, err := platforms(ctx, w.kit.DB, "")
	if err != nil {
		return nil, fmt.Errorf("look up the platforms of databases: %w", err)
	}
	what, err := w.overlaps(ctx, names)
	if err != nil {
		return nil, fmt.Errorf("look up the ranges of databases: %w", err)
	}
	maps.DeleteFunc(w.away, func(id string, _ time.Time) bool {
		return !slices.ContainsFunc(all, func(d *database) bool { return d.ID == id }) && !slices.ContainsFunc(on, func(p shown) bool { return p.ID == id })
	})
	for _, p := range on {
		what = append(what, w.platform(ctx, &p, slices.DeleteFunc(slices.Clone(all), func(d *database) bool { return d.Platform != p.ID }))...)
	}
	out := map[string][]alerts.Finding{}
	for _, f := range what {
		if f.tenant != "" {
			out[f.tenant] = append(out[f.tenant], f.Finding)
			f.Name += " (" + cmp.Or(names[f.tenant], f.tenant) + ")"
		}
		out[authz.DefaultTenant] = append(out[authz.DefaultTenant], f.Finding)
	}
	return out, nil
}

// platform returns what there is to say about a platform and its databases. While its
// cluster does not answer, nobody knows whether something is over.
func (w *watch) platform(ctx context.Context, p *shown, all []*database) []found {
	about := func(what, severity, text string) found {
		return found{"", alerts.Finding{Key: what + ":" + p.ID, Severity: severity, Message: text, Source: p.ClusterName, Kind: "database_platform", ID: p.ID, Name: p.Name}}
	}
	s, err := look(ctx, w.kit, p.Cluster, time.Now())
	if err == nil {
		err = s.err
	}
	full := false
	if err == nil {
		full, err = p.full(ctx, w.kit)
	}
	if err != nil {
		w.kit.Log.Warn("cannot look after the databases of a platform", "platform", p.ID, "error", err)
		away := about("away", "crit", "The cluster of the platform "+p.Name+" does not answer, so nobody can tell how its databases are")
		away.Unsure = !w.gone(p.ID, false)
		out := []found{away, {"", unsure("room", p.ID)}}
		for _, d := range all {
			for _, what := range clusterTells {
				out = append(out, found{d.Tenant, unsure(what, d.ID)})
			}
		}
		return out
	}
	w.gone(p.ID, true)
	var out []found
	for _, d := range all {
		has := s.all[d.Namespace+"/"+d.Object]
		if has != nil && (has.uid != d.UID || has.database != d.ID) {
			has = nil
		}
		for _, f := range w.about(d, has) {
			f.Source, f.Kind, f.ID, f.Name = p.Name, "database", d.ID, d.Name // a tenant hears nothing of the cluster
			out = append(out, found{d.Tenant, f})
		}
	}
	if full {
		out = append(out, about("room", "warn", "The platform "+p.Name+" has no room for one more database, not even of the size "+p.Sizes[0].Name))
	}
	return out
}

func unsure(what, id string) alerts.Finding {
	return alerts.Finding{Key: what + ":" + id, Unsure: true}
}

// gone reports whether something has not answered for a while. After a restart that is not
// known for some time.
func (w *watch) gone(id string, answers bool) bool {
	if answers {
		delete(w.away, id)
		return false
	}
	if _, known := w.away[id]; !known {
		w.away[id] = w.now()
	}
	return w.now().Sub(w.away[id]) >= patient
}

// about returns what there is to say about a database. has is what its cluster says, or
// nil when the database is lost.
func (w *watch) about(d *database, has *seen) (out []alerts.Finding) {
	say := func(what, severity, text string) {
		out = append(out, alerts.Finding{Key: what + ":" + d.ID, Severity: severity, Message: "The database " + d.Name + " " + text})
	}
	switch answers := has != nil && has.serving > 0 && d.Address != ""; {
	case w.gone(d.ID, answers):
		say("down", "crit", "does not answer")
	case !answers:
		out = append(out, unsure("down", d.ID))
	}
	if has == nil {
		return out
	}
	switch {
	case has.disk > nearlyFull:
		say("disk", "warn", fmt.Sprintf("has a disk that is %d percent full. It stops when the disk is full", has.disk))
	case has.disk < 0:
		out = append(out, unsure("disk", d.ID))
	}
	saved := *d.Ready
	if has.last.After(saved) {
		saved = has.last
	}
	if w.now().Sub(saved) >= unprotected {
		say("backup", "warn", "had no backup for two days")
	}
	if !has.logFails.IsZero() && w.now().Sub(has.logFails) >= patient {
		say("log", "warn", "cannot save its log. What is written now is not in the backups")
	}
	return out
}

// full reports whether no node is left for one more database, not even for a small one. A
// platform from a file that somebody edited may have no sizes, and then offers none.
func (p *shown) full(ctx context.Context, k *api.Kit) (bool, error) {
	if len(p.Sizes) == 0 || len(p.Instances) == 0 {
		return false, nil
	}
	cl, err := k8s.Find(ctx, k, authz.DefaultTenant, p.Cluster)
	if err != nil {
		return false, err
	}
	client, err := cl.Client()
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	nodes, err := client.All(ctx, "/api/v1/nodes", nil)
	if err != nil {
		return false, err
	}
	pods, err := client.All(ctx, "/api/v1/pods", nil)
	if err != nil {
		return false, err
	}
	small := &database{Size: p.Sizes[0], Instances: slices.Min(p.Instances)}
	return !fit(places(nodes.Items, pods.Items, small), small), nil
}

// overlaps names the databases that let in a range of which another tenant has a part. None
// is made here, but an import of the configuration can bring one. Only the provider hears
// of it, because a tenant must not learn what others have.
func (w *watch) overlaps(ctx context.Context, names map[string]string) ([]found, error) {
	nets, err := subnets(ctx, w.kit.DB, "")
	if err != nil {
		return nil, err
	}
	rows, err := w.kit.DB.Query(ctx, `SELECT d.id, d.name, d.tenant_id, d.ranges, coalesce(p.name, '') FROM databases d LEFT JOIN database_platforms p ON p.id = d.platform_id WHERE d.kept_until IS NULL ORDER BY d.id`)
	if err != nil {
		return nil, err
	}
	var (
		id, name, tenant, platform string
		ranges                     []string
		out                        []found
	)
	_, err = pgx.ForEachRow(rows, []any{&id, &name, &tenant, &ranges, &platform}, func() error {
		for _, let := range readRanges(ranges) {
			if i := slices.IndexFunc(nets, func(s subnet) bool { return s.Tenant != tenant && s.CIDR.Overlaps(let) }); i >= 0 {
				out = append(out, found{"", alerts.Finding{Key: "overlap:" + id + ":" + let.String(), Severity: "crit", Source: platform, Kind: "database", ID: id, Name: name,
					Message: fmt.Sprintf("The database %s of %s lets in %s, and %s has the network %s. Machines of both can get through", name, names[tenant], let, names[nets[i].Tenant], nets[i].CIDR)}})
			}
		}
		return nil
	})
	return out, err
}
