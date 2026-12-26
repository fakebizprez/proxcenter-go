package tenantdns

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/database"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
)

const (
	leaseTime    = 5 * time.Minute
	settledAfter = time.Minute // a request of a person takes less
	compareEvery = time.Hour
)

// watch looks each minute what became of requests that had no answer, and each
// hour whether the servers still have what the database says. About zones it only
// finds out. PowerDNS gets nothing else from it but the records that follow
// something, see follow.go. It writes those at once when Settle says so.
func watch(k *api.Kit) func(context.Context) {
	return func(ctx context.Context) {
		l := lease.New(k.DB, k.Getenv, "tenant-dns", leaseTime)
		defer l.Release()
		var mu sync.Mutex // it does one thing at a time
		do := func(ctx context.Context, what func(context.Context, *api.Kit) error) {
			mu.Lock()
			defer mu.Unlock()
			if err := tend(ctx, k, l, what); err != nil && ctx.Err() == nil {
				k.Log.Error("cannot look after the DNS zones", "error", err)
			}
		}
		var other sync.WaitGroup
		defer other.Wait()
		other.Go(func() {
			for {
				select {
				case <-followerOf(k).rings:
					do(ctx, lookAtLinks)
				case <-ctx.Done():
					return
				}
			}
		})
		lease.Every(ctx, time.Minute, time.Minute, func(ctx context.Context) { do(ctx, look) })
	}
}

// tend does nothing at all while there is no DNS server.
func tend(ctx context.Context, k *api.Kit, l *lease.Lease, what func(context.Context, *api.Kit) error) error {
	var used bool
	if err := k.DB.QueryRow(ctx, `SELECT EXISTS (SELECT FROM dns_servers) OR EXISTS (SELECT FROM dns_freed)`).Scan(&used); err != nil || !used {
		return err
	}
	if mine, err := l.Take(ctx); err != nil || !mine {
		return err
	}
	return what(ctx, k)
}

func look(ctx context.Context, k *api.Kit) error {
	for _, sql := range []string{`DELETE FROM dns_zones WHERE state = 'waiting' AND until < $1`, `DELETE FROM dns_freed WHERE until < $1`} {
		if _, err := k.DB.Exec(ctx, sql, now()); err != nil {
			return err
		}
	}
	return each(ctx, k, func(ctx context.Context, s server) error { return errors.Join(follows(ctx, k, s), lookAt(ctx, k, s)) })
}

func lookAtLinks(ctx context.Context, k *api.Kit) error {
	return each(ctx, k, func(ctx context.Context, s server) error { return follows(ctx, k, s) })
}

func each(ctx context.Context, k *api.Kit, do func(context.Context, server) error) error {
	all, err := servers(ctx, k.DB, `ORDER BY id`)
	if err != nil {
		return err
	}
	for _, s := range all {
		ctx, stop := context.WithTimeout(ctx, 2*time.Minute)
		err = errors.Join(err, do(ctx, s))
		stop()
	}
	return err
}

func lookAt(ctx context.Context, k *api.Kit, s server) error {
	c, err := s.client(k)
	if err != nil {
		return err
	}
	open, err := zones(ctx, k.DB, `server_id = $1 AND state IN ('making', 'removing') AND (sent_at IS NULL OR sent_at < $2)`, s.ID, now().Add(-settledAfter))
	if err != nil {
		return err
	}
	for _, z := range open {
		if err := settle(ctx, k, c, z); err != nil {
			k.Log.Warn("nobody knows yet what became of a DNS zone", "name", z.Name, "error", err)
		}
	}
	if s.Problem == "" && s.LookedAt != nil && now().Sub(s.LookedAt.Time) < compareEvery {
		return nil
	}
	_, found, err := compare(ctx, k, c, s)
	if err != nil {
		if s.Problem == err.Error() {
			return nil
		}
		k.Log.Warn("a DNS server cannot be compared", "server", s.Name, "error", err)
		// What was found before still counts.
		_, err = k.DB.Exec(ctx, `UPDATE dns_servers SET problem = $2 WHERE id = $1`, s.ID, err.Error())
		return err
	}
	raw, err := json.Marshal(found)
	if err != nil {
		return err
	}
	_, err = k.DB.Exec(ctx, `UPDATE dns_servers SET looked_at = $2, problem = '', found = $3::text::jsonb WHERE id = $1`, s.ID, now(), string(raw))
	return err
}

// settle writes down what became of a zone whose request had no answer.
func settle(ctx context.Context, k *api.Kit, c *client, z zone) error {
	there, err := c.zone(ctx, z.Name)
	if err != nil {
		return err
	}
	ours := there != nil && there.Account == z.Mark
	late := z.SentAt == nil || now().Sub(z.SentAt.Time) > mayArrive
	switch {
	case z.State == making && ours:
		return found(ctx, k, z, func(tx pgx.Tx) error { return become(ctx, tx, z, making, active, "") })
	case z.State == making && late && there != nil:
		return become(ctx, k.DB, z, making, waiting, nameTaken)
	case z.State == making && late:
		return become(ctx, k.DB, z, making, waiting, notMade)
	case z.State == removing && there == nil:
		return forget(ctx, k, z)
	case z.State == removing && late && ours:
		return become(ctx, k.DB, z, removing, active, notRemoved)
	case z.State == removing && late:
		return become(ctx, k.DB, z, removing, active, zoneForeign)
	}
	return nil
}

// finding is something on a server that does not fit the database.
type finding struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	Row  string `json:"zoneId,omitempty"`
	With string `json:"with,omitempty"`
}

const (
	isMissing = "missing"
	isForeign = "foreign"
	isLost    = "lost"    // our mark, and no row
	isRelated = "related" // above, below or beside the zone of a tenant
)

func (f finding) text() string {
	switch f.Kind {
	case isMissing:
		return "The DNS zone " + f.Name + " is not on the server any more"
	case isForeign:
		return "The DNS zone " + f.Name + " was replaced on the server by another one"
	case isLost:
		return "The DNS zone " + f.Name + " has a mark of ProxCenter, and belongs to no virtual datacenter"
	}
	return "The DNS zones " + f.Name + " and " + f.With + " answer for the same names"
}

// compare reads the list of a server once and says what does not fit. It also
// writes the problems of the zones into their rows.
func compare(ctx context.Context, k *api.Kit, c *client, s server) ([]remote, []finding, error) {
	// Rows from before and after the list, so that nothing is said about a zone that
	// is made or deleted meanwhile.
	before, err := zones(ctx, k.DB, `server_id = $1`, s.ID)
	if err != nil {
		return nil, nil, err
	}
	there, err := c.zones(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, z := range before {
		if z.State == waiting && slices.ContainsFunc(there, func(r remote) bool { return r.Name == z.Name && r.Account == z.Mark }) {
			if err := arrived(ctx, k, z); err != nil {
				return nil, nil, err
			}
		}
	}
	after, err := zones(ctx, k.DB, `true`)
	if err != nil {
		return nil, nil, err
	}
	found := s.findings(before, after, there)
	for _, z := range before {
		problem := ""
		for _, f := range found {
			if f.Row == z.ID && f.Kind == isMissing {
				problem = zoneMissing
			} else if f.Row == z.ID && f.Kind == isForeign {
				problem = zoneForeign
			}
		}
		if z.State == active && (problem != "" || z.Problem == zoneMissing || z.Problem == zoneForeign) {
			if err := setProblem(ctx, k, z, problem); err != nil {
				return nil, nil, err
			}
		}
	}
	return there, found, nil
}

// arrived writes down that a zone is there whose request came after everybody had
// given it up. Only make sends a mark to a server, so all about the name was
// decided before.
func arrived(ctx context.Context, k *api.Kit, z zone) error {
	err := found(ctx, k, z, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE dns_zones SET state = 'active', problem = '' WHERE id = $1 AND state = 'waiting'`, z.ID)
		if err == nil && tag.RowsAffected() == 0 {
			err = errBusy
		}
		return err
	})
	if database.Duplicate(err) || errors.Is(err, errBusy) {
		return nil // the row that has the name shows that its zone is another one
	}
	return err
}

// found stores that a zone was made after all, and says so in the log of its tenant, who
// only heard that nobody knew. The row is the one that its request would have left.
func found(ctx context.Context, k *api.Kit, z zone, store func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, k.DB, func(tx pgx.Tx) error {
		tenant, err := z.tenant(ctx, tx)
		if err == nil {
			err = store(tx)
		}
		if err != nil {
			return err
		}
		action := map[string]string{byProof: "prove", byParent: "create", byProvider: "vouch"}[z.Basis]
		return k.Audit.RecordFor(ctx, tx, tenant, z.entry(action, tenant, nil))
	})
}

func (s server) findings(before, after []zone, there []remote) []finding {
	out := []finding{}
	marks := map[string]bool{}
	for _, z := range slices.Concat(before, after) {
		marks[z.Mark] = true
	}
	for _, r := range there {
		if strings.HasPrefix(r.Account, markStart) && !marks[r.Account] {
			out = append(out, finding{Kind: isLost, Name: r.Name})
		}
	}
	still := map[string]bool{} // the marks of those that are active after the list too
	for _, z := range after {
		still[z.Mark] = z.State == active
	}
	for _, z := range before {
		// What its tenant deletes at this moment is neither missing nor in the way.
		if z.State != active || !still[z.Mark] {
			continue
		}
		same := slices.IndexFunc(there, func(r remote) bool { return r.Name == z.Name })
		mine := slices.IndexFunc(there, func(r remote) bool { return r.Name == z.Name && r.Account == z.Mark })
		switch {
		case same < 0:
			out = append(out, finding{Kind: isMissing, Name: z.Name, Row: z.ID})
		case mine < 0:
			out = append(out, finding{Kind: isForeign, Name: z.Name, Row: z.ID})
		}
		parent := slices.IndexFunc(s.Parents, func(p string) bool { return p != z.Name && within(z.Name, p) })
		for i, r := range there {
			// The zone of a parent domain is above on purpose.
			above := r.Name != z.Name && within(z.Name, r.Name) && (z.Basis == byParent || parent >= 0 && within(s.Parents[parent], r.Name))
			if i != mine && related(z.Name, r.Name) && !above && !(r.Name == z.Name && mine < 0) {
				out = append(out, finding{Kind: isRelated, Name: z.Name, Row: z.ID, With: r.Name})
			}
		}
	}
	slices.SortFunc(out, func(a, b finding) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Kind, b.Kind), strings.Compare(a.With, b.With))
	})
	return out
}

// findingsOf tells the provider what the last comparison found.
func findingsOf(k *api.Kit) func(context.Context) (map[string][]alerts.Finding, error) {
	return func(ctx context.Context) (map[string][]alerts.Finding, error) {
		rows, err := k.DB.Query(ctx, `SELECT id, name, problem, found FROM dns_servers ORDER BY id`)
		if err != nil {
			return nil, fmt.Errorf("read what was found on the DNS servers: %w", err)
		}
		var (
			out               []alerts.Finding
			id, name, problem string
			found             []finding
		)
		if _, err := pgx.ForEachRow(rows, []any{&id, &name, &problem, &found}, func() error {
			if problem != "" {
				out = append(out, alerts.Finding{Key: id, Severity: "warn", Message: "The DNS server “" + name + "” cannot be asked for its zones", Source: name, Kind: "dns_server", ID: id, Name: name})
			}
			for _, f := range found {
				severity := "warn"
				if f.Kind == isMissing || f.Kind == isForeign {
					severity = "crit"
				}
				out = append(out, alerts.Finding{Key: id + ":" + f.Kind + ":" + f.Name + ":" + f.With, Severity: severity, Message: f.text(), Source: name, Kind: "dns_zone", ID: cmp.Or(f.Row, f.Name), Name: f.Name})
			}
			return nil
		}); err != nil {
			return nil, fmt.Errorf("read what was found on the DNS servers: %w", err)
		}
		return map[string][]alerts.Finding{authz.DefaultTenant: out}, nil
	}
}
