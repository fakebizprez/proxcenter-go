package databases

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// backup is one in the list of a database.
type backup struct {
	At      *web.Time `json:"at"`
	State   string    `json:"state"` // running, done or failed
	Problem string    `json:"problem"`
}

// backupOf reads a Backup of the operator. inside says that the reader may see the words
// of the cluster.
func backupOf(o any, inside bool) backup {
	b := backup{State: "running"}
	when := timeOf(o, "metadata", "creationTimestamp")
	for _, path := range []string{"startedAt", "stoppedAt"} {
		if t := timeOf(o, "status", path); !t.IsZero() {
			when = t
		}
	}
	b.At = at(&when)
	switch k8s.Text(o, "status", "phase") {
	case "completed":
		b.State = "done"
	case "failed", "walArchivingFailing", "invalid backup definition":
		b.State, b.Problem = "failed", "The backup failed"
		if inside {
			b.Problem = cmp.Or(k8s.Text(o, "status", "error"), b.Problem)
		}
	}
	return b
}

// lag is how old what reaches the bucket can be: PostgreSQL sends its log at least every
// five minutes.
const lag = 5 * time.Minute

// listBackups shows the backups of a database, the newest first, and how far one can go
// back.
func listBackups(c *api.Call, v vdc.Place) error {
	d, err := inVDC(v.ID).one(c.Context(), c.DB, c.Param("database"), "")
	if err != nil {
		return err
	}
	out := struct {
		From    *web.Time `json:"from"`
		To      *web.Time `json:"to"`
		Backups []backup  `json:"backups"`
	}{Backups: []backup{}}
	if d.Kept != nil {
		out.From, out.To = at(d.From), at(d.To)
		return c.JSON(http.StatusOK, data{out})
	}
	first, last, err := d.window(c.Context(), c.Kit)
	switch {
	case err == nil:
		if last = last.Add(-lag); last.Before(first) {
			last = first
		}
		out.From, out.To = at(&first), at(&last)
	case err != errNotProtected && err != errGone:
		return err
	}
	client, err := d.reach(c)
	if err != nil {
		return err
	}
	all, err := client.All(c.Context(), k8s.Path(cnpg, d.Namespace, "backups"), url.Values{"labelSelector": {member + "=" + d.Object}})
	if err != nil {
		return away(c, d, err)
	}
	for _, o := range all.Items {
		out.Backups = append(out.Backups, backupOf(o, c.Caller.Tenant == authz.DefaultTenant))
	}
	slices.SortStableFunc(out.Backups, func(a, b backup) int {
		if a.At == nil || b.At == nil {
			return 0
		}
		return b.At.Compare(a.At.Time)
	})
	return c.JSON(http.StatusOK, data{out})
}

// backupThing orders a backup. It belongs to the Cluster and goes with it, as those of
// each night do. The files in the bucket stay.
func (d *database) backupThing(name string) thing {
	t := (shape{ID: d.ID, Namespace: d.Namespace, Name: d.Object}).of(cnpg, "backups", "postgresql.cnpg.io/v1", "Backup", name, k8s.Object{"spec": k8s.Object{
		"cluster": k8s.Object{"name": d.Object}, "method": "plugin", "pluginConfiguration": k8s.Object{"name": plugin}}})
	meta := k8s.Map(t.Object, "metadata")
	k8s.Map(meta, "labels")[member] = d.Object
	meta["ownerReferences"] = []any{k8s.Object{"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster", "name": d.Object, "uid": d.UID}}
	return t
}

func takeBackup(c *api.Call, v vdc.Place) (*database, error) {
	ctx := c.Context()
	d, err := inVDC(v.ID).one(ctx, c.DB, c.Param("database"), "")
	if err == nil {
		err = d.usable()
	}
	if err == nil {
		err = d.idle(c)
	}
	if err != nil {
		return nil, err
	}
	client, err := d.reach(c)
	if err != nil {
		return nil, err
	}
	o, err := client.Get(ctx, k8s.Path(cnpg, d.Namespace, "clusters", d.Object))
	if k8s.IsNotFound(err) || err == nil && uidOf(o) != d.UID {
		return nil, errGone
	}
	if err != nil {
		return nil, away(c, d, err)
	}
	all, err := client.All(ctx, k8s.Path(cnpg, d.Namespace, "backups"), url.Values{"labelSelector": {member + "=" + d.Object}})
	if err != nil {
		return nil, away(c, d, err)
	}
	if slices.ContainsFunc(all.Items, func(o any) bool { return backupOf(o, false).State == "running" }) {
		return nil, refuse(http.StatusConflict, "BUSY", "A backup is being taken already", nil)
	}
	made, err := client.Send(ctx, http.MethodPost, k8s.Path(cnpg, d.Namespace, "backups"), d.backupThing(d.Object+"-"+random(8)).Object, "")
	if err != nil {
		return nil, away(c, d, err)
	}
	return d, c.JSON(http.StatusAccepted, data{backupOf(made, false)})
}
