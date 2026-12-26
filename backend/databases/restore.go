package databases

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// origin is the backup that a new database begins with. Without a time it is the newest
// state.
type origin struct {
	Database string     `json:"database"`
	At       *time.Time `json:"at"`
}

var errNotProtected = refuse(http.StatusConflict, "NOT_PROTECTED", "There is no backup of it to begin with", nil)

// fits says what keeps a database from being the source of an order.
func (w *wanted) fits(src *database) error {
	switch {
	case src.Platform != w.Platform:
		return refuse(http.StatusConflict, "OTHER_PLATFORM", "Its backups are on another platform. Restore it there", nil)
	case src.Ready == nil || src.Purged != nil:
		return errNotProtected
	case w.Version != "" && w.Version != major(src.Image) || images[major(src.Image)] == "":
		return wrong("version", "A restored database has the version "+major(src.Image)+" of its source")
	case w.StorageGB < src.StorageGB:
		return wrong("storageGb", "A restored database needs at least as much storage as its source")
	}
	return nil
}

// window returns the first and the last moment that one can go back to. For a database
// that is there, only its cluster knows the first.
func (d *database) window(ctx context.Context, k *api.Kit) (first, last time.Time, err error) {
	if d.Kept != nil {
		first, last = d.Created, *d.Kept
		if d.From != nil {
			first = *d.From
		}
		if d.To != nil {
			last = *d.To
		}
		return first, last, nil
	}
	s, err := look(ctx, k, d.Cluster, time.Now()) // an older look could miss the first backup
	if err != nil {
		return first, last, err
	}
	if s.err != nil {
		return first, last, errAway
	}
	has := s.all[d.Namespace+"/"+d.Object]
	if has == nil || has.uid != d.UID {
		return first, last, errGone
	}
	if has.from.IsZero() {
		return first, last, errNotProtected
	}
	return has.from, time.Now(), nil
}

// restores refuses an order whose source or time cannot be used.
func (w *wanted) restores(c *api.Call, v vdc.Place) error {
	src, err := inVDC(v.ID).one(c.Context(), c.DB, w.From.Database, "")
	if err != nil {
		return err
	}
	if err := w.fits(src); err != nil {
		return err
	}
	first, last, err := src.window(c.Context(), c.Kit)
	if err != nil {
		return err
	}
	if at := w.From.At; at != nil && (at.Before(first) || at.After(last)) {
		return refuse(http.StatusBadRequest, "INVALID", "One can go back to a time between "+words(first)+" and "+words(last), map[string]any{"field": "from", "from": web.Time{Time: first}, "to": web.Time{Time: last}})
	}
	return nil
}

func words(t time.Time) string { return t.UTC().Format("2 January 2006 15:04:05") + " UTC" }

// begins writes the source of an order into its row. It looks once more, in the
// transaction that stores the row, and with the virtual datacenter of the path: all
// databases of a platform share the bucket and its keys, so nothing else would keep one
// tenant from the backups of another.
func (w *wanted) begins(ctx context.Context, tx pgx.Tx, d *database) error {
	src, err := inVDC(d.VDC).one(ctx, tx, w.From.Database, " FOR SHARE")
	if err != nil {
		return err
	}
	if err := w.fits(src); err != nil {
		return err
	}
	w.Version = major(src.Image)
	d.Source, d.SourceObject, d.SourceAt = src.ID, src.Object, w.From.At
	return nil
}

// tries is how often the operator may begin a restore before the work gives up.
const tries = 3

func (j *job) restores() bool { return j.d.Source != "" && j.d.Ready == nil }

// recovers looks at the jobs that restore a backup, and says why they fail. The state of
// the Cluster does not tell.
func (j *job) recovers() error {
	if !j.restores() {
		return nil
	}
	all, err := j.client.All(j.Context(), k8s.Path(core, j.d.Namespace, "pods"), url.Values{"labelSelector": {member + "=" + j.d.Object + ",cnpg.io/jobRole=full-recovery"}})
	if err != nil {
		return err
	}
	failed := 0
	for _, pod := range all.Items {
		if k8s.Text(pod, "status", "phase") != "Failed" {
			continue
		}
		failed++
		raw, err := j.client.Raw(j.Context(), k8s.Request{Path: k8s.Path(core, j.d.Namespace, "pods", k8s.Name(pod), "log"), Query: url.Values{"container": {"full-recovery"}, "tailLines": {"200"}}}, 1<<20)
		if err != nil {
			j.Warn("The log of %s cannot be read: %v", k8s.Name(pod), err)
			continue
		}
		log := string(raw)
		for sentence, says := range map[string]*told{"recovery ended before configured recovery target was reached": errNothingAfter, "no target backup found": errNoBackup} {
			if strings.Contains(log, sentence) {
				j.Warn("%s says: %s", k8s.Name(pod), sentence)
				return says
			}
		}
		if failed >= tries {
			j.Warn("%s says: %s", k8s.Name(pod), log)
			return errNoRestore
		}
	}
	return nil
}
