package databases

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/k8stargets"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

var (
	errConfirm = refuse(http.StatusBadRequest, "CONFIRM", "Type the name of the database", nil)
	errNotKept = refuse(http.StatusConflict, "NOT_KEPT", "Only the backups of a deleted database can be removed", nil)

	errLastBackup = &told{"The last backup failed. Try again, or delete the database without one", nil}
	errStands     = &told{"The database does not run, so there can be no last backup. Delete it without one", nil}
	errFiles      = &told{"Not all backups could be deleted", nil}
	errStill      = &told{"The database is still there, so its backups stay", nil}
)

// untilGone is how long a work waits for the disks of a deleted database.
var untilGone = 10 * time.Minute

// deletes are the works that take a database away.
var deletes = []string{"delete", "deleteNow"}

func (d *database) removes(w *k8sruns.View) bool {
	return w != nil && w.Status == k8sruns.Running && slices.Contains(deletes, d.Work)
}

// errKept ends a request for something that is done already.
var errKept = errors.New("the database is deleted already")

// inTheirs is a deletion by the tenant, or by the provider for it.
func inTheirs(do func(*api.Call, in) (*database, error)) func(*api.Call, vdc.Place) (*database, error) {
	return func(c *api.Call, v vdc.Place) (*database, error) { return do(c, inVDC(v.ID)) }
}

// onPlatform is a deletion by the provider that needs no virtual datacenter: an import of
// the configuration may have taken it away. Otherwise the database, its platform and the
// cluster could never go.
func onPlatform(action string, do func(*api.Call, in) (*database, error)) func(*api.Call) error {
	return may(settles, func(c *api.Call) error {
		d, err := do(c, inPlatform(c.Param("id")))
		if d != nil {
			d.toTheirLog(c, action)
		}
		return err
	})
}

// waits reports whether a work that deletes a database still takes its last backup, so
// that the database is as it was.
func (d *database) waits(w *k8sruns.View) bool {
	return d.removes(w) && d.Work == deletes[0] && len(w.Steps) > 0 && w.Steps[0].Status != k8sruns.Done
}

// deleteDatabase begins to delete a database. The same request once more changes
// nothing: a client that lost the answer cannot wipe the only copy.
func deleteDatabase(c *api.Call, where in) (*database, error) {
	ctx, q := c.Context(), c.R.URL.Query()
	without := q.Get("without")
	if without != "" && without != "lastBackup" {
		return nil, wrong("without", "Only the last backup can be left out")
	}
	d, err := where.one(ctx, c.DB, c.Param("database"), "")
	if err != nil {
		return nil, err
	}
	if q.Get("name") != d.Name {
		return nil, errConfirm
	}
	last, err := workOf(ctx, c.Kit, d, false)
	if err != nil {
		return nil, err
	}
	show := func(status int) (*database, error) {
		_, err := where.show(c, status, d.ID)
		return nil, err
	}
	if d.Kept != nil {
		return show(http.StatusOK)
	}
	hurry := without != "" && d.waits(last)
	if d.removes(last) && !hurry {
		return show(http.StatusAccepted)
	}
	if hurry || d.Ready == nil && last != nil && last.Status == k8sruns.Running {
		if err := d.halt(c); err != nil {
			return nil, err
		}
	}
	// One that never served has nothing to save, and one whose deletion began is gone.
	now := func(d *database) bool { return without != "" || d.Ready == nil || d.Deleted != nil }
	work := deletes[0]
	if now(d) {
		work = deletes[1]
	}
	err = begin(c, d, work, func(tx pgx.Tx) error {
		again, err := where.one(ctx, tx, d.ID, " FOR UPDATE")
		switch {
		case err != nil:
			return err
		case again.Kept != nil:
			return errKept
		case now(again) != now(d):
			return errBusy
		}
		return nil
	})
	if err == errKept {
		return show(http.StatusOK)
	}
	if err != nil {
		return nil, err
	}
	return where.begun(c, d)
}

// halts is how long a request waits for a work that it stopped.
const halts = 15 * time.Second

// halt stops a work that may wait for hours: the one that makes a database, or that takes
// its last backup. It ends with the step it is in, and what it made goes with the deletion.
func (d *database) halt(c *api.Call) error {
	if err := k8sruns.Of(c.Kit).Stop(c.Context(), d.Run); err != nil {
		return err
	}
	for end := time.Now().Add(halts); ; time.Sleep(20 * time.Millisecond) {
		if err := d.idle(c); err != errBusy || time.Now().After(end) {
			return err
		}
	}
}

// lastBackup takes a backup right before the deletion. Each try orders one of its own,
// and one that was ordered before the run was cut off counts.
func (j *job) lastBackup() error {
	o, err := j.object()
	if err != nil {
		return err
	}
	if k8s.Int(o, "status", "readyInstances") == 0 {
		return errStands
	}
	mine := j.d.Object + "-last-" + j.ID[:8] + "-"
	all, err := j.client.All(j.Context(), k8s.Path(cnpg, j.d.Namespace, "backups"), url.Values{"labelSelector": {label + "=" + j.d.ID}})
	if err != nil {
		return err
	}
	n, state := 0, "failed"
	for _, b := range all.Items {
		if i, err := strconv.Atoi(strings.TrimPrefix(k8s.Name(b), mine)); err == nil && i > n {
			n, state = i, backupOf(b, false).State
		}
	}
	if state == "failed" {
		n++
	}
	name := mine + strconv.Itoa(n)
	if state == "failed" {
		if _, err := j.put(j.d.backupThing(name), ""); err != nil {
			return err
		}
	}
	if err := j.until(untilRestored, "the last backup is not done", func() (bool, error) {
		b, err := j.client.Get(j.Context(), k8s.Path(cnpg, j.d.Namespace, "backups", name))
		if err != nil {
			return false, err
		}
		got := backupOf(b, true)
		if got.State == "failed" {
			return false, &told{errLastBackup.text, errors.New(got.Problem)}
		}
		return got.State == "done", nil
	}); err != nil {
		return j.because(errLastBackup.text, err)
	}
	j.Say("Took the backup %s.", name)
	return nil
}

// disk is a volume of the database, with the claim that it belongs to.
type disk struct{ Claim, UID, Volume string }

// remove deletes the Cluster, and with it all that belongs to it. It looks at the name,
// the label and the uid again, and Kubernetes compares the uid once more.
func (j *job) remove() error {
	path := k8s.Path(cnpg, j.d.Namespace, "clusters", j.d.Object)
	o, err := j.client.Get(j.Context(), path)
	if k8s.IsNotFound(err) {
		if j.d.UID != "" && j.d.Deleted == nil {
			return errLost
		}
		return j.leaves(nil) // it was never made, or went before the answer came
	}
	if err != nil {
		return err
	}
	if !k8s.Ours(o) || k8s.Text(o, "metadata", "labels", label) != j.d.ID || j.d.UID != "" && uidOf(o) != j.d.UID {
		return errLost
	}
	j.d.UID = uidOf(o) // the answer may have been lost when it was made
	claims, err := j.claims()
	if err != nil {
		return err
	}
	had := []disk{}
	for _, one := range claims {
		had = append(had, disk{k8s.Name(one), uidOf(one), k8s.Text(one, "spec", "volumeName")})
	}
	if err := j.Keep("disks", had); err != nil {
		return err
	}
	if err := j.leaves(o); err != nil {
		return err
	}
	if _, err := j.client.Send(j.Through(), http.MethodDelete, path, k8s.Object{"preconditions": k8s.Object{"uid": j.d.UID}, "propagationPolicy": "Background"}, ""); err != nil && !k8s.IsNotFound(err) {
		if k8s.Code(err) == k8s.Conflict {
			return &told{errLost.text, err}
		}
		if began, look := j.began(path, err); look != nil || !began {
			return err
		}
	}
	return j.until(untilAddress, "the database is still there", func() (bool, error) {
		o, err := j.client.Get(j.Context(), path)
		if k8s.IsNotFound(err) {
			return true, nil
		}
		return err == nil && uidOf(o) != j.d.UID, err
	})
}

// began looks what became of a deletion that failed with err. When the cluster surely did
// not begin it, nothing about the database has changed, and that is what the row says
// again: its tenant works with it as before. While nobody can tell, the row stays.
func (j *job) began(path string, err error) (bool, error) {
	o, look := j.client.Get(j.Through(), path)
	if k8s.IsNotFound(look) {
		return true, nil
	}
	if look != nil || uidOf(o) != j.d.UID {
		return false, look
	}
	if deleting(o) {
		return true, nil
	}
	// Without an answer from the API server itself it may still come to it.
	var said *k8s.Error
	if !errors.As(err, &said) || said.Status == http.StatusBadGateway || said.Status == http.StatusGatewayTimeout {
		return false, nil
	}
	_, look = j.DB.Exec(j.Through(), `UPDATE databases SET deleted_at = NULL, recover_from = NULL, recover_to = NULL WHERE id = $1`, j.d.ID)
	return false, look
}

func deleting(o any) bool { return k8s.Text(o, "metadata", "deletionTimestamp") != "" }

// leaves notes that the deletion begins, and how far one will be able to go back. o is
// the Cluster, or nil when there is none. When an earlier try came to nothing, the
// database went on until now, and what was written since then counts.
func (j *job) leaves(o k8s.Object) error {
	store, err := j.client.Get(j.Context(), k8s.Path(barman, j.d.Namespace, "objectstores", j.d.Object))
	if err != nil && !k8s.IsNotFound(err) {
		return err
	}
	now := time.Now().UTC()
	first, last := seenIn(o, store).window(now)
	if o != nil && !deleting(o) {
		_, err = j.DB.Exec(j.Through(), `UPDATE databases SET uid = $2, deleted_at = $3, recover_from = $4, recover_to = $5 WHERE id = $1`, j.d.ID, j.d.UID, now, first, last)
		return err
	}
	_, err = j.DB.Exec(j.Through(), `UPDATE databases SET uid = nullif($2, ''), deleted_at = coalesce(deleted_at, $3), recover_from = coalesce(recover_from, $4), recover_to = coalesce(recover_to, $5) WHERE id = $1`, j.d.ID, j.d.UID, now, first, last)
	return err
}

// window returns the first and the last moment that one can go back to once the database
// is deleted, or nothing when it has no backup.
func (s *seen) window(now time.Time) (first, last *time.Time) {
	if s.from.IsZero() {
		return nil, nil
	}
	if !s.logFails.IsZero() || s.uid == "" { // the log ends with the last backup, or nobody knows
		now = s.last
	}
	return &s.from, &now
}

// gone waits until the disks of the database are gone. Kubernetes deletes them, because
// they belong to the Cluster. One that stays is named, and never touched.
func (j *job) gone() error {
	var had []disk
	j.Kept("disks", &had)
	var left []string
	for end := time.Now().Add(untilGone); ; {
		var err error
		if left, err = j.left(had); err != nil {
			return err
		}
		if len(left) == 0 || time.Now().After(end) {
			break
		}
		if err := j.Sleep(every); err != nil {
			return err
		}
	}
	for _, name := range left {
		j.Warn("%s is still there. ProxCenter does not touch it.", name)
	}
	others, err := j.client.All(j.Context(), k8s.Path(core, j.d.Namespace, "persistentvolumeclaims"), url.Values{"labelSelector": {member + "=" + j.d.Object}})
	if err != nil {
		return err
	}
	for _, o := range others.Items {
		if !slices.ContainsFunc(had, func(d disk) bool { return d.UID == uidOf(o) }) {
			j.Warn("The claim %s has the label of this database and does not belong to it. ProxCenter does not touch it.", k8s.Name(o))
		}
	}
	return nil
}

func (j *job) left(had []disk) (names []string, err error) {
	for _, d := range had {
		claim, err := j.client.Get(j.Context(), k8s.Path(core, j.d.Namespace, "persistentvolumeclaims", d.Claim))
		if err != nil && !k8s.IsNotFound(err) {
			return nil, err
		}
		if err == nil && uidOf(claim) == d.UID {
			names = append(names, "The claim "+d.Claim)
		}
		if d.Volume == "" {
			continue
		}
		volume, err := j.client.Get(j.Context(), k8s.Path("/api/v1/persistentvolumes", d.Volume))
		if err != nil && !k8s.IsNotFound(err) {
			return nil, err
		}
		if err == nil && k8s.Text(volume, "spec", "claimRef", "uid") == d.UID {
			names = append(names, "The volume "+d.Volume)
		}
	}
	return names, nil
}

// clear takes away what does not go with the Cluster by itself, and keeps the backups.
func (j *job) clear() error {
	s, t, err := j.shaped()
	if err != nil {
		return err
	}
	if err := j.leaves(nil); err != nil { // for one that somebody else deleted
		return err
	}
	for _, one := range append(slices.DeleteFunc(s.things(t), func(t thing) bool { return t.Object["kind"] == "Cluster" }), s.login("")) {
		if err := j.drop(one); err != nil {
			return err
		}
	}
	d, err := byID(j.Context(), j.DB, j.d.ID)
	if err != nil {
		return err
	}
	// One that never served and has no backup leaves nothing.
	if d.Ready == nil && d.From == nil {
		return j.files()
	}
	_, err = j.DB.Exec(j.Through(), `UPDATE databases SET kept_until = $2, address = NULL, allowed_addresses = '{}', allowed_networks = '{}', allowed_shared = false, leaving_addresses = '{}', leaving_networks = '{}', leaving_shared = false, ranges = '{}' WHERE id = $1`,
		j.d.ID, time.Now().UTC().AddDate(0, 0, j.p.KeepDays))
	return err
}

// drop deletes an object that is surely ours, and names another one.
func (j *job) drop(t thing) error {
	have, err := j.client.Get(j.Context(), t.Path)
	if k8s.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !same(have, t.Object) {
		j.Warn("%s is not ours, and stays.", t.Path)
		return nil
	}
	_, err = j.client.Send(j.Through(), http.MethodDelete, t.Path, k8s.Object{"preconditions": k8s.Object{"uid": uidOf(have)}}, "")
	if k8s.IsNotFound(err) {
		return nil
	}
	return err
}

// files deletes the backups for good, and then the row. The folder has a name that only
// this database ever had.
func (j *job) files() error {
	o, err := j.client.Get(j.Context(), k8s.Path(cnpg, j.d.Namespace, "clusters", j.d.Object))
	if err != nil && !k8s.IsNotFound(err) {
		return err
	}
	if err == nil && k8s.Ours(o) && k8s.Text(o, "metadata", "labels", label) == j.d.ID {
		return errStill
	}
	t, err := k8stargets.OfProvider(j.Call, j.DB, j.p.Target)
	if err != nil {
		return err
	}
	j.Hide(t.Secret)
	n, code, err := t.ClearFolder(j.Through(), j.Call, folderOf(j.d.Object))
	j.Say("Deleted %d files.", n)
	if err != nil {
		return err
	}
	if code != "" {
		return &told{errFiles.text, fmt.Errorf("the bucket says %s", code)}
	}
	_, err = j.DB.Exec(j.Through(), `DELETE FROM databases WHERE id = $1`, j.d.ID)
	return err
}

// removeBackups begins to delete the backups of a deleted database. It wants the day
// until which they are kept, which nobody knows before the database is deleted. So no
// deletion that is sent twice ends here.
func removeBackups(c *api.Call, where in) (*database, error) {
	ctx, q := c.Context(), c.R.URL.Query()
	may := func(d *database) error {
		if q.Get("name") != d.Name {
			return errConfirm
		}
		if d.Kept == nil {
			return errNotKept
		}
		if day, err := time.Parse(time.RFC3339, q.Get("keptUntil")); err != nil || !day.Equal(*d.Kept) {
			return refuse(http.StatusConflict, "KEPT_UNTIL", "Name the day until which the backups are kept, as the database shows it", nil)
		}
		return nil
	}
	d, err := where.one(ctx, c.DB, c.Param("database"), "")
	if err != nil {
		return nil, err
	}
	if err := may(d); err != nil {
		return nil, err
	}
	if err := begin(c, d, "purge", func(tx pgx.Tx) error {
		d, err := where.one(ctx, tx, d.ID, " FOR UPDATE")
		if err != nil {
			return err
		}
		if err := may(d); err != nil {
			return err
		}
		if err := unread(ctx, tx, d.ID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE databases SET purged_at = coalesce(purged_at, $2) WHERE id = $1`, d.ID, time.Now().UTC())
		return err
	}); err != nil {
		return nil, err
	}
	return where.begun(c, d)
}

// unread refuses while a restore still reads the backups of a database.
func unread(ctx context.Context, tx pgx.Tx, id string) error {
	return inUse(ctx, tx, "They are being restored into ", `SELECT name FROM databases WHERE source_id = $1 AND ready_at IS NULL AND deleted_at IS NULL ORDER BY name`, id)
}

// inUse refuses when a query finds names, and lists them.
func inUse(ctx context.Context, tx pgx.Tx, why, sql string, args ...any) error {
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(names) == 0 {
		return err
	}
	return refuse(http.StatusConflict, "IN_USE", why+strings.Join(names, ", "), map[string]any{"databases": names})
}
