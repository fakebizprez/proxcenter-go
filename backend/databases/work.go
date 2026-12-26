package databases

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sbricks"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/k8stargets"
)

// kind is that of the runs in package k8sruns.
const kind = "database"

// plan is what a run remembers. All else is in the row of the database.
type plan struct {
	Database string `json:"database"`
	Name     string `json:"name"`
	Work     string `json:"work"`
}

// step is a part of a work. Its title is for the tenant, so it names nothing of the
// cluster.
type step = k8sruns.Step

var (
	aRoom    = step{Key: "room", Title: "Look for room"}
	aSpace   = step{Key: "space", Title: "Prepare its place"}
	aLogin   = step{Key: "login", Title: "Make its password"}
	aMake    = step{Key: "make", Title: "Make it"}
	aRestore = step{Key: "make", Title: "Make it from the backup"}
	anUpdate = step{Key: "make", Title: "Change it"}
	anIP     = step{Key: "address", Title: "Get its address"}
	aWait    = step{Key: "wait", Title: "Wait until it answers"}
	aList    = step{Key: "filters", Title: "Let in who is on the list"}
	aDisk    = step{Key: "disks", Title: "Grow its disks"}
	aBackup  = step{Key: "backup", Title: "Take a last backup"}
	aRemoval = step{Key: "remove", Title: "Delete it"}
	aGone    = step{Key: "gone", Title: "Wait until its disks are gone"}
	aClear   = step{Key: "clear", Title: "Clear up, and keep its backups"}
	aFiles   = step{Key: "files", Title: "Delete its backups"}
)

// works are the kinds of work on a database, by the name in the plan.
var works = map[string]struct {
	title, state string // of the work, and of the database meanwhile
	steps        []step
}{
	"create":    {"Make the database", "creating", []step{aRoom, aSpace, aLogin, aMake, anIP, aWait}},
	"restore":   {"Restore the database", "restoring", []step{aRoom, aSpace, aLogin, aRestore, anIP, aWait}},
	"allowed":   {"Change who may connect", "changing", []step{aSpace, anUpdate, aList}},
	"size":      {"Change the size", "changing", []step{aRoom, aSpace, anUpdate, aWait}},
	"storage":   {"Give it more storage", "changing", []step{aSpace, anUpdate, aDisk}},
	"instances": {"Change the instances", "changing", []step{aRoom, aSpace, anUpdate, aWait}},
	"image":     {"Install a newer version", "changing", []step{aSpace, anUpdate, aWait}},
	"delete":    {"Delete the database", "deleting", []step{aBackup, aRemoval, aGone, aClear}},
	"deleteNow": {"Delete the database", "deleting", []step{aRemoval, aGone, aClear}},
	"purge":     {"Delete the backups", "deleting", []step{aFiles}},
	"settle":    {"Take over the database", "changing", []step{aSpace, aLogin, anUpdate, anIP, aWait}},
	"forget":    {"Give up the database", "deleting", []step{aClear}},
}

func lockOf(database string) string { return "database:" + database }

var errBusy = refuse(http.StatusConflict, "BUSY", "Something else is being done with this database. Wait until it is done", nil)

// begin starts a work on a database. store is part of the same transaction, and stores
// what the work will do. The row must be there when it returns.
func begin(c *api.Call, d *database, work string, store func(pgx.Tx) error) error {
	w, run := works[work], ids.UUID()
	_, err := k8sruns.Of(c.Kit).Start(c, k8sruns.New{ID: run, Kind: kind, Title: w.title, Target: d.Name, Tenant: d.Tenant, Cluster: d.Cluster, Lock: lockOf(d.ID),
		Plan: plan{d.ID, d.Name, work}, Steps: w.steps}, func(tx pgx.Tx) error {
		if err := store(tx); err != nil {
			return err
		}
		_, err := tx.Exec(c.Context(), `UPDATE databases SET run_id = $2, work = $3, problem = '' WHERE id = $1`, d.ID, run, work)
		return err
	})
	if errors.Is(err, k8sruns.ErrBusy) {
		return errBusy
	}
	return err
}

// told is a failure with words that a tenant may read. The words of the cluster stay in
// the lines of the run, for the provider.
type told struct {
	text string
	err  error
}

func (t *told) Error() string {
	if t.err == nil {
		return t.text
	}
	return t.text + ": " + t.err.Error()
}

func (t *told) Unwrap() error { return t.err }

// errLost says that the object in the cluster is not the one that was made. Nothing is
// made again by itself: an empty database in place of a lost one is the worst answer.
var errLost = &told{"The database is not where it was. The provider has to look at it first", nil}

var (
	errNothingAfter = &told{"Nothing was written after the chosen time, so PostgreSQL cannot stop there. Delete this one, and choose an earlier time or the newest state", nil}
	errNoBackup     = &told{"There is no backup from before the chosen time. Delete this one, and choose a later time or the newest state", nil}
	errNoRestore    = &told{"The backup could not be restored", nil}
)

// job is one step of a run.
type job struct {
	*k8sruns.Run
	plan
	d      *database
	p      *platform
	cl     *k8s.Cluster
	client *k8s.Client
}

// do does a step, and keeps the words that the tenant reads when it fails.
func do(r *k8sruns.Run, step string) error {
	j := &job{Run: r}
	err := r.Plan(&j.plan)
	if err == nil {
		err = j.step(step)
	}
	if err == nil || r.Check() != nil {
		return err
	}
	text := "This step did not work. The provider can see why"
	var t *told
	if errors.As(err, &t) {
		text = t.text
	}
	if _, wrote := r.DB.Exec(r.Late(), `UPDATE databases SET problem = $2 WHERE id = $1`, j.Database, text); wrote != nil {
		r.Log.Error("cannot store why the work on a database stopped", "database", j.Database, "error", wrote)
	}
	return err
}

func (j *job) step(step string) (err error) {
	ctx := j.Context()
	if j.d, err = byID(ctx, j.DB, j.Database); err != nil {
		return err
	}
	if j.p, err = find(ctx, j.DB, j.d.Platform, ""); err != nil {
		return err
	}
	if j.cl, err = k8s.Find(ctx, j.Kit, authz.DefaultTenant, j.d.Cluster); err != nil {
		return err
	}
	if j.client, err = j.cl.Client(); err != nil {
		return err
	}
	return map[string]func() error{
		"room": j.room, "space": j.space, "login": j.login, "make": j.make, "address": j.address, "wait": j.wait,
		"filters": j.filters, "disks": j.disks,
		"backup": j.lastBackup, "remove": j.remove, "gone": j.gone, "clear": j.clear, "files": j.files,
	}[step]()
}

// ended writes the end of a work into the log of the tenant.
func ended(r *k8sruns.Run, status string, err error) audit.Entry {
	var p plan
	_ = r.Plan(&p) // it was written here
	e := audit.Entry{Action: "work_" + status, Category: "database", ResourceType: "database", ResourceID: p.Database, ResourceName: p.Name, Details: map[string]any{"work": works[p.Work].title}}
	var t *told
	switch {
	case errors.As(err, &t):
		e.Error = t.text
	case err != nil:
		e.Error = "It did not go to its end"
	}
	return e
}

// How often a work looks, and how long it waits.
var every = 3 * time.Second

const (
	untilAddress = 5 * time.Minute
	untilServing = 30 * time.Minute
	// The files of a large database come from the bucket, and then the log of days.
	untilRestored = 24 * time.Hour
	misses        = 20 // looks at a cluster that does not answer
)

// until is Until for a cluster that may be away for a moment, such as while its servers
// are upgraded.
func (j *job) until(within time.Duration, what string, ready func() (bool, error)) error {
	missed := 0
	return j.Until(within, every, what, func() (bool, error) {
		ok, err := ready()
		var t *told
		if err == nil || errors.As(err, &t) || k8s.Code(err) != k8s.Unreachable || missed == misses {
			missed = 0
			return ok, err
		}
		missed++
		return false, nil
	})
}

// put writes a whole object, so sending it again does no harm. An object with its name
// that is not ours stops the work. uid is what the object must have, or "".
func (j *job) put(t thing, uid string) (k8s.Object, error) {
	have, err := j.client.Get(j.Context(), t.Path)
	o := k8s.Clone(t.Object)
	switch {
	case k8s.IsNotFound(err) && uid != "":
		return nil, errLost
	case k8s.IsNotFound(err):
	case err != nil:
		return nil, err
	case !same(have, o):
		return nil, fmt.Errorf("%s is there, and ProxCenter did not make it for this", t.Path)
	case uid != "" && uidOf(have) != uid:
		return nil, errLost
	default:
		k8s.Map(o, "metadata")["uid"] = uidOf(have) // so that no other one is changed
	}
	return j.client.Do(j.Through(), k8s.Request{Method: http.MethodPatch, Path: t.Path, Query: url.Values{"fieldManager": {"proxcenter"}, "force": {"true"}}, Body: o, Type: k8s.ApplyPatch})
}

func uidOf(o any) string { return k8s.Text(o, "metadata", "uid") }

// same reports whether an object in the cluster is ours, and for the same database as
// one that we would write.
func same(have, want any) bool {
	return k8s.Ours(have) && k8s.Text(have, "metadata", "labels", label) == k8s.Text(want, "metadata", "labels", label)
}

// space makes the namespace of the virtual datacenter, and what holds for all databases
// in it. Each work writes that again, because the grant may have changed.
func (j *job) space() error {
	ctx := j.Through()
	var uid string
	if err := j.DB.QueryRow(ctx, `SELECT coalesce(uid, '') FROM database_spaces WHERE platform_id = $1 AND vdc_id = $2 AND namespace = $3`, j.d.Platform, j.d.VDC, j.d.Namespace).Scan(&uid); err != nil {
		return err
	}
	var g grant
	if err := j.DB.QueryRow(ctx, `SELECT databases, vcpus, memory_mb, storage_gb FROM database_grants WHERE platform_id = $1 AND vdc_id = $2`, j.d.Platform, j.d.VDC).Scan(&g.Databases, &g.VCPUs, &g.MemoryMB, &g.StorageGB); err != nil {
		return err
	}
	used, err := usedBy(ctx, j.DB, j.d.Platform, j.d.VDC)
	if err != nil {
		return err
	}
	all := spaceThings(j.d.Namespace, g.more(used))
	if uid != "" {
		// One that is gone may be made again. The databases that were in it are lost, and
		// each says so itself.
		if _, err := j.client.Get(ctx, all[0].Path); k8s.IsNotFound(err) {
			j.Warn("The namespace %s was gone, and is made again.", j.d.Namespace)
			uid = ""
		} else if err != nil {
			return err
		}
	}
	made, err := j.put(all[0], uid)
	if err != nil {
		return err
	}
	if _, err := j.DB.Exec(ctx, `UPDATE database_spaces SET uid = $3 WHERE platform_id = $1 AND vdc_id = $2`, j.d.Platform, j.d.VDC, uidOf(made)); err != nil {
		return err
	}
	for _, t := range all[1:] {
		if _, err := j.put(t, ""); err != nil {
			return err
		}
	}
	return j.keys()
}

// keys writes the keys of the bucket. Whoever changes them waits for this, and then
// writes the new ones into every namespace.
func (j *job) keys() error {
	return pgx.BeginFunc(j.Through(), j.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(j.Through(), `SELECT FROM backup_targets WHERE id = $1 FOR SHARE`, j.p.Target); err != nil {
			return err
		}
		t, err := k8stargets.OfProvider(j.Call, tx, j.p.Target)
		if err != nil {
			return err
		}
		j.Hide(t.Secret)
		_, err = j.client.WriteSecret(j.Through(), keysThing(j.d.Namespace, t).Object)
		return err
	})
}

// lets returns who gets in, as the row has it now: the addresses and networks on the list,
// and all with the shared addresses.
func (j *job) lets() (own, all []netip.Prefix, err error) {
	if own, err = j.d.Allowed.still(j.Context(), j.DB, j.d.VDC); err == nil {
		all, err = j.d.Allowed.withShared(j.p, own)
	}
	return own, all, err
}

// shaped is the database as its row has it now.
func (j *job) shaped() (shape, *k8stargets.Target, error) {
	_, from, err := j.lets()
	if err != nil {
		return shape{}, nil, err
	}
	t, err := k8stargets.OfProvider(j.Call, j.DB, j.p.Target)
	if err != nil {
		return shape{}, nil, err
	}
	j.Hide(t.Secret)
	return j.d.shape(j.p, from, j.cl.Server), t, nil
}

// login makes the user with a password that only the cluster has. One that is there
// stays: the operator may have used it already.
func (j *job) login() error {
	s, _, err := j.shaped()
	if err != nil {
		return err
	}
	password := random(passwordLength)
	j.Hide(password)
	t := s.login(password)
	have, err := j.client.Get(j.Context(), t.Path)
	switch {
	case err == nil && !same(have, t.Object):
		return fmt.Errorf("%s is there, and ProxCenter did not make it for this", t.Path)
	case err == nil:
		return nil
	case !k8s.IsNotFound(err):
		return err
	}
	_, err = j.client.WriteSecret(j.Through(), t.Object)
	return err
}

// make writes the objects of the database. The identifier that Kubernetes gave is stored
// right after.
func (j *job) make() error {
	if j.d.UID != "" {
		if _, err := j.object(); err != nil {
			return err
		}
	}
	s, t, err := j.shaped()
	if err != nil {
		return err
	}
	// From now on the filters may have what is on the list.
	own, _, err := j.lets()
	if err != nil {
		return err
	}
	if _, err := j.DB.Exec(j.Through(), `UPDATE databases SET ranges = ARRAY(SELECT DISTINCT unnest(ranges || $2)) WHERE id = $1`, j.d.ID, texts(own)); err != nil {
		return err
	}
	for _, one := range s.things(t) {
		if one.Object["kind"] != "Cluster" {
			if _, err := j.put(one, ""); err != nil {
				return err
			}
			continue
		}
		made, err := j.put(one, j.d.UID)
		if err != nil {
			return err
		}
		if _, err := j.DB.Exec(j.Through(), `UPDATE databases SET uid = $2 WHERE id = $1 AND uid IS NULL`, j.d.ID, uidOf(made)); err != nil {
			return err
		}
	}
	// This wrote a new list along that an earlier work did not get through with.
	if j.Work != "allowed" && !j.d.Leaving.empty() {
		return j.filters()
	}
	return nil
}

// errTaken says that MetalLB gave the address of a database to something else, while the
// database was not there.
var errTaken = &told{"Its address belongs to something else by now. The provider has to give it another one", nil}

// address waits until the Service has the address of the database, or gets its first one.
// That goes into the Service, so that it stays also when the Service is made again.
func (j *job) address() error {
	had, service := j.d.Address, k8s.Path(core, j.d.Namespace, "services", j.d.Object+"-lb")
	if err := j.until(untilAddress, "MetalLB gave it no address", func() (bool, error) {
		if err := j.recovers(); err != nil {
			return false, err
		}
		o, err := j.client.Get(j.Context(), service)
		if err != nil && !k8s.IsNotFound(err) {
			return false, err
		}
		given := addressOf(o)
		if had != "" && given != had {
			return false, j.elsewhere(had)
		}
		if had == "" && given != "" {
			if err := j.fromPool(given); err != nil {
				return false, err
			}
		}
		j.d.Address = given
		return given != "", nil
	}); err != nil {
		if had != "" {
			return j.because("It has not got its address back yet", err)
		}
		return j.because("It got no address. The provider may have none left", err)
	}
	if had == "" {
		if err := j.takes(); err != nil {
			return err
		}
		j.Say("It has the address %s.", j.d.Address)
	}
	s, _, err := j.shaped()
	if err != nil {
		return err
	}
	_, err = j.put(s.cluster(), j.d.UID)
	return err
}

// addressOf returns the address that MetalLB gave a Service, or "".
func addressOf(service any) string {
	if in := k8s.Items(service, "status", "loadBalancer", "ingress"); len(in) > 0 {
		return k8s.Text(in[0], "ip")
	}
	return ""
}

// fromPool makes sure that a new address is from the pool that the provider named. A
// MetalLB of others can be too old to know how a Service asks for one. Its other pools may
// be for something else, such as the internet.
func (j *job) fromPool(address string) error {
	if j.p.Addresses.Pool == "" {
		return nil // that is the MetalLB of ProxCenter
	}
	is, err := k8sbricks.InPool(j.Context(), j.client, j.p.Addresses.Pool, address)
	if err != nil || is {
		return err
	}
	return &told{"It got an address from the wrong pool. The provider has to look at it first", fmt.Errorf("MetalLB gave it %s, which is not in the pool %s. MetalLB has to be 0.14.9 or newer", address, j.p.Addresses.Pool)}
}

// elsewhere returns errTaken when another Service has an address.
func (j *job) elsewhere(address string) error {
	all, err := j.client.All(j.Context(), "/api/v1/services", nil)
	if err != nil {
		return err
	}
	for _, o := range all.Items {
		if addressOf(o) == address && nameOf(o) != j.d.Namespace+"/"+j.d.Object+"-lb" {
			j.Warn("The Service %s has the address %s.", nameOf(o), address)
			return errTaken
		}
	}
	return nil
}

// takes stores the address that MetalLB gave. It gives each once, so another database with
// it is lost. That one must not send its people, and their passwords, to this one.
func (j *job) takes() error {
	return pgx.BeginFunc(j.Through(), j.DB, func(tx pgx.Tx) error {
		tag, err := tx.Exec(j.Through(), `UPDATE databases SET address = NULL WHERE cluster_id = $1 AND address = $2 AND id <> $3 AND kept_until IS NULL`, j.d.Cluster, j.d.Address, j.d.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			j.Warn("Another database had the address %s, and is not there any more.", j.d.Address)
		}
		_, err = tx.Exec(j.Through(), `UPDATE databases SET address = $2 WHERE id = $1`, j.d.ID, j.d.Address)
		return err
	})
}

// because gives a failure words for the tenant, unless somebody stopped the work.
func (j *job) because(text string, err error) error {
	var t *told
	if j.Check() != nil || errors.As(err, &t) {
		return err
	}
	return &told{text, err}
}

// object reads the Cluster of the database, and makes sure that it is still the same.
func (j *job) object() (k8s.Object, error) {
	o, err := j.client.Get(j.Context(), k8s.Path(cnpg, j.d.Namespace, "clusters", j.d.Object))
	if k8s.IsNotFound(err) || err == nil && (j.d.UID != "" && uidOf(o) != j.d.UID || !k8s.Ours(o) || k8s.Text(o, "metadata", "labels", label) != j.d.ID) {
		return nil, errLost
	}
	return o, err
}

// wait returns when every instance runs as the database wants it.
func (j *job) wait() error {
	said, within := "", untilServing
	if j.restores() {
		within = untilRestored
	}
	if err := j.until(within, "not all of it runs", func() (bool, error) {
		o, err := j.object()
		if err != nil {
			return false, err
		}
		phase := strings.TrimSpace(k8s.Text(o, "status", "phase") + ". " + k8s.Text(o, "status", "phaseReason"))
		if phase != said {
			said = phase
			j.Say("%s", phase)
		}
		if err := j.recovers(); err != nil {
			return false, err
		}
		return j.serves(o)
	}); err != nil {
		return j.because("It does not answer yet", err)
	}
	ca, err := j.client.Get(j.Context(), k8s.Path(core, j.d.Namespace, "secrets", j.d.Object+"-ca"))
	if err != nil {
		return err
	}
	pem, err := base64.StdEncoding.DecodeString(k8s.Text(ca, "data", "ca.crt"))
	if err != nil || len(pem) == 0 {
		return cmp.Or(err, errors.New("the authority of the database has no certificate"))
	}
	_, err = j.DB.Exec(j.Through(), `UPDATE databases SET ca = $2, ready_at = coalesce(ready_at, $3) WHERE id = $1`, j.d.ID, string(pem), time.Now().UTC())
	return err
}

// pods returns the instances of the database.
func (j *job) pods() ([]any, error) {
	all, err := j.client.All(j.Context(), k8s.Path(core, j.d.Namespace, "pods"), url.Values{"labelSelector": {member + "=" + j.d.Object}})
	return all.Items, err
}

// serves reports whether the instances that are wanted run, each with the size and the
// image that are wanted. The state of the Cluster alone can be the one from before a
// change.
func (j *job) serves(o k8s.Object) (bool, error) {
	if int(k8s.Int(o, "status", "readyInstances")) != j.d.Instances {
		return false, nil
	}
	pods, err := j.pods()
	if err != nil {
		return false, err
	}
	pods = slices.DeleteFunc(pods, func(p any) bool { return k8s.Text(p, "metadata", "labels", "cnpg.io/podRole") != "instance" })
	return len(pods) == j.d.Instances && !slices.ContainsFunc(pods, func(p any) bool { return !j.fits(p) }), nil
}

func (j *job) fits(pod any) bool {
	for _, c := range k8s.Items(pod, "spec", "containers") {
		if k8s.Text(c, "name") != "postgres" {
			continue
		}
		cpu, _ := k8s.Quantity(k8s.String(c, "resources", "requests", "cpu"))
		memory, _ := k8s.Quantity(k8s.String(c, "resources", "requests", "memory"))
		return k8s.Text(c, "image") == j.d.Image && cpu == float64(j.d.Size.VCPUs) && memory == float64(j.d.Size.MemoryMB)*(1<<20) && ready(pod)
	}
	return false
}

// goOn lets the last work on a database go on.
func goOn(c *api.Call, d *database) error {
	err := k8sruns.Of(c.Kit).GoOn(c, d.Run, false)
	var refused *api.Refusal
	switch {
	case errors.Is(err, k8sruns.ErrBusy):
		return errBusy
	case errors.As(err, &refused) && refused.Status < http.StatusInternalServerError:
		return refuse(http.StatusConflict, "NOTHING_STOPPED", "There is no work that stopped", nil)
	}
	return err
}

// workOf returns the last work on a database, or nil.
func workOf(ctx context.Context, k *api.Kit, d *database, lines bool) (*k8sruns.View, error) {
	if d.Run == "" {
		return nil, nil
	}
	after := 0
	if !lines {
		after = 1 << 30
	}
	v, err := k8sruns.Of(k).Read(ctx, d.Run, after)
	var refused *api.Refusal
	if errors.As(err, &refused) && refused.Status == http.StatusNotFound { // runs are kept for a while only
		return nil, nil
	}
	return v, err
}
