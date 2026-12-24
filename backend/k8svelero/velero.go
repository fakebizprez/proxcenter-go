package k8svelero

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const (
	namespace = "velero" // of Velero
	keys      = "pxc-velero-s3"
	ours      = "proxcenter"

	managedLabel = "app.kubernetes.io/managed-by"
)

// velero is the Velero of a cluster.
type velero struct {
	*k8s.Cluster
	*k8s.Client
}

func path(plural string, name ...string) string {
	return k8s.Path(append([]string{"/apis/velero.io/v1", "namespaces", namespace, plural}, name...)...)
}

type location struct {
	Phase   string `json:"phase"`
	Message any    `json:"message"`
}

type detection struct {
	Present  string // absent, proxcenter or foreign
	Ready    bool
	Version  *string
	Location *location // the state of the storage as Velero sees it
}

// find reads an object, or nil when there is none.
func (v *velero) find(ctx context.Context, path string) (k8s.Object, error) {
	o, err := v.Get(ctx, path)
	if k8s.IsNotFound(err) {
		return nil, nil
	}
	return o, err
}

// detect finds out whether Velero runs in the cluster and whose it is:
// ProxCenter's when the keys it writes are there.
func (v *velero) detect(ctx context.Context) (d detection, err error) {
	deployment, err := v.find(ctx, k8s.Path("/apis/apps/v1", "namespaces", namespace, "deployments", "velero"))
	if err != nil {
		return d, err
	}
	if deployment == nil {
		// One in another namespace shares the kinds, so ours must not go beside it.
		others, err := v.List(ctx, "/apis/apps/v1/deployments", url.Values{"labelSelector": {"app.kubernetes.io/name=velero"}, "limit": {"5"}})
		if d.Present = "absent"; len(others.Items) > 0 {
			d.Present = "foreign"
		}
		return d, err
	}
	d.Ready = k8s.Int(deployment, "status", "readyReplicas") > 0
	for _, c := range k8s.Items(deployment, "spec", "template", "spec", "containers") {
		if image := k8s.Text(c, "image"); k8s.Text(c, "name") == "velero" {
			if i := strings.LastIndex(image, ":"); i >= 0 && !strings.Contains(image, "@") { // a digest says no version
				d.Version = new(image[i+1:])
			}
			break
		}
	}
	secret, err := v.find(ctx, k8s.Path("/api/v1", "namespaces", namespace, "secrets", keys))
	if err != nil {
		return d, err
	}
	if d.Present = "foreign"; k8s.Text(secret, "metadata", "labels", managedLabel) == ours {
		d.Present = ours
	}
	storage, err := v.find(ctx, path("backupstoragelocations", "default"))
	if storage != nil {
		d.Location = &location{or(k8s.String(storage, "status", "phase"), "Unknown"), k8s.At(storage, "status", "message")}
	}
	return d, err
}

func or(s, otherwise string) string {
	if s == "" {
		return otherwise
	}
	return s
}

type backup struct {
	Name       string   `json:"name"`
	Phase      string   `json:"phase"`
	Namespaces []string `json:"namespaces"`
	Started    any      `json:"startedAt"`
	Completed  any      `json:"completedAt"`
	Expires    any      `json:"expiresAt"`
	Errors     int64    `json:"errors"`
	Warnings   int64    `json:"warnings"`
	Done       int64    `json:"itemsDone"`
	Total      int64    `json:"itemsTotal"`
	Schedule   any      `json:"schedule"`
}

func texts(v any, path ...string) []string {
	out := []string{}
	for _, item := range k8s.Items(v, path...) {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func backupOf(o any) backup {
	return backup{
		Name: k8s.Name(o), Phase: or(k8s.String(o, "status", "phase"), "New"), Namespaces: texts(o, "spec", "includedNamespaces"),
		Started: k8s.At(o, "status", "startTimestamp"), Completed: k8s.At(o, "status", "completionTimestamp"), Expires: k8s.At(o, "status", "expiration"),
		Errors: k8s.Int(o, "status", "errors"), Warnings: k8s.Int(o, "status", "warnings"),
		Done: k8s.Int(o, "status", "progress", "itemsBackedUp"), Total: k8s.Int(o, "status", "progress", "totalItems"),
		Schedule: k8s.At(o, "metadata", "labels", "velero.io/schedule-name"),
	}
}

// newest sorts what began last to the front.
func newest(aAt, bAt any, a, b string) int {
	first, _ := aAt.(string)
	second, _ := bAt.(string)
	if n := loose.Compare(second, first); n != 0 {
		return n
	}
	return loose.Compare(a, b)
}

// each reads every object of a kind.
func each[T any](ctx context.Context, v *velero, plural string, read func(any) T) ([]T, error) {
	list, err := v.All(ctx, path(plural), nil)
	out := []T{}
	for _, o := range list.Items {
		if k8s.Name(o) != "" {
			out = append(out, read(o))
		}
	}
	return out, err
}

func (v *velero) backups(ctx context.Context) ([]backup, error) {
	all, err := each(ctx, v, "backups", backupOf)
	slices.SortStableFunc(all, func(a, b backup) int { return newest(a.Started, b.Started, a.Name, b.Name) })
	return all, err
}

// backup returns one backup, or the refusal when there is none.
func (v *velero) backup(ctx context.Context, name string) (backup, error) {
	o, err := v.find(ctx, path("backups", name))
	if err != nil {
		return backup{}, errUnreachable
	}
	if o == nil {
		return backup{}, api.Refuse(http.StatusNotFound, "backup_not_found")
	}
	return backupOf(o), nil
}

type plan struct {
	Name       string   `json:"name"`
	Cron       string   `json:"cron"`
	Namespaces []string `json:"namespaces"`
	Hours      *int     `json:"ttlHours"`
	Paused     bool     `json:"paused"`
	Last       any      `json:"lastBackup"`
}

var hours = regexp.MustCompile(`^([0-9]+)h`)

func (v *velero) schedules(ctx context.Context) ([]plan, error) {
	all, err := each(ctx, v, "schedules", func(o any) plan {
		p := plan{Name: k8s.Name(o), Cron: k8s.String(o, "spec", "schedule"), Namespaces: texts(o, "spec", "template", "includedNamespaces"),
			Paused: k8s.True(o, "spec", "paused"), Last: k8s.At(o, "status", "lastBackup")}
		if m := hours.FindStringSubmatch(k8s.Text(o, "spec", "template", "ttl")); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil {
				p.Hours = &n
			}
		}
		return p
	})
	slices.SortStableFunc(all, func(a, b plan) int { return loose.Compare(a.Name, b.Name) })
	return all, err
}

type restoration struct {
	Name       string         `json:"name"`
	Backup     string         `json:"backup"`
	Phase      string         `json:"phase"`
	Namespaces []string       `json:"namespaces"`
	Mapping    map[string]any `json:"mapping"`
	Started    any            `json:"startedAt"`
	Completed  any            `json:"completedAt"`
	Errors     int64          `json:"errors"`
	Warnings   int64          `json:"warnings"`
}

func (v *velero) restores(ctx context.Context) ([]restoration, error) {
	all, err := each(ctx, v, "restores", func(o any) restoration {
		r := restoration{Name: k8s.Name(o), Backup: k8s.String(o, "spec", "backupName"), Phase: or(k8s.String(o, "status", "phase"), "New"), Namespaces: texts(o, "spec", "includedNamespaces"),
			Mapping: k8s.Map(o, "spec", "namespaceMapping"), Started: k8s.At(o, "status", "startTimestamp"), Completed: k8s.At(o, "status", "completionTimestamp"),
			Errors: k8s.Int(o, "status", "errors"), Warnings: k8s.Int(o, "status", "warnings")}
		if r.Mapping == nil {
			r.Mapping = map[string]any{}
		}
		return r
	})
	slices.SortStableFunc(all, func(a, b restoration) int { return newest(a.Started, b.Started, a.Name, b.Name) })
	return all, err
}

// namespaces returns those a backup can take, which is all but Velero's own.
func (v *velero) namespaces(ctx context.Context) ([]string, error) {
	list, err := v.List(ctx, "/api/v1/namespaces", url.Values{"limit": {"500"}})
	out := []string{}
	for _, o := range list.Items {
		if n := k8s.Name(o); n != "" && n != namespace {
			out = append(out, n)
		}
	}
	slices.SortFunc(out, loose.Compare)
	return out, err
}

// contents is what a backup takes: namespaces with the files of their volumes.
func contents(namespaces []string, days int) k8s.Object {
	return k8s.Object{"includedNamespaces": namespaces, "ttl": strconv.Itoa(days*24) + "h0m0s", "defaultVolumesToFsBackup": true, "storageLocation": "default"}
}

func object(kind string, meta, spec k8s.Object) k8s.Object {
	meta["namespace"], meta["labels"] = namespace, k8s.Object{managedLabel: ours}
	return k8s.Object{"apiVersion": "velero.io/v1", "kind": kind, "metadata": meta, "spec": spec}
}

func (v *velero) create(ctx context.Context, plural, kind, name string, spec k8s.Object) error {
	_, err := v.Send(ctx, http.MethodPost, path(plural), object(kind, k8s.Object{"name": name}, spec), "")
	return err
}

// askToDelete has Velero delete a backup with its data. When only the object goes,
// Velero reads it from the storage again.
func (v *velero) askToDelete(ctx context.Context, name string) error {
	_, err := v.Send(ctx, http.MethodPost, path("deletebackuprequests"), object("DeleteBackupRequest", k8s.Object{"generateName": k8s.Cut(name, 50) + "-"}, k8s.Object{"backupName": name}), "")
	return err
}

// putSchedule makes a schedule or replaces it as it was read, so that a change of
// someone else in between is an error. Without its state Velero would forget the
// last backup and make one at once.
func (v *velero) putSchedule(ctx context.Context, name string, spec k8s.Object) error {
	was, err := v.find(ctx, path("schedules", name))
	if err != nil {
		return err
	}
	if was == nil {
		return v.create(ctx, "schedules", "Schedule", name, spec)
	}
	o := object("Schedule", k8s.Object{"name": name, "resourceVersion": k8s.At(was, "metadata", "resourceVersion")}, spec)
	if status := was["status"]; status != nil {
		o["status"] = status
	}
	_, err = v.Send(ctx, http.MethodPut, path("schedules", name), o, "")
	return err
}
