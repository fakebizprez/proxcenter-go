// Package k8svelero answers the routes about the backups of applications, which
// Velero makes in a cluster.
//
// ProxCenter only touches the Velero it installed. install.go puts it into a
// cluster and takes it away, see docs/kubernetes-build.md.
//
// Intended differences from Node:
//
//   - The rights to see, restore and delete backups must hold everywhere. Node
//     takes a grant on any one object.
//   - Deleting a schedule needs the right to delete backups.
package k8svelero

import (
	"cmp"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/text/unicode/norm"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/k8stargets"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	see      = "backup.view"
	restore  = "backup.restore"
	erase    = "backup.delete"
	aBackup  = "kubernetesVeleroBackup" // in the audit log
	schedule = "kubernetesVeleroSchedule"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const velero = "/api/v1/k8s/clusters/{id}/velero"
	backups := &audit.Route{Category: "k8s", ResourceType: aBackup, ResourceParam: "id"}
	schedules := &audit.Route{Category: "k8s", ResourceType: schedule, ResourceParam: "id"}
	here := &audit.Route{Category: "k8s", ResourceType: "kubernetesVelero", ResourceParam: "id"}
	k.Path(velero, map[string]api.Route{"GET": {Do: show}, "PUT": {Do: install, Audit: here}, "DELETE": {Do: uninstall, Audit: here}})
	k8sruns.Of(k).Add("velero", k8sruns.Kind{Do: do, May: may, Resumes: true, Ended: ended})
	k.Path(velero+"/backups", map[string]api.Route{"POST": {Do: backUp, Audit: backups}, "DELETE": {Do: deleteBackup, Audit: backups}})
	k.Path(velero+"/restores", map[string]api.Route{"POST": {Do: restoreBackup, Audit: backups}})
	k.Path(velero+"/schedules", map[string]api.Route{"PUT": {Do: saveSchedule, Audit: schedules}, "DELETE": {Do: deleteSchedule, Audit: schedules}})
}

var errUnreachable = api.Refuse(http.StatusBadGateway, "cluster_unreachable")

func conflict(code string) error { return api.Refuse(http.StatusConflict, code) }

var errInvalid = api.Refuse(http.StatusBadRequest, "invalid_request")

// open returns the Velero of a cluster for a caller with a permission on all of
// the cluster and another about backups.
func open(c *api.Call, permission, backups string) (*velero, error) {
	id := c.Param("id")
	if err := k8s.Can(c, permission, id); err != nil {
		return nil, err
	}
	if err := k8s.Can(c, backups, id); err != nil {
		return nil, err
	}
	cl, err := k8s.Load(c, id)
	if err != nil {
		return nil, err
	}
	client, err := cl.Client()
	if err != nil {
		return nil, errUnreachable
	}
	return &velero{cl, client}, nil
}

// settings are where and how ProxCenter installed Velero.
type settings struct {
	Status    string         `json:"status"` // installing, installed or failed
	Operation *string        `json:"operationId"`
	Error     *string        `json:"error"`
	Target    map[string]any `json:"target"`
	At        web.Time       `json:"updatedAt"`
}

func settingsOf(c *api.Call, cluster string) (*settings, error) {
	var s settings
	var target string
	// An installation whose server stopped has failed.
	err := c.DB.QueryRow(c.Context(), `SELECT CASE WHEN o.over THEN 'failed' ELSE s.status END, s.operation_id, CASE WHEN o.over THEN r.error ELSE s.error END, s.target_id, s.updated_at
		FROM k8s_velero_settings s LEFT JOIN k8s_runs r ON r.id = s.operation_id CROSS JOIN LATERAL (SELECT s.status = 'installing' AND r.status IS NOT NULL AND r.status <> 'running' AS over) o WHERE s.cluster_id = $1`, cluster).
		Scan(&s.Status, &s.Operation, &s.Error, &target, &s.At.Time)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t, err := k8stargets.Named(c.Context(), c.DB, target)
	if err != nil {
		return nil, err
	}
	s.Target = t.Shown()
	return &s, nil
}

func show(c *api.Call) error {
	v, err := open(c, k8s.View, see)
	if err != nil {
		return err
	}
	c.W.Header().Set("Cache-Control", "no-store")
	d, err := v.detect(c.Context())
	if err != nil {
		return errUnreachable
	}
	s, err := settingsOf(c, v.ID)
	if err != nil {
		return err
	}
	if s != nil && d.Present == "absent" && s.Status != "installing" {
		// Someone removed Velero, so its storage is free again.
		if _, err := c.DB.Exec(c.Context(), `DELETE FROM k8s_velero_settings WHERE cluster_id = $1 AND status <> 'installing'`, v.ID); err != nil {
			return err
		}
		s = nil
	}
	out := map[string]any{"present": d.Present, "ready": d.Ready, "version": d.Version, "location": d.Location, "settings": s,
		"backups": nil, "schedules": nil, "restores": nil, "namespaces": nil}
	if d.Present == ours {
		// A list that cannot be read is null, and the others still show.
		var backups []backup
		var plans []plan
		var restores []restoration
		var namespaces []string
		var failed [4]error
		_ = k8sfind.All(
			func() error { backups, failed[0] = v.backups(c.Context()); return nil },
			func() error { plans, failed[1] = v.schedules(c.Context()); return nil },
			func() error { restores, failed[2] = v.restores(c.Context()); return nil },
			func() error { namespaces, failed[3] = v.namespaces(c.Context()); return nil },
		)
		for i, name := range []string{"backups", "schedules", "restores", "namespaces"} {
			if failed[i] == nil {
				out[name] = []any{backups, plans, restores, namespaces}[i]
			}
		}
	}
	may := k8s.Can(c, k8s.Manage, v.ID) == nil
	out["canManage"], out["canChooseStorage"] = may, may && c.CanGlobally(k8s.Manage) == nil
	out["canRestore"], out["canDelete"] = may && k8s.Can(c, restore, v.ID) == nil, may && k8s.Can(c, erase, v.ID) == nil
	return c.JSON(http.StatusOK, out)
}

// mine refuses a change where ProxCenter's Velero does not run.
func (v *velero) mine(c *api.Call) error {
	switch d, err := v.detect(c.Context()); {
	case err != nil:
		return errUnreachable
	case d.Present != ours:
		return conflict("velero_" + d.Present)
	}
	return nil
}

// name gives a backup or a restore a name with the time, in the time zone UTC.
func name(prefix string) string {
	return prefix + time.Now().UTC().Format("-20060102-150405-") + strings.ToLower(rand.Text()[:4])
}

const longest = 365 // days a backup is kept

func days(body k8s.Object) (int, bool) {
	n, _ := body["retentionDays"].(json.Number)
	f, err := n.Float64()
	return int(f), err == nil && f == math.Trunc(f) && f >= 1 && f <= longest
}

// distinct reads a list of names, or nil when something else is in it.
func distinct(v any) []string {
	given, _ := v.([]any)
	var out []string
	for _, one := range given {
		s, _ := one.(string)
		if !k8s.ValidNamespace(s) {
			return nil
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// namespacesFrom reads the namespaces of a request, or nil when the cluster does
// not have them all.
func (v *velero) namespacesFrom(c *api.Call, given any) ([]string, error) {
	have, err := v.namespaces(c.Context())
	if err != nil {
		return nil, errUnreachable
	}
	names := distinct(given)
	if l, _ := given.([]any); len(l) > 100 || slices.ContainsFunc(names, func(n string) bool { return !slices.Contains(have, n) }) {
		return nil, nil
	}
	return names, nil
}

// record writes a change to the audit log, also one that failed.
func (v *velero) record(c *api.Call, action, kind string, details map[string]any, failed error) error {
	entry := audit.Entry{Action: action, Category: "k8s", ResourceType: kind, ResourceID: v.ID, ResourceName: v.Name, Status: audit.Success, Details: details}
	if failed != nil {
		entry.Status, details["error"] = audit.Failure, k8s.Code(failed)
	}
	return k8s.Record(c, entry)
}

// refuse is the answer to a new object that the cluster did not take.
func refuse(failed error) error {
	switch code := k8s.Code(failed); code {
	case k8s.Conflict:
		return conflict("already_exists")
	case k8s.Forbidden:
		return api.Refuse(http.StatusForbidden, code)
	default:
		return &api.Refusal{Status: http.StatusBadGateway, Body: map[string]string{"error": "cluster_unreachable", "code": code}}
	}
}

func backUp(c *api.Call) error {
	v, err := open(c, k8s.Manage, see)
	if err != nil {
		return err
	}
	if err := v.mine(c); err != nil {
		return err
	}
	body := k8s.Body(c)
	namespaces, err := v.namespacesFrom(c, body["namespaces"])
	if err != nil {
		return err
	}
	keep, ok := days(body)
	if !ok || len(namespaces) == 0 {
		return errInvalid
	}
	name := name("pxc")
	failed := v.create(c.Context(), "backups", "Backup", name, contents(namespaces, keep))
	if err := v.record(c, "create", aBackup, map[string]any{"backup": name, "namespaces": namespaces, "retentionDays": keep}, failed); err != nil {
		return err
	}
	if failed != nil {
		return refuse(failed)
	}
	return c.JSON(http.StatusCreated, map[string]string{"name": name})
}

// busy are the phases in which Velero does not delete a backup.
var busy = []string{"New", "InProgress", "WaitingForPluginOperations", "WaitingForPluginOperationsPartiallyFailed", "Finalizing", "FinalizingPartiallyFailed", "Deleting"}

func deleteBackup(c *api.Call) error {
	v, err := open(c, k8s.Manage, erase)
	if err != nil {
		return err
	}
	name := c.R.URL.Query().Get("name")
	if !k8s.ValidNamespace(name) {
		return errInvalid
	}
	if err := v.mine(c); err != nil {
		return err
	}
	b, err := v.backup(c.Context(), name)
	if err != nil {
		return err
	}
	if slices.Contains(busy, b.Phase) {
		return conflict("backup_busy")
	}
	failed := v.askToDelete(c.Context(), name)
	if err := v.record(c, "delete", aBackup, map[string]any{"backup": name}, failed); err != nil {
		return err
	}
	if failed != nil {
		return refuse(failed)
	}
	return c.JSON(http.StatusAccepted, map[string]bool{"deleting": true})
}

// restoreBackup brings namespaces of a backup back, under other names when the
// caller gives some. Velero leaves what is there as it is.
func restoreBackup(c *api.Call) error {
	v, err := open(c, k8s.Manage, restore)
	if err != nil {
		return err
	}
	body := k8s.Body(c)
	from, _ := body["backup"].(string)
	if !k8s.ValidNamespace(from) || body["confirm"] != from {
		return errInvalid
	}
	if err := v.mine(c); err != nil {
		return err
	}
	b, err := v.backup(c.Context(), from)
	if err != nil {
		return err
	}
	if b.Phase != "Completed" && b.Phase != "PartiallyFailed" {
		return conflict("backup_not_restorable")
	}
	namespaces := distinct(body["namespaces"])
	// A backup that names no namespace has all of them.
	if len(namespaces) == 0 || len(b.Namespaces) > 0 && slices.ContainsFunc(namespaces, func(n string) bool { return !slices.Contains(b.Namespaces, n) }) {
		return errInvalid
	}
	mapping := map[string]string{}
	if l, _ := body["mapping"].([]any); len(l) > 0 {
		return errInvalid
	}
	for from, given := range k8s.Map(body, "mapping") {
		to, _ := given.(string)
		if given == from || given == "" {
			continue
		}
		if !slices.Contains(namespaces, from) || !k8s.ValidNamespace(to) {
			return errInvalid
		}
		mapping[from] = to
	}
	var landing []string
	for _, n := range namespaces {
		to := cmp.Or(mapping[n], n)
		if to == namespace || strings.HasPrefix(to, "kube-") || slices.Contains(landing, to) {
			return errInvalid
		}
		landing = append(landing, to)
	}
	name := name("pxc-restore")
	failed := v.create(c.Context(), "restores", "Restore", name, k8s.Object{"backupName": b.Name, "includedNamespaces": namespaces, "namespaceMapping": mapping, "restorePVs": true})
	if err := v.record(c, "restore", aBackup, map[string]any{"backup": b.Name, "restore": name, "namespaces": namespaces, "mapping": mapping}, failed); err != nil {
		return err
	}
	if failed != nil {
		return refuse(failed)
	}
	return c.JSON(http.StatusCreated, map[string]string{"name": name})
}

var notInName = regexp.MustCompile(`[^a-z0-9]+`)

// scheduleName makes "pxc-shop-daily" of "Shop daily", or "" when nothing is left.
func scheduleName(label string) string {
	if strings.HasPrefix(label, "pxc-") && k8s.ValidNamespace(label) {
		return label
	}
	plain := strings.Map(func(r rune) rune {
		if r >= 0x300 && r <= 0x36f { // an accent
			return -1
		}
		return r
	}, norm.NFD.String(strings.ToLower(label)))
	slug := strings.Trim(notInName.ReplaceAllString(plain, "-"), "-")
	if slug == "" {
		return ""
	}
	return strings.TrimRight(k8s.Cut("pxc-"+slug, 63), "-")
}

var cronField = regexp.MustCompile(`^[0-9*/,-]{1,20}$`)

// cronOf returns the five fields of a time in cron's form, or "".
func cronOf(v any) string {
	s, _ := v.(string)
	fields := strings.Fields(s)
	if len(fields) != 5 || slices.ContainsFunc(fields, func(f string) bool { return !cronField.MatchString(f) }) {
		return ""
	}
	return strings.Join(fields, " ")
}

func saveSchedule(c *api.Call) error {
	v, err := open(c, k8s.Manage, see)
	if err != nil {
		return err
	}
	if err := v.mine(c); err != nil {
		return err
	}
	body := k8s.Body(c)
	namespaces, err := v.namespacesFrom(c, body["namespaces"])
	if err != nil {
		return err
	}
	keep, ok := days(body)
	name, cron, paused := scheduleName(k8s.Text(body, "name")), cronOf(body["cron"]), k8s.True(body, "paused")
	if !ok || len(namespaces) == 0 || name == "" || cron == "" {
		return errInvalid
	}
	if k8s.True(body, "create") { // which never replaces another
		all, err := v.schedules(c.Context())
		if err != nil {
			return errUnreachable
		}
		if slices.ContainsFunc(all, func(p plan) bool { return p.Name == name }) {
			return conflict("schedule_exists")
		}
	}
	failed := v.putSchedule(c.Context(), name, k8s.Object{"schedule": cron, "paused": paused, "template": contents(namespaces, keep)})
	if err := v.record(c, "update", schedule, map[string]any{"schedule": name, "cron": cron, "namespaces": namespaces, "retentionDays": keep, "paused": paused}, failed); err != nil {
		return err
	}
	switch {
	case k8s.Code(failed) == k8s.Conflict:
		return conflict(k8s.Conflict)
	case failed != nil:
		return errUnreachable
	}
	return c.JSON(http.StatusOK, map[string]string{"name": name})
}

func deleteSchedule(c *api.Call) error {
	v, err := open(c, k8s.Manage, erase)
	if err != nil {
		return err
	}
	name := c.R.URL.Query().Get("name")
	if !k8s.ValidNamespace(name) {
		return errInvalid
	}
	if err := v.mine(c); err != nil {
		return err
	}
	failed := v.Delete(c.Context(), path("schedules", name))
	if err := v.record(c, "delete", schedule, map[string]any{"schedule": name}, failed); err != nil {
		return err
	}
	switch {
	case k8s.IsNotFound(failed):
		return api.Refuse(http.StatusNotFound, "schedule_not_found")
	case failed != nil:
		return errUnreachable
	}
	return c.JSON(http.StatusOK, map[string]bool{"deleted": true})
}
