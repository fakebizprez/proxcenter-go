package k8svelero

import (
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8scharts"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/k8stargets"
)

//go:embed chart/velero-12.2.6.tgz
var archive []byte

// Version is the Velero that ProxCenter installs.
const Version = "1.18.2"

// pluginImage lets Velero write to S3. This is the one for its version.
const pluginImage = "velero/velero-plugin-for-aws:v1.14.5"

var chart = k8scharts.Fixed{Archive: archive, SHA256: "c76ed250a97f50df5ea6247d75e46f3da8c1de5c5b6897b6c4a478ab13462e1b", Namespace: namespace, Release: "velero", Privileged: true}

type job struct {
	Op     string `json:"op"`     // install or uninstall
	Target string `json:"target"` // its id
}

// values are the values of the chart: one storage, and every volume copied file by
// file, because the storage driver of Proxmox makes no snapshots. The keys are not
// in here, only the name of their Secret.
func values(t *k8stargets.Target, cl *k8s.Cluster) map[string]any {
	prefix, config := t.VeleroPlace(cl)
	return map[string]any{
		"initContainers": []any{map[string]any{"name": "velero-plugin-for-aws", "image": pluginImage, "imagePullPolicy": "IfNotPresent",
			"volumeMounts": []any{map[string]any{"mountPath": "/target", "name": "plugins"}}}},
		"configuration": map[string]any{
			"backupStorageLocation": []any{map[string]any{"name": "default", "provider": "aws", "bucket": t.Bucket, "prefix": prefix, "default": true,
				"credential": map[string]any{"name": keys, "key": "cloud"}, "config": config}},
			"volumeSnapshotLocation": []any{}, "uploaderType": "kopia", "defaultVolumesToFsBackup": true,
		},
		"credentials":      map[string]any{"useSecret": true, "existingSecret": keys},
		"snapshotsEnabled": false,
		"deployNodeAgent":  true,
		"upgradeCRDs":      false, // Fixed.Put does that, without another image
	}
}

func lock(cluster string) string { return "addon:" + cluster + "/velero" }

// install puts Velero into a cluster, or gives it another target.
func install(c *api.Call) error {
	v, err := open(c, k8s.Manage, see)
	if err != nil {
		return err
	}
	// The targets belong to the tenant, and the keys of one go into the cluster.
	if err := c.CanGlobally(k8s.Manage); err != nil {
		return err
	}
	target := k8s.Text(k8s.Body(c), "targetId")
	if target == "" {
		return errInvalid
	}
	d, err := v.detect(c.Context())
	if err != nil {
		return errUnreachable
	}
	busy, err := k8sruns.Of(c.Kit).Busy(c.Context(), lock(v.ID))
	if err != nil {
		return err
	}
	if busy != "" {
		return conflict("velero_busy")
	}
	t, err := k8stargets.Find(c, c.DB, target)
	var refused *api.Refusal
	if errors.As(err, &refused) {
		return api.Refuse(http.StatusNotFound, "target_not_found")
	}
	if err != nil {
		return err
	}
	if err := k8stargets.NotOfDatabases(c, target); err != nil {
		return err
	}
	var taken bool
	if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM k8s_project_namespaces WHERE cluster_id = $1 AND namespace = $2)`, v.ID, namespace).Scan(&taken); err != nil {
		return err
	}
	switch {
	case d.Present == "foreign":
		return conflict("velero_foreign")
	case taken: // its members would read the keys
		return conflict("namespace_in_project")
	}
	return v.start(c, "Install Velero", job{"install", t.ID}, t.Name, []k8sruns.Step{
		{Key: "keys", Title: "Write the keys of the storage"}, {Key: "chart", Title: "Install Velero"}, {Key: "wait", Title: "Wait until it runs"}, {Key: "storage", Title: "Wait until it reaches the storage"}})
}

// uninstall takes Velero away. The backups stay in the bucket.
func uninstall(c *api.Call) error {
	v, err := open(c, k8s.Manage, see)
	if err != nil {
		return err
	}
	s, err := settingsOf(c, v.ID)
	if err != nil {
		return err
	}
	if s == nil {
		return api.Refuse(http.StatusNotFound, "velero_absent")
	}
	d, err := v.detect(c.Context())
	if err != nil {
		return errUnreachable
	}
	if d.Present == "foreign" {
		return conflict("velero_foreign")
	}
	name, _ := s.Target["name"].(string)
	id, _ := s.Target["id"].(string)
	return v.start(c, "Uninstall Velero", job{"uninstall", id}, name, []k8sruns.Step{{Key: "remove", Title: "Uninstall Velero"}, {Key: "unkey", Title: "Delete the keys of the storage"}})
}

func (v *velero) start(c *api.Call, title string, p job, target string, steps []k8sruns.Step) error {
	id := ids.UUID()
	_, err := k8sruns.Of(c.Kit).Start(c, k8sruns.New{ID: id, Kind: "velero", Title: title, Target: v.Name, Lock: lock(v.ID), Cluster: v.ID, Plan: p, Steps: steps}, func(tx pgx.Tx) error {
		_, err := tx.Exec(c.Context(), `INSERT INTO k8s_velero_settings (cluster_id, tenant_id, target_id, status, operation_id, updated_by, updated_at) VALUES ($1, $2, $3, 'installing', $4, nullif($5, ''), $6)
			ON CONFLICT (cluster_id) DO UPDATE SET target_id = excluded.target_id, status = 'installing', operation_id = excluded.operation_id, error = NULL, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			v.ID, v.Tenant, p.Target, id, c.Caller.UserID, time.Now().UTC())
		return err
	})
	if errors.Is(err, k8sruns.ErrBusy) {
		return conflict("velero_busy")
	}
	if err != nil {
		return err
	}
	if err := k8s.Record(c, audit.Entry{Action: p.Op, ResourceType: "kubernetesVelero", ResourceID: v.ID, ResourceName: v.Name, Details: map[string]any{"target": target, "run": id}}); err != nil {
		return err
	}
	return k8sruns.Started(c, id)
}

func may(c *api.Call, v *k8sruns.View, _ bool) error {
	if v.Cluster == nil {
		return k8s.Denied(k8s.Manage)
	}
	if err := k8s.Can(c, k8s.Manage, *v.Cluster); err != nil {
		return err
	}
	return c.CanGlobally(k8s.Manage)
}

func do(r *k8sruns.Run, step string) error {
	var p job
	if err := r.Plan(&p); err != nil {
		return err
	}
	if _, err := r.DB.Exec(r.Context(), `UPDATE k8s_velero_settings SET status = 'installing', error = NULL WHERE operation_id = $1 AND status <> 'installing'`, r.ID); err != nil {
		return err
	}
	cl, err := k8s.Load(r.Call, r.Cluster)
	if err != nil {
		return err
	}
	client, err := cl.Client()
	if err != nil {
		return err
	}
	v := &velero{cl, client}
	switch step {
	case "remove":
		return chart.Remove(r, client)
	case "unkey":
		secret, err := v.find(r.Context(), k8s.Path("/api/v1", "namespaces", namespace, "secrets", keys))
		if err == nil && k8s.Ours(secret) {
			err = client.Delete(r.Through(), k8s.Path("/api/v1", "namespaces", namespace, "secrets", keys))
		}
		if err == nil {
			r.Say("The backups stay in the bucket, and the namespace “%s” in the cluster.", namespace)
		}
		return err
	case "wait":
		manifest, _ := r.Held.(string)
		if manifest == "" {
			if manifest, err = chart.Manifest(r.Context(), client); err != nil {
				return err
			}
		}
		return k8scharts.Ready(r, client, manifest, namespace)
	case "storage":
		return v.reaches(r)
	}
	t, err := k8stargets.Find(r.Call, r.DB, p.Target)
	if err != nil {
		return errors.New("the storage for backups is gone")
	}
	r.Hide(t.Secret)
	if step == "keys" {
		if err := chart.Space(r.Through(), client); err != nil {
			return err
		}
		_, err := client.WriteSecret(r.Through(), t.VeleroKeys())
		return err
	}
	manifest, err := chart.Put(r, client, values(t, cl))
	r.Held = manifest
	return err
}

var slowest, pause = 3 * time.Minute, 5 * time.Second

// reaches waits until Velero says whether it can use the storage.
func (v *velero) reaches(r *k8sruns.Run) error {
	var last string
	err := r.Until(slowest, pause, "Velero did not say whether it reaches the storage", func() (bool, error) {
		o, err := v.find(r.Context(), path("backupstoragelocations", "default"))
		if err != nil {
			return false, err
		}
		last = k8s.Text(o, "status", "phase")
		if last == "Unavailable" {
			return false, fmt.Errorf("Velero runs, but it cannot use the storage: %s", k8s.Text(o, "status", "message"))
		}
		return last == "Available", nil
	})
	if err != nil && last == "" && r.Check() == nil {
		r.Warn("%s. Look at the state of the storage on the page of the backups.", err)
		return nil
	}
	return err
}

// ended notes how the run went.
func ended(r *k8sruns.Run, status string) {
	var p job
	err := r.Plan(&p)
	if err == nil {
		switch {
		case status == k8sruns.Done && p.Op == "uninstall":
			_, err = r.DB.Exec(r.Late(), `DELETE FROM k8s_velero_settings WHERE operation_id = $1`, r.ID)
		case status == k8sruns.Done:
			_, err = r.DB.Exec(r.Late(), `UPDATE k8s_velero_settings SET status = 'installed', error = NULL, updated_at = now() WHERE operation_id = $1`, r.ID)
		default:
			_, err = r.DB.Exec(r.Late(), `UPDATE k8s_velero_settings SET status = 'failed', error = (SELECT error FROM k8s_runs WHERE id = $1), updated_at = now() WHERE operation_id = $1`, r.ID)
		}
	}
	if err != nil {
		r.Log.Error("cannot store how the installation of Velero ended", "run", r.ID, "error", err)
	}
}
