// Package k8setcd shows the snapshots of etcd, the database of a Kubernetes
// cluster, for clusters that ProxCenter made with k3s or RKE2.
//
// The settings, snapshots on demand, restores and rebuilds are up to the
// orchestrator, so those routes are still with Node. Without an orchestrator no
// operation runs and no rebuild is possible, and Node says the same.
//
// Intended differences from Node:
//
//   - The rights to see, restore and delete backups must hold everywhere. Node
//     takes a grant on any one object.
//   - A bucket whose answer is no list counts as a bad answer. Node shows no
//     snapshots.
package k8setcd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8stargets"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the route.
func Register(k *api.Kit) {
	k.Path("/api/v1/k8s/clusters/{id}/etcd", map[string]api.Route{"GET": {Do: show}, "PUT": {InNode: true}})
}

type settings struct {
	Cron    string         `json:"scheduleCron"`
	Kept    int            `json:"retention"`
	KeptS3  int            `json:"s3Retention"`
	Target  map[string]any `json:"target"`
	Changed web.Time       `json:"updatedAt"`

	target *string
}

func settingsOf(c *api.Call, cluster string) (*settings, error) {
	var s settings
	err := c.DB.QueryRow(c.Context(), `SELECT schedule_cron, retention, s3_retention, target_id, updated_at FROM k8s_etcd_settings WHERE cluster_id = $1`, cluster).
		Scan(&s.Cron, &s.Kept, &s.KeptS3, &s.target, &s.Changed.Time)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if s.target != nil {
		t, err := k8stargets.Named(c.Context(), c.DB, *s.target)
		if err != nil {
			return nil, err
		}
		s.Target = t.Shown()
	}
	return &s, nil
}

func show(c *api.Call) error {
	id := c.Param("id")
	if err := k8s.Can(c, k8s.View, id); err != nil {
		return err
	}
	if err := k8s.Can(c, "backup.view", id); err != nil {
		return err
	}
	cl, err := k8s.Load(c, id)
	if err != nil {
		return err
	}
	may := func(permission string) bool {
		return k8s.Can(c, k8s.Manage, id) == nil && k8s.Can(c, permission, id) == nil
	}
	out := map[string]any{
		"name": cl.Name, "distro": cl.Distro, "defaults": map[string]any{"scheduleCron": "0 */12 * * *", "retention": 5, "s3Retention": 10},
		"schedules": []string{"0 */6 * * *", "0 */12 * * *", "0 0 * * *"},
		"canManage": may(k8s.Manage), "canRestore": may("backup.restore"), "canDelete": may("backup.delete"),
	}
	c.W.Header().Set("Cache-Control", "no-store")
	switch {
	case cl.Source != "deployed" || cl.Run == nil || *cl.Run == "":
		out["supported"], out["reason"] = false, "imported"
		return c.JSON(http.StatusOK, out)
	case cl.Distro != "k3s" && cl.Distro != "rke2":
		out["supported"], out["reason"] = false, "distro"
		return c.JSON(http.StatusOK, out)
	}
	s, err := settingsOf(c, id)
	if err != nil {
		return err
	}
	for key, value := range map[string]any{"supported": true, "settings": s, "operation": nil, "busy": false, "firstServer": nil, "snapshots": nil, "snapshotsError": nil,
		"s3Snapshots": nil, "s3Error": nil, "rebuild": map[string]any{"allowed": false, "nodes": []any{}}} {
		out[key] = value
	}
	all, failed := snapshots(c.Context(), cl)
	if failed == nil {
		out["snapshots"] = all
		return c.JSON(http.StatusOK, out)
	}
	out["snapshotsError"] = k8s.Code(failed)
	if s != nil && s.target != nil {
		// What is in the bucket is all that is left to restore.
		all, code, err := stored(c, cl, *s.target)
		if err != nil {
			return err
		}
		if code != "" {
			out["s3Error"] = code
		} else {
			out["s3Snapshots"] = all
		}
	}
	return c.JSON(http.StatusOK, out)
}

type snapshot struct {
	ID       string `json:"id"`
	Name     string `json:"name"` // what a restore names
	Node     string `json:"node"`
	Location string `json:"location"` // s3 or local
	Size     any    `json:"size"`
	Created  any    `json:"createdAt"`
	Ready    bool   `json:"ready"`
	Error    any    `json:"error"`
}

func newestFirst(all []snapshot) []snapshot {
	slices.SortStableFunc(all, func(a, b snapshot) int {
		first, _ := a.Created.(string)
		second, _ := b.Created.(string)
		if n := loose.Compare(second, first); n != 0 {
			return n
		}
		return loose.Compare(a.Name, b.Name)
	})
	return all
}

// snapshots returns what the servers of a cluster recorded.
func snapshots(ctx context.Context, cl *k8s.Cluster) ([]snapshot, error) {
	client, err := cl.Client()
	if err != nil {
		return nil, err
	}
	list, err := client.List(ctx, "/apis/k3s.cattle.io/v1/etcdsnapshotfiles", url.Values{"limit": {"500"}})
	if err != nil {
		return nil, err
	}
	out := []snapshot{}
	for _, o := range list.Items {
		if s := snapshotOf(o); s.ID != "" && s.Name != "" {
			out = append(out, s)
		}
	}
	return newestFirst(out), nil
}

func snapshotOf(o any) snapshot {
	s := snapshot{ID: k8s.Name(o), Name: k8s.String(o, "spec", "snapshotName"), Node: k8s.String(o, "spec", "nodeName"), Location: "local",
		Created: k8s.At(o, "status", "creationTime"), Ready: k8s.At(o, "status", "readyToUse") != false, Error: k8s.At(o, "status", "error", "message")}
	if k8s.At(o, "spec", "s3") != nil {
		s.Location = "s3"
	}
	if s.Created == nil {
		s.Created = k8s.At(o, "metadata", "creationTimestamp")
	}
	switch size := k8s.At(o, "status", "size").(type) {
	case json.Number:
		s.Size = size
	case string:
		if n, ok := k8s.Quantity(size); ok {
			s.Size = n
		}
	}
	return s
}

var file = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

// stored returns the snapshots in the folder of a cluster in its bucket, or why
// they cannot be read. Folders in it hold data about them.
func stored(c *api.Call, cl *k8s.Cluster, target string) ([]snapshot, string, error) {
	t, err := k8stargets.Find(c, c.DB, target)
	if r, ok := errors.AsType[*api.Refusal](err); ok && r.Status == http.StatusNotFound {
		return nil, "target_not_found", nil
	}
	if err != nil {
		return nil, "", err
	}
	folder := t.ClusterFolder(cl) + "/"
	objects, code, err := t.Objects(c, folder)
	out := []snapshot{}
	for _, o := range objects {
		if name := strings.TrimPrefix(o.Key, folder); file.MatchString(name) {
			s := snapshot{ID: "s3obj-" + name, Name: name, Location: "s3", Size: o.Size, Ready: true}
			if o.Modified != "" {
				s.Created = o.Modified
			}
			out = append(out, s)
		}
	}
	return newestFirst(out), code, err
}
