package k8stargets

import (
	"context"
	"net/http"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// ClusterFolder is where a cluster writes in a target. The end of its id keeps a
// new cluster with an old name away from backups it cannot use.
func (t *Target) ClusterFolder(cl *k8s.Cluster) string {
	return t.Inside(cl.Name + "-" + cl.ID[max(0, len(cl.ID)-8):])
}

// Inside returns the way to a folder in the bucket, below that of the target.
func (t *Target) Inside(folder string) string {
	if t.Folder != "" {
		return t.Folder + "/" + folder
	}
	return folder
}

type outcome struct {
	Updated []string `json:"updated"`
	Failed  []string `json:"failed"`
}

// spread writes a changed target into every cluster that uses it. A cluster that
// fails is named, so that someone can do it again.
func spread(c *api.Call, t *Target) (*outcome, error) {
	out := &outcome{[]string{}, []string{}}
	type use struct {
		Cluster   string
		Retention int
	}
	in := func(query string) ([]use, error) {
		rows, err := c.DB.Query(c.Context(), query, t.ID, c.Caller.Tenant)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, pgx.RowToStructByPos[use])
	}
	snapshots, err := in(`SELECT s.cluster_id, s.s3_retention FROM k8s_etcd_settings s JOIN kubernetes_clusters k ON k.id = s.cluster_id WHERE s.target_id = $1 AND s.tenant_id = $2 ORDER BY k.name, k.id`)
	if err != nil {
		return nil, err
	}
	veleros, err := in(`SELECT s.cluster_id, 0 FROM k8s_velero_settings s JOIN kubernetes_clusters k ON k.id = s.cluster_id WHERE s.target_id = $1 AND s.tenant_id = $2 ORDER BY k.name, k.id`)
	if err != nil {
		return nil, err
	}
	platforms, err := in(`SELECT p.cluster_id, 0 FROM database_platforms p JOIN kubernetes_clusters k ON k.id = p.cluster_id WHERE p.target_id = $1 AND k.tenant_id = $2
		AND EXISTS (SELECT FROM database_spaces s WHERE s.platform_id = p.id) ORDER BY k.name, k.id`)
	if err != nil {
		return nil, err
	}
	note := func(list *[]string, name string) {
		if !slices.Contains(*list, name) {
			*list = append(*list, name)
		}
	}
	each := func(uses []use, write func(*k8s.Cluster, *k8s.Client, use) (gone bool, err error)) error {
		for _, u := range uses {
			cl, err := k8s.Load(c, u.Cluster)
			if err == k8s.ErrNoCluster {
				continue
			}
			if err != nil {
				return err
			}
			client, err := cl.Client()
			gone := false
			if err == nil {
				gone, err = write(cl, client, u)
			}
			switch {
			case err != nil:
				note(&out.Failed, cl.Name)
			case !gone:
				note(&out.Updated, cl.Name)
			}
		}
		return nil
	}
	if err := each(snapshots, func(cl *k8s.Cluster, client *k8s.Client, u use) (bool, error) {
		_, err := client.WriteSecret(c.Context(), t.SnapshotSecret(cl, u.Retention))
		return false, err
	}); err != nil {
		return nil, err
	}
	if err := each(veleros, func(cl *k8s.Cluster, client *k8s.Client, _ use) (bool, error) { return t.toVelero(c, cl, client) }); err != nil {
		return nil, err
	}
	err = each(platforms, func(cl *k8s.Cluster, client *k8s.Client, _ use) (bool, error) { return t.toDatabases(c, cl, client) })
	return out, err
}

// SnapshotSecret is what the servers of a cluster read before every etcd
// snapshot, so they need no restart.
func (t *Target) SnapshotSecret(cl *k8s.Cluster, retention int) k8s.Object {
	return k8s.Object{"type": "etcd.k3s.cattle.io/s3-config-secret", "metadata": k8s.Object{"name": "pxc-etcd-s3", "namespace": "kube-system"}, "stringData": k8s.Object{
		"etcd-s3-endpoint": t.Endpoint, "etcd-s3-bucket": t.Bucket, "etcd-s3-folder": t.ClusterFolder(cl), "etcd-s3-region": t.region(),
		"etcd-s3-insecure": strconv.FormatBool(t.Insecure), "etcd-s3-skip-ssl-verify": strconv.FormatBool(t.SkipVerify),
		"etcd-s3-access-key": t.AccessKey, "etcd-s3-secret-key": t.Secret, "etcd-s3-retention": strconv.Itoa(retention),
	}}
}

const (
	veleroSpace  = "/api/v1/namespaces/velero"
	veleroSecret = "pxc-velero-s3"
)

// VeleroKeys is the Secret with the keys as Velero reads them.
func (t *Target) VeleroKeys() k8s.Object {
	return k8s.Object{"type": "Opaque", "metadata": k8s.Object{"name": veleroSecret, "namespace": "velero"},
		"stringData": k8s.Object{"cloud": "[default]\naws_access_key_id=" + t.AccessKey + "\naws_secret_access_key=" + t.Secret + "\n"}}
}

// VeleroPlace is where the Velero of a cluster writes: the folder in the bucket,
// and how to reach it.
func (t *Target) VeleroPlace(cl *k8s.Cluster) (prefix string, config map[string]any) {
	scheme := "https://"
	if t.Insecure {
		scheme = "http://"
	}
	config = map[string]any{"region": t.region(), "s3ForcePathStyle": "true", "s3Url": scheme + t.Endpoint}
	if t.SkipVerify && !t.Insecure {
		config["insecureSkipTLSVerify"] = "true"
	}
	return t.ClusterFolder(cl) + "/velero", config
}

// toVelero gives the Velero that ProxCenter installed its new keys and place. One
// that is gone is forgotten.
func (t *Target) toVelero(c *api.Call, cl *k8s.Cluster, client *k8s.Client) (gone bool, err error) {
	ctx := c.Context()
	ours, there, err := veleroOf(ctx, client)
	switch {
	case err != nil:
		return false, err
	case !there: // a run may be about to install it, and reads the target then
		_, err := c.DB.Exec(ctx, `DELETE FROM k8s_velero_settings WHERE cluster_id = $1 AND status <> 'installing'`, cl.ID)
		return true, err
	case !ours:
		return false, k8s.ErrNotOurs
	}
	// The members of a project read what is in its namespaces.
	var taken bool
	if err := c.DB.QueryRow(ctx, `SELECT EXISTS (SELECT FROM k8s_project_namespaces WHERE cluster_id = $1 AND namespace = 'velero')`, cl.ID).Scan(&taken); err != nil {
		return false, err
	}
	if taken {
		return false, k8s.ErrNotOurs
	}
	if _, err := client.WriteSecret(ctx, t.VeleroKeys()); err != nil {
		return false, err
	}
	prefix, config := t.VeleroPlace(cl)
	config["insecureSkipTLSVerify"] = strconv.FormatBool(t.SkipVerify && !t.Insecure) // a patch would keep the old one
	_, err = client.Send(ctx, http.MethodPatch, "/apis/velero.io/v1/namespaces/velero/backupstoragelocations/default",
		k8s.Object{"spec": k8s.Object{"objectStorage": k8s.Object{"bucket": t.Bucket, "prefix": prefix}, "config": config}}, k8s.MergePatch)
	return false, err
}

// veleroOf reports whether Velero is in a cluster, and whether ProxCenter put it
// there: then its secret is beside it.
func veleroOf(ctx context.Context, client *k8s.Client) (ours, there bool, err error) {
	if _, err := client.Get(ctx, "/apis/apps/v1/namespaces/velero/deployments/velero"); k8s.IsNotFound(err) {
		others, err := client.List(ctx, "/apis/apps/v1/deployments", map[string][]string{"labelSelector": {"app.kubernetes.io/name=velero"}, "limit": {"5"}})
		return false, len(others.Items) > 0, err
	} else if err != nil {
		return false, false, err
	}
	secret, err := client.Get(ctx, veleroSpace+"/secrets/"+veleroSecret)
	if err != nil && !k8s.IsNotFound(err) {
		return false, false, err
	}
	return k8s.Ours(secret), true, nil
}
