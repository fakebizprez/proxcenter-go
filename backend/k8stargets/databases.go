package k8stargets

import (
	"encoding/base64"
	"net"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// databaseKeys is the Secret with the keys, in each namespace with databases.
const databaseKeys = "store"

// DatabaseKeys is the Secret from which the backup plugin of databases reads its keys.
func (t *Target) DatabaseKeys(namespace string) k8s.Object {
	data := k8s.Object{}
	for key, value := range map[string]string{"ACCESS_KEY_ID": t.AccessKey, "SECRET_ACCESS_KEY": t.Secret, "REGION": t.region()} {
		data[key] = base64.StdEncoding.EncodeToString([]byte(value))
	}
	return k8s.Object{"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": k8s.Object{"name": databaseKeys, "namespace": namespace, "labels": k8s.Object{k8s.ManagedBy: "proxcenter"}}, "data": data}
}

// toDatabases gives the databases of a cluster new keys, in each namespace that has some.
// Where there are none yet, a work is about to write them. It waits for this change of
// the target, and then takes the new ones.
func (t *Target) toDatabases(c *api.Call, cl *k8s.Cluster, client *k8s.Client) (none bool, err error) {
	ctx := c.Context()
	rows, err := c.DB.Query(ctx, `SELECT s.namespace FROM database_spaces s JOIN database_platforms p ON p.id = s.platform_id WHERE p.target_id = $1 AND s.cluster_id = $2 ORDER BY s.namespace`, t.ID, cl.ID)
	if err != nil {
		return false, err
	}
	spaces, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, err
	}
	none = true
	for _, space := range spaces {
		_, wrong := client.Get(ctx, k8s.Path("/api/v1/namespaces", space, "secrets", databaseKeys))
		if k8s.IsNotFound(wrong) {
			continue
		}
		if wrong == nil {
			_, wrong = client.WriteSecret(ctx, t.DatabaseKeys(space))
		}
		if none = false; wrong != nil {
			err = wrong // the others get theirs all the same
		}
	}
	return none, err
}

// DatabasePlace is where a database writes its backups and its log: a folder below that
// of the target, and how to reach it. It names no key.
func (t *Target) DatabasePlace(folder string) k8s.Object {
	scheme := "https://"
	if t.Insecure {
		scheme = "http://"
	}
	key := func(name string) k8s.Object { return k8s.Object{"name": databaseKeys, "key": name} }
	return k8s.Object{
		"destinationPath": "s3://" + t.Bucket + "/" + t.Inside(folder), "endpointURL": scheme + t.Endpoint, "s3AddressingStyle": "path",
		"s3Credentials": k8s.Object{"accessKeyId": key("ACCESS_KEY_ID"), "secretAccessKey": key("SECRET_ACCESS_KEY"), "region": key("REGION")},
		"wal":           k8s.Object{"compression": "gzip"}, "data": k8s.Object{"compression": "gzip"},
	}
}

// Place returns the host of a target and its port.
func (t *Target) Place() (host string, port int) {
	port = 443
	if t.Insecure {
		port = 80
	}
	host, text, err := net.SplitHostPort(t.Endpoint)
	if err != nil {
		return t.Endpoint, port
	}
	if n, err := strconv.Atoi(text); err == nil {
		port = n
	}
	return host, port
}
