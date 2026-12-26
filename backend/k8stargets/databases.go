package k8stargets

import (
	"encoding/base64"
	"net"
	"strconv"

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
