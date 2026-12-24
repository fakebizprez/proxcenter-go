package harness

import (
	"net/http"
	"strings"
	"testing"
)

func init() { kvAdd(map[string][]Step{"k8sviews-etcd": kvEtcd()}) }

// kvListing is what a store with a list of files says after its status.
type kvListing struct {
	*kbS3
	folder string
}

func (b kvListing) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.kbS3.ServeHTTP(w, r)
	file := func(name, size string) string {
		return "<Contents><Key>" + b.folder + "/" + name + "</Key><LastModified>2026-01-0" + size[:1] + "T00:00:00.000Z</LastModified><ETag>&quot;x&quot;</ETag><Size>" + size + "</Size></Contents>"
	}
	_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>backups</Name><IsTruncated>true</IsTruncated>` +
		file("etcd-snapshot-n1-1.zip", "100") + file("etcd-snapshot-n2-2", "200") + file(".metadata/etcd-snapshot-n2-2", "3") + file("a&amp;b", "4") + `</ListBucketResult>`))
}

// kvBucket starts a store that lists the snapshots of the cluster and has the
// cluster send its own there.
func kvBucket(t testing.TB, s *Side) {
	id := s.variables["cluster"]
	b := &kbS3{status: 200}
	server, _, _, _ := lanServer(t, kvListing{b, "lab/lab-" + id[len(id)-8:]})
	kbStores.Store(s, b)
	host := strings.TrimPrefix(server.URL, "https://")
	s.AddStandIn("s3", host, func() []string {
		b.mu.Lock()
		defer b.mu.Unlock()
		out := b.calls
		b.calls = nil
		return out
	})
	s.mask.hide("-"+id[len(id)-8:], "-<end of the cluster>")
	tnSQL(kvTarget, `UPDATE backup_targets SET endpoint = '`+host+`'`,
		`INSERT INTO k8s_etcd_settings (cluster_id, tenant_id, target_id, schedule_cron, retention, s3_retention, updated_at) VALUES ('{{cluster}}', 'default', 't1', '0 3 * * *', 5, 7, '2026-01-02')`)(t, s)
}

func kvEtcd() []Step {
	const at = kbOne + "/etcd"
	const kind = "/apis/k3s.cattle.io/v1"
	steps := append(kbStage(kvUsers...), kvRefused("etcd", at, 403)...)
	deployed := `UPDATE kubernetes_clusters SET source = 'deployed', distro = 'k3s', provisioning_run_id = 'run-1' WHERE id = '{{cluster}}'`
	snapshot := func(k *Kube, name string, spec, status obj) {
		k.Put(kind+"/etcdsnapshotfiles/"+name, obj{"spec": kvMerge(obj{"snapshotName": "etcd-" + name, "nodeName": "n1", "location": "file:///x"}, spec), "status": status})
	}
	return append(steps,
		tnGet("etcd: who sees no backups", "viewer", at, 403),
		tnGet("etcd: who keeps backups", "nobody", at, 200).tnBefore(kvBackupUsers),
		tnGet("etcd: who sees the backups of one connection", "elsewhere", at, 200).tnBut("status", kvHeld, "body", kvHeld, "headers.Cache-Control", kvHeld),
		tnGet("etcd of an unknown cluster", "admin", kbPath+"/none/etcd", 404),
		tnGet("etcd of a cluster with other software", "admin", at, 200).tnBefore(tnSQL(deployed, `UPDATE kubernetes_clusters SET distro = 'talos'`)),
		tnGet("a cluster without the kind", "admin", at, 200).tnBefore(tnSQL(deployed)),
		tnGet("a cluster without snapshots", "admin", at, 200).tnBefore(kbOn(func(k *Kube) { k.Serve(kind) })),
		tnGet("snapshots", "admin", at, 200).tnBefore(kbOn(func(k *Kube) {
			snapshot(k, "one", nil, obj{"size": "247124k", "creationTime": "2026-01-02T00:00:00Z", "readyToUse": true})
			snapshot(k, "two", obj{"s3": obj{"bucket": "x"}, "nodeName": "s3"}, obj{"size": 2048, "creationTime": "2026-01-03T00:00:00Z", "readyToUse": false, "error": obj{"message": "no space"}})
			snapshot(k, "three", nil, nil)
			snapshot(k, "four", nil, obj{"size": "large"})
			snapshot(k, "five", obj{"snapshotName": ""}, nil)
		})),
		tnGet("snapshots with settings", "nobody", at, 200).tnBefore(kvBucket),
		tnGet("the cluster refuses, and the bucket answers", "admin", at, 200).tnBefore(kbRefuse("GET "+kind+"/etcdsnapshotfiles", 403)),
		tnGet("the cluster is down, and the bucket answers", "admin", at, 200).tnBefore(kvDown(true)),
		tnGet("wrong keys of the bucket", "admin", at, 200).tnBefore(kbS3Says(403)),
		tnGet("no bucket", "admin", at, 200).tnBefore(kbS3Says(404)),
		tnGet("a certificate nobody knows", "admin", at, 200).tnBefore(tnSQL(`UPDATE backup_targets SET skip_tls_verify = false`)).tnBut("body.s3Error", "Go says that the certificate is the reason. Node does not know this one and says unreachable."),
		tnGet("a bucket on this machine", "admin", at, 200).tnBefore(tnSQL(`UPDATE backup_targets SET endpoint = '127.0.0.1:1'`)),
		tnGet("settings without a bucket", "admin", at, 200).tnBefore(tnSQL(`UPDATE k8s_etcd_settings SET target_id = NULL`)),
	)
}
