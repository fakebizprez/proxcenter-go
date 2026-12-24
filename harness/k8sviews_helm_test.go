package harness

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func init() {
	kvAdd(map[string][]Step{"k8sviews-helm": kvHelm(), "k8sviews-helm-revision": kvHelmRevision(), "k8sviews-helm-progress": kvHelmProgress()})
}

// kvRelease stores a revision as Helm does: JSON, zipped, in base64, in a Secret.
func kvRelease(k *Kube, ns, name string, revision int, status string, release obj, labels obj) {
	release = kvMerge(obj{"name": name, "namespace": ns, "version": revision}, release)
	if release["info"] == nil {
		release["info"] = obj{"status": status, "first_deployed": "2026-01-01T00:00:00Z", "last_deployed": fmt.Sprintf("2026-01-0%dT00:00:00.123456789+01:00", revision), "description": "Install complete"}
	}
	raw, err := json.Marshal(release)
	if err != nil {
		panic(err)
	}
	var zipped bytes.Buffer
	z := gzip.NewWriter(&zipped)
	_, _ = z.Write(raw)
	_ = z.Close()
	b64 := base64.StdEncoding.EncodeToString
	kvReleaseSecret(k, ns, name, revision, status, b64([]byte(b64(zipped.Bytes()))), labels)
}

func kvReleaseSecret(k *Kube, ns, name string, revision int, status, data string, labels obj) {
	k.Put(fmt.Sprintf("/api/v1/namespaces/%s/secrets/sh.helm.release.v1.%s.v%d", ns, name, revision), obj{"type": "helm.sh/release.v1", "data": obj{"release": data},
		"metadata": obj{"labels": kvMerge(obj{"owner": "helm", "name": name, "status": status, "version": fmt.Sprint(revision)}, labels)}})
}

func kvChart(name, version string, values obj) obj {
	return obj{"metadata": obj{"name": name, "version": version, "appVersion": "9.1"}, "values": values}
}

const kvManifest = `---
# Source: web/templates/secret.yaml
apiVersion: v1
kind: Secret
metadata:
  name: web
data:
  password: aHVudGVyMg==
  empty: ""
stringData:
  plain: 'hunter2'
---
# Source: web/templates/config.yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: web
data:
  app.ini: |
    [db]
    password = hunter2
binaryData:
  blob: aHVudGVyMg==
---
# Source: web/templates/deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  labels:
    app.kubernetes.io/instance: web # the release
spec:
  replicas: 2
  template:
    spec:
      containers:
        - name: web
          image: "registry.example.test/web:1.4"
          args:
            - --db
            - s3cr3t-value
          env:
            - name: PASSWORD
              value: "hunter2"
            - name: NUMBER
              value: 5
            - name: FROM
              valueFrom:
                secretKeyRef:
                  name: db
                  key: password
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: data
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: db
  namespace: shop
spec:
  volumeClaimTemplates:
    - metadata:
        name: files
---
apiVersion: v1
kind: Service
metadata:
  name: web
---
apiVersion: v1
kind: Service
metadata:
  name: elsewhere
  namespace: side
`

func kvHelmObjects(k *Kube) {
	defaults := obj{"replicas": 1, "auth": obj{"password": "", "existingSecret": "x", "enabled": true}, "image": obj{"tag": "1.0", "pullPolicy": "Always"}, "gone": "x", "nothing": nil, "list": list{1, "two"}}
	config := obj{"auth": obj{"password": "s3cr3t-value", "enabled": false}, "gone": nil, "image": obj{"tag": "1.4"}, "env": list{obj{"name": "A", "value": "from-env"}}, "url": "postgres://app:pass@db.example.test/x", "zone": "y", "count": 1.50, "added": obj{"b": 1, "a": "on"}}
	kvRelease(k, "shop", "web", 1, "superseded", obj{"chart": kvChart("web", "1.0.0", defaults), "manifest": kvManifest}, nil)
	kvRelease(k, "shop", "web", 2, "deployed", obj{"chart": kvChart("web", "1.1.0", defaults), "config": config, "manifest": kvManifest,
		"info":  obj{"status": "deployed", "last_deployed": "2026-01-02T00:00:00Z", "description": "Upgrade complete", "notes": "Hello.\nThe admin password: abcd1234 and token=\"zzzzzz\", key: abc\nUse s3cr3t-value to sign in."},
		"hooks": list{obj{"name": "migrate", "kind": "Job", "events": list{"pre-upgrade", "pre-install"}, "manifest": "password: x"}, obj{}}}, obj{"helm.toolkit.fluxcd.io/name": "web"})
	kvRelease(k, "shop", "old", 1, "pending-install", obj{"info": obj{}, "config": obj{}, "manifest": "a: {"}, nil)
	kvReleaseSecret(k, "shop", "broken", 1, "odd", "bm90IGJhc2U2NA==", nil)
	kvRelease(k, "side", "db", 10, "failed", obj{"chart": kvChart("postgres", "16.0.0", nil), "info": obj{"status": "failed", "description": "timed out", "last_deployed": ""}}, nil)
	kvRelease(k, "side", "db", 9, "superseded", obj{"chart": kvChart("postgres", "15.0.0", nil)}, nil)
	kvRelease(k, "side", "Bad_Name", 1, "deployed", obj{}, nil)
	kvRelease(k, "side", "liar", 1, "deployed", obj{"name": "other"}, nil)
	k.Put("/api/v1/namespaces/side/secrets/not-helm", obj{"type": "Opaque", "metadata": obj{"labels": obj{"owner": "helm", "name": "x", "version": "1"}}})
}

func kvHelm() []Step {
	const at = kbOne + "/helm/releases"
	const web = at + "/shop/web"
	steps := append(kbStage(kvUsers...), kvRefused("releases", at, 200)...)
	steps[len(steps)-1].Before = tnBoth(tnTokens("reads: k8s:read", "else: vms:read"), kbOn(kvHelmObjects))
	steps[len(steps)-1] = steps[len(steps)-1].tnBut("kube reads", "Go asks for the releases in the namespaces of the project only. Node lists all and hides the others, so a full page of those can hide the member's own.")
	steps = append(steps, tnGet("releases", "viewer", at, 200).tnBut("kube reads", "Node has read the releases of other projects for the member before."), tnGet("releases again, from memory", "viewer", at, 200),
		tnGet("releases, one changed", "viewer", at, 200).tnBefore(kbOn(func(k *Kube) {
			kvRelease(k, "shop", "web", 3, "failed", obj{"chart": kvChart("web", "1.2.0", nil)}, nil)
		})))
	steps = append(steps, kvTokens("releases", at)...)
	steps = append(steps, kvRefused("history", web, 200)...)
	steps = append(steps, kvTokens("history", web)...)
	return append(steps,
		tnGet("history of one Flux carries", "viewer", web, 200).tnBefore(kbOn(func(k *Kube) { k.Drop("/api/v1/namespaces/shop/secrets/sh.helm.release.v1.web.v3") })),
		tnGet("history of one that cannot be read", "viewer", at+"/shop/broken", 200),
		tnGet("history of a member's neighbour", "member", at+"/side/db", 403),
		tnGet("history of one that is gone", "viewer", at+"/shop/none", 404),
		tnGet("history of a name that cannot be one", "viewer", at+"/shop/A_b", 400),
		tnGet("history of a namespace that cannot be one", "viewer", at+"/SHOP/web", 400),
		tnGet("history of an unknown cluster", "admin", kbPath+"/none/helm/releases/shop/web", 404),
		tnGet("the cluster refuses the list", "viewer", at, 403).tnBefore(kbRefuse("GET /api/v1/secrets", 403)),
		tnGet("the cluster refuses the history", "viewer", web, 502).tnBefore(kbRefuse("GET /api/v1/namespaces/shop/secrets", 401)),
		tnGet("the cluster is down", "viewer", at, 502).tnBefore(kvDown(true)),
	)
}

func kvHelmRevision() []Step {
	const at = kbOne + "/helm/releases"
	const web, source = at + "/shop/web/revisions/2", at + "/shop/web/source"
	steps := append(kbStage(kvUsers...), kvRefused("revision", web, 200)...)
	steps[len(steps)-1].Before = tnBoth(tnTokens("reads: k8s:read", "else: vms:read"), kbOn(kvHelmObjects))
	steps = append(steps, kvTokens("revision", web)...)
	steps = append(steps,
		tnGet("revision without values", "viewer", at+"/shop/web/revisions/1", 200),
		tnGet("revision with a manifest that cannot be read", "viewer", at+"/shop/old/revisions/1", 200),
		tnGet("revision that is no release", "viewer", at+"/shop/broken/revisions/1", 502),
		tnGet("revision of another release", "viewer", at+"/side/liar/revisions/1", 404),
		tnGet("revision of a member's neighbour", "member", at+"/side/db/revisions/10", 403),
		tnGet("revision that is gone", "viewer", at+"/shop/web/revisions/7", 404),
		tnGet("revision zero", "viewer", at+"/shop/web/revisions/0", 400),
		tnGet("revision that is no number", "viewer", at+"/shop/web/revisions/two", 400),
	)
	steps = append(steps, kvRefused("source", source, 200)...)
	steps = append(steps, kvTokens("source", source)...)
	record := func(chart string) func(testing.TB, *Side) {
		return tnSQL(`DELETE FROM k8s_helm_release_sources`, `INSERT INTO k8s_helm_release_sources (id, tenant_id, cluster_id, namespace, release, source_type, repo, chart, updated_by, updated_at)
			VALUES ('src', 'default', '{{cluster}}', 'shop', 'web', 'artifacthub', 'team', '`+chart+`', 'admin', '2026-01-01')`)
	}
	return append(steps,
		tnGet("source that was recorded", "viewer", source, 200).tnBefore(record("web")),
		tnGet("source of another chart", "viewer", source, 200).tnBefore(record("other")),
		tnGet("source of one without values", "viewer", at+"/side/db/source", 200),
		tnGet("source of one that cannot be read", "viewer", at+"/shop/broken/source", 502),
		tnGet("source of a member's neighbour", "member", at+"/side/db/source", 403),
		tnGet("source of one that is gone", "viewer", at+"/shop/none/source", 404),
		tnGet("source of a name that cannot be one", "viewer", at+"/shop/A_b/source", 400),
		tnGet("the cluster refuses", "viewer", web, 403).tnBefore(kbRefuse("GET /api/v1/namespaces/shop/secrets/*", 403)),
		tnGet("the cluster is down", "viewer", source, 502).tnBefore(kvDown(true)),
	)
}

func kvProgressObjects(k *Kube) {
	kvHelmObjects(k)
	pod := func(name string, labels, spec, status obj) {
		k.Put("/api/v1/namespaces/shop/pods/"+name, obj{"metadata": obj{"labels": labels}, "spec": spec, "status": status})
	}
	mine := obj{"app.kubernetes.io/instance": "web"}
	pod("labelled", mine, obj{"containers": list{obj{}, obj{}}}, obj{"phase": "Running", "containerStatuses": list{obj{"ready": true}, obj{"ready": false, "state": obj{"waiting": obj{"reason": "CrashLoopBackOff"}}}}})
	pod("db-0", nil, obj{"containers": list{obj{}}}, obj{"conditions": list{obj{"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}}})
	pod("web-other", obj{"app.kubernetes.io/instance": "other"}, nil, nil)
	pod("webby-1", nil, nil, nil)
	claim := func(name string, labels obj, more obj) {
		k.Put("/api/v1/namespaces/shop/persistentvolumeclaims/"+name, kvMerge(obj{"metadata": obj{"labels": labels}}, more))
	}
	claim("files-db-0", nil, obj{"spec": obj{"storageClassName": "fast", "resources": obj{"requests": obj{"storage": "5Gi"}}}, "status": obj{"phase": "Pending"}})
	claim("files-db-x", nil, obj{})
	claim("by-label", mine, obj{})
	k.Put("/api/v1/persistentvolumes/pv-files", obj{"spec": obj{"capacity": obj{"storage": "5Gi"}, "claimRef": obj{"namespace": "shop", "name": "files-db-0"}, "csi": obj{"driver": "csi.proxmox.sinextra.dev", "volumeHandle": "lab/pve2/ceph/vm-9999-pvc-2"}}})
	k.Put("/api/v1/persistentvolumes/pv-odd", obj{"spec": obj{"claimRef": obj{"namespace": "shop", "name": "by-label"}, "csi": obj{"driver": "csi.proxmox.sinextra.dev", "volumeHandle": "lab/pve2;reboot/ceph/x"}}})
	k.Put("/apis/storage.k8s.io/v1/csidrivers/csi.proxmox.sinextra.dev", obj{})
	k.Put("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/ipaddresspools.metallb.io", obj{})
	service := func(name string, labels, spec, status obj) {
		k.Put("/api/v1/namespaces/shop/services/"+name, obj{"metadata": obj{"labels": labels}, "spec": spec, "status": status})
	}
	service("lb", mine, obj{"type": "LoadBalancer", "ports": list{obj{"port": 443}, obj{"port": 53, "protocol": "UDP"}}}, nil)
	service("lb-name", mine, obj{"type": "LoadBalancer"}, obj{"loadBalancer": obj{"ingress": list{obj{"hostname": "lb.example.test"}}}})
	service("plain", mine, obj{"type": "ClusterIP"}, nil)
	event := func(name string, age time.Duration, of obj, more obj) {
		k.Put("/api/v1/namespaces/shop/events/"+name, kvMerge(obj{"involvedObject": of, "lastTimestamp": kvAgo(age), "reason": name}, more))
	}
	event("p1", 1*time.Minute, obj{"name": "labelled", "namespace": "shop"}, obj{"type": "Warning", "message": "é" + string(bytes.Repeat([]byte("0123456789"), 60))})
	event("p2", 2*time.Minute, obj{"name": "files-db-0"}, obj{"type": "Odd"})
	event("p3", 3*time.Minute, obj{"name": "web-anything", "namespace": "shop"}, nil)
	event("p4", 4*time.Minute, obj{"name": "web", "namespace": "side"}, nil)
	event("p5", 5*time.Minute, obj{"name": "stranger", "namespace": "shop"}, nil)
	for i := range 8 {
		event(fmt.Sprintf("q%d", i), time.Duration(10+i)*time.Minute, obj{"name": "db", "namespace": "shop"}, nil)
	}
}

func kvHelmProgress() []Step {
	const at = kbOne + "/helm/releases/shop/"
	const progress, proxmox = at + "web/progress", at + "web/proxmox"
	steps := append(kbStage(kvUsers...), kvRefused("progress", progress, 200)...)
	steps[len(steps)-1].Before = tnBoth(tnTokens("reads: k8s:read", "else: vms:read"), kbOn(kvProgressObjects))
	steps = append(steps, kvTokens("progress", progress)...)
	steps = append(steps,
		tnGet("progress of a release nobody wrote yet", "viewer", at+"new/progress", 200),
		tnGet("progress of a member's neighbour", "member", kbOne+"/helm/releases/side/db/progress", 403),
		tnGet("progress of a name that cannot be one", "viewer", at+"A_b/progress", 400),
	)
	steps = append(steps, kvRefused("Proxmox", proxmox, 200)...)
	steps = append(steps, kvTokens("Proxmox", proxmox)...)
	return append(steps,
		tnGet("Proxmox with what ProxCenter installed", "viewer", proxmox, 200).tnBefore(tnSQL(`INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, updated_by, updated_at) VALUES
			('b1', 'default', '{{cluster}}', 'csi', 'installed', 'admin', '2026-01-01'), ('b2', 'default', '{{cluster}}', 'metallb', 'pending', 'admin', '2026-01-01')`)),
		tnGet("Proxmox of a member's neighbour", "member", kbOne+"/helm/releases/side/db/proxmox", 403),
		tnGet("Proxmox of a name that cannot be one", "viewer", at+"A_b/proxmox", 400),
		tnGet("Proxmox, the cluster refuses the nodes", "viewer", proxmox, 502).tnBefore(kbRefuse("GET /api/v1/nodes", 403)),
		tnGet("progress without the events", "viewer", progress, 200).tnBefore(kbRefuse("GET /api/v1/namespaces/shop/events", 403)),
		tnGet("progress without the release", "viewer", progress, 200).tnBefore(kbRefuse("GET /api/v1/namespaces/shop/secrets", 403)),
		tnGet("the cluster is down", "viewer", progress, 502).tnBefore(kvDown(true)),
	)
}
