package harness

import (
	"fmt"
	"testing"
)

func init() { kvAdd(map[string][]Step{"k8sviews-topology": kvTopology()}) }

const kvOthers = "Go compares nodes with the guests of the tenant only. Node reads those of everyone on the cluster, and tells when one of them fits."

// kvWorkloads adds what makes a graph of a cluster difficult.
func kvWorkloads(k *Kube) {
	const core, apps, batch = "/api/v1/namespaces/shop/", "/apis/apps/v1/namespaces/shop/", "/apis/batch/v1/namespaces/shop/"
	uid := func(path string) any { return k.Get(path)["metadata"].(obj)["uid"] }
	by := func(kind, name, path string) list {
		return list{obj{"kind": "Other", "name": "x", "uid": "x"}, obj{"apiVersion": "v1", "kind": kind, "name": name, "uid": uid(path), "controller": true}}
	}
	pod := func(name string, labels obj, owner list, spec, status obj) {
		k.Put(core+"pods/"+name, obj{"metadata": obj{"labels": labels, "ownerReferences": owner}, "spec": spec, "status": status})
	}
	running := obj{"phase": "Running", "containerStatuses": list{obj{"name": "a", "ready": true, "restartCount": 2}}}
	waits := func(reason, message string) obj {
		return obj{"phase": "Pending", "initContainerStatuses": list{obj{"name": "i", "restartCount": 1, "state": obj{"waiting": obj{"reason": reason, "message": message}}}}}
	}
	job := func(name, created string, status obj) {
		k.Put(batch+"jobs/"+name, obj{"metadata": obj{"creationTimestamp": created, "ownerReferences": by("CronJob", "nightly", batch+"cronjobs/nightly")}, "spec": obj{"template": obj{"spec": obj{"volumes": list{obj{"configMap": obj{"name": "jobs"}}}}}}, "status": status})
	}
	job("nightly-1", "2026-01-01T00:00:00Z", obj{"succeeded": 1})
	job("nightly-3", "2026-01-03T00:00:00Z", obj{"completionTime": "2026-01-03T00:01:00Z", "failed": 1})
	job("nightly-2", "2026-01-02T00:00:00Z", obj{"succeeded": 1})
	job("nightly-4", "2026-01-04T00:00:00Z", obj{"active": 1})
	job("nightly-5", "2026-01-05T00:00:00Z", obj{"failed": 2})
	cron := k.Get(batch + "cronjobs/nightly")
	cron["status"] = obj{"active": list{obj{"kind": "Job", "name": "nightly-4", "uid": uid(batch + "jobs/nightly-4")}}}
	k.Put(batch+"cronjobs/nightly", cron)
	for i, phase := range []string{"Succeeded", "Failed", "Running"} {
		name := fmt.Sprint("nightly-", i+2)
		pod(name+"-abcde", obj{"part": "jobs"}, by("Job", name, batch+"jobs/"+name), obj{"nodeName": "worker-1"}, obj{"phase": phase})
	}
	k.Put(apps+"replicasets/alone", obj{"metadata": obj{"labels": obj{"app.kubernetes.io/instance": "alone-1", "app": "alone"}}, "spec": obj{"template": obj{"spec": obj{
		"initContainers": list{obj{"envFrom": list{obj{"configMapRef": obj{"name": "conf"}}, obj{"secretRef": obj{"name": "alone"}}}, "env": list{obj{"name": "A", "valueFrom": obj{"configMapKeyRef": obj{"name": "none", "key": "a"}}}}}},
		"volumes": list{obj{"projected": obj{"sources": list{obj{"configMap": obj{"name": "one"}}, obj{"secret": obj{"name": "projected"}}}}}, obj{"csi": obj{"nodePublishSecretRef": obj{"name": "csi"}}}, obj{"azureFile": obj{"secretName": "azure"}},
			obj{"rbd": obj{"secretRef": obj{"name": "rbd"}}}, obj{"persistentVolumeClaim": obj{"claimName": "waits"}}, obj{"persistentVolumeClaim": obj{"claimName": "none"}}, obj{"persistentVolumeClaim": obj{"claimName": "nfs"}}},
		"imagePullSecrets": list{obj{"name": "pull"}}}}}})
	k.Put(apps+"replicasets/unused", obj{})
	alone := by("ReplicaSet", "alone", apps+"replicasets/alone")
	pod("alone-a", obj{"part": "alone", "app": "web"}, alone, obj{"nodeName": "worker-1"}, running)
	pod("alone-b", obj{"part": "alone"}, alone, obj{"nodeName": "control-1"}, waits("CreateContainerConfigError", `secret "rbd" not found`))
	pod("db-0", obj{"app": "db"}, by("StatefulSet", "db", apps+"statefulsets/db"), obj{"volumes": list{obj{"persistentVolumeClaim": obj{"claimName": "data-db-0"}}}}, waits("PodInitializing", ""))
	k.Put("/api/v1/namespaces/kube-system/pods/proxy-a", obj{"metadata": obj{"ownerReferences": by("DaemonSet", "proxy", "/apis/apps/v1/namespaces/kube-system/daemonsets/proxy")},
		"spec": obj{"nodeName": "worker-1"}, "status": obj{"phase": "Pending", "conditions": list{obj{"type": "PodScheduled", "status": "False", "reason": "NoRoom"}}}})
	pod("static", obj{"part": "static"}, by("Node", "worker-1", "/api/v1/nodes/worker-1"), nil, obj{"phase": "Pending"})
	pod("evicted", nil, nil, nil, obj{"phase": "Failed", "reason": "Evicted"})
	pod("killed", nil, nil, nil, obj{"phase": "Running", "containerStatuses": list{obj{"name": "a", "ready": false, "state": obj{"terminated": obj{"reason": "OOMKilled"}}}}})
	pod("done", obj{"app.kubernetes.io/name": "tools"}, nil, nil, obj{"phase": "Succeeded"})

	service := func(name string, labels, selector obj) {
		k.Put(core+"services/"+name, obj{"metadata": obj{"labels": labels}, "spec": obj{"selector": selector}})
	}
	service("everything", nil, obj{"app": "web"})
	service("alone", nil, obj{"part": "alone"})
	service("jobs", obj{"app": "jobs"}, obj{"part": "jobs"})
	service("static", nil, obj{"part": "static"})
	service("nothing", nil, nil)
	service("nobody", nil, obj{"app": "nobody"})
	backend := func(name string) obj { return obj{"backend": obj{"service": obj{"name": name}}} }
	ingress := func(name string, labels obj, paths ...any) {
		k.Put("/apis/networking.k8s.io/v1/namespaces/shop/ingresses/"+name, obj{"metadata": obj{"labels": labels}, "spec": obj{"rules": list{obj{"host": "x"}, obj{"http": obj{"paths": paths}}}}})
	}
	ingress("two", nil, backend("web"), backend("alone"), backend("web"), backend("none"))
	ingress("labelled", obj{"app.kubernetes.io/name": "shop"}, backend("web"), obj{"backend": obj{"resource": obj{"kind": "Bucket", "name": "b"}}})
	ingress("nowhere", nil, backend("none"))
	k.Put(core+"configmaps/one", obj{"data": obj{"a": "1"}})
	k.Put(core+"configmaps/jobs", obj{})
	k.Put(core+"configmaps/unused", obj{"data": obj{"a": "1"}})

	claim := func(name string, spec, status obj) {
		k.Put(core+"persistentvolumeclaims/"+name, obj{"spec": spec, "status": status})
	}
	claim("waits", obj{"resources": obj{"requests": obj{"storage": "1Gi"}}}, obj{"phase": "Pending"})
	claim("data-db-0", obj{"volumeName": "pv-gone"}, obj{"phase": "Bound"})
	claim("nfs", obj{"volumeName": "pv-nfs", "storageClassName": "nfs"}, obj{"phase": "Bound"})
	k.Put("/api/v1/persistentvolumes/pv-nfs", obj{"spec": obj{"storageClassName": "nfs", "nfs": obj{"server": "x"}}, "status": obj{"phase": "Released"}})
	scaler := func(name string, target obj, status obj) {
		k.Put("/apis/autoscaling/v2/namespaces/shop/horizontalpodautoscalers/"+name, obj{"spec": obj{"scaleTargetRef": target, "maxReplicas": 3}, "status": status})
	}
	scaler("db", obj{"kind": "StatefulSet", "name": "db"}, obj{"conditions": list{obj{"type": "AbleToScale", "status": "True"}, obj{"type": "ScalingActive", "status": "False", "reason": "FailedGetScale"}}})
	scaler("gone", obj{"kind": "Deployment", "name": "gone"}, nil)
}

// kvIdentities gives the nodes something to be found by.
func kvIdentities(t testing.TB, s *Side) {
	kvMachines(t, s)
	const same = "11111111-2222-4333-8444-555555555555"
	config := func(at string, more obj) { s.PVE.Answer("GET /nodes/"+at+"/config", kvMerge(obj{"cores": 2}, more)) }
	config("pve1/qemu/100", obj{"smbios1": "uuid=AAAAAAAA-2222-4333-8444-555555555555,serial=x", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0", "ipconfig0": "gw=192.0.2.1,ip=192.0.2.90/24"})
	config("pve2/qemu/101", obj{"smbios1": "uuid=" + same, "net0": "virtio=BC:24:11:00:00:02", "ipconfig0": "ip=dhcp"})
	config("pve2/qemu/103", obj{"smbios1": "uuid=" + same})
	config("pve1/qemu/104", obj{"net1": "virtio=BC:24:11:00:00:03", "ipconfig1": "ip=192.0.2.91/24", "ipconfig2": "ip=192.0.2.92"})
	s.PVE.Answer("GET /nodes/pve2/qemu/105/config", PVERefusal{Status: 500, Message: "no such file"})
	config("pve2/qemu/106", nil)
	config("pve2/lxc/200", obj{"net0": "name=eth0,bridge=vmbr0,ip=192.0.2.93/24"})
	config("pve2/lxc/300", obj{"net0": "name=eth0,ip=192.0.2.90/24"})
	k := kbKube(s)
	node := func(name, id, provider, ip string) {
		n := kbNode(obj{}, name != "by-uuid")
		n["spec"].(obj)["providerID"] = provider
		n["status"].(obj)["nodeInfo"].(obj)["systemUUID"] = id
		n["status"].(obj)["addresses"] = list{obj{"type": "Hostname", "address": name}, obj{"type": "InternalIP", "address": ip}}
		k.Put("/api/v1/nodes/"+name, n)
	}
	node("by-uuid", "aaaaaaaa-2222-4333-8444-555555555555", "proxmox://lab/101", "192.0.2.91")
	node("by-two-uuids", same, "proxmox://lab/100", "")
	node("by-provider", "bbbbbbbb-2222-4333-8444-555555555555", "proxmox://lab/104", "")
	node("by-address", "Not Settable", "k3s://x", "192.0.2.93")
	node("by-second-address", "", "proxmox://lab/9000", "192.0.2.91")
	node("by-no-card", "", "", "192.0.2.92")
	node("by-two-addresses", "", "", "192.0.2.90")
}

// kvOthersAt lists where the guests of others show.
func kvOthersAt() (out []string) {
	nodes, stats := "body.infra.k8sNodes.", "body.meta.correlation."
	for _, n := range []string{"0", "1", "3", "4", "8", "11", "15"} {
		out = append(out, nodes+n+".unmatchedReason", kvOthers)
	}
	for _, n := range []string{"5", "6"} { // found once only one guest fits
		out = append(out, nodes+n+".unmatchedReason", kvOthers, nodes+n+".match", kvOthers, nodes+n+".hostId", kvOthers)
	}
	for _, count := range []string{"ambiguous", "byKey.ip", "byKey.providerID", "configFetchFailed", "matched", "skippedOutOfScope"} {
		out = append(out, stats+count, kvOthers)
	}
	return append(out, "proxmox", kvOthers)
}

func kvTopology() []Step {
	const at = kbOne + "/topology"
	steps := append(kbStage(kvUsers...), kvRefused("topology", at, 403)...)
	steps[len(steps)-1].Before = tnBoth(kvIdentities, kbOn(kvWorkloads))
	const theirs = kbPath + "/{{theirs}}/topology"
	return append(steps,
		tnGet("topology", "admin", at, 200),
		tnGet("topology of a namespace", "admin", at+"?namespace=shop", 200),
		tnGet("topology of every namespace", "viewer", at+"?namespace=all", 200),
		tnGet("topology of an empty namespace", "viewer", at+"?namespace=none", 200),
		tnGet("topology of what is no namespace", "admin", at+"?namespace=a/b", 404),
		tnGet("topology of an unknown cluster", "admin", kbPath+"/none/topology", 404),
		tnGet("topology for who sees one guest", "viewer", at+"?namespace=side", 200).tnBefore(tnSQL(kvSees)),
		tnGet("topology of a cluster with a connection", "viewer", at+"?namespace=side", 200).tnBefore(tnSQL(`UPDATE kubernetes_clusters SET proxmox_connection_id = '{{conn}}' WHERE id = '{{cluster}}'`)),
		kbImport("import one for a tenant", "theirs", "theirs"),
		tnGet("topology for a tenant with a virtual datacenter", "acme", theirs+"?namespace=side", 200).tnBefore(tnBoth(tnSQL(tnAcmeVDC...), tnSQL(kvAcmeCluster))).tnBut(kvOthersAt()...),
		tnGet("the cluster refuses claims, volumes and autoscalers", "admin", at+"?namespace=shop", 200).tnBefore(cnAll(kbRefuse("GET /api/v1/namespaces/shop/persistentvolumeclaims", 403), kbRefuse("GET /api/v1/persistentvolumes", 403),
			kbRefuse("GET /apis/autoscaling/v2/namespaces/shop/horizontalpodautoscalers", 403))),
		tnGet("Proxmox does not answer", "admin", at+"?namespace=side", 200).tnBefore(func(_ testing.TB, s *Side) {
			s.PVE.Answer("GET /cluster/resources", PVERefusal{Status: 500, Message: "no"})
		}),
		tnGet("more config maps than one list", "admin", at+"?namespace=kube-system", 200).tnBefore(kbOn(func(k *Kube) {
			for i := range 501 {
				k.Put(fmt.Sprintf("/api/v1/namespaces/kube-system/configmaps/c%03d", i), obj{})
			}
		})),
		tnGet("the cluster refuses its jobs", "admin", at, 502).tnBefore(kbRefuse("GET /apis/batch/v1/jobs", 403)),
		tnGet("the cluster is down", "admin", at, 502).tnBefore(kvDown(true)),
	)
}
