package harness

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
)

// The Kubernetes scenarios share one stage. Besides those of tnStage, who hold
// nothing in Kubernetes, it has these users of the provider:
//
//	viewer    looks at the cluster
//	far       holds everything, but only on another cluster
//	member    works in the project "shop" of the cluster
//	owner     owns the project "shop"
//	reader    looks at the project "shop"
//	outsider  owns a project of another cluster
//
// The project "shop" has the namespace shop, and "side" has the namespace side.
const (
	kbFree    = "Kubernetes is free in Go, so there is no limit on the nodes."
	kbReads   = "Go reads the same things from the cluster with fewer or other calls."
	kbRepeats = "Go asks the cluster once. Node's client asks once more."
)

// kbLost is where the answer of a route differs in which Node throws.
var kbLost = []string{"body", tnHidden, "headers.Content-Type", tnHidden}

var kbKubes sync.Map // *Kube by *Side

func kbKube(s *Side) *Kube {
	k, _ := kbKubes.Load(s)
	return k.(*Kube)
}

// kbOn changes the cluster before a step.
func kbOn(f func(*Kube)) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) { f(kbKube(s)) }
}

func kbRefuse(call string, status int) func(testing.TB, *Side) {
	return kbOn(func(k *Kube) { k.Refuse(call, KubeNo{status, "Refused", "the cluster says no to " + call}) })
}

// kbInText is a text the way it stands inside a JSON string.
func kbInText(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw[1 : len(raw)-1])
}

// kbStart gives a side a cluster, under a name for its variables and calls.
func kbStart(t testing.TB, s *Side, name string) *Kube {
	k := newKube(t)
	var reads []string
	s.AddStandIn(name, k.URL, func() []string {
		r, changes := k.take()
		reads = r
		return changes
	})
	s.AddStandIn(name+" reads", k.URL, func() []string { r := reads; reads = nil; return r })
	b64 := func(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }
	trim := strings.TrimSpace
	s.mask.hide(
		k.CA, "<"+name+" ca>", trim(k.CA), "<"+name+" ca, trimmed>", b64(k.CA), "<"+name+" ca in base64>",
		k.Cert, "<"+name+" cert>", trim(k.Cert), "<"+name+" cert, trimmed>", b64(k.Cert), "<"+name+" cert in base64>", b64(trim(k.Cert)), "<"+name+" cert, trimmed, in base64>",
		k.Key, "<"+name+" key>", trim(k.Key), "<"+name+" key, trimmed>", b64(k.Key), "<"+name+" key in base64>", b64(trim(k.Key)), "<"+name+" key, trimmed, in base64>",
		strings.TrimPrefix(k.URL, "https://"), "<"+name+" host>",
	)
	for _, code := range []string{"k8s_nodes_uncountable", "container_not_running", "impersonate_forbidden", "pxc-require-resources"} {
		s.mask.fixed[code] = code // as long as an id
	}
	s.mask.fixed[k.Cert+"\n"+k.Key] = "<" + name + " cert and key>"
	s.variables[name+"config"] = kbInText(k.Kubeconfig(false))
	s.variables[name+"config with a certificate"] = kbInText(k.Kubeconfig(true))
	return k
}

var kbUsers = map[string][]string{ // role, scope and target
	"viewer":   {"kb_view", "k8s_cluster", "{{cluster}}"},
	"far":      {"r_all", "k8s_cluster", "not-used"},
	"member":   {"role_k8s_project_member", "k8s_project", "p-shop"},
	"owner":    {"role_k8s_project_owner", "k8s_project", "p-shop"},
	"reader":   {"role_k8s_project_viewer", "k8s_project", "p-shop"},
	"outsider": {"role_k8s_project_owner", "k8s_project", "p-far"},
}

// kbStage signs in admin and the named users, starts a cluster with the objects
// of kbObjects, and imports it as {{cluster}}.
func kbStage(users ...string) []Step {
	var theirs, plain []string
	for _, u := range users {
		if kbUsers[u] != nil {
			theirs = append(theirs, u)
		} else {
			plain = append(plain, u)
		}
	}
	steps := tnStage(plain...)
	steps = append(steps, kbImport("import the cluster", "cluster", "lab"))
	start := func(t testing.TB, s *Side) {
		k := kbStart(t, s, "kube")
		kbKubes.Store(s, k)
		kbObjects(k)
		// What Node counts the nodes with belongs to the orchestrator.
		tnSQL(`CREATE TABLE kubernetes_objects (cluster_id text, kind text)`, `CREATE TABLE provisioning_runs (id text, status text, request_json jsonb)`,
			`INSERT INTO scheduler_leases (name, holder, expires_at) VALUES ('k8s-relay-retention', 'harness', '2100-01-01') ON CONFLICT DO NOTHING`)(t, s)
	}
	steps[len(steps)-1].Before = start
	for i, u := range theirs {
		more := signIn(u, u+"@example.test")
		if i == 0 {
			more[0].Before = kbPeople
		}
		steps = append(steps, more...)
	}
	return steps
}

func kbImport(name, variable, cluster string) Step {
	return Step{Name: name, As: "admin", Method: "POST", Path: "/api/v1/k8s/clusters", Status: 201, Save: map[string]string{variable: "id"},
		JSON: obj{"name": cluster, "kubeconfig": "{{kubeconfig}}", "context": "lab"}}
}

func kbPeople(t testing.TB, s *Side) {
	tnSQL(
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('kb_view', 'Looks at Kubernetes', true, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'kb_view', id FROM rbac_permissions WHERE name = 'k8s.view'`,
		`INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, health_state, created_at, updated_at)
			SELECT 'c-far', 'default', 'far', 'https://10.255.255.1:6443', credential_enc, 'token', 'unreachable', '2026-01-01', '2026-01-01' FROM kubernetes_clusters WHERE id = '{{cluster}}'`,
		`INSERT INTO k8s_projects (id, tenant_id, cluster_id, name, quota_pods, created_at, updated_at) VALUES
			('p-shop', 'default', '{{cluster}}', 'shop', 20, '2026-01-01', '2026-01-01'), ('p-side', 'default', '{{cluster}}', 'side', NULL, '2026-01-01', '2026-01-01'),
			('p-far', 'default', 'c-far', 'far', NULL, '2026-01-01', '2026-01-01')`,
		`INSERT INTO k8s_project_namespaces (id, project_id, cluster_id, namespace, created_at) VALUES
			('pn1', 'p-shop', '{{cluster}}', 'shop', '2026-01-01'), ('pn2', 'p-side', '{{cluster}}', 'side', '2026-01-01'), ('pn3', 'p-far', 'c-far', 'shop', '2026-01-01')`,
	)(t, s)
	for u, grant := range kbUsers {
		tnSQL(`INSERT INTO users (id, tenant_id, email, password, name, role, auth_provider, enabled, created_at, updated_at)
				SELECT '`+u+`', 'default', '`+u+`@example.test', password, '`+u+`', 'viewer', 'credentials', true, now(), now() FROM users WHERE email = 'admin@example.test'`,
			`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('`+u+`', 'default', true, now())`,
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('kb-`+u+`', '`+u+`', '`+grant[0]+`', '`+grant[1]+`', '`+grant[2]+`', 'default', now())`)(t, s)
	}
}

// kbDeployment is an object with a pod template.
func kbDeployment(replicas int, labels obj) obj {
	return obj{"metadata": obj{"labels": labels, "generation": 2, "annotations": obj{"deployment.kubernetes.io/revision": "2", "team/token": "hush"}, "managedFields": list{obj{"manager": "kubectl"}}},
		"spec": obj{"replicas": replicas, "selector": obj{"matchLabels": labels}, "strategy": obj{"type": "RollingUpdate", "rollingUpdate": obj{"maxSurge": "25%", "maxUnavailable": 1}}, "template": kbTemplate(labels)},
		"status": obj{"replicas": replicas, "readyReplicas": replicas - 1, "updatedReplicas": replicas, "availableReplicas": replicas - 1, "observedGeneration": 2, "conditions": list{
			obj{"type": "Available", "status": "True", "reason": "MinimumReplicasAvailable", "message": "ok", "lastTransitionTime": "2026-01-03T00:00:00Z", "lastUpdateTime": "2026-01-03T00:00:00Z"}}}}
}

func kbTemplate(labels obj) obj {
	return obj{"metadata": obj{"labels": labels}, "spec": kbPodSpec()}
}

func kbPodSpec() obj {
	return obj{"serviceAccountName": "default", "nodeName": "worker-1", "restartPolicy": "Always", "nodeSelector": obj{"disk": "ssd"},
		"tolerations":    list{obj{"key": "gpu", "operator": "Exists", "effect": "NoSchedule"}},
		"initContainers": list{obj{"name": "setup", "image": "busybox:1.36", "env": list{obj{"name": "SECRET", "value": "hush"}}}},
		"containers": list{obj{"name": "web", "image": "registry.example.test/shop/web:1.4", "imagePullPolicy": "IfNotPresent", "ports": list{obj{"name": "http", "containerPort": 8080, "protocol": "TCP"}},
			"env":       list{obj{"name": "PASSWORD", "value": "hush"}, obj{"name": "FROM", "valueFrom": obj{"secretKeyRef": obj{"name": "db", "key": "password"}}}},
			"resources": obj{"requests": obj{"cpu": "250m", "memory": "128Mi"}, "limits": obj{"cpu": "1", "memory": "1Gi"}}, "volumeMounts": list{obj{"name": "data", "mountPath": "/data"}},
			"livenessProbe": obj{"httpGet": obj{"path": "/healthz", "port": 8080}, "periodSeconds": 10}}, obj{"name": "sidecar", "image": "envoy"}},
		"volumes": list{obj{"name": "data", "persistentVolumeClaim": obj{"claimName": "data"}}, obj{"name": "db", "secret": obj{"secretName": "db"}}, obj{"name": "conf", "configMap": obj{"name": "conf"}}}}
}

func kbPod(labels obj, phase string, owner obj) obj {
	spec := kbPodSpec()
	spec["ephemeralContainers"] = list{obj{"name": "debug", "image": "busybox", "env": list{obj{"name": "X", "value": "hush"}}}}
	meta := obj{"labels": labels, "annotations": obj{"note": "a pod"}}
	if owner != nil {
		meta["ownerReferences"] = list{owner}
	}
	state := obj{"running": obj{"startedAt": "2026-01-02T03:05:00Z"}}
	if phase == "Pending" {
		state = obj{"waiting": obj{"reason": "ImagePullBackOff", "message": "cannot pull"}}
	}
	ready := phase == "Running"
	return obj{"metadata": meta, "spec": spec, "status": obj{"phase": phase, "podIP": "10.42.0.7", "hostIP": "192.0.2.5", "qosClass": "Burstable", "startTime": "2026-01-02T03:04:10Z",
		"conditions": list{obj{"type": "Ready", "status": map[bool]string{true: "True", false: "False"}[ready], "lastTransitionTime": "2026-01-02T03:05:01Z"}},
		"containerStatuses": list{obj{"name": "web", "ready": ready, "restartCount": 3, "image": "registry.example.test/shop/web:1.4", "imageID": "registry.example.test/shop/web@sha256:abc", "state": state,
			"lastState": obj{"terminated": obj{"reason": "OOMKilled", "exitCode": 137, "finishedAt": "2026-01-02T03:04:59Z"}}}, obj{"name": "sidecar", "ready": false, "restartCount": 0, "image": "envoy", "imageID": "", "state": obj{"terminated": obj{"reason": "Completed", "exitCode": 0}}}}}}
}

func kbNode(roles obj, ready bool) obj {
	return obj{"metadata": obj{"labels": roles, "annotations": obj{"node/hint": "x"}}, "spec": obj{"podCIDR": "10.42.0.0/24", "taints": list{obj{"key": "node-role.kubernetes.io/control-plane", "effect": "NoSchedule"}}},
		"status": obj{"capacity": obj{"cpu": "4", "memory": "8129872Ki", "pods": "110"}, "allocatable": obj{"cpu": "3800m", "memory": "7Gi", "pods": "110"},
			"addresses":  list{obj{"type": "InternalIP", "address": "192.0.2.5"}, obj{"type": "Hostname", "address": "worker-1"}},
			"conditions": list{obj{"type": "MemoryPressure", "status": "False"}, obj{"type": "Ready", "status": map[bool]string{true: "True", false: "False"}[ready], "reason": "KubeletReady", "message": "ok", "lastTransitionTime": "2026-01-02T03:05:01Z"}},
			"nodeInfo":   obj{"kubeletVersion": "v1.33.1+k3s1", "osImage": "Debian 13", "kernelVersion": "6.12", "containerRuntimeVersion": "containerd://2.0", "architecture": "amd64", "operatingSystem": "linux"},
			"images":     list{}}}
}

// kbObjects fills a cluster with objects of every kind.
func kbObjects(k *Kube) {
	const core = "/api/v1/"
	for _, ns := range []string{"default", "kube-system", "shop", "side"} {
		k.Put(core+"namespaces/"+ns, obj{"metadata": obj{"labels": obj{"kubernetes.io/metadata.name": ns}}, "status": obj{"phase": "Active"}})
	}
	web := obj{"app": "web"}
	k.Put(core+"nodes/control-1", kbNode(obj{"node-role.kubernetes.io/control-plane": "true", "kubernetes.io/hostname": "control-1"}, true))
	k.Put(core+"nodes/worker-1", kbNode(obj{"kubernetes.io/hostname": "worker-1", "topology.kubernetes.io/zone": "pve1"}, true))
	k.Put("/apis/apps/v1/namespaces/shop/deployments/web", kbDeployment(2, web))
	k.Put("/apis/apps/v1/namespaces/side/deployments/web", kbDeployment(3, web))
	uid := func(path string) any { return k.Get(path)["metadata"].(obj)["uid"] }
	deployment := obj{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web", "uid": uid("/apis/apps/v1/namespaces/shop/deployments/web"), "controller": true}
	for i, name := range []string{"web-1", "web-2"} {
		rs := kbDeployment(2*i, obj{"app": "web", "pod-template-hash": name})
		delete(rs["spec"].(obj), "strategy")
		rs["status"] = obj{"replicas": 2 * i, "readyReplicas": i, "availableReplicas": i}
		rs["metadata"].(obj)["ownerReferences"] = list{deployment}
		rs["metadata"].(obj)["annotations"] = obj{"deployment.kubernetes.io/revision": string(rune('1' + i)), "kubernetes.io/change-cause": "release " + name}
		rs["spec"].(obj)["template"].(obj)["spec"].(obj)["containers"].(list)[0].(obj)["image"] = "registry.example.test/shop/web:1." + string(rune('3'+i))
		k.Put("/apis/apps/v1/namespaces/shop/replicasets/"+name, rs)
	}
	replicaSet := obj{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-2", "uid": uid("/apis/apps/v1/namespaces/shop/replicasets/web-2"), "controller": true}
	k.Put(core+"namespaces/shop/pods/web-2-a", kbPod(web, "Running", replicaSet))
	k.Put(core+"namespaces/shop/pods/web-2-b", kbPod(web, "Pending", replicaSet))
	k.Put(core+"namespaces/side/pods/lone", kbPod(obj{"app": "lone"}, "Running", nil))
	k.Put("/apis/apps/v1/namespaces/shop/statefulsets/db", obj{"metadata": obj{"labels": obj{"app": "db"}}, "spec": obj{"replicas": 1, "serviceName": "db", "selector": obj{"matchLabels": obj{"app": "db"}}, "template": kbTemplate(obj{"app": "db"}),
		"volumeClaimTemplates": list{obj{"metadata": obj{"name": "data"}, "spec": obj{"accessModes": list{"ReadWriteOnce"}, "resources": obj{"requests": obj{"storage": "1Gi"}}}}}}, "status": obj{"replicas": 1, "readyReplicas": 1, "currentRevision": "db-1", "updateRevision": "db-1"}})
	k.Put("/apis/apps/v1/namespaces/kube-system/daemonsets/proxy", obj{"metadata": obj{}, "spec": obj{"selector": obj{"matchLabels": obj{"app": "proxy"}}, "template": kbTemplate(obj{"app": "proxy"})}, "status": obj{"desiredNumberScheduled": 2, "currentNumberScheduled": 2, "numberReady": 1, "numberAvailable": 1, "updatedNumberScheduled": 2}})
	k.Put("/apis/batch/v1/namespaces/shop/jobs/import", obj{"metadata": obj{"labels": obj{"job-name": "import"}}, "spec": obj{"completions": 1, "parallelism": 1, "backoffLimit": 6, "selector": obj{"matchLabels": obj{"job-name": "import"}}, "template": kbTemplate(obj{"job-name": "import"})},
		"status": obj{"succeeded": 1, "startTime": "2026-01-02T03:04:10Z", "completionTime": "2026-01-02T03:05:10Z", "conditions": list{obj{"type": "Complete", "status": "True"}}}})
	k.Put("/apis/batch/v1/namespaces/shop/cronjobs/nightly", obj{"spec": obj{"schedule": "0 3 * * *", "suspend": false, "concurrencyPolicy": "Forbid", "successfulJobsHistoryLimit": 3, "failedJobsHistoryLimit": 1, "jobTemplate": obj{"spec": obj{"template": kbTemplate(obj{"app": "nightly"})}}}, "status": obj{"lastScheduleTime": "2026-01-02T03:00:00Z", "lastSuccessfulTime": "2026-01-02T03:01:00Z"}})
	k.Put(core+"namespaces/shop/services/web", obj{"metadata": obj{"labels": web}, "spec": obj{"type": "LoadBalancer", "clusterIP": "10.43.0.10", "selector": web, "sessionAffinity": "None", "externalTrafficPolicy": "Cluster", "ports": list{obj{"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP", "nodePort": 30080}}}, "status": obj{"loadBalancer": obj{"ingress": list{obj{"ip": "192.0.2.80"}}}}})
	k.Put(core+"namespaces/shop/configmaps/conf", obj{"data": obj{"app.ini": "hush=1", "b": "2"}, "binaryData": obj{"c": "aHVzaA=="}})
	k.Put(core+"namespaces/shop/secrets/db", obj{"type": "Opaque", "data": obj{"password": "aHVzaA==", "user": "c2hvcA=="}})
	k.Put(core+"namespaces/shop/persistentvolumeclaims/data", obj{"spec": obj{"accessModes": list{"ReadWriteOnce"}, "storageClassName": "fast", "volumeName": "pv-data", "volumeMode": "Filesystem", "resources": obj{"requests": obj{"storage": "10Gi"}}}, "status": obj{"phase": "Bound", "capacity": obj{"storage": "10Gi"}, "accessModes": list{"ReadWriteOnce"}}})
	k.Put(core+"persistentvolumes/pv-data", obj{"spec": obj{"capacity": obj{"storage": "10Gi"}, "accessModes": list{"ReadWriteOnce"}, "persistentVolumeReclaimPolicy": "Delete", "storageClassName": "fast", "volumeMode": "Filesystem", "claimRef": obj{"namespace": "shop", "name": "data"},
		"csi": obj{"driver": "csi.proxmox.sinextra.dev", "volumeHandle": "lab/pve1/local-lvm/vm-9999-pvc-1", "fsType": "ext4"}}, "status": obj{"phase": "Bound"}})
	k.Put("/apis/storage.k8s.io/v1/storageclasses/fast", obj{"metadata": obj{"annotations": obj{"storageclass.kubernetes.io/is-default-class": "true"}}, "provisioner": "csi.proxmox.sinextra.dev", "reclaimPolicy": "Delete", "volumeBindingMode": "WaitForFirstConsumer", "allowVolumeExpansion": true, "parameters": obj{"storage": "local-lvm", "adminSecretName": "x"}})
	k.Put("/apis/networking.k8s.io/v1/namespaces/shop/ingresses/web", obj{"spec": obj{"ingressClassName": "traefik", "tls": list{obj{"hosts": list{"shop.example.test"}, "secretName": "tls"}}, "defaultBackend": obj{"service": obj{"name": "web", "port": obj{"number": 80}}},
		"rules": list{obj{"host": "shop.example.test", "http": obj{"paths": list{obj{"path": "/", "pathType": "Prefix", "backend": obj{"service": obj{"name": "web", "port": obj{"name": "http"}}}}}}}}}, "status": obj{"loadBalancer": obj{"ingress": list{obj{"hostname": "lb.example.test"}}}}})
	k.Put("/apis/networking.k8s.io/v1/namespaces/shop/networkpolicies/web", obj{"spec": obj{"podSelector": obj{"matchLabels": web}, "policyTypes": list{"Ingress", "Egress"}, "ingress": list{obj{"from": list{obj{"podSelector": obj{"matchLabels": obj{"app": "lb"}}}, obj{"namespaceSelector": obj{}}, obj{"ipBlock": obj{"cidr": "10.0.0.0/8", "except": list{"10.1.0.0/16"}}}}, "ports": list{obj{"port": 8080, "protocol": "TCP"}}}}, "egress": list{obj{}}}})
	k.Put("/apis/autoscaling/v2/namespaces/shop/horizontalpodautoscalers/web", obj{"spec": obj{"minReplicas": 2, "maxReplicas": 5, "scaleTargetRef": obj{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"}, "metrics": list{obj{"type": "Resource", "resource": obj{"name": "cpu", "target": obj{"type": "Utilization", "averageUtilization": 80}}}}},
		"status": obj{"currentReplicas": 2, "desiredReplicas": 3, "lastScaleTime": "2026-01-02T05:00:00Z", "currentMetrics": list{obj{"type": "Resource", "resource": obj{"name": "cpu", "current": obj{"averageUtilization": 85}}}}, "conditions": list{obj{"type": "AbleToScale", "status": "True", "reason": "ReadyForNewScale"}}}})
	k.Put("/apis/policy/v1/namespaces/shop/poddisruptionbudgets/web", obj{"spec": obj{"minAvailable": 1, "selector": obj{"matchLabels": web}}, "status": obj{"currentHealthy": 1, "desiredHealthy": 1, "disruptionsAllowed": 0, "expectedPods": 2}})
	k.Put(core+"namespaces/shop/resourcequotas/proxcenter-quota", obj{"spec": obj{"hard": obj{"pods": "20", "requests.cpu": "4"}}, "status": obj{"hard": obj{"pods": "20", "requests.cpu": "4"}, "used": obj{"pods": "2", "requests.cpu": "500m"}}})
	k.Put(core+"namespaces/shop/limitranges/limits", obj{"spec": obj{"limits": list{obj{"type": "Container", "default": obj{"cpu": "500m"}, "defaultRequest": obj{"cpu": "100m", "memory": "64Mi"}, "max": obj{"cpu": "2"}}}}})
	k.Put(core+"namespaces/shop/serviceaccounts/default", obj{"imagePullSecrets": list{obj{"name": "pull"}}, "secrets": list{obj{"name": "default-token"}}})
	k.Put(core+"namespaces/kube-system/serviceaccounts/deployer", obj{})
	rules := list{obj{"apiGroups": list{""}, "resources": list{"pods", "pods/log"}, "verbs": list{"get", "list"}, "resourceNames": list{"web"}}, obj{"nonResourceURLs": list{"/healthz"}, "verbs": list{"get"}}}
	k.Put("/apis/rbac.authorization.k8s.io/v1/clusterroles/view", obj{"rules": rules, "aggregationRule": obj{"clusterRoleSelectors": list{obj{"matchLabels": obj{"rbac.example.test/view": "true"}}}}})
	k.Put("/apis/rbac.authorization.k8s.io/v1/clusterroles/cluster-admin", obj{"rules": list{obj{"apiGroups": list{"*"}, "resources": list{"*"}, "verbs": list{"*"}}}})
	k.Put("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/admins", obj{"roleRef": obj{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"}, "subjects": list{obj{"kind": "Group", "name": "system:masters", "apiGroup": "rbac.authorization.k8s.io"}, obj{"kind": "ServiceAccount", "name": "deployer", "namespace": "kube-system"}, obj{"kind": "User", "name": "jane@example.test"}}})
	k.Put("/apis/rbac.authorization.k8s.io/v1/namespaces/shop/roles/pods", obj{"rules": rules})
	k.Put("/apis/rbac.authorization.k8s.io/v1/namespaces/shop/rolebindings/pods", obj{"roleRef": obj{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "pods"}, "subjects": list{obj{"kind": "ServiceAccount", "name": "default", "namespace": "shop"}, obj{"kind": "User", "name": "jane@example.test"}}})
	k.Put("/apis/rbac.authorization.k8s.io/v1/namespaces/shop/rolebindings/gone", obj{"roleRef": obj{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "missing"}, "subjects": list{obj{"kind": "ServiceAccount", "name": "ghost"}}})
	crd := func(plural, kind, scope string) {
		k.Put("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/"+plural+".shop.example.com", obj{"spec": obj{"group": "shop.example.com", "scope": scope, "names": obj{"plural": plural, "singular": strings.ToLower(kind), "kind": kind, "shortNames": list{plural[:2]}},
			"versions": list{obj{"name": "v1alpha1", "served": false, "storage": false}, obj{"name": "v1", "served": true, "storage": true, "additionalPrinterColumns": list{obj{"name": "Size", "type": "integer", "jsonPath": ".spec.size"}, obj{"name": "Ready", "type": "string", "jsonPath": `.status.conditions[?(@.type=="Ready")].status`}, obj{"name": "Age", "type": "date", "jsonPath": ".metadata.creationTimestamp"}, obj{"name": "Extra", "type": "string", "jsonPath": ".spec.extra", "priority": 1}}}}},
			"status": obj{"conditions": list{obj{"type": "Established", "status": "True"}}, "storedVersions": list{"v1"}}})
	}
	crd("widgets", "Widget", "Namespaced")
	crd("gadgets", "Gadget", "Cluster")
	widget := obj{"metadata": obj{"labels": web, "annotations": obj{"widget/password": "hush"}}, "spec": obj{"size": 3, "password": "hush", "ratio": 1.5, "nested": obj{"env": list{obj{"name": "A", "value": "hush"}}}}, "status": obj{"conditions": list{obj{"type": "Ready", "status": "True"}}}}
	k.Put("/apis/shop.example.com/v1/namespaces/shop/widgets/one", widget)
	k.Put("/apis/shop.example.com/v1/namespaces/side/widgets/two", widget)
	k.Put("/apis/shop.example.com/v1/gadgets/big", obj{"spec": obj{"size": 1}})
	for i, e := range []obj{{"kind": "Pod", "name": "web-2-b"}, {"kind": "Deployment", "name": "web"}, {"kind": "Pod", "name": "lone"}} {
		ns, name := "shop", []string{"e1", "e2", "e3"}[i]
		if i == 2 {
			ns = "side"
		}
		e["uid"], e["namespace"] = "uid-of-"+e["name"].(string), ns
		k.Put(core+"namespaces/"+ns+"/events/"+name, obj{"type": []string{"Warning", "Normal", "Normal"}[i], "reason": "Reason" + name, "message": "message " + name, "count": i + 1, "involvedObject": e,
			"firstTimestamp": "2026-01-02T03:00:00Z", "lastTimestamp": "2026-01-02T0" + string(rune('5'+i)) + ":00:00Z", "source": obj{"component": "kubelet"}})
	}
	k.logs[core+"namespaces/shop/pods/web-2-a web"] = "line one\nline two\n"
	k.logs[core+"namespaces/shop/pods/web-2-a sidecar"] = strings.Repeat("0123456789abcdef", 1<<16) + "past the limit"
}

// kbListen listens where both sides may call.
func kbListen(t testing.TB) net.Listener {
	l, err := net.Listen("tcp", net.JoinHostPort(lanAddress(t), "0"))
	if err != nil {
		t.Fatal(err)
	}
	return l
}
