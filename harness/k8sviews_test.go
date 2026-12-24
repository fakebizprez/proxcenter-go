package harness

import (
	"slices"
	"testing"
	"time"
)

func init() {
	kvAdd(map[string][]Step{"k8sviews-apps": kvApps(), "k8sviews-gitops": kvGitOps(), "k8sviews-gitops-actions": kvGitOpsActions(),
		"k8sviews-reports": kvReports(), "k8sviews-deploy": kvDeploy(), "k8sviews-history": kvHistory()})
}

// kvWorkload is a workload of some application.
func kvWorkload(labels, annotations obj, image string, replicas, ready any) obj {
	spec := obj{"template": obj{"metadata": obj{"labels": kvMerge(labels, obj{"tier": "x"})}, "spec": obj{"containers": list{obj{"name": "c", "image": image}}}}}
	if replicas != nil {
		spec["replicas"] = replicas
	}
	return obj{"metadata": obj{"labels": labels, "annotations": annotations}, "spec": spec, "status": obj{"readyReplicas": ready}}
}

func kvApplications(k *Kube) {
	for _, ns := range []string{"shop-prod", "shop-dev", "argocd", "Zeta"} {
		k.Put("/api/v1/namespaces/"+ns, obj{})
	}
	name := func(n string) obj { return obj{"app.kubernetes.io/name": n} }
	at := func(ns, kind, name string) string { return "/apis/apps/v1/namespaces/" + ns + "/" + kind + "/" + name }
	k.Put(at("shop-prod", "deployments", "cart"), kvWorkload(kvMerge(name("cart"), obj{"argocd.argoproj.io/instance": "argocd_cart"}), nil, "registry.example.test:5000/cart:2.0", 2, 2))
	k.Put(at("shop-dev", "deployments", "cart"), kvWorkload(kvMerge(name("cart"), obj{"environment": "Production"}), obj{"argocd.argoproj.io/tracking-id": "cart:apps/Deployment:x"}, "registry.example.test:5000/cart@sha256:abc", nil, nil))
	k.Put(at("shop-dev", "statefulsets", "cart-db"), kvWorkload(obj{"app.kubernetes.io/instance": "cart", "app.kubernetes.io/version": "16"}, obj{"meta.helm.sh/release-name": "db", "meta.helm.sh/release-namespace": "shop-dev"}, "postgres:15", 3, 1))
	k.Put(at("shop-dev", "deployments", "idle"), kvWorkload(obj{"kustomize.toolkit.fluxcd.io/name": "apps", "kustomize.toolkit.fluxcd.io/namespace": "flux-system", "env": "Lab"}, nil, "idle", 0, 0))
	k.Put(at("argocd", "deployments", "argocd-server"), kvWorkload(obj{"helm.toolkit.fluxcd.io/name": "argo"}, nil, "localhost:5000/argocd", 1, 1))
	k.Put("/apis/batch/v1/namespaces/shop-prod/jobs/failed", obj{"metadata": obj{"labels": obj{"app": "failed"}}, "spec": obj{"template": kbTemplate(obj{"app": "failed"})}, "status": obj{"conditions": list{obj{"type": "Failed", "status": "True"}}}})
	k.Put("/apis/batch/v1/namespaces/shop/jobs/nightly-1", obj{"metadata": obj{"ownerReferences": list{obj{"kind": "CronJob", "name": "nightly"}}}, "spec": obj{"template": kbTemplate(nil)}})
	k.Put("/apis/batch/v1/namespaces/shop-dev/cronjobs/paused", obj{"spec": obj{"suspend": true, "jobTemplate": obj{"spec": obj{"template": kbTemplate(nil)}}}})
	k.Put("/api/v1/namespaces/shop-prod/services/cart", obj{"spec": obj{"selector": name("cart")}})
	k.Put("/api/v1/namespaces/shop-dev/services/empty", obj{"spec": obj{"selector": obj{}}})
}

func kvApps() []Step {
	const apps, certificates, custom = kbOne + "/applications", kbOne + "/certificates", kbOne + "/custom-resources"
	steps := append(kbStage(kvUsers...), kvRefused("applications", apps, 403)...)
	steps[len(steps)-1].Before = tnBoth(tnTokens("reads: k8s:read", "else: vms:read"), kbOn(kvApplications))
	steps = append(steps, kvTokens("applications", apps)...)
	steps = append(steps,
		tnGet("applications of an unknown cluster", "admin", kbPath+"/none/applications", 404),
		tnGet("applications", "viewer", apps, 200),
		tnGet("one list is refused", "viewer", apps, 403).tnBefore(kbRefuse("GET /api/v1/services", 403)),
		tnGet("applications of a cluster that is down", "viewer", apps, 502).tnBefore(kvDown(true)),
		tnGet("applications after that", "viewer", apps, 200).tnBefore(tnBoth(kvDown(false), kvClear("GET /api/v1/services"))),
	)
	steps = append(steps, kvRefused("certificates", certificates, 403)...)
	steps = append(steps, kvTokens("certificates", certificates)...)
	steps = append(steps,
		tnGet("certificates again, from memory", "viewer", certificates, 200),
		Step{Name: "import with a certificate", As: "admin", Method: "POST", Path: kbPath, Status: 201, Save: map[string]string{"second": "id"}, JSON: obj{"name": "with a certificate", "kubeconfig": "{{kubeconfig with a certificate}}", "context": "lab"}},
		tnGet("certificates with one to sign in", "admin", kbPath+"/{{second}}/certificates", 200),
		tnGet("certificates of a cluster that is down", "admin", kbPath+"/{{third}}/certificates", 200).tnBefore(func(t testing.TB, s *Side) {
			s.variables["third"] = "c-far"
			tnSQL(`UPDATE kubernetes_clusters SET api_server_url = 'https://127.0.0.1:6443' WHERE id = 'c-far'`)(t, s)
		}),
	)
	steps = append(steps, kvRefused("custom kinds", custom, 403)...)
	steps = append(steps, kvTokens("custom kinds", custom)...)
	return append(steps,
		tnGet("custom kinds with the objects of a namespace", "viewer", custom+"?namespace=side", 200),
		tnGet("custom kinds, one cannot be counted", "viewer", custom+"?namespace=shop", 200).tnBefore(kbRefuse("GET /apis/shop.example.com/v1/gadgets", 403)),
	)
}

func kvGitOpsObjects(k *Kube) {
	k.Serve("/apis/argoproj.io/v1alpha1", "/apis/kustomize.toolkit.fluxcd.io/v1", "/apis/helm.toolkit.fluxcd.io/v2", "/apis/source.toolkit.fluxcd.io/v1")
	for _, ns := range []string{"argocd", "flux-system"} {
		k.Put("/api/v1/namespaces/"+ns, obj{})
	}
	argo := func(kind, name string, o obj) {
		k.Put("/apis/argoproj.io/v1alpha1/namespaces/argocd/"+kind+"/"+name, o)
	}
	const commit = "0123456789abcdef0123456789abcdef01234567"
	argo("applications", "shop", obj{"spec": obj{"project": "team", "source": obj{"repoURL": "https://git.example.test/shop.git", "path": "deploy", "targetRevision": "main"}, "destination": obj{"server": "https://kubernetes.default.svc", "namespace": "shop"},
		"syncPolicy": obj{"automated": obj{"prune": true, "selfHeal": false, "odd": "x"}, "syncOptions": list{"CreateNamespace=true", 3}, "retry": obj{"limit": 2}}},
		"status": obj{"sync": obj{"status": "Synced", "revision": commit}, "health": obj{"status": "Healthy"}, "operationState": obj{"phase": "Succeeded", "finishedAt": "2026-01-03T00:00:00Z"},
			"resources": list{obj{"kind": "Deployment", "name": "web", "namespace": "shop", "status": "Synced", "health": obj{"status": "Healthy"}}, obj{"kind": "Namespace", "name": "shop"}, obj{"name": "no kind"}},
			"history":   list{obj{"revision": commit, "deployedAt": "2026-01-01T00:00:00Z", "initiatedBy": obj{"username": "jane"}}, obj{"revisions": list{"v2"}, "deployedAt": "2026-01-02T00:00:00Z", "initiatedBy": obj{"automated": true}}}}})
	argo("applications", "busy", obj{"spec": obj{"sources": list{obj{"repoURL": "https://charts.example.test", "chart": "redis", "targetRevision": "7"}}, "destination": obj{"name": "edge", "server": "https://edge.example.test"}},
		"status": obj{"sync": obj{"status": "OutOfSync", "revisions": list{"7.0.1"}}, "health": obj{"status": "Progressing"}, "operationState": obj{"phase": "Running"}}})
	argo("applications", "broken", obj{"spec": obj{"source": obj{"repoURL": "https://git.example.test/x.git"}, "syncPolicy": obj{"automated": obj{"enabled": false}}},
		"status": obj{"sync": obj{"status": "Unknown", "revision": "main"}, "health": obj{"status": "Odd"}, "conditions": list{obj{"type": "ComparisonError", "message": "cannot reach the repository", "lastTransitionTime": "2026-01-03T01:00:00Z"}, obj{"message": "no type"}}}})
	argo("applications", "paused", obj{"metadata": obj{"annotations": obj{"proxcenter.io/suspended-automated": `{"prune":true,"other":1}`}}, "spec": obj{"source": obj{}}, "status": obj{"operationState": obj{"phase": "Failed", "message": "one of the hooks failed"}, "health": obj{"status": "Missing"}}, "operation": obj{"sync": obj{}}})
	argo("applicationsets", "tenants", obj{"spec": obj{"template": obj{"spec": obj{"source": obj{"repoURL": "https://git.example.test/tenants.git", "path": "[[path]]"}}}}, "status": obj{"conditions": list{obj{"type": "ErrorOccurred", "status": "True", "message": "bad generator"}, obj{"type": "ResourcesUpToDate", "status": "False", "lastTransitionTime": "2026-01-02T00:00:00Z"}}, "resources": list{obj{"kind": "Application", "name": "a"}}}})
	argo("applicationsets", "fine", obj{"status": obj{"resourcesCount": 4, "conditions": list{obj{"type": "ResourcesUpToDate", "status": "True"}}}})
	argo("appprojects", "team", obj{"spec": obj{"description": "The team", "sourceRepos": list{"https://git.example.test/shop.git", 5}, "destinations": list{obj{"server": "https://kubernetes.default.svc", "namespace": "shop"}, obj{"name": "edge"}, obj{}}}})
	argo("appprojects", "default", obj{"spec": obj{"sourceRepos": list{"*", "x"}}})
	flux := func(group, kind, name string, o obj) {
		k.Put("/apis/"+group+"/namespaces/flux-system/"+kind+"/"+name, o)
	}
	ready := func(status, message string) obj {
		return obj{"type": "Ready", "status": status, "reason": "Reason", "message": message, "lastTransitionTime": "2026-01-02T00:00:00Z"}
	}
	flux("source.toolkit.fluxcd.io/v1", "gitrepositories", "shop", obj{"spec": obj{"url": "https://git.example.test/shop.git", "ref": obj{"branch": "main"}}, "status": obj{"conditions": list{ready("True", "stored artifact")}, "artifact": obj{"revision": "main@sha1:" + commit}}})
	flux("source.toolkit.fluxcd.io/v1", "gitrepositories", "off", obj{"spec": obj{"url": "ssh://git@git.example.test/off", "suspend": true, "ref": obj{"semver": ">=1", "commit": "x"}}})
	flux("source.toolkit.fluxcd.io/v1", "helmcharts", "flux-system-redis", obj{})
	flux("kustomize.toolkit.fluxcd.io/v1", "kustomizations", "shop", obj{"spec": obj{"path": "./deploy", "targetNamespace": "shop", "sourceRef": obj{"kind": "GitRepository", "name": "shop"}},
		"status": obj{"conditions": list{ready("False", "build failed"), obj{"type": "Reconciling", "status": "True"}}, "lastAppliedRevision": "main@sha1:" + commit, "lastHandledReconcileAt": "2026-01-02T00:00:00Z",
			"inventory": obj{"entries": list{obj{"id": "shop_web_apps_Deployment", "v": "v1"}, obj{"id": "_shop__Namespace"}, obj{"id": "odd"}}}, "history": list{obj{"metadata": obj{"revision": "main@sha1:" + commit}, "lastReconciled": "2026-01-02T00:00:00Z", "lastReconciledStatus": "ReconciliationSucceeded"}}}})
	flux("kustomize.toolkit.fluxcd.io/v1", "kustomizations", "waiting", obj{"spec": obj{"sourceRef": obj{"kind": "Bucket", "name": "b", "namespace": "other"}}, "status": obj{"conditions": list{obj{"type": "Reconciling", "status": "True"}}}})
	flux("helm.toolkit.fluxcd.io/v2", "helmreleases", "redis", obj{"spec": obj{"chart": obj{"spec": obj{"chart": "redis", "version": "7.x", "sourceRef": obj{"kind": "HelmRepository", "name": "bitnami"}}}}, "status": obj{"helmChart": "flux-system/flux-system-redis", "conditions": list{obj{"type": "Stalled", "status": "True"}}, "history": list{obj{"chartVersion": "7.1.0", "version": 3, "lastDeployed": "2026-01-02T00:00:00Z", "status": "deployed"}}}})
	flux("helm.toolkit.fluxcd.io/v2", "helmreleases", "app", obj{"spec": obj{"chartRef": obj{"kind": "GitRepository", "name": "shop"}, "suspend": true, "targetNamespace": "shop"}, "status": obj{"lastAttemptedRevision": "1.0"}})
}

func kvGitOps() []Step {
	const at = kbOne + "/gitops"
	steps := append(kbStage(kvUsers...), kvRefused("GitOps", at, 403)...)
	steps = append(steps,
		tnGet("a cluster with neither", "viewer", at, 200),
		tnGet("an object of a group nobody serves", "viewer", at+"/Application/argocd/shop", 404),
	)
	// Node keeps what a cluster serves for five minutes, by its credential.
	steps = append(steps, Step{Name: "import it again", As: "admin", Method: "POST", Path: kbPath, Status: 201, Save: map[string]string{"cluster": "id"}, JSON: obj{"name": "second", "kubeconfig": "{{kubeconfig}}", "context": "lab"},
		Before: tnBoth(tnTokens("reads: k8s:read", "writes: k8s:write", "else: vms:read"), kbOn(kvGitOpsObjects))})
	steps = append(steps, kvTokens("GitOps", at)...)
	steps = append(steps, tnGet("GitOps", "admin", at, 200))
	for _, one := range []string{"Application/argocd/shop", "Application/argocd/broken", "ApplicationSet/argocd/tenants", "AppProject/argocd/team", "AppProject/argocd/default", "Kustomization/flux-system/shop", "HelmRelease/flux-system/redis", "HelmRelease/flux-system/app", "GitRepository/flux-system/shop"} {
		steps = append(steps, tnGet(one, "admin", at+"/"+one, 200))
	}
	one := at + "/Application/argocd/shop"
	steps = append(steps, kvTokens("one object", one)...)
	return append(steps,
		tnGet("one object: visitor", "", one, 401),
		tnGet("one object: no rights", "nobody", one, 403),
		tnGet("one object: a grant on another cluster", "far", one, 403),
		tnGet("one object: a member of a project", "member", one, 403),
		tnGet("one object: another tenant", "acme", one, 404),
		tnGet("one that is gone", "admin", at+"/Application/argocd/none", 404),
		tnGet("an unknown kind", "admin", at+"/Cat/argocd/shop", 400),
		tnGet("a namespace that cannot be one", "admin", at+"/Application/ARGO/shop", 400),
		tnGet("a name that cannot be one", "admin", at+"/Application/argocd/a%20b", 400),
		tnGet("one kind is refused", "admin", at, 200).tnBefore(kbRefuse("GET /apis/argoproj.io/v1alpha1/applications", 403)),
		tnGet("every kind is refused", "admin", at, 403).tnBefore(kbOn(func(k *Kube) {
			for _, path := range []string{"argoproj.io/v1alpha1/*", "kustomize.toolkit.fluxcd.io/v1/*", "helm.toolkit.fluxcd.io/v2/*", "source.toolkit.fluxcd.io/v1/*"} {
				k.Refuse("GET /apis/"+path, KubeNo{403, "Forbidden", "no"})
			}
		})),
		tnGet("the cluster is down", "admin", at, 502).tnBefore(kvDown(true)),
	)
}

func kvGitOpsActions() []Step {
	const at = kbOne + "/gitops"
	const shop = at + "/Application/argocd/shop"
	do := func(name, as, path, action string, status int) Step {
		return tnSend(name, as, "POST", path, obj{"action": action}, status)
	}
	return append(kbStage("nobody", "acme", "viewer", "far", "member", "owner"),
		do("visitor", "", shop, "sync", 401).tnBefore(tnBoth(tnTokens("reads: k8s:read", "writes: k8s:write"), kbOn(kvGitOpsObjects))),
		do("no rights", "nobody", shop, "sync", 403),
		do("only the right to look", "viewer", shop, "sync", 403),
		do("a grant on another cluster", "far", shop, "sync", 403),
		do("a member of a project", "member", shop, "sync", 403),
		do("the owner of a project", "owner", shop, "sync", 403),
		do("another tenant", "acme", shop, "sync", 404),
		do("a token that only reads", "", shop, "sync", 403).tnWith("reads"),
		do("an unknown action", "admin", shop, "delete", 400),
		tnRaw("no body", "admin", "POST", shop, "{", 400),
		do("an unknown kind", "admin", at+"/Cat/argocd/shop", "sync", 400),
		do("one that is gone", "admin", at+"/Application/argocd/none", "sync", 404),
		do("sync", "admin", shop, "sync", 200),
		do("sync with a token", "", shop, "sync", 200).tnWith("writes"),
		do("sync one that is at it", "admin", at+"/Application/argocd/busy", "sync", 409),
		do("suspend", "admin", shop, "suspend", 200),
		do("suspend twice", "admin", shop, "suspend", 409),
		do("resume", "admin", shop, "resume", 200),
		do("resume with the switch of Argo CD", "admin", at+"/Application/argocd/broken", "resume", 200),
		do("resume with what was kept", "admin", at+"/Application/argocd/paused", "resume", 200),
		do("a set has no actions", "admin", at+"/ApplicationSet/argocd/fine", "sync", 409),
		do("reconcile with its source", "admin", at+"/Kustomization/flux-system/shop", "sync", 200),
		do("reconcile without its source", "admin", at+"/HelmRelease/flux-system/redis", "sync", 200).tnBefore(kbRefuse("PATCH /apis/source.toolkit.fluxcd.io/v1/namespaces/flux-system/helmcharts/flux-system-redis", 403)),
		do("resume a release", "admin", at+"/HelmRelease/flux-system/app", "resume", 200),
		do("suspend a repository", "admin", at+"/GitRepository/flux-system/shop", "suspend", 200),
		do("reconcile a repository", "admin", at+"/GitRepository/flux-system/off", "sync", 409),
		do("someone else changed it", "admin", at+"/Kustomization/flux-system/waiting", "suspend", 409).tnBefore(kbRefuse("PATCH /apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/waiting", 409)),
		do("the cluster refuses", "admin", at+"/Kustomization/flux-system/waiting", "suspend", 403).tnBefore(kbRefuse("PATCH /apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/waiting", 403)),
		do("the cluster is down", "admin", shop, "sync", 502).tnBefore(kvDown(true)),
	)
}

func kvReport(kind, name, container string, more obj) obj {
	return kvMerge(obj{"metadata": obj{"labels": obj{"trivy-operator.resource.kind": kind, "trivy-operator.resource.name": name, "trivy-operator.container.name": container}}}, more)
}

func kvReportObjects(k *Kube) {
	k.Serve("/apis/aquasecurity.github.io/v1alpha1", "/apis/networking.istio.io/v1", "/apis/policies.kyverno.io/v1alpha1")
	at := func(ns, name string) string {
		return "/apis/aquasecurity.github.io/v1alpha1/namespaces/" + ns + "/vulnerabilityreports/" + name
	}
	k.Put(at("shop", "replicaset-web"), kvReport("ReplicaSet", "web-2", "web", obj{"report": obj{"registry": obj{"server": "registry.example.test"}, "artifact": obj{"repository": "shop/web", "tag": "1.4", "digest": "sha256:abc"}, "updateTimestamp": "2026-01-04T00:00:00Z",
		"os": obj{"family": "debian", "name": "13"}, "scanner": obj{"name": "Trivy", "version": "0.60"}, "summary": obj{"criticalCount": 1, "highCount": 2, "mediumCount": -1, "lowCount": "3", "unknownCount": 0},
		"vulnerabilities": list{
			obj{"vulnerabilityID": "CVE-2026-2", "severity": "HIGH", "resource": "zlib", "installedVersion": "1.0", "score": 7.5, "primaryLink": "javascript:alert(1)"},
			obj{"vulnerabilityID": "CVE-2026-1", "severity": "HIGH", "resource": "openssl", "installedVersion": "3.0", "fixedVersion": "3.1", "title": "A bug", "primaryLink": "https://avd.example.test/1", "score": 7.5},
			obj{"vulnerabilityID": "CVE-2026-3", "severity": "CRITICAL", "resource": "curl", "cvss": obj{"nvd": obj{"V3Score": 9.8}}},
			obj{"vulnerabilityID": "CVE-2026-4", "severity": "odd"}, obj{"severity": "LOW"}}}}))
	k.Put(at("shop", "statefulset-db"), kvReport("StatefulSet", "db", "web", obj{"report": obj{"registry": obj{"server": "index.docker.io"}, "artifact": obj{"repository": "library/postgres", "tag": "16"}, "summary": obj{"criticalCount": 1, "highCount": 5}}}))
	k.Put(at("side", "replicaset-lost"), kvReport("ReplicaSet", "gone", "x", obj{"report": obj{}}))
	k.Put(at("side", "unread"), kvReport("Pod", "lone", "x", nil))
	k.Put("/api/v1/namespaces/opencost", obj{})
	k.Put("/api/v1/namespaces/istio-system", obj{})
	service := func(ns, name string, labels obj, spec obj) {
		k.Put("/api/v1/namespaces/"+ns+"/services/"+name, obj{"metadata": obj{"labels": labels}, "spec": spec})
	}
	service("opencost", "opencost", obj{"app.kubernetes.io/name": "opencost"}, obj{"ports": list{obj{"name": "ui", "port": 9090}, obj{"name": "http", "port": 9003}}})
	service("shop", "hubble-relay", obj{"k8s-app": "hubble-relay"}, obj{"selector": obj{"k8s-app": "hubble-relay"}})
	service("istio-system", "prometheus", obj{"app.kubernetes.io/name": "prometheus"}, obj{"ports": list{obj{"name": "http", "port": 9090}}})
}

func kvReports() []Step {
	const list, integrations = kbOne + "/vulnerabilities", kbOne + "/integrations"
	const one = list + "/shop/replicaset-web"
	steps := append(kbStage(kvUsers...), kvRefused("reports", list, 403)...)
	steps = append(steps, tnGet("no scanner", "viewer", list, 404), tnGet("a report without a scanner", "viewer", one, 404))
	steps = append(steps, kvRefused("integrations", integrations, 200)...)
	steps = append(steps, tnGet("no integrations", "viewer", integrations, 200),
		Step{Name: "import it again", As: "admin", Method: "POST", Path: kbPath, Status: 201, Save: map[string]string{"first": "id"}, JSON: obj{"name": "second", "kubeconfig": "{{kubeconfig}}", "context": "lab"},
			Before: tnBoth(tnTokens("reads: k8s:read", "else: vms:read"), kbOn(kvReportObjects))},
		tnGet("a member sees only Kyverno", "member", integrations, 200).tnBefore(func(t testing.TB, s *Side) {
			// The scenario goes on with a cluster nobody has read. Its project is the same.
			s.variables["first"], s.variables["cluster"] = s.variables["cluster"], s.variables["first"]
			tnSQL(`UPDATE k8s_projects SET cluster_id = '{{cluster}}' WHERE id IN ('p-shop', 'p-side')`, `UPDATE k8s_project_namespaces SET cluster_id = '{{cluster}}' WHERE cluster_id = '{{first}}'`)(t, s)
		}),
		tnGet("every integration, and not one in a project", "admin", integrations, 200),
	)
	steps = append(steps, kvTokens("integrations", integrations)...)
	steps = append(steps, kvTokens("reports", list)...)
	steps = append(steps, tnGet("reports, one cannot be read", "admin", list, 200).tnBefore(tnBoth(kbRefuse("GET /apis/aquasecurity.github.io/v1alpha1/namespaces/shop/vulnerabilityreports/late", 403), kbOn(func(k *Kube) {
		k.Put("/apis/aquasecurity.github.io/v1alpha1/namespaces/shop/vulnerabilityreports/late", kvReport("DaemonSet", "proxy", "p", nil))
	}))))
	steps = append(steps, kvTokens("a report", one)...)
	return append(steps,
		tnGet("a report: visitor", "", one, 401),
		tnGet("a report: no rights", "nobody", one, 403),
		tnGet("a report: a member of a project", "member", one, 403),
		tnGet("a report: another tenant", "acme", one, 404),
		tnGet("a report of an unknown image", "admin", list+"/side/replicaset-lost", 200),
		tnGet("a report that is gone", "admin", list+"/shop/none", 404),
		tnGet("a report that cannot be one", "admin", list+"/shop/a%20b", 400),
		tnGet("the cluster refuses the reports", "admin", list, 403).tnBefore(kbRefuse("GET /apis/aquasecurity.github.io/v1alpha1/vulnerabilityreports", 403)),
		tnGet("the cluster is down", "admin", one, 502).tnBefore(kvDown(true)),
	)
}

func kvDeployObjects(k *Kube) {
	k.Put("/apis/networking.k8s.io/v1/ingressclasses/traefik", obj{"metadata": obj{"annotations": obj{"ingressclass.kubernetes.io/is-default-class": "true"}}, "spec": obj{"controller": "traefik.io/ingress-controller"}})
	k.Put("/apis/networking.k8s.io/v1/ingressclasses/nginx", obj{})
	k.Put("/apis/storage.k8s.io/v1/storageclasses/Slow", obj{"provisioner": "rancher.io/local-path"})
	secret := func(name, kind string) {
		k.Put("/api/v1/namespaces/shop/secrets/"+name, obj{"type": kind, "data": obj{"b": "eA==", "a": "eA=="}})
	}
	secret("pull", "kubernetes.io/dockerconfigjson")
	secret("tls", "kubernetes.io/tls")
	secret("sh.helm.release.v1.web.v1", "helm.sh/release.v1")
	secret("sa", "kubernetes.io/service-account-token")
}

func kvDeploy() []Step {
	const at, revisions = kbOne + "/deploy-options", kbOne + "/revisions?namespace=shop&name=web"
	steps := append(kbStage(append(slices.Clone(kvUsers), "reader")...),
		tnGet("visitor", "", at, 401).tnBefore(tnBoth(tnTokens("reads: k8s:read", "writes: k8s:write"), kbOn(kvDeployObjects))),
		tnGet("no rights", "nobody", at, 403),
		tnGet("rights on a connection only", "elsewhere", at, 403),
		tnGet("another tenant", "acme", at, 404),
		tnGet("a grant on another cluster", "far", at, 403),
		tnGet("a project of another cluster", "outsider", at, 403),
		tnGet("only the right to look", "viewer", at, 403),
		tnGet("a reader of a project", "reader", at, 403),
		tnGet("no token", "", at, 401).tnWith("writes"),
		tnGet("the cluster", "admin", at, 200),
		tnGet("a namespace", "admin", at+"?namespace=shop", 200),
		tnGet("an empty namespace", "admin", at+"?namespace=", 200),
		tnGet("a namespace that cannot be one", "admin", at+"?namespace=a%2Fb", 400),
		tnGet("a member", "member", at, 200),
		tnGet("a member and its namespace", "member", at+"?namespace=shop", 200),
		tnGet("a member and another namespace", "member", at+"?namespace=side", 403),
		tnGet("a member who may open ports", "member", at, 200).tnBefore(tnSQL(`UPDATE kubernetes_clusters SET member_node_port = true, member_load_balancer = false WHERE id = '{{cluster}}'`)),
		tnGet("no load balancer", "admin", at, 200).tnBefore(kbOn(func(k *Kube) {
			for _, n := range []string{"control-1", "worker-1"} {
				node := k.Get("/api/v1/nodes/" + n)
				node["metadata"].(obj)["annotations"] = obj{"k3s.io/node-args": `["server","--disable","traefik,servicelb"]`}
				k.Put("/api/v1/nodes/"+n, node)
			}
		})),
		tnGet("kube-vip", "admin", at, 200).tnBefore(kbOn(func(k *Kube) {
			k.Put("/apis/apps/v1/namespaces/kube-system/daemonsets/kube-vip", obj{"spec": obj{"template": obj{"spec": obj{"containers": list{obj{"env": list{obj{"name": "svc_enable", "value": "true"}}}}}}}})
		})),
		tnGet("Cilium without a pool", "admin", at, 200).tnBefore(kbOn(func(k *Kube) {
			k.Drop("/apis/apps/v1/namespaces/kube-system/daemonsets/kube-vip")
			k.Serve("/apis/cilium.io/v2")
			k.Put("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/ciliumloadbalancerippools.cilium.io", obj{"spec": obj{"group": "cilium.io", "versions": list{obj{"name": "v2alpha1", "served": true, "storage": false}, obj{"name": "v2", "served": true, "storage": true}}}})
		})),
		tnGet("Cilium with a pool", "admin", at, 200).tnBefore(kbOn(func(k *Kube) { k.Put("/apis/cilium.io/v2/ciliumloadbalancerippools/pool", obj{}) })),
		tnGet("MetalLB", "admin", at, 200).tnBefore(kbOn(func(k *Kube) {
			k.Put("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/ipaddresspools.metallb.io", obj{})
			k.Drop("/apis/cilium.io/v2/ciliumloadbalancerippools/pool")
		})),
		tnGet("the cluster refuses", "admin", at+"?namespace=shop", 403).tnBefore(kbRefuse("GET /api/v1/namespaces/shop/secrets", 403)),
	)
	steps = append(steps, kvRefused("revisions", revisions, 200)...)
	return append(steps,
		tnGet("revisions: no token", "", revisions, 401).tnWith("reads"),
		tnGet("revisions", "viewer", revisions, 200),
		tnGet("revisions of nothing", "viewer", kbOne+"/revisions?namespace=shop", 400),
		tnGet("revisions of a name that cannot be one", "viewer", kbOne+"/revisions?namespace=shop&name=..", 400),
		tnGet("a member and other revisions", "member", kbOne+"/revisions?namespace=side&name=web", 403),
		tnGet("revisions of one without any", "viewer", kbOne+"/revisions?namespace=side&name=web", 200),
		tnGet("revisions of one that is gone", "viewer", kbOne+"/revisions?namespace=side&name=none", 404),
		tnGet("the cluster is down", "viewer", revisions, 502).tnBefore(kvDown(true)),
	)
}

// kvHistoryObjects has things that happened lately, because the history shows
// no more than a month.
func kvHistoryObjects(k *Kube) {
	owner := func(kind, name string) list {
		return list{obj{"kind": kind, "name": name, "uid": "uid-" + name, "controller": true}}
	}
	template := func(image, restarted, hash string) obj {
		notes := obj{}
		if restarted != "" {
			notes["kubectl.kubernetes.io/restartedAt"] = restarted
		}
		return obj{"metadata": obj{"labels": obj{"app": "x", "pod-template-hash": hash}, "annotations": notes}, "spec": obj{"containers": list{obj{"name": "c", "image": image}}}}
	}
	set := func(name, revision string, age time.Duration, more, template obj) {
		k.Put("/apis/apps/v1/namespaces/shop/replicasets/"+name, obj{"metadata": kvMerge(obj{"creationTimestamp": kvAgo(age), "ownerReferences": owner("Deployment", "api"), "annotations": obj{"deployment.kubernetes.io/revision": revision}}, more), "spec": obj{"template": template}})
	}
	set("api-a", "1", 9*time.Hour, nil, template("api:1", "", "a"))
	set("api-b", "2", 8*time.Hour, nil, template("api:2", "", "b"))
	set("api-c", "3", 7*time.Hour, nil, template("api:2", "2026-01-01", "c"))
	set("api-d", "5", 6*24*time.Hour, obj{"annotations": obj{"deployment.kubernetes.io/revision": "5", "deployment.kubernetes.io/revision-history": "4"}, "managedFields": list{obj{"time": kvAgo(4 * time.Hour)}, obj{"time": kvAgo(5 * time.Hour)}}}, obj{"spec": obj{"containers": list{obj{"image": "api:2"}, obj{"image": 3}}}})
	set("api-odd", "x", time.Hour, nil, nil)
	for i, name := range []string{"db-1", "db-2"} {
		k.Put("/apis/apps/v1/namespaces/shop/controllerrevisions/"+name, obj{"metadata": obj{"creationTimestamp": kvAgo(time.Duration(3-i) * time.Hour), "ownerReferences": owner("StatefulSet", "db")}, "revision": i + 1, "data": obj{"spec": obj{"template": template("db:"+name, "", "")}}})
	}
	event := func(ns, name string, more obj) {
		k.Put("/api/v1/namespaces/"+ns+"/events/"+name, kvMerge(obj{"involvedObject": obj{"kind": "Pod", "namespace": ns, "name": name}, "type": "Normal", "reason": "Started", "message": "started"}, more))
	}
	event("shop", "n1", obj{"firstTimestamp": kvAgo(30 * time.Minute), "lastTimestamp": kvAgo(20 * time.Minute), "count": 4})
	event("shop", "n2", obj{"eventTime": time.Now().Add(-10 * time.Minute).UTC().Format("2006-01-02T15:04:05.000000Z"), "count": nil})
	event("side", "n3", obj{"lastTimestamp": kvAgo(40 * time.Minute), "firstTimestamp": kvAgo(40 * time.Minute), "type": "Warning"})
	event("side", "n4", obj{"lastTimestamp": kvAgo(50 * time.Hour)})
	k.Put("/api/v1/namespaces/default/events/n5", obj{"metadata": obj{"creationTimestamp": kvAgo(5 * time.Minute)}, "involvedObject": obj{"kind": "Node", "name": "worker-1"}})
}

func kvHistoryActions(t testing.TB, s *Side) {
	at := func(age, action, status, kind, id, name, details string) string {
		return `INSERT INTO audit_logs (id, tenant_id, timestamp, user_email, action, category, resource_type, resource_id, resource_name, details, status) VALUES
			(gen_random_uuid()::text, 'default', now() at time zone 'utc' - interval '` + age + `', 'jane@example.test', '` + action + `', 'k8s', '` + kind + `', '` + id + `', '` + name + `', '` + details + `', '` + status + `')`
	}
	tnSQL(
		at("11 minutes", "scale", "success", "kubernetesWorkload", "{{cluster}}/shop/deployment/web", "web", `{"replicas": 3, "kubeconfig": "hush"}`),
		at("12 minutes", "rollback", "failure", "kubernetesWorkload", "{{cluster}}/shop/deployment/web", "web", `{"revision": 2}`),
		at("13 minutes", "cordon", "success", "kubernetesNode", "{{cluster}}/worker-1", "worker-1", `{"unschedulable": true}`),
		at("14 minutes", "create", "success", "kubernetesPullSecret", "{{cluster}}/side/pull", "pull", `{}`),
		at("15 minutes", "update", "success", "kubernetesCluster", "{{cluster}}", "lab", `null`),
		at("16 minutes", "view", "success", "kubernetesCluster", "{{cluster}}", "lab", `{}`),
		at("17 minutes", "update", "success", "kubernetesCluster", "c-far", "far", `{}`),
		at("3 days", "delete", "success", "kubernetesNamespace", "{{cluster}}/old", "old", `{}`),
	)(t, s)
}

func kvHistory() []Step {
	const at = kbOne + "/history"
	steps := append(kbStage(kvUsers...), kvRefused("history", at, 403)...)
	return append(steps,
		tnGet("no token", "", at, 401).tnBefore(tnBoth(tnTokens("reads: k8s:read"), tnBoth(kbOn(kvHistoryObjects), kvHistoryActions))).tnWith("reads"),
		tnGet("a day", "viewer", at, 200),
		tnGet("who did it is for those who may read the audit log", "admin", at, 200),
		tnGet("an hour", "admin", at+"?period=1h", 200),
		tnGet("a week of a namespace", "admin", at+"?period=7d&namespace=side", 200),
		tnGet("a month", "admin", at+"?period=30d", 200),
		tnGet("an empty namespace", "admin", at+"?namespace=&period=1h", 200),
		tnGet("a namespace that cannot be one", "admin", at+"?namespace=a%2Fb", 400),
		tnGet("an unknown period", "admin", at+"?period=2d", 400),
		tnGet("an empty period", "admin", at+"?period=", 400),
		tnGet("events are refused", "admin", at+"?period=1h", 200).tnBefore(kbRefuse("GET /api/v1/events", 403)),
		tnGet("everything is refused", "admin", at, 403).tnBefore(kbRefuse("GET /*", 403)),
		tnGet("the cluster is down", "admin", at, 502).tnBefore(kvDown(true)),
	)
}
