package harness

func init() {
	for name, steps := range map[string][]Step{"k8s-namespaces": kbNamespaces(), "k8s-projects": kbProjects(), "k8s-project-changes": kbProjectChanges()} {
		scenarios[name], licensed[name] = steps, true
	}
}

// kbSystem gives the cluster an ingress controller and a monitoring stack, and a
// project one that only calls itself so.
func kbSystem(k *Kube) {
	for _, ns := range []string{"ingress", "monitoring"} {
		k.Put("/api/v1/namespaces/"+ns, obj{"metadata": obj{"labels": obj{"kubernetes.io/metadata.name": ns}}, "status": obj{"phase": "Active"}})
	}
	workload := func(app string) obj {
		labels := obj{"app.kubernetes.io/name": app}
		return obj{"spec": obj{"selector": obj{"matchLabels": labels}, "template": obj{"metadata": obj{"labels": labels}}}}
	}
	k.Put("/apis/apps/v1/namespaces/ingress/deployments/traefik", workload("traefik"))
	k.Put("/apis/apps/v1/namespaces/monitoring/statefulsets/prometheus", workload("prometheus"))
	k.Put("/apis/apps/v1/namespaces/side/deployments/prometheus", workload("prometheus"))
}

func kbApart(k *Kube) { k.Apart = true }

func kbNamespaces() []Step {
	const base = kbOne + "/namespaces"
	add := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", base, body, status) }
	set := func(name, as, ns string, body any, status int) Step {
		return tnSend(name, as, "PATCH", base+"/"+ns, body, status)
	}
	del := func(name, as, ns string, status int) Step {
		return tnSend(name, as, "DELETE", base+"/"+ns, nil, status)
	}
	return append(kbStage("nobody", "acme", "viewer", "far", "member", "owner", "outsider"),
		add("visitor adds", "", obj{"name": "one"}, 401).tnBefore(kbOn(kbApart)),
		add("a viewer adds", "viewer", obj{"name": "one"}, 403),
		add("a grant on another cluster adds", "far", obj{"name": "one"}, 403),
		add("another tenant adds", "acme", obj{"name": "one"}, 404),
		add("a name that is none", "admin", obj{"name": "../x"}, 400),
		add("the name of a system namespace", "admin", obj{"name": "velero"}, 400),
		add("a label of Kubernetes", "admin", obj{"name": "one", "labels": obj{"pod-security.kubernetes.io/enforce": "privileged"}}, 400),
		add("a label that is a number", "admin", obj{"name": "one", "labels": obj{"a": 1}}, 400),
		add("the label of a project", "admin", obj{"name": "one", "annotations": obj{"proxcenter.io/project": "shop"}}, 400),
		add("a level that is none", "admin", obj{"name": "one", "podSecurity": "loose"}, 400),
		add("a quota that is none", "admin", obj{"name": "one", "quota": obj{"cpu": "many"}}, 400),
		add("add", "admin", obj{"name": "one", "labels": obj{"team": "a"}, "annotations": obj{"example.test/note": "hé"}, "podSecurity": "privileged"}, 201),
		add("add it again", "admin", obj{"name": "one"}, 409),
		add("a token adds one with a quota", "", obj{"name": "two", "quota": obj{"cpu": "500m", "memory": "2Gi", "pods": 5}}, 201).tnBefore(tnTokens("reads: k8s:read", "writes: k8s:write")).tnWith("writes"),
		add("a token that only reads adds", "", obj{"name": "three"}, 403).tnWith("reads"),
		add("a quota the cluster refuses", "admin", obj{"name": "three", "quota": obj{"pods": 5}}, 201).tnBefore(kbRefuse("POST /api/v1/namespaces/three/resourcequotas", 403)),
		add("a namespace the cluster refuses", "admin", obj{"name": "four"}, 403).tnBefore(kbRefuse("POST /api/v1/namespaces", 403)),
		add("a member adds to the project", "member", obj{"name": "four", "project": "p-shop"}, 403).tnBefore(kbRefuse("POST /api/v1/namespaces", 0)),
		add("an owner adds without a project", "owner", obj{"name": "four"}, 403),
		add("an owner adds to another project", "owner", obj{"name": "four", "project": "p-side"}, 403),
		add("an owner of another cluster adds", "outsider", obj{"name": "four", "project": "p-far"}, 403),
		add("an owner adds a privileged one", "owner", obj{"name": "four", "project": "p-shop", "podSecurity": "privileged"}, 400),
		add("an owner adds", "owner", obj{"name": "four", "project": "p-shop", "quota": obj{"pods": 5000}, "podSecurity": "restricted"}, 201).tnBefore(tnBoth(kbOn(kbSystem), tnSQL(`INSERT INTO k8s_project_namespaces (id, project_id, cluster_id, namespace) VALUES ('old', 'p-side', '{{cluster}}', 'four')`, `UPDATE k8s_projects SET network_isolation = true WHERE id = 'p-shop'`))),
		add("a project nobody has", "admin", obj{"name": "five", "project": "none"}, 404),
		add("a project of another cluster", "admin", obj{"name": "five", "project": "p-far"}, 404),
		add("an administrator adds to a project", "admin", obj{"name": "five", "project": "p-shop", "quota": obj{"pods": 7}}, 201),

		tnGet("visitor reads", "", base+"/shop", 401),
		tnGet("no rights to read", "nobody", base+"/shop", 403),
		tnGet("another tenant reads", "acme", base+"/shop", 404),
		tnGet("a member reads another", "member", base+"/side", 403),
		tnGet("a name that moves", "admin", base+"/a%2Fb", 400),
		tnGet("one that is gone", "admin", base+"/none", 404),
		tnGet("a namespace", "viewer", base+"/one", 200),
		tnGet("a member reads its own", "member", base+"/shop", 200),
		tnGet("a system namespace", "viewer", base+"/kube-system", 200),
		tnGet("a token reads one with a quota", "", base+"/two", 200).tnWith("reads"),
		tnGet("a namespace of a brick and of tools", "viewer", base+"/metallb-system", 200).tnBefore(tnBoth(tnSQL(`INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, updated_by, updated_at) VALUES ('b1', 'default', '{{cluster}}', 'metallb', 'installed', '{}', 'root', now())`), kbOn(func(k *Kube) {
			k.Put("/api/v1/namespaces/metallb-system", obj{"metadata": obj{"labels": obj{"kustomize.toolkit.fluxcd.io/name": "x", "pod-security.kubernetes.io/enforce": "privileged"}, "annotations": obj{"note": "x"}}, "status": obj{"phase": "Active"}})
			for _, release := range []string{"sh.helm.release.v1.b.v1", "sh.helm.release.v1.a.v1", "sh.helm.release.v1.a.v2"} {
				k.Put("/api/v1/namespaces/metallb-system/secrets/"+release, obj{"type": "helm.sh/release.v1", "metadata": obj{"labels": obj{"owner": "helm", "name": release[len("sh.helm.release.v1.") : len(release)-3]}}})
			}
		}))),
		tnGet("a count the cluster refuses", "viewer", base+"/shop", 200).tnBefore(kbRefuse("GET /api/v1/namespaces/shop/services", 403)),

		set("visitor changes", "", "one", obj{}, 401),
		set("an owner changes", "owner", "shop", obj{"podSecurity": "baseline"}, 403),
		set("a change that is none", "admin", "one", obj{"labels": list{}}, 400),
		set("a level a project may not have", "admin", "shop", obj{"podSecurity": "privileged"}, 409),
		set("change", "admin", "one", obj{"labels": obj{"team": "b", "tier": "x"}, "podSecurity": "baseline", "quota": obj{"memory": "1Gi"}}, 200),
		set("a token takes everything away", "", "one", obj{}, 200).tnWith("writes"),
		set("change the quota", "admin", "two", obj{"quota": obj{"pods": 9}}, 200),
		set("change one that is gone", "admin", "none", obj{}, 404),

		del("visitor deletes", "", "one", 401),
		del("a member deletes", "member", "shop", 403),
		del("an owner deletes another", "owner", "side", 403),
		del("a system namespace is not deleted", "admin", "kube-system", 409),
		del("the cluster refuses to delete", "admin", "one", 403).tnBefore(kbRefuse("DELETE /api/v1/namespaces/one", 403)),
		del("a token deletes", "", "two", 200).tnWith("writes"),
		del("an owner deletes", "owner", "four", 200),
		del("one that is gone already", "admin", "four", 404),
	)
}

func kbProjects() []Step {
	const base = kbOne + "/projects"
	add := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", base, body, status) }
	set := func(name, as, on string, body any, status int) Step {
		return tnSend(name, as, "PATCH", base+"/"+on, body, status)
	}
	return append(kbStage("nobody", "acme", "viewer", "far", "member", "owner", "outsider"),
		tnGet("visitor lists", "", base, 401),
		tnGet("no rights to list", "nobody", base, 403),
		tnGet("a grant on another cluster lists", "far", base, 403),
		tnGet("an owner of another cluster lists", "outsider", base, 403),
		tnGet("another tenant lists", "acme", base, 404),
		tnGet("a token lists", "", base, 401).tnBefore(tnTokens("reads: k8s:read", "writes: k8s:write")).tnWith("reads"),
		tnGet("every project", "admin", base, 200),
		tnGet("a viewer lists", "viewer", base, 200),
		tnGet("a member lists", "member", base, 200),
		tnGet("an owner lists while the relay is on", "owner", base, 200).tnBefore(tnSQL(`UPDATE kubernetes_clusters SET relay_enabled = true WHERE id = '{{cluster}}'`)),
		tnGet("a viewer lists while the relay is on", "viewer", base, 200),

		tnGet("visitor lists those of the tenant", "", "/api/v1/k8s/projects", 401),
		tnGet("no rights to those of the tenant", "nobody", "/api/v1/k8s/projects", 403),
		tnGet("a member and those of the tenant", "member", "/api/v1/k8s/projects", 200),
		tnGet("those of the tenant", "admin", "/api/v1/k8s/projects", 200),
		tnGet("those of one cluster", "viewer", "/api/v1/k8s/projects", 200),
		tnGet("those of another tenant", "acme", "/api/v1/k8s/projects", 200),

		add("visitor adds", "", obj{"name": "new"}, 401),
		add("a viewer adds", "viewer", obj{"name": "new"}, 403),
		add("an owner adds", "owner", obj{"name": "new"}, 403),
		add("another tenant adds", "acme", obj{"name": "new"}, 404),
		add("a name that is none", "admin", obj{"name": "New"}, 400),
		add("a description that is none", "admin", obj{"name": "new", "description": 7}, 400),
		add("a quota that is none", "admin", obj{"name": "new", "quota": obj{"pods": 0}}, 400),
		add("an isolation that is none", "admin", obj{"name": "new", "networkIsolation": "yes"}, 400),
		add("add", "admin", obj{"name": "new", "description": " for tests ", "quota": obj{"cpu": "4", "memory": "8Gi", "pods": 50}}, 201).tnSave("project", "project.id"),
		add("add without isolation", "admin", obj{"name": "open", "networkIsolation": false, "quota": obj{"cpu": ""}}, 201),
		add("a name that is taken", "admin", obj{"name": "new"}, 409),
		tnGet("every project after", "admin", base, 200),

		set("visitor changes", "", "p-shop", obj{"name": "shop"}, 401),
		set("an owner changes", "owner", "p-shop", obj{"name": "shop"}, 403),
		set("a project nobody has", "admin", "none", obj{"name": "shop"}, 404),
		set("a project of another cluster", "admin", "p-far", obj{"name": "shop"}, 404),
		set("a change that is none", "admin", "p-shop", obj{"name": ""}, 400),
		set("a name that is taken by another", "admin", "p-shop", obj{"name": "side"}, 409),
		set("a description", "admin", "p-shop", obj{"name": "shop", "description": "the shop"}, 200),
		set("another name", "admin", "p-shop", obj{"name": "store", "quota": obj{"pods": 3}}, 200).tnBefore(kbOn(kbSystem)),
		set("the cluster refuses the label", "admin", "p-shop", obj{"name": "shop", "networkIsolation": false}, 200).tnBefore(kbRefuse("PATCH /api/v1/namespaces/shop", 403)),
		set("isolation on", "admin", "p-shop", obj{"name": "shop", "networkIsolation": true}, 200),
		tnLost("the database is lost", "member", base).tnBut(kbLost...),
	)
}

func kbProjectChanges() []Step {
	const one = kbOne + "/projects/p-shop"
	const shop = "/apis/networking.k8s.io/v1/namespaces/shop/networkpolicies/"
	put := func(name, as, on, method string, body any, status int) Step {
		return tnSend(name, as, method, on+"/namespaces", body, status)
	}
	again := func(name, as string, status int) Step {
		return tnSend(name, as, "POST", one+"/isolation", nil, status)
	}
	expose := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PATCH", kbOne+"/projects/exposure", body, status)
	}
	policy := func(name string, ours bool) func(k *Kube) {
		return func(k *Kube) {
			labels := obj{}
			if ours {
				labels["app.kubernetes.io/managed-by"] = "proxcenter"
			}
			k.Put(shop+name, obj{"metadata": obj{"labels": labels}, "spec": obj{"podSelector": obj{}}})
		}
	}
	rules := func(on string) string {
		return `INSERT INTO k8s_policy_settings (cluster_id, tenant_id, rules, fail_closed, updated_by, updated_at) VALUES ('{{cluster}}', 'default', '{` + on + `}', false, 'root', now())
			ON CONFLICT (cluster_id) DO UPDATE SET rules = EXCLUDED.rules`
	}
	return append(kbStage("nobody", "acme", "viewer", "member", "owner", "outsider"),
		put("visitor adds a namespace", "", one, "POST", obj{"namespace": "default"}, 401).tnBefore(kbOn(kbApart)),
		put("an owner adds a namespace", "owner", one, "POST", obj{"namespace": "default"}, 403),
		put("another tenant adds a namespace", "acme", one, "POST", obj{"namespace": "default"}, 404),
		put("no namespace", "admin", one, "POST", obj{}, 400),
		put("a namespace that moves", "admin", one, "POST", obj{"namespace": ".."}, 400),
		put("a system namespace", "admin", one, "POST", obj{"namespace": "kube-system"}, 409),
		put("a namespace of another project", "admin", one, "POST", obj{"namespace": "side"}, 409),
		put("a namespace nobody has", "admin", one, "POST", obj{"namespace": "none"}, 404).tnBefore(tnBoth(kbOn(kbSystem), tnSQL(`UPDATE k8s_projects SET network_isolation = true WHERE id = 'p-shop'`))),
		put("a namespace", "admin", one, "POST", obj{"namespace": "ingress"}, 201),
		put("the same again", "admin", one, "POST", obj{"namespace": "ingress"}, 201).tnBefore(kbOn(policy("proxcenter-allow-same-project", true))),
		put("a namespace with a level", "admin", one, "POST", obj{"namespace": "strict"}, 201).tnBefore(tnBoth(kbOn(func(k *Kube) {
			k.Put("/api/v1/namespaces/strict", obj{"metadata": obj{"labels": obj{"pod-security.kubernetes.io/enforce": "restricted"}}})
		}), kbRefuse("POST /apis/networking.k8s.io/v1/namespaces/strict/networkpolicies", 403))),
		put("the cluster refuses the label", "admin", one, "POST", obj{"namespace": "monitoring"}, 403).tnBefore(kbRefuse("PATCH /api/v1/namespaces/monitoring", 403)),
		put("visitor takes a namespace out", "", one, "DELETE", obj{"namespace": "strict"}, 401),
		put("an owner takes a namespace out", "owner", one, "DELETE", obj{"namespace": "strict"}, 403),
		put("a namespace of another project out", "admin", one, "DELETE", obj{"namespace": "side"}, 404),
		put("a namespace out", "admin", one, "DELETE", obj{"namespace": "ingress"}, 200),
		put("a namespace out that is gone", "admin", one, "DELETE", obj{"namespace": "strict"}, 200).tnBefore(kbOn(func(k *Kube) { k.Drop("/api/v1/namespaces/strict") })),

		again("visitor isolates again", "", 401),
		again("a member isolates again", "member", 403),
		again("an owner of another cluster isolates again", "outsider", 403),
		again("another tenant isolates again", "acme", 404),
		again("an owner isolates again", "owner", 200).tnBefore(kbOn(func(k *Kube) { k.Drop(shop + "proxcenter-project-isolation") })),
		again("a policy of someone else", "admin", 502).tnBefore(kbOn(policy("proxcenter-project-isolation", false))),
		again("the cluster is slow to change", "admin", 502).tnBefore(tnBoth(kbOn(policy("proxcenter-project-isolation", true)), kbRefuse("PUT "+shop+"proxcenter-project-isolation", 409))),
		tnSend("a project without isolation", "admin", "POST", kbOne+"/projects/p-side/isolation", nil, 409).tnBefore(tnSQL(`UPDATE k8s_projects SET network_isolation = false WHERE id = 'p-side'`)),
		tnSend("a project nobody has", "admin", "POST", kbOne+"/projects/none/isolation", nil, 404),

		expose("visitor exposes", "", obj{"nodePort": true, "loadBalancer": true}, 401),
		expose("an owner exposes", "owner", obj{"nodePort": true, "loadBalancer": true}, 403),
		expose("another tenant exposes", "acme", obj{"nodePort": true, "loadBalancer": true}, 404),
		expose("half an answer", "admin", obj{"nodePort": true}, 400),
		expose("expose", "admin", obj{"nodePort": true, "loadBalancer": false}, 200),
		expose("the rule is off", "admin", obj{"nodePort": false, "loadBalancer": false}, 200).tnBefore(tnSQL(
			`INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, updated_by, updated_at) VALUES ('b1', 'default', '{{cluster}}', 'kyverno', 'installed', '{"replicas": 1}', 'root', now())`,
			rules(`"service-exposure": {"enabled": false, "mode": "Enforce"}`))),
		expose("with every rule", "admin", obj{"nodePort": false, "loadBalancer": true}, 200).tnBefore(tnSQL(rules(`
			"service-exposure": {"enabled": true, "mode": "Enforce", "excluded": ["zoo", "b"]}, "allowed-registries": {"enabled": true, "mode": "Audit", "params": {"registries": ["registry.example.test/team", "docker.io"]}},
			"disallow-latest": {"enabled": true, "mode": "Audit"}, "require-resources": {"enabled": true, "mode": "Enforce", "params": {"cpuLimit": true}}, "disallow-default-namespace": {"enabled": true, "mode": "Audit"},
			"required-labels": {"enabled": true, "mode": "Audit", "params": {"labels": ["team", "example.test/tier"]}}, "pod-security": {"enabled": true, "mode": "Audit", "params": {"level": "restricted"}},
			"protect-proxcenter-objects": {"enabled": true, "mode": "Enforce"}`))),
		tnGet("the rule in the list", "admin", kbOne+"/projects", 200),
		expose("fewer rules, and everything", "admin", obj{"nodePort": true, "loadBalancer": true}, 200).tnBefore(tnSQL(rules(`"service-exposure": {"enabled": true, "mode": "Audit"}, "pod-security": {"enabled": true, "mode": "Audit"}, "require-resources": {"enabled": true, "mode": "Audit"}`))),
		expose("nothing", "admin", obj{"nodePort": false, "loadBalancer": false}, 200),
		expose("a rule that lacks its list", "admin", obj{"nodePort": true, "loadBalancer": false}, 502).tnBefore(tnSQL(rules(`"service-exposure": {"enabled": true, "mode": "Audit"}, "required-labels": {"enabled": true, "mode": "Audit"}`))),
		expose("the cluster refuses the rule", "admin", obj{"nodePort": true, "loadBalancer": false}, 502).tnBefore(tnBoth(tnSQL(rules(`"service-exposure": {"enabled": true, "mode": "Audit"}`)), kbRefuse("PATCH /apis/policies.kyverno.io/v1/validatingpolicies/pxc-service-exposure", 403))),

		tnSend("visitor deletes", "", "DELETE", one, nil, 401),
		tnSend("an owner deletes", "owner", "DELETE", one, nil, 403),
		tnSend("another tenant deletes", "acme", "DELETE", one, nil, 404),
		tnSend("delete", "admin", "DELETE", one, nil, 200).tnBefore(kbOn(policy("proxcenter-allow-same-project", true))),
		tnSend("delete it again", "admin", "DELETE", one, nil, 404),
		tnSend("the cluster is down", "admin", "DELETE", kbOne+"/projects/p-side", nil, 200).tnBefore(kbOn(func(k *Kube) { k.Down(true) })),
	)
}
