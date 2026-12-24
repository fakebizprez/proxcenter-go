package harness

import (
	"testing"
)

func init() {
	kvAdd(map[string][]Step{"k8sviews-policies": kvPolicies(), "k8sviews-network": kvNetwork(), "k8sviews-network-rules": kvNetworkRules()})
}

const (
	kvKyverno   = "/apis/policies.kyverno.io/v1/validatingpolicies"
	kvReportsAt = "/apis/wgpolicyk8s.io/v1alpha2"
	// kvBrick says that ProxCenter installed Kyverno with three replicas.
	kvBrick = `INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, version, updated_by, updated_at) VALUES
		('b1', 'default', '{{cluster}}', 'kyverno', 'installed', '{"replicas": 3, "mirror": "registry.example.test/kyverno"}', '3.8.0', 'root', '2026-01-01')`
)

func kvPolicyObjects(k *Kube) {
	k.Serve("/apis/wgpolicyk8s.io/v1alpha2")
	ours := func(rule string) obj {
		return obj{"app.kubernetes.io/managed-by": "proxcenter", "proxcenter.io/policy-rule": rule}
	}
	k.Put(kvKyverno+"/pxc-disallow-latest", obj{"metadata": obj{"labels": ours("disallow-latest")}, "spec": obj{"validationActions": list{"Audit"}}, "status": obj{"conditionStatus": obj{"ready": true, "conditions": list{obj{"type": "WebhookConfigured", "status": "True"}}}}})
	k.Put(kvKyverno+"/pxc-pod-security", obj{"metadata": obj{"labels": ours("pod-security")}, "spec": obj{"validationActions": list{"Deny"}}, "status": obj{"conditions": list{obj{"type": "Ready", "status": "False", "message": "does not compile"}}}})
	k.Put(kvKyverno+"/pxc-other", obj{"metadata": obj{"labels": ours("disallow-latest")}})
	k.Put(kvKyverno+"/team", obj{"spec": obj{"validationActions": list{"Deny", "Audit"}}, "status": obj{"conditions": list{obj{"status": "True"}}}})
	result := func(policy, result, message string, more obj) obj {
		return kvMerge(obj{"policy": policy, "result": result, "message": message, "timestamp": obj{"seconds": 1767323045, "nanos": 5}}, more)
	}
	k.Put(kvReportsAt+"/namespaces/shop/policyreports/r1", obj{"scope": obj{"apiVersion": "v1", "kind": "Pod", "name": "web-2-a", "namespace": "shop"}, "results": list{
		result("pxc-disallow-latest", "fail", "uses latest", nil), result("pxc-disallow-latest", "warn", "twice", obj{"timestamp": obj{"seconds": "1767323046"}}), result("team", "pass", "fine", nil), result("team", "error", "broken", obj{"timestamp": nil})}})
	k.Put(kvReportsAt+"/namespaces/side/policyreports/r2", obj{"results": list{result("pxc-disallow-latest", "fail", "uses latest", obj{"resources": list{obj{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"}}})}})
	k.Put(kvReportsAt+"/namespaces/side/policyreports/empty", obj{"results": list{result("x", "fail", "about nothing", nil)}})
	k.Put(kvReportsAt+"/clusterpolicyreports/r3", obj{"scope": obj{"apiVersion": "v1", "kind": "Namespace", "name": "shop"}, "results": list{result("pxc-required-labels", "fail", "no labels", nil)}})
}

func kvPolicies() []Step {
	const at, violations = kbOne + "/policies", kbOne + "/policies/violations"
	latest := func(enabled bool, more obj) obj {
		return obj{"rules": kvMerge(obj{"disallow-latest": obj{"enabled": enabled, "mode": "Audit"}}, more)}
	}
	put := func(name, as string, body any, status int) Step { return tnSend(name, as, "PUT", at, body, status) }
	steps := append(kbStage(kvUsers...), kvRefused("policies", at, 403)...)
	steps[len(steps)-1].Before = kbOn(kvPolicyObjects)
	steps = append(steps, kvRefused("violations", violations, 200)...)
	steps = append(steps,
		tnGet("violations", "viewer", violations, 200),
		tnGet("violations again, from memory", "viewer", violations, 200),
		tnGet("policies next to a Kyverno of others", "admin", at, 200),
		put("save: visitor", "", latest(true, nil), 401),
		put("save: who only looks", "viewer", latest(true, nil), 403),
		put("save: a member of a project", "member", latest(true, nil), 403),
		put("save: another tenant", "acme", latest(true, nil), 404),
		put("save: a grant on another cluster", "far", latest(true, nil), 403),
		put("save next to a Kyverno of others", "admin", latest(true, nil), 409),
		put("save", "admin", latest(true, obj{"require-resources": obj{"enabled": true, "mode": "Enforce", "excluded": list{"side"}, "params": obj{"cpuLimit": true}}, "service-exposure": obj{"enabled": true, "mode": "Audit"}}), 200).tnBefore(tnSQL(kvBrick)),
		tnGet("policies", "admin", at, 200),
		tnGet("policies: who only looks", "viewer", at, 200),
		put("save fail closed, with one rule less", "admin", kvMerge(latest(false, obj{"service-exposure": obj{"enabled": true, "mode": "Audit"}}), obj{"failClosed": true}), 200),
		put("save a rule without its list", "admin", latest(true, obj{"allowed-registries": obj{"enabled": true, "mode": "Audit"}}), 400),
		put("save an unknown rule", "admin", latest(true, obj{"x": obj{}}), 400),
		tnRaw("save no JSON", "admin", "PUT", at, "{", 400),
		put("save fail closed with one replica", "admin", kvMerge(latest(true, nil), obj{"failClosed": true}), 409).tnBefore(tnSQL(`UPDATE k8s_infra_bricks SET options = '{}'`)),
		tnSend("save for an unknown cluster", "admin", "PUT", kbPath+"/none/policies", latest(true, nil), 404),
		put("save when ProxCenter does not know who it is", "admin", latest(true, obj{"service-exposure": obj{"enabled": true, "mode": "Audit"}}), 409).tnBefore(kbRefuse("POST /apis/authentication.k8s.io/v1/selfsubjectreviews", 403)),
		put("the cluster refuses a policy", "admin", latest(true, nil), 502).tnBefore(kbRefuse("PATCH "+kvKyverno+"/*", 403)),
		tnGet("the cluster refuses the policies", "viewer", at, 403).tnBefore(kbRefuse("GET "+kvKyverno, 403)),
		tnGet("the cluster has no policies", "viewer", at, 200).tnBefore(kbRefuse("GET "+kvKyverno, 404)),
		tnGet("the cluster refuses the reports", "viewer", violations, 403).tnBefore(kbRefuse("GET "+kvReportsAt+"/policyreports", 403)),
		kbImport("import it again", "second", "again"),
		tnGet("the reports are refused", "admin", kbPath+"/{{second}}/policies/violations", 403),
		tnGet("the policies without the reports", "admin", kbPath+"/{{second}}/policies", 200).tnBefore(kvClear("GET "+kvKyverno)),
		tnGet("the cluster has no reports", "admin", kbPath+"/{{second}}/policies/violations", 200).tnBefore(kbRefuse("GET "+kvReportsAt+"/policyreports", 404)),
		tnGet("the cluster is down", "admin", kbPath+"/{{second}}/policies", 502).tnBefore(kvDown(true)),
	)
	return steps
}

const kvNetPath = "/apis/networking.k8s.io/v1/namespaces/"

func kvNetworkObjects(k *Kube) {
	k.Serve("/apis/cilium.io/v2")
	workload := func(ns, name string, labels, selector obj) {
		k.Put("/apis/apps/v1/namespaces/"+ns+"/deployments/"+name, obj{"spec": obj{"selector": selector, "template": obj{"metadata": obj{"labels": labels}}}})
	}
	plain := func(labels obj) obj { return obj{"matchLabels": labels} }
	traefik := obj{"app.kubernetes.io/name": "traefik"}
	workload("kube-system", "traefik", traefik, plain(traefik))
	workload("default", "prom", obj{"app": "prometheus"}, plain(obj{"app": "prometheus"}))
	workload("shop", "fake", obj{"app": "kong"}, plain(obj{"app": "kong"})) // a member's own
	workload("shop", "other", obj{"app": "other"}, obj{"matchExpressions": list{obj{"key": "app", "operator": "Exists"}}})
	ours := obj{"app.kubernetes.io/managed-by": "proxcenter"}
	policy := func(ns, name string, labels, spec obj) {
		k.Put(kvNetPath+ns+"/networkpolicies/"+name, obj{"metadata": obj{"labels": labels}, "spec": spec})
	}
	names := func(names ...any) obj {
		return obj{"namespaceSelector": obj{"matchExpressions": list{obj{"key": "kubernetes.io/metadata.name", "operator": "In", "values": list(names)}}}}
	}
	policy("shop", "proxcenter-project-isolation", ours, obj{"podSelector": obj{}, "policyTypes": list{"Ingress"}, "ingress": list{obj{"from": list{names("shop", "kube-system", "default")}}}})
	policy("side", "proxcenter-project-isolation", ours, obj{"podSelector": obj{}, "policyTypes": list{"Ingress"}, "ingress": list{obj{"from": list{names("side")}}}})
	policy("side", "proxcenter-deny-all", ours, obj{"podSelector": obj{}, "policyTypes": list{"Ingress"}})
	policy("side", "both", nil, obj{"podSelector": obj{"matchExpressions": list{obj{"key": "app", "operator": "NotIn", "values": list{"x"}}}}, "egress": list{obj{}}, "ingress": list{obj{"from": list{}}, obj{"from": list{obj{"podSelector": obj{"matchLabels": obj{"k8s:app": "lb"}}, "namespaceSelector": obj{}}}}}})
	policy("side", "malformed", nil, obj{"podSelector": obj{}, "ingress": list{obj{"from": list{obj{"podSelector": obj{"matchExpressions": list{obj{"key": "a", "operator": "Like"}}}}}}}})
	k.Put("/apis/cilium.io/v2/namespaces/shop/ciliumnetworkpolicies/web", obj{"specs": list{obj{"endpointSelector": obj{"matchLabels": obj{"any:app": "web"}}, "ingress": list{}}, obj{"nodeSelector": obj{}, "ingress": list{}}, obj{"endpointSelector": obj{}, "description": "nothing"}}})
	k.Put("/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/all", obj{"spec": obj{"endpointSelector": obj{"matchLabels": obj{"k8s:io.kubernetes.pod.namespace": "side"}}, "egressDeny": list{}}})
}

func kvIsolated(t testing.TB, s *Side) {
	tnSQL(`UPDATE k8s_projects SET network_isolation = true`, kvBrick, `INSERT INTO k8s_policy_settings (cluster_id, tenant_id, rules, fail_closed, updated_at) VALUES ('{{cluster}}', 'default', '{"protect-proxcenter-objects": {"enabled": true, "mode": "Enforce"}}', false, now())`)(t, s)
}

func kvNetwork() []Step {
	const at = kbOne + "/policies/network"
	steps := append(kbStage(append(kvUsers, "owner", "reader")...), kvRefused("network", at, 200)...)
	steps[len(steps)-7].Before = kbOn(kvNetworkObjects)
	return append(steps,
		tnGet("network", "viewer", at, 200),
		tnGet("network of who changes it", "admin", at, 200).tnBefore(kvIsolated),
		tnGet("network of a project's owner", "owner", at, 200),
		tnGet("network of who looks at a project", "reader", at, 200),
		tnGet("a namespace of the project is gone", "member", at, 200).tnBefore(kbOn(func(k *Kube) { k.Drop("/api/v1/namespaces/shop") })),
		tnGet("network of an unknown cluster", "admin", kbPath+"/none/policies/network", 404),
		tnGet("the cluster refuses the policies", "viewer", at, 403).tnBefore(kbRefuse("GET /apis/networking.k8s.io/v1/networkpolicies", 403)),
		kbImport("import it again", "second", "again"),
		tnGet("network without the workloads", "admin", kbPath+"/{{second}}/policies/network", 200).tnBefore(tnBoth(kvClear("GET /apis/networking.k8s.io/v1/networkpolicies"), kbRefuse("GET /apis/apps/v1/deployments", 403))),
		tnGet("the cluster is down", "viewer", at, 502).tnBefore(kvDown(true)),
	)
}

func kvNetworkRules() []Step {
	const at = kbOne + "/policies/network"
	deny := func(ns string) obj { return obj{"namespace": ns, "preset": "deny-all"} }
	post := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", at, body, status) }
	remove := func(name, as, ns, policy string, status int) Step {
		return tnSend(name, as, "DELETE", at, obj{"namespace": ns, "name": policy}, status)
	}
	addresses := func(cidr any, ports ...any) obj {
		return obj{"namespace": "shop", "preset": "cidr", "cidr": cidr, "ports": list(ports)}
	}
	steps := kbStage(append(kvUsers, "owner")...)
	steps = append(steps,
		post("write: visitor", "", deny("shop"), 401).tnBefore(kbOn(kvNetworkObjects)),
		post("write: no rights", "nobody", deny("shop"), 403),
		post("write: another tenant", "acme", deny("shop"), 404),
		post("write: who only looks", "viewer", deny("shop"), 403),
		post("write: a member of the project", "member", deny("shop"), 403),
		post("write: a grant on another cluster", "far", deny("shop"), 403),
		post("write: an owner in their project", "owner", deny("shop"), 201),
		post("write: an owner in another project", "owner", deny("side"), 403),
		post("write it again", "admin", deny("shop"), 200),
		post("let in the namespace", "admin", obj{"namespace": "side", "preset": "same-namespace"}, 201),
		post("let in the project", "owner", obj{"namespace": "shop", "preset": "same-project"}, 201),
		post("let in the project of a namespace without one", "admin", obj{"namespace": "free", "preset": "same-project"}, 409).tnBefore(kbOn(func(k *Kube) { k.Put("/api/v1/namespaces/free", obj{}) })),
		post("let in the load balancer", "admin", obj{"namespace": "side", "preset": "from-ingress"}, 201),
		post("let in addresses", "admin", addresses("10.0.0.0/8", obj{"port": 443}, obj{"protocol": "UDP", "port": 53}, obj{"port": 443}), 201),
		post("let in addresses of IPv6", "admin", addresses("FD00::/8"), 201),
		post("addresses that are none", "admin", addresses("10.0.0.0/33"), 400),
		post("a port that is none", "admin", addresses("10.0.0.0/8", obj{"port": 0}), 400),
		post("another rule", "admin", obj{"namespace": "shop", "preset": "open"}, 400),
		post("a namespace that cannot be one", "admin", deny("a/b"), 400),
		post("a namespace of the cluster", "admin", deny("kube-system"), 409),
		tnRaw("no JSON", "admin", "POST", at, "{", 400),
		tnSend("write in an unknown cluster", "admin", "POST", kbPath+"/none/policies/network", deny("shop"), 404),
		post("write over the rule of someone else", "admin", deny("free"), 409).tnBefore(kbOn(func(k *Kube) {
			k.Put(kvNetPath+"free/networkpolicies/proxcenter-deny-all", obj{"spec": obj{"podSelector": obj{}}})
		})),
		remove("delete the rule of someone else", "admin", "free", "proxcenter-deny-all", 409),
		remove("delete: visitor", "", "shop", "proxcenter-deny-all", 401),
		remove("delete: a member of the project", "member", "shop", "proxcenter-deny-all", 403),
		remove("delete: an owner in another project", "owner", "side", "proxcenter-allow-same-namespace", 403),
		remove("delete the isolation", "admin", "shop", "proxcenter-project-isolation", 400),
		remove("delete: an owner in their project", "owner", "shop", "proxcenter-deny-all", 200),
		remove("delete it again", "admin", "shop", "proxcenter-deny-all", 404),
		remove("delete addresses", "admin", "shop", "proxcenter-allow-cidr-10-0-0-0-8-tcp443-udp53", 200),
		remove("delete in a namespace of the cluster", "admin", "default", "proxcenter-deny-all", 409),
		post("the cluster refuses the rule", "admin", deny("side"), 403).tnBefore(kbRefuse("POST "+kvNetPath+"side/networkpolicies", 403)),
		remove("the cluster refuses to delete", "admin", "side", "proxcenter-allow-same-namespace", 403).tnBefore(kbRefuse("DELETE "+kvNetPath+"side/networkpolicies/proxcenter-allow-same-namespace", 403)),
		post("the cluster is down", "admin", deny("shop"), 502).tnBefore(kvDown(true)),
	)
	return steps
}
