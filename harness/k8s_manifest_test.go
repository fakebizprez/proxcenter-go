package harness

import "strings"

func init() {
	for name, steps := range map[string][]Step{"k8s-manifest": kbManifest(), "k8s-manifest-member": kbMemberManifest()} {
		scenarios[name], licensed[name] = steps, true
	}
}

const kbConfigMap = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: fresh\n  namespace: shop\ndata:\n  a: \"1\"\n  long: " + "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen\n"

// kbApply is the request that applies a text.
func kbApply(name, as, mode, yaml string, dry bool, status int, extra ...any) Step {
	body := obj{"yaml": yaml, "mode": mode, "dryRun": dry}
	for i := 0; i < len(extra); i += 2 {
		body[extra[i].(string)] = extra[i+1]
	}
	return tnSend(name, as, "POST", kbOne+"/manifest", body, status)
}

func kbManifest() []Step {
	const at = kbOne + "/manifest"
	const deployment = at + "?kind=deployment&namespace=shop&name=web"
	const secret = "apiVersion: v1\nkind: Secret\nmetadata: {name: db, namespace: shop}\nstringData: {password: changed, user: shop, extra: new}\n"
	odd := func(k *Kube) {
		k.Put("/api/v1/namespaces/shop/secrets/odd", obj{"type": "Opaque", "data": obj{"bytes": "/wABAg==", "text": "aMOpbGxvCg==", "control": "AWE=", "empty": ""}})
	}
	return append(kbStage("nobody", "acme", "viewer", "far", "reader", "member"),
		tnGet("visitor reads", "", deployment, 401),
		tnGet("no rights to read", "nobody", deployment, 403),
		tnGet("a viewer reads", "viewer", deployment, 403),
		tnGet("a grant on another cluster reads", "far", deployment, 403),
		tnGet("another tenant reads", "acme", deployment, 404),
		tnGet("a project viewer reads", "reader", deployment, 403),
		tnGet("a token reads", "", deployment, 405).tnBefore(tnTokens("reads: k8s:read", "writes: k8s:write")).tnWith("writes"),
		tnGet("no name", "admin", at+"?kind=deployment&namespace=shop", 400),
		tnGet("a name that moves", "admin", at+"?kind=deployment&namespace=shop&name=a%2Fb", 404),
		tnGet("an unknown kind", "admin", at+"?kind=cat&namespace=shop&name=web", 404),
		tnGet("an event", "admin", at+"?kind=event&namespace=shop&name=e1", 404),
		tnGet("an object that is gone", "admin", at+"?kind=deployment&namespace=shop&name=none", 404),
		tnGet("a deployment", "admin", deployment, 200),
		tnGet("a node", "admin", at+"?kind=node&name=worker-1", 200),
		tnGet("a secret", "admin", at+"?kind=secret&namespace=shop&name=db", 200),
		tnGet("a secret with bytes", "admin", at+"?kind=secret&namespace=shop&name=odd", 200).tnBefore(kbOn(odd)),
		tnGet("a secret that is gone", "admin", at+"?kind=secret&namespace=shop&name=none", 404),
		tnGet("a custom kind", "admin", at+"?kind=cr:shop.example.com/v1/widgets&namespace=shop&name=one", 200),
		tnGet("a custom kind nobody defined", "admin", at+"?kind=cr:shop.example.com/v1/things&namespace=shop&name=one", 404),
		tnGet("a member reads", "member", deployment, 200),
		tnGet("a member reads elsewhere", "member", at+"?kind=deployment&namespace=side&name=web", 403),
		tnGet("a member reads without a namespace", "member", at+"?kind=deployment&name=web", 403),
		tnGet("a member reads a node", "member", at+"?kind=node&namespace=shop&name=worker-1", 403),
		tnGet("a member reads a custom kind", "member", at+"?kind=cr:shop.example.com/v1/widgets&namespace=shop&name=one", 403),
		tnGet("the cluster refuses to read", "admin", at+"?kind=pod&namespace=shop&name=web-2-a", 403).tnBefore(kbRefuse("GET /api/v1/namespaces/shop/pods/web-2-a", 403)),

		kbApply("visitor applies", "", "import", kbConfigMap, false, 401),
		kbApply("a viewer applies", "viewer", "import", kbConfigMap, false, 403),
		kbApply("another tenant applies", "acme", "import", kbConfigMap, false, 404),
		kbApply("a token that only reads applies", "", "import", kbConfigMap, false, 403).tnWith("reads"),
		kbApply("no mode", "admin", "", kbConfigMap, false, 400),
		tnRaw("no JSON", "admin", "POST", at, "{", 400),
		kbApply("no YAML", "admin", "import", "a: [", false, 400).tnBut("body.message", "Another parser words the mistake in its own way."),
		kbApply("no object", "admin", "import", "a: 1", false, 400),
		kbApply("a tag", "admin", "import", "apiVersion: v1\nkind: Pod\nmetadata: {name: x}\nspec: !!set {a}\n", false, 400),
		kbApply("too many", "admin", "import", strings.Repeat("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\n---\n", 51), false, 400),
		kbApply("too large", "admin", "import", "a: "+strings.Repeat("x", 1<<20), false, 413),
		kbApply("try a new object", "admin", "import", kbConfigMap, true, 200),
		kbApply("a new object", "admin", "import", kbConfigMap, false, 200, "source", "form"),
		kbApply("the same again", "admin", "import", kbConfigMap, false, 200),
		kbApply("a token changes it", "", "import", strings.Replace(kbConfigMap, `"1"`, `"2"`, 1), false, 200).tnWith("writes"),
		kbApply("try a secret", "admin", "import", secret, true, 200),
		kbApply("many at once", "admin", "import", `apiVersion: v1
kind: List
items:
- {apiVersion: v1, kind: ConfigMap, metadata: {name: inside, namespace: brand-new}, data: {a: b}}
- {apiVersion: v1, kind: ConfigMap, metadata: {name: given}, data: {n: "007"}}
---
apiVersion: shop.example.com/v1
kind: Gadget
metadata: {name: small}
spec: {size: 010, ratio: 1.50, on: yes, when: 2026-01-02}
---
---
apiVersion: v1
kind: Namespace
metadata: {name: brand-new}
`, true, 200, "namespace", "shop"),
		kbApply("a kind nobody has", "admin", "import", "apiVersion: v1\nkind: Unknown\nmetadata: {name: nobody}\n", true, 200, "namespace", "shop").tnBut("kube reads", kbRepeats),
		kbApply("in the usual namespace", "admin", "import", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: usual}\n", false, 200),
		kbApply("a write the cluster refuses", "admin", "import", kbConfigMap, false, 200).tnBefore(kbRefuse("PATCH /api/v1/namespaces/shop/configmaps/fresh", 422)),
		kbApply("a read the cluster refuses", "admin", "import", kbConfigMap, false, 200).tnBefore(tnBoth(kbRefuse("PATCH /api/v1/namespaces/shop/configmaps/fresh", 0), kbRefuse("GET /api/v1/namespaces/shop/configmaps/fresh", 403))),
		kbApply("two to edit", "admin", "edit", kbConfigMap+"---\n"+kbConfigMap, true, 400).tnBefore(kbRefuse("GET /api/v1/namespaces/shop/configmaps/fresh", 0)),
		kbApply("another object to edit", "admin", "edit", kbConfigMap, true, 400, "expect", obj{"kind": "ConfigMap", "name": "fresh"}),
		kbApply("try an edit", "admin", "edit", kbConfigMap, true, 200, "expect", obj{"kind": "ConfigMap", "name": "fresh", "namespace": "shop"}),
		kbApply("an edit", "admin", "edit", kbConfigMap, false, 200),
		kbApply("an edit of an old version", "admin", "edit", strings.Replace(kbConfigMap, "  name: fresh", "  name: fresh\n  resourceVersion: \"1\"", 1), false, 200),
		kbApply("the cluster is down", "admin", "import", kbConfigMap, false, 200).tnBefore(kbOn(func(k *Kube) { k.Down(true) })),
	)
}

func kbMemberManifest() []Step {
	const service = "apiVersion: v1\nkind: Service\nmetadata: {name: s, namespace: shop}\nspec: "
	const pod = "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: shop}\nspec: "
	const container = "containers: [{name: c, image: x"
	member := func(name, yaml string, status int, extra ...any) Step {
		return kbApply(name, "member", "import", yaml, true, status, extra...)
	}
	relay := func(on string) string {
		return `UPDATE kubernetes_clusters SET relay_enabled = ` + on + ` WHERE id = '{{cluster}}'`
	}
	exposed := func(port, balancer string) string {
		return `UPDATE kubernetes_clusters SET member_node_port = ` + port + `, member_load_balancer = ` + balancer + ` WHERE id = '{{cluster}}'`
	}
	return append(kbStage("member", "owner", "reader", "outsider"),
		member("the relay is off", kbConfigMap, 403),
		kbApply("a project viewer applies", "reader", "import", kbConfigMap, true, 403).tnBefore(tnSQL(relay("true"))),
		kbApply("a project of another cluster applies", "outsider", "import", kbConfigMap, true, 403),
		member("a member tries", kbConfigMap, 200),
		kbApply("a member applies", "member", "import", kbConfigMap, false, 200),
		kbApply("an owner applies", "owner", "import", kbConfigMap, false, 200, "source", "form"),
		kbApply("a member edits", "member", "edit", kbConfigMap, false, 200),
		member("without a namespace", strings.Replace(kbConfigMap, "  namespace: shop\n", "", 1), 200, "namespace", "shop"),
		member("in no namespace", strings.Replace(kbConfigMap, "  namespace: shop\n", "", 1), 403),
		member("another namespace", strings.Replace(kbConfigMap, "namespace: shop", "namespace: side", 1), 403),
		member("one object of another namespace", kbConfigMap+"---\n"+strings.Replace(kbConfigMap, "namespace: shop", "namespace: side", 1), 403),
		member("a right", "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: x, namespace: shop}\n", 403),
		member("a quota", "apiVersion: v1\nkind: ResourceQuota\nmetadata: {name: proxcenter-quota, namespace: shop}\n", 403),
		member("a custom kind", "apiVersion: shop.example.com/v1\nkind: Widget\nmetadata: {name: x, namespace: shop}\n", 403),
		member("a namespace", "apiVersion: v1\nkind: Namespace\nmetadata: {name: shop}\n", 403),
		member("a pod of the project", pod+"{"+container+"}]}", 200),
		member("a pod on the network of the node", pod+"{hostNetwork: true, "+container+"}]}", 403),
		member("a privileged pod", pod+"{"+container+", securityContext: {privileged: true}}]}", 403),
		member("a capability", pod+"{"+container+", securityContext: {capabilities: {add: [CHOWN, CAP_SYS_ADMIN]}}}]}", 403),
		member("a host port", pod+"{"+container+", ports: [{hostPort: 80}]}]}", 403),
		member("the disk of the node", pod+"{"+container+"}], volumes: [{name: d, hostPath: {path: /}}]}", 403),
		member("no list of containers", pod+"{containers: {}}", 403),
		member("a job on the node", "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: p, namespace: shop}\nspec: {jobTemplate: {spec: {template: {spec: {hostPID: true}}}}}", 403),
		member("a service", service+"{type: ClusterIP}", 200),
		member("a node port", service+"{type: NodePort}", 403).tnBefore(tnSQL(exposed("false", "false"))),
		member("a load balancer", service+"{type: LoadBalancer}", 403),
		member("addresses of its own", service+"{externalIPs: [192.0.2.1]}", 403),
		member("a load balancer with node ports", service+"{type: LoadBalancer}", 403).tnBefore(tnSQL(exposed("false", "true"))),
		member("a load balancer with a health check port", service+"{type: LoadBalancer, allocateLoadBalancerNodePorts: false, externalTrafficPolicy: Local}", 403),
		member("a load balancer with one node port", service+"{type: LoadBalancer, allocateLoadBalancerNodePorts: false, ports: [{port: 80}, {port: 81, nodePort: 30001}]}", 403),
		member("a load balancer without node ports", service+"{type: LoadBalancer, allocateLoadBalancerNodePorts: false, ports: [{port: 80}]}", 200),
		member("a node port that is allowed", service+"{type: NodePort, externalIPs: [192.0.2.1]}", 200).tnBefore(tnSQL(exposed("true", "false"))),
		member("a member who only reads there", kbConfigMap, 403).tnBefore(tnSQL(`INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ('k8s.podAccess', 'default', '{"enabled": false}', now())`)),
	)
}
