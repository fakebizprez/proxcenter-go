package harness

import (
	"strings"
)

func init() {
	for name, steps := range map[string][]Step{"k8s-lists": kbLists(), "k8s-details": kbDetails(), "k8s-events-logs": kbEventsLogs(), "k8s-work": kbWork()} {
		scenarios[name], licensed[name] = steps, true
	}
}

const kbReserved = "Node shows the fields from and default as _from and _default, the names they have in its client only."

const kbOne = kbPath + "/{{cluster}}"

func kbLists() []Step {
	const at = kbOne + "/resources"
	steps := append(kbStage("nobody", "elsewhere", "acme", "viewer", "far", "member", "outsider"),
		tnGet("visitor", "", at+"?kind=pod", 401),
		tnGet("no rights", "nobody", at+"?kind=pod", 403),
		tnGet("rights on a connection only", "elsewhere", at+"?kind=pod", 403),
		tnGet("another tenant", "acme", at+"?kind=pod", 404),
		tnGet("a grant on another cluster", "far", at+"?kind=pod", 403),
		tnGet("a project of another cluster", "outsider", at+"?kind=pod", 403),
		tnGet("an unknown cluster", "admin", kbPath+"/none/resources?kind=pod", 404),
		tnGet("no kind", "admin", at, 400),
		tnGet("an unknown kind", "admin", at+"?kind=cat", 400),
		tnGet("a namespace that moves in the path", "admin", at+"?kind=pod&namespace=a%2Fb", 404),
		tnGet("a token", "", at+"?kind=pod", 200).tnBefore(tnTokens("reads: k8s:read", "else: vms:read")).tnWith("reads"),
		tnGet("a token for other things", "", at+"?kind=pod", 403).tnWith("else"),
	)
	for _, kind := range strings.Fields("node namespace pod deployment statefulset daemonset job cronjob service ingress configmap replicaset hpa pdb networkpolicy secret storageclass pvc pv resourcequota limitrange serviceaccount role clusterrole rolebinding clusterrolebinding event") {
		steps = append(steps, tnGet("every "+kind, "viewer", at+"?kind="+kind, 200))
	}
	return append(steps,
		tnGet("one namespace", "viewer", at+"?kind=pod&namespace=side", 200),
		tnGet("a custom kind", "viewer", at+"?kind=cr:shop.example.com/v1/widgets", 200),
		tnGet("a custom kind of the cluster", "viewer", at+"?kind=cr:shop.example.com/v1/gadgets", 200),
		tnGet("a custom kind nobody defined", "viewer", at+"?kind=cr:shop.example.com/v1/things", 404),
		tnGet("a custom kind that moves in the path", "viewer", at+"?kind=cr:../api/v1", 400),
		tnGet("a member sees the pods of the project", "member", at+"?kind=pod", 200),
		tnGet("a member and another namespace", "member", at+"?kind=pod&namespace=side", 403),
		tnGet("a member and the namespaces", "member", at+"?kind=namespace", 200),
		tnGet("a member and the nodes", "member", at+"?kind=node", 403),
		tnGet("a member and a custom kind", "member", at+"?kind=cr:shop.example.com/v1/widgets", 200),
		tnGet("a member and a custom kind of the cluster", "member", at+"?kind=cr:shop.example.com/v1/gadgets", 200),
		tnGet("a list the cluster refuses", "viewer", at+"?kind=pod", 502).tnBefore(kbRefuse("GET /api/v1/pods", 403)),
		tnGet("quotas the cluster refuses", "viewer", at+"?kind=namespace", 200).tnBefore(kbRefuse("GET /api/v1/resourcequotas", 403)),
		tnGet("the cluster is down", "viewer", at+"?kind=service", 502).tnBefore(kbOn(func(k *Kube) { k.Down(true) })),
	)
}

func kbDetails() []Step {
	const at = kbOne + "/resources?kind="
	steps := kbStage("viewer", "member", "far")
	steps = append(steps, tnGet("visitor", "", at+"pod&namespace=shop&name=web-2-a", 401), tnGet("a grant on another cluster", "far", at+"pod&namespace=shop&name=web-2-a", 403))
	for _, what := range strings.Fields(`node&name=control-1 node&name=worker-1 namespace&name=shop pod&namespace=shop&name=web-2-a pod&namespace=shop&name=web-2-b deployment&namespace=shop&name=web
		statefulset&namespace=shop&name=db daemonset&namespace=kube-system&name=proxy job&namespace=shop&name=import cronjob&namespace=shop&name=nightly service&namespace=shop&name=web ingress&namespace=shop&name=web
		configmap&namespace=shop&name=conf replicaset&namespace=shop&name=web-2 hpa&namespace=shop&name=web pdb&namespace=shop&name=web networkpolicy&namespace=shop&name=web secret&namespace=shop&name=db
		storageclass&name=fast pvc&namespace=shop&name=data pv&name=pv-data resourcequota&namespace=shop&name=proxcenter-quota limitrange&namespace=shop&name=limits serviceaccount&namespace=shop&name=default
		role&namespace=shop&name=pods clusterrole&name=view rolebinding&namespace=shop&name=gone clusterrolebinding&name=admins event&namespace=shop&name=e1
		cr:shop.example.com/v1/widgets&namespace=shop&name=one cr:shop.example.com/v1/gadgets&name=big`) {
		step := tnGet("one "+strings.ReplaceAll(what, "&", " "), "viewer", at+what, 200)
		switch kind, _, _ := strings.Cut(what, "&"); kind {
		case "networkpolicy":
			step = step.tnBut("body.detail.yaml", kbReserved, "body.detail.sections.1.table.rows.0.1", kbReserved+" So it misses the senders of a rule and shows that everyone may send.")
		case "limitrange":
			step = step.tnBut("body.detail.yaml", kbReserved)
		}
		steps = append(steps, step)
	}
	steps = append(steps,
		tnGet("a pod without its namespace", "viewer", at+"pod&name=web-2-a", 400),
		tnGet("one that is gone", "viewer", at+"pod&namespace=shop&name=none", 404),
		tnGet("a name that moves in the path", "viewer", at+"pod&namespace=shop&name=..", 404),
		tnGet("a member reads its pod", "member", at+"pod&namespace=shop&name=web-2-a", 200),
		tnGet("a member and another pod", "member", at+"pod&namespace=side&name=lone", 403),
		tnGet("a member and its namespace", "member", at+"namespace&name=shop", 200),
		tnGet("a member and another namespace", "member", at+"namespace&name=side", 403),
		tnGet("a member and a volume", "member", at+"pv&name=pv-data", 403),
		tnGet("a member and an object of the cluster", "member", at+"cr:shop.example.com/v1/gadgets&namespace=shop&name=big", 404),
		tnGet("one the cluster refuses", "viewer", at+"pod&namespace=shop&name=web-2-a", 403).tnBefore(kbRefuse("GET /api/v1/namespaces/shop/pods/web-2-a", 403)),
		tnGet("the cluster is down", "viewer", at+"service&namespace=shop&name=web", 502).tnBefore(kbOn(func(k *Kube) { k.Down(true) })),
	)
	return steps
}

func kbEventsLogs() []Step {
	const events, logs, access = kbOne + "/events", kbOne + "/logs", kbOne + "/access"
	const web = "?namespace=shop&pod=web-2-a"
	return append(kbStage("nobody", "acme", "viewer", "far", "member"),
		tnGet("visitor reads events", "", events, 401),
		tnGet("no rights to events", "nobody", events, 403),
		tnGet("events of another cluster", "far", events, 403),
		tnGet("events of another tenant", "acme", events, 404),
		tnGet("every event", "viewer", events, 200),
		tnGet("events of a namespace", "viewer", events+"?namespace=side", 200),
		tnGet("events of an object", "viewer", events+"?namespace=shop&uid=uid-of-web&name=x", 200),
		tnGet("events of a name", "viewer", events+"?namespace=shop&name=web-2-b", 200),
		tnGet("events of a namespace that moves", "viewer", events+"?namespace=..", 404),
		tnGet("a member reads events", "member", events, 200),
		tnGet("a member and other events", "member", events+"?namespace=side", 403),
		tnGet("a token reads events", "", events, 200).tnBefore(tnTokens("reads: k8s:read", "else: vms:read")).tnWith("reads"),
		tnGet("a token for other things", "", events, 403).tnWith("else"),
		tnGet("events the cluster refuses", "viewer", events, 502).tnBefore(kbRefuse("GET /api/v1/events", 403)),

		tnGet("visitor reads logs", "", logs+web, 401),
		tnGet("no rights to logs", "nobody", logs+web, 403),
		tnGet("logs of another cluster", "far", logs+web, 403),
		tnGet("a token reads no logs", "", logs+web, 401).tnWith("reads"),
		tnGet("logs without a pod", "viewer", logs+"?namespace=shop", 400),
		tnGet("logs of a pod that moves", "viewer", logs+"?namespace=shop&pod=..", 404),
		tnGet("logs of a container that moves", "viewer", logs+web+"&container=a%2Fb", 404),
		tnGet("logs", "viewer", logs+web, 200),
		tnGet("logs of a container, cut", "viewer", logs+web+"&container=sidecar&tailLines=9999&previous=1", 200),
		tnGet("few lines", "viewer", logs+web+"&container=web&tailLines=5", 200),
		tnGet("a member reads logs", "member", logs+web, 200),
		tnGet("a member and other logs", "member", logs+"?namespace=side&pod=lone", 403),
		tnGet("logs of a pod that is gone", "viewer", logs+"?namespace=shop&pod=none", 502),

		tnGet("visitor reads the access", "", access, 401),
		tnGet("no rights to the access", "nobody", access, 403),
		tnGet("a member may not read the access", "member", access, 403),
		tnGet("the access of another cluster", "far", access, 403),
		tnGet("a token reads no access", "", access, 401).tnWith("reads"),
		tnGet("every subject", "viewer", access, 200),
		tnGet("a service account", "viewer", access+"?subject=sa:shop/default", 200),
		tnGet("a user with two grants", "viewer", access+"?subject=user:jane@example.test", 200),
		tnGet("a subject nobody names", "viewer", access+"?subject=group:none", 200),
		tnGet("no subject", "viewer", access+"?subject=x", 400),
		tnGet("a refresh right after", "viewer", access+"?refresh=1", 200).tnBefore(kbOn(func(k *Kube) { k.Drop("/api/v1/namespaces/kube-system/serviceaccounts/deployer") })),
	)
}

func kbWork() []Step {
	const actions, nodes = kbOne + "/actions", kbOne + "/nodes/"
	act := func(name, as, action, kind, ns, on string, status int, extra ...any) Step {
		body := obj{"action": action, "kind": kind, "namespace": ns, "name": on}
		for i := 0; i < len(extra); i += 2 {
			body[extra[i].(string)] = extra[i+1]
		}
		return tnSend(name, as, "POST", actions, body, status)
	}
	node := func(name, as, on string, body any, status int) Step {
		return tnSend(name, as, "POST", nodes+on, body, status)
	}
	return append(kbStage("nobody", "acme", "viewer", "far", "member", "reader"),
		act("visitor", "", "restart", "deployment", "shop", "web", 401),
		act("no rights", "nobody", "restart", "deployment", "shop", "web", 403),
		act("a viewer changes nothing", "viewer", "restart", "deployment", "shop", "web", 403),
		act("a grant on another cluster", "far", "restart", "deployment", "shop", "web", 403),
		act("another tenant", "acme", "restart", "deployment", "shop", "web", 404),
		act("a project viewer changes nothing", "reader", "restart", "deployment", "shop", "web", 403),
		act("a member and another namespace", "member", "restart", "deployment", "side", "web", 403),
		act("an action the kind does not have", "admin", "scale", "daemonset", "shop", "web", 400),
		act("a namespace that moves", "admin", "restart", "deployment", "../x", "web", 400),
		act("a name that moves", "admin", "restart", "deployment", "shop", "..", 400),
		act("too many replicas", "admin", "scale", "deployment", "shop", "web", 400, "replicas", 1001),
		act("half a replica", "admin", "scale", "deployment", "shop", "web", 400, "replicas", 1.5),
		act("no revision", "admin", "rollback", "deployment", "shop", "web", 400),
		tnRaw("no JSON", "admin", "POST", actions, "{", 400),
		act("restart", "admin", "restart", "deployment", "shop", "web", 200),
		act("a member scales", "member", "scale", "deployment", "shop", "web", 200, "replicas", 3),
		act("scale a set", "admin", "scale", "statefulset", "shop", "db", 200, "replicas", 0),
		act("roll back", "admin", "rollback", "deployment", "shop", "web", 200, "revision", 1),
		act("roll back to a revision nobody has", "admin", "rollback", "deployment", "shop", "web", 404, "revision", 7),
		act("roll back to the same", "admin", "rollback", "deployment", "shop", "web", 409, "revision", 2),
		act("delete a pod", "admin", "delete", "pod", "shop", "web-2-b", 200),
		act("delete it again", "admin", "delete", "pod", "shop", "web-2-b", 404),
		act("a token restarts", "", "restart", "daemonset", "kube-system", "proxy", 200).tnBefore(tnTokens("reads: k8s:read", "writes: k8s:write")).tnWith("writes"),
		act("a token that only reads", "", "restart", "daemonset", "kube-system", "proxy", 403).tnWith("reads"),
		act("the cluster refuses", "admin", "delete", "pod", "side", "lone", 403).tnBefore(kbRefuse("DELETE /api/v1/namespaces/side/pods/lone", 403)),

		node("visitor cordons", "", "worker-1/cordon", obj{"unschedulable": true}, 401),
		node("a viewer cordons", "viewer", "worker-1/cordon", obj{"unschedulable": true}, 403),
		node("a member cordons", "member", "worker-1/cordon", obj{"unschedulable": true}, 403),
		node("another tenant cordons", "acme", "worker-1/cordon", obj{"unschedulable": true}, 404),
		node("a node that moves", "admin", "a%2Fb/cordon", obj{"unschedulable": true}, 400),
		node("cordon without a word", "admin", "worker-1/cordon", obj{"unschedulable": "yes"}, 400),
		node("cordon", "admin", "worker-1/cordon", obj{"unschedulable": true}, 200),
		node("uncordon", "admin", "worker-1/cordon", obj{"unschedulable": false}, 200),
		node("cordon a node nobody has", "admin", "none/cordon", obj{"unschedulable": true}, 502),
		node("a token cordons", "", "worker-1/cordon", obj{"unschedulable": false}, 200).tnWith("writes"),

		node("visitor drains", "", "worker-1/drain", obj{}, 401),
		node("a viewer drains", "viewer", "worker-1/drain", obj{}, 403),
		node("a grant on another cluster drains", "far", "worker-1/drain", obj{}, 403),
		node("drain with a word", "admin", "worker-1/drain", obj{"force": "yes"}, 400),
		node("try a drain", "admin", "worker-1/drain", obj{"dryRun": true}, 200).tnBefore(kbOn(kbDrain)),
		node("the cluster refuses the evictions", "admin", "worker-1/drain", obj{}, 200).tnBefore(tnBoth(kbRefuse("POST /api/v1/namespaces/shop/pods/web-2-a/eviction", 429), kbRefuse("POST /api/v1/namespaces/shop/pods/web-2-c/eviction", 500))),
		node("drain by force", "admin", "worker-1/drain", obj{"force": true}, 200).tnBefore(tnBoth(kbRefuse("POST /api/v1/namespaces/shop/pods/web-2-a/eviction", 0), kbRefuse("POST /api/v1/namespaces/shop/pods/web-2-c/eviction", 0))),
		tnRaw("a token drains", "", "POST", nodes+"worker-1/drain", "", 200).tnWith("writes"),
		node("drain a node nobody has", "admin", "none/drain", obj{}, 502),
	)
}

// kbDrain gives worker-1 a pod of every sort a drain knows.
func kbDrain(k *Kube) {
	owner := func(kind string) obj {
		return obj{"kind": kind, "name": "x", "uid": "u", "apiVersion": "apps/v1", "controller": true}
	}
	pod := func(name string, change func(obj)) {
		p := kbPod(obj{"app": name}, "Running", owner("ReplicaSet"))
		change(p)
		k.Put("/api/v1/namespaces/shop/pods/"+name, p)
	}
	pod("web-2-c", func(obj) {})
	pod("done", func(p obj) { p["status"].(obj)["phase"] = "Succeeded" })
	pod("mirror", func(p obj) { p["metadata"].(obj)["annotations"] = obj{"kubernetes.io/config.mirror": "x"} })
	pod("agent", func(p obj) { p["metadata"].(obj)["ownerReferences"] = list{owner("DaemonSet")} })
	pod("scratch", func(p obj) { p["spec"].(obj)["volumes"] = list{obj{"name": "tmp", "emptyDir": obj{}}} })
	pod("elsewhere", func(p obj) { p["spec"].(obj)["nodeName"] = "control-1" })
}
