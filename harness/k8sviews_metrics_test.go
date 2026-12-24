package harness

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func init() {
	kvAdd(map[string][]Step{"k8sviews-metrics": kvMetrics(), "k8sviews-metrics-series": kvSeries(), "k8sviews-metrics-source": kvMetricsSource(),
		"k8sviews-costs": kvCosts(), "k8sviews-cost-rates": kvCostRates()})
}

// kvPeriod puts "now" for the time a query was asked at, which is the end of a
// whole step.
func kvPeriod(call obj) {
	q, _ := call["query"].(obj)
	number := func(name string) int { n, _ := strconv.Atoi(fmt.Sprint(q[name])); return n }
	if start, end, step := number("start"), number("end"), number("step"); step > 0 && end%step == 0 {
		q["start"], q["end"] = fmt.Sprintf("now-%d", end-start), "now"
	}
}

// kvPrometheus answers as Prometheus does, with something for each query.
func kvPrometheus(w http.ResponseWriter, path, query string) {
	result := func(rows ...any) {
		kubeAnswer(w, 200, obj{"status": "success", "data": obj{"resultType": "x", "result": list(rows)}})
	}
	points := func(labels obj, values ...any) obj { return obj{"metric": labels, "values": list(values)} }
	at := func(t int, v string) list { return list{t, v} }
	by := "container"
	if strings.Contains(query, "by (pod)") {
		by = "pod"
	}
	switch {
	case strings.HasPrefix(query, "count("):
		result(obj{"metric": obj{}, "value": list{1, "12"}})
	case strings.HasPrefix(query, "topk(") && strings.Contains(query, "cpu"):
		result(obj{"metric": obj{"namespace": "side", "pod": "lone"}, "value": list{1, "0.75"}}, obj{"metric": obj{}, "value": list{1, "0.5"}})
	case strings.HasPrefix(query, "topk("):
		result(obj{"metric": obj{"namespace": "shop", "pod": "web-2-a"}, "value": list{1, "1048576"}})
	case strings.HasPrefix(query, "last_over_time"):
		result(obj{"metric": obj{"pod": "web-2-a", "container": "web"}, "value": list{1, "1000.5"}}, obj{"metric": obj{"pod": "web-2-a", "container": "web"}, "value": list{1, "2000"}})
	case strings.Contains(query, "container_oom_events_total"):
		result(points(obj{"pod": "web-2-a", "container": "web"}, at(1000, "1"), at(1015, "1"), at(9000, "1")))
	case strings.HasPrefix(query, "sum("):
		result(points(obj{}, at(1000, "1.5"), at(1015, "2")))
	default:
		var rows list
		for i := range 22 {
			rows = append(rows, points(obj{by: fmt.Sprintf("%s-%02d", by, i)}, at(1000, fmt.Sprint(i)), at(1015, "0.25")))
		}
		result(rows...)
	}
}

const kvProm = "/api/v1/namespaces/monitoring/services/prometheus:9090/proxy/"

func kvService(k *Kube, ns, name string, labels obj, ports ...any) {
	k.Put("/api/v1/namespaces/"+ns+"/services/"+name, obj{"metadata": obj{"labels": labels}, "spec": obj{"selector": labels, "ports": list(ports)}})
}

func kvMonitored(k *Kube) {
	k.Serve("/apis/metrics.k8s.io/v1beta1")
	usage := func(cpu, memory string) obj { return obj{"cpu": cpu, "memory": memory} }
	k.Put("/apis/metrics.k8s.io/v1beta1/nodes/worker-1", obj{"timestamp": "2026-01-02T03:04:06Z", "usage": usage("1234567890n", "2Gi")})
	k.Put("/apis/metrics.k8s.io/v1beta1/nodes/control-1", obj{"timestamp": "2026-01-02T03:04:05Z", "usage": usage("4250u", "512M")})
	k.Put("/apis/metrics.k8s.io/v1beta1/nodes/gone", obj{"timestamp": "2025-01-02T03:04:05Z", "usage": usage("1", "1")})
	pod := func(ns, name string, usages ...any) {
		all := list{}
		for _, u := range usages {
			all = append(all, obj{"name": "c", "usage": u})
		}
		k.Put("/apis/metrics.k8s.io/v1beta1/namespaces/"+ns+"/pods/"+name, obj{"containers": all})
	}
	pod("shop", "web-2-a", usage("500m", "1Gi"), usage("1", "100Ki"))
	pod("side", "lone", usage("9", "90Gi"))
	pod("side", "stranger", usage("1", "1Gi"))
	kvService(k, "shop", "fake", obj{"app": "prometheus"}, obj{"name": "web", "port": 9090}) // a member's own
	kvService(k, "istio-system", "istio-prom", obj{"app": "prometheus"}, obj{"name": "http", "port": 80})
	kvService(k, "monitoring", "prometheus", obj{"app.kubernetes.io/name": "prometheus"}, obj{"name": "web", "port": 9090})
	kvService(k, "monitoring", "other", nil, obj{"name": "http", "port": 80})
	k.Noting(kvPeriod)
	k.Answer(func(w http.ResponseWriter, r *http.Request) bool {
		path, ok := strings.CutPrefix(r.URL.Path, kvProm)
		if ok {
			kvPrometheus(w, path, r.URL.Query().Get("query"))
		}
		return ok
	})
}

// kvPromSays answers every query to Prometheus with one thing.
func kvPromSays(status int, body string) func(testing.TB, *Side) {
	return kbOn(func(k *Kube) {
		k.Answer(func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.Contains(r.URL.Path, "/proxy/") {
				return false
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return true
		})
	})
}

func kvMetrics() []Step {
	const nodes, pods, top = kbOne + "/metrics", kbOne + "/metrics?scope=pod", kbOne + "/metrics/top"
	steps := append(kbStage(kvUsers...), kvRefused("metrics", nodes, 403)...)
	steps[len(steps)-1].Before = kbOn(kvMonitored)
	steps = append(steps,
		tnGet("metrics of the nodes", "viewer", nodes, 200),
		tnGet("metrics of the pods", "viewer", pods, 200),
		tnGet("metrics of the pods: a member of a project", "member", pods, 403),
		tnGet("metrics of an unknown cluster", "admin", kbPath+"/none/metrics", 404),
		tnGet("metrics, without the pods", "viewer", pods, 502).tnBefore(kbRefuse("GET /api/v1/pods", 403)),
		tnGet("metrics, without the metrics server", "viewer", nodes, 502).tnBefore(kbRefuse("GET /apis/metrics.k8s.io/v1beta1/nodes", 503)),
	)
	steps = append(steps, kvRefused("top", top, 403)...)
	return append(steps,
		tnGet("top", "viewer", top, 200),
		tnGet("top of an unknown cluster", "admin", kbPath+"/none/metrics/top", 404),
		tnGet("top, from memory", "viewer", top, 200).tnBefore(kvPromSays(500, "")),
		kbImport("import it again", "second", "again"),
		tnGet("top, Prometheus is broken", "admin", kbPath+"/{{second}}/metrics/top", 200),
		kbImport("import it a third time", "third", "third"),
		tnGet("top, the cluster has no Prometheus", "admin", kbPath+"/{{third}}/metrics/top", 200).tnBefore(kbOn(func(k *Kube) {
			k.Drop("/api/v1/namespaces/monitoring/services/prometheus", "/api/v1/namespaces/istio-system/services/istio-prom")
		})),
		tnGet("metrics of a cluster that is down", "viewer", nodes, 502).tnBefore(kvDown(true)),
		tnGet("top of a cluster that is down", "admin", kbPath+"/c-far/metrics/top", 200),
	)
}

func kvSeries() []Step {
	const at = kbOne + "/metrics/series?"
	of := func(kind, ns, name, period string) string {
		return at + "kind=" + kind + "&namespace=" + ns + "&name=" + name + "&period=" + period
	}
	steps := append(kbStage(kvUsers...), kvRefused("series", of("pod", "shop", "web-2-a", "1h"), 200)...)
	steps[len(steps)-1].Before = kbOn(func(k *Kube) {
		kvMonitored(k)
		k.Put("/apis/batch/v1/namespaces/shop/cronjobs/idle", obj{"spec": obj{"jobTemplate": obj{"spec": obj{}}}})
		cron := k.Get("/apis/batch/v1/namespaces/shop/cronjobs/nightly")["metadata"].(obj)["uid"]
		k.Put("/apis/batch/v1/namespaces/shop/jobs/nightly-1", obj{"metadata": obj{"ownerReferences": list{obj{"uid": cron, "kind": "CronJob", "name": "nightly"}}}, "spec": obj{"template": kbTemplate(nil)}})
		k.Put("/apis/batch/v1/namespaces/shop/jobs/indexed.v1", obj{"spec": obj{"completionMode": "Indexed", "parallelism": 3, "template": kbTemplate(nil)}})
	})
	return append(steps,
		tnGet("series of a pod for a day", "viewer", of("pod", "shop", "web-2-a", "24h"), 200),
		tnGet("series of a pod that is gone", "viewer", of("pod", "shop", "none", "1h"), 200),
		tnGet("series of a member's neighbour", "member", of("pod", "side", "lone", "1h"), 403),
		tnGet("series of a Deployment", "member", of("deployment", "shop", "web", "7d"), 200),
		tnGet("series of a StatefulSet", "viewer", of("statefulset", "shop", "db", "6h"), 200),
		tnGet("series of a DaemonSet", "viewer", of("daemonset", "kube-system", "proxy", "1h"), 200),
		tnGet("series of a Job", "viewer", of("job", "shop", "import", "1h"), 200),
		tnGet("series of an indexed Job", "viewer", of("job", "shop", "indexed.v1", "1h"), 200),
		tnGet("series of a CronJob", "viewer", of("cronjob", "shop", "nightly", "1h"), 200),
		tnGet("series of a CronJob that never ran", "viewer", of("cronjob", "shop", "idle", "1h"), 200),
		tnGet("series of a Deployment that is gone", "viewer", of("deployment", "shop", "none", "1h"), 200),
		tnGet("series of another kind", "viewer", of("node", "shop", "x", "1h"), 400),
		tnGet("series of another period", "viewer", of("pod", "shop", "x", "2h"), 400),
		tnGet("series of a name that cannot be one", "viewer", of("pod", "shop", `a"}`, "1h"), 400),
		tnGet("series of a namespace that cannot be one", "viewer", of("pod", "a.b", "x", "1h"), 400),
		tnGet("series of an unknown cluster", "admin", kbPath+"/none/metrics/series?kind=pod&namespace=shop&name=x&period=1h", 404),
		tnGet("series of a pod the cluster does not show", "viewer", of("pod", "shop", "web-2-a", "6h"), 200).tnBefore(kbRefuse("GET /api/v1/namespaces/shop/pods/web-2-a", 403)),
		tnGet("series of a workload the cluster does not show", "viewer", of("daemonset", "kube-system", "proxy", "6h"), 200).tnBefore(kbRefuse("GET /apis/apps/v1/namespaces/kube-system/daemonsets/proxy", 403)),
		tnGet("series, Prometheus refuses the query", "viewer", of("job", "shop", "import", "7d"), 200).tnBefore(kvPromSays(422, `{"status":"error"}`)),
		tnGet("series, Prometheus answers with an error", "viewer", of("job", "shop", "import", "7d"), 200).tnBefore(kvPromSays(200, `{"status":"error"}`)),
		tnGet("series, Prometheus answers with a page", "viewer", of("pod", "shop", "web-2-b", "7d"), 200).tnBefore(kvPromSays(200, `<html>`)),
		tnGet("series, Prometheus is forbidden", "viewer", of("pod", "shop", "web-2-b", "7d"), 200).tnBefore(kvPromSays(403, `{}`)),
		tnGet("series, Prometheus has a bad day", "viewer", of("pod", "shop", "web-2-b", "7d"), 200).tnBefore(kvPromSays(500, `{}`)),
	)
}

// kvExternal starts a Prometheus outside the cluster. It answers with a token
// only, except under /open.
func kvExternal(t testing.TB, s *Side) {
	var mu sync.Mutex
	var calls []string
	server, ca, _, _ := lanServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := obj{"path": r.URL.Path, "query": obj{}, "authorization": r.Header.Get("Authorization")}
		for name := range r.URL.Query() {
			call["query"].(obj)[name] = r.URL.Query().Get(name)
		}
		kvPeriod(call)
		mu.Lock()
		calls = append(calls, encode(call))
		mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/away") {
			http.Redirect(w, r, "/open/api/v1/query?"+r.URL.RawQuery, http.StatusFound)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/open") && r.Header.Get("Authorization") != "Bearer prom-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		kvPrometheus(w, r.URL.Path, r.URL.Query().Get("query"))
	}))
	s.AddStandIn("prom", server.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := calls
		calls = nil
		return kvSorted(out)
	})
	s.mask.hide(strings.TrimSpace(ca), "<prom ca>")
	s.variables["prom ca"] = kbInText(ca)
}

func kvMetricsSource() []Step {
	const at, test = kbOne + "/metrics/source", kbOne + "/metrics/source/test"
	const series = kbOne + "/metrics/series?kind=pod&namespace=shop&name=web-2-a&period=1h"
	auto, external := obj{"mode": "auto"}, func(more obj) obj {
		return kvMerge(obj{"mode": "external", "externalUrl": "{{prom}}", "caDataPem": "{{prom ca}}"}, more)
	}
	service := obj{"mode": "service", "serviceNamespace": " monitoring ", "serviceName": "prometheus", "servicePort": 9090, "matchers": `cluster="prod",env=~"a|b"`, "externalUrl": "ignored"}
	steps := append(kbStage(kvUsers...), kvRefused("source", at, 403)...)
	steps[len(steps)-1].Before = tnBoth(kbOn(kvMonitored), kvExternal)
	for _, one := range []struct{ what, method, path string }{{"save", "PUT", at}, {"reset", "DELETE", at}, {"test", "POST", test}} {
		steps = append(steps,
			tnSend(one.what+": visitor", "", one.method, one.path, auto, 401),
			tnSend(one.what+": who only looks", "viewer", one.method, one.path, auto, 403),
			tnSend(one.what+": a member of a project", "member", one.method, one.path, auto, 403),
			tnSend(one.what+": another cluster's", "far", one.method, one.path, auto, 403),
			tnSend(one.what+": another tenant", "acme", one.method, one.path, auto, 404),
		)
	}
	put := func(name string, body any, status int) Step { return tnSend(name, "admin", "PUT", at, body, status) }
	try := func(name string, body any, status int) Step { return tnSend(name, "admin", "POST", test, body, status) }
	return append(steps,
		tnGet("source", "viewer", at, 200),
		put("save a Service", service, 200),
		tnGet("the Service", "viewer", at, 200),
		tnGet("series with matchers", "viewer", series, 200),
		put("save an external one", external(obj{"token": " prom-token "}), 200),
		tnGet("series of the external one", "viewer", series, 200),
		put("save it again, with its token", external(obj{"matchers": `cluster="prod"`}), 200),
		tnGet("series of the external one with matchers", "viewer", series, 200),
		try("test it with its token", external(nil), 200),
		try("test it without", external(obj{"clearToken": true}), 200),
		try("test it with another token", external(obj{"token": "wrong"}), 200),
		try("test one with weaker checks", external(obj{"insecureSkipTlsVerify": true}), 200),
		try("test one that is not trusted", obj{"mode": "external", "externalUrl": "{{prom}}/open"}, 200),
		try("test one that is not checked", obj{"mode": "external", "externalUrl": "{{prom}}/open/", "insecureSkipTlsVerify": true}, 200),
		try("test one that leads away", external(obj{"externalUrl": "{{prom}}/away"}), 200),
		try("test an address of this machine", obj{"mode": "external", "externalUrl": "https://127.0.0.1:9"}, 200),
		try("test a Service", service, 200),
		try("test what the cluster has", auto, 200),
		put("save it without its token", external(obj{"clearToken": true}), 200),
		tnGet("the external one", "viewer", at, 200),
		put("no mode", obj{}, 400),
		tnRaw("no JSON", "admin", "PUT", at, "{", 400),
		put("matchers that are none", obj{"mode": "auto", "matchers": `x="1"} or up{`}, 400),
		put("a Service that cannot be one", kvMerge(service, obj{"serviceName": "a/b"}), 400),
		put("a port that cannot be one", kvMerge(service, obj{"servicePort": "9090"}), 400),
		put("an address without TLS", obj{"mode": "external", "externalUrl": "http://prom.example.test"}, 400),
		put("an address with a password", obj{"mode": "external", "externalUrl": "https://a:b@prom.example.test"}, 400).
			tnBut("database.audit_logs.added.0.details.request.externalUrl", "Go hides the password of an address in the audit log. Node keeps it."),
		put("a certificate that is none", external(obj{"caDataPem": "x"}), 400),
		try("test nothing", obj{"mode": "x"}, 400),
		tnSend("reset", "admin", "DELETE", at, nil, 200),
		tnSend("reset again", "admin", "DELETE", at, nil, 200),
		tnSend("save for an unknown cluster", "admin", "PUT", kbPath+"/none/metrics/source", auto, 404),
		tnGet("the cluster is down", "viewer", at, 200).tnBefore(kvDown(true)),
	)
}

func kvSorted(calls []string) []string { slices.Sort(calls); return calls }

func kvOpenCost(k *Kube) {
	kvService(k, "shop", "fake-cost", obj{"app.kubernetes.io/name": "opencost"}, obj{"name": "http", "port": 9003})
	kvService(k, "opencost", "opencost", obj{"app.kubernetes.io/name": "opencost"}, obj{"name": "ui", "port": 9090}, obj{"name": "http", "port": 9003})
	window := obj{"start": "2026-01-01T00:00:00Z", "end": "2026-01-08T00:00:00Z"}
	row := func(name string, more obj) obj {
		return kvMerge(obj{"name": name, "window": window, "cpuCost": 1.23456, "ramCost": 0.5, "pvCost": 0.25, "networkCost": 0.1, "loadBalancerCost": 0.2, "gpuCost": 0, "totalCost": 2.28456,
			"cpuCoreHours": 100, "ramByteHours": 1 << 38, "pvByteHours": 0, "cpuCoreUsageAverage": 0.5, "ramByteUsageAverage": 1048576.5, "cpuCoreRequestAverage": 1, "cpuEfficiency": 0.5, "ramByteRequestAverage": 0, "ramEfficiency": 7, "totalEfficiency": 0.4}, more)
	}
	k.Answer(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/api/v1/namespaces/opencost/services/opencost:9003/proxy/allocation/compute" {
			return false
		}
		data := obj{
			"shop":            row("shop", nil),
			"side":            row("side", obj{"totalCost": 9, "ramByteRequestAverage": 1024, "ramEfficiency": -2}),
			"same":            row("same", nil),
			"__idle__":        row("__idle__", obj{"totalCost": 99, "cpuCoreHours": 0, "ramByteHours": 0}),
			"__unmounted__":   obj{"name": "__unmounted__", "pvCost": 0.004, "totalCost": -0.5},
			"__unallocated__": obj{"totalCost": nil},
		}
		if r.URL.Query().Get("aggregate") == "controller" {
			data = obj{"web": row("web", obj{"properties": obj{"controller": "web", "controllerKind": "deployment", "namespace": "shop"}})}
		}
		if r.URL.Query().Get("window") == "30d" {
			data = nil
		}
		kubeAnswer(w, 200, obj{"code": 200, "data": list{data}})
		return true
	})
}

func kvCosts() []Step {
	const at = kbOne + "/costs"
	const query = "?window=24h&aggregate=node"
	prices := func(data obj) func(testing.TB, *Side) {
		return kbOn(func(k *Kube) {
			k.Put("/api/v1/namespaces/opencost/configmaps/custom-pricing-model", obj{"data": data})
		})
	}
	steps := append(kbStage(kvUsers...), kvRefused("costs", at, 403)...)
	steps[len(steps)-1].Before = tnBoth(tnTokens("reads: k8s:read", "else: vms:read"), kbOn(kvOpenCost))
	steps = append(steps, kvTokens("costs", at)...)
	return append(steps,
		tnGet("costs of the workloads", "viewer", at+"?window=24h&aggregate=controller", 200),
		tnGet("costs of an empty month", "viewer", at+"?window=30d", 200),
		tnGet("costs with prices of the cluster", "viewer", at+query, 200).tnBefore(prices(obj{"CPU": "0.02", "RAM": "0.001", "storage": "x", "description": strings.Repeat("long ", 50)})),
		tnGet("costs with ProxCenter's prices", "viewer", at+query, 200).tnBefore(tnSQL(`INSERT INTO k8s_cost_rates (cluster_id, tenant_id, currency, cpu_hourly, ram_gib_hourly, storage_gib_hourly, updated_by, updated_at) VALUES ('{{cluster}}', 'default', 'EUR', 0.05, 0.01, 0.0002, 'x', '2026-01-01')`)),
		tnGet("costs from memory, with ProxCenter's prices", "viewer", at, 200),
		tnGet("costs with a currency nobody knows", "viewer", at+query, 200).tnBefore(tnSQL(`UPDATE k8s_cost_rates SET currency = 'XXX'`)),
		tnGet("costs of another window", "viewer", at+"?window=1h", 400),
		tnGet("costs of another kind", "viewer", at+"?aggregate=pod", 400),
		tnGet("costs of an unknown cluster", "admin", kbPath+"/none/costs", 404),
		tnGet("OpenCost fails", "viewer", at+"?window=30d&aggregate=node", 502).tnBefore(kvPromSays(500, "")),
		tnGet("OpenCost refuses", "viewer", at+"?window=30d&aggregate=node", 403).tnBefore(kvPromSays(403, "")),
		tnGet("OpenCost answers with a page", "viewer", at+"?window=30d&aggregate=node", 502).tnBefore(kvPromSays(200, "<html>")),
		kbImport("import it again", "second", "again"),
		tnGet("the cluster has no OpenCost", "admin", kbPath+"/{{second}}/costs", 404).tnBefore(kbOn(func(k *Kube) {
			k.Drop("/api/v1/namespaces/opencost/services/opencost", "/api/v1/namespaces/shop/services/fake-cost")
		})),
		tnGet("the cluster is down", "viewer", at+"?window=7d&aggregate=controller", 502).tnBefore(kvDown(true)),
	)
}

func kvCostRates() []Step {
	const at = kbOne + "/costs/rates"
	rates := obj{"currency": "EUR", "cpu": 0.05, "ram": 0.01, "storage": 0}
	basis := func(more obj) obj {
		return obj{"currency": "USD", "basis": kvMerge(obj{"serverMonthly": 100, "cpuShare": 0.67, "vcpus": 32, "ramGib": 128}, more)}
	}
	steps := append(kbStage(kvUsers...), kvRefused("prices", at, 403)...)
	steps[len(steps)-1].Before = tnTokens("reads: k8s:read", "writes: k8s:write", "else: vms:read")
	steps = append(steps, kvTokens("prices", at)...)
	for _, one := range []struct{ what, method string }{{"save", "PUT"}, {"reset", "DELETE"}} {
		steps = append(steps,
			tnSend(one.what+": visitor", "", one.method, at, rates, 401),
			tnSend(one.what+": who only looks", "viewer", one.method, at, rates, 403),
			tnSend(one.what+": a member of a project", "member", one.method, at, rates, 403),
			tnSend(one.what+": another cluster's", "far", one.method, at, rates, 403),
			tnSend(one.what+": another tenant", "acme", one.method, at, rates, 404),
			tnSend(one.what+": a token that only reads", "", one.method, at, rates, 403).tnWith("reads"),
		)
	}
	put := func(name string, body any, status int) Step { return tnSend(name, "admin", "PUT", at, body, status) }
	return append(steps,
		tnSend("reset what is not set", "admin", "DELETE", at, nil, 404),
		tnSend("save with a token", "", "PUT", at, rates, 200).tnWith("writes"),
		put("save what a server costs", basis(obj{"storageMonthly": 20, "storageGib": 1000, "more": 1}), 200),
		tnGet("read the inventory", "admin", "/api/v1/inventory?refresh=true", 200),
		tnGet("prices with the capacity", "viewer", at, 200).tnBefore(tnSQL(`INSERT INTO kubernetes_cluster_nodes (id, cluster_id, node_name, connection_id, vmid) VALUES
			('n1', '{{cluster}}', 'control-1', '{{conn}}', 100), ('n2', '{{cluster}}', 'worker-1', '{{conn}}', 999)`)),
		put("save without storage", basis(obj{"storageMonthly": nil, "storageGib": nil}), 200),
		put("save the prices themselves", rates, 200),
		put("no JSON object", list{}, 400),
		tnRaw("no JSON", "admin", "PUT", at, "{", 400),
		put("another currency", obj{"currency": "XXX"}, 400),
		put("no prices", obj{"currency": "EUR"}, 400),
		put("prices of nothing", obj{"currency": "EUR", "cpu": 0, "ram": 0, "storage": 1}, 400),
		put("a price below zero", obj{"currency": "EUR", "cpu": -1, "ram": 0, "storage": 1}, 400),
		put("a server for nothing", basis(obj{"serverMonthly": 0}), 400),
		put("a share above one", basis(obj{"cpuShare": 1.1}), 400),
		put("no memory", basis(obj{"ramGib": nil}), 400),
		put("storage of no size", basis(obj{"storageGib": 0}), 400),
		tnSend("save for an unknown cluster", "admin", "PUT", kbPath+"/none/costs/rates", rates, 404),
		tnSend("reset", "admin", "DELETE", at, nil, 200),
	)
}
