// Package k8smetrics shows what the nodes and pods of a Kubernetes cluster use:
// now, from its metrics server, and over time, from a Prometheus.
//
// The Prometheus is one inside the cluster, asked through the API server, or one
// elsewhere that someone set. Nothing it answers leaves this package except
// numbers and the names of pods and containers.
package k8smetrics

import (
	"cmp"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const metrics = "/api/v1/k8s/clusters/{id}/metrics"
	source := &audit.Route{Category: "k8s", ResourceType: "kubernetesMetricsSource", ResourceParam: "id"}
	k.Path(metrics, map[string]api.Route{"GET": {Do: current}})
	k.Path(metrics+"/series", map[string]api.Route{"GET": {Do: series}})
	k.Path(metrics+"/top", map[string]api.Route{"GET": {Do: top}})
	k.Path(metrics+"/source", map[string]api.Route{"GET": {Do: showSource}, "PUT": {Do: saveSource, Audit: source}, "DELETE": {Do: resetSource, Audit: source}})
	k.Path(metrics+"/source/test", map[string]api.Route{"POST": {Do: testSource, NoAudit: "Tries the Prometheus source typed in the metrics Source window, stores nothing"}})
}

// number reads the start of a text as a number, 0 when it is none.
func number(s string) float64 { n, _ := strconv.ParseFloat(s, 64); return n }

// millis reads an amount of CPU as thousandths of a core.
func millis(s string) int64 {
	for unit, factor := range map[string]float64{"m": 1, "n": 1e6, "u": 1e3} {
		if n, ok := strings.CutSuffix(s, unit); ok {
			return int64(math.Floor(number(n) / factor))
		}
	}
	return int64(math.Floor(number(s) * 1000))
}

func bytesOf(s string) int64 { n, _ := k8s.Quantity(s); return int64(math.Floor(n)) }

// amount is what something uses, or what a node has for pods.
type amount struct{ cpu, memory int64 }

func amountOf(o any, path ...string) amount {
	v := k8s.At(o, path...)
	return amount{millis(k8s.Text(v, "cpu")), bytesOf(k8s.Text(v, "memory"))}
}

type nodeRow struct {
	Name        string `json:"name"`
	CPU         int64  `json:"cpuUsedMilli"`
	CPUTotal    int64  `json:"cpuAllocMilli"`
	Memory      int64  `json:"memUsedBytes"`
	MemoryTotal int64  `json:"memAllocBytes"`
}

type podRow struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	CPU       int    `json:"cpuPct"`
	Memory    int    `json:"memPct"`
}

func percent(used, all int64) int {
	return min(100, max(0, int(math.Floor(float64(used)/float64(all)*100+0.5))))
}

// current shows what is used now, of each node or with ?scope=pod of each pod. It
// answers the same for whatever is missing in the cluster.
func current(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	failed := api.Refuse(http.StatusBadGateway, "cluster unreachable")
	client, err := cl.Client()
	if err != nil {
		return failed
	}
	const usage = "/apis/metrics.k8s.io/v1beta1/"
	lists := map[string][]any{}
	paths := []string{"/api/v1/nodes", usage + "nodes"}
	if c.R.URL.Query().Get("scope") == "pod" {
		paths = []string{"/api/v1/nodes", "/api/v1/pods", usage + "pods"}
	}
	for _, path := range paths {
		l, err := client.List(c.Context(), path, nil)
		if err != nil {
			return failed
		}
		lists[path] = l.Items
	}
	nodes := map[string]amount{}
	for _, o := range lists["/api/v1/nodes"] {
		if name := k8s.Name(o); name != "" {
			nodes[name] = amountOf(o, "status", "allocatable")
		}
	}
	if len(paths) == 3 {
		return c.JSON(http.StatusOK, map[string]any{"pods": podUsage(lists[usage+"pods"], lists["/api/v1/pods"], nodes)})
	}
	rows, oldest := nodeUsage(lists[usage+"nodes"], nodes)
	return c.JSON(http.StatusOK, struct {
		Nodes     []nodeRow `json:"nodes"`
		Total     int       `json:"totalNodes"`
		Reporting int       `json:"reportingNodes"`
		At        string    `json:"sampleTime,omitempty"` // of the oldest sample
	}{rows, len(nodes), len(rows), oldest})
}

func nodeUsage(samples []any, nodes map[string]amount) (rows []nodeRow, sampled string) {
	rows = []nodeRow{}
	var oldest time.Time
	seen := map[string]bool{}
	for _, o := range samples {
		name := k8s.Name(o)
		all := nodes[name]
		if all.cpu <= 0 || all.memory <= 0 || seen[name] {
			continue
		}
		seen[name] = true
		used := amountOf(o, "usage")
		rows = append(rows, nodeRow{name, used.cpu, all.cpu, used.memory, all.memory})
		if at, err := time.Parse(time.RFC3339, k8s.Text(o, "timestamp")); err == nil && (oldest.IsZero() || at.Before(oldest)) {
			oldest = at
		}
	}
	slices.SortFunc(rows, func(a, b nodeRow) int { return loose.Compare(a.Name, b.Name) })
	if !oldest.IsZero() {
		sampled = oldest.UTC().Format(time.RFC3339)
	}
	return rows, sampled
}

// podUsage compares each pod with the node it runs on, and leaves out one whose
// node is not known.
func podUsage(samples, pods []any, nodes map[string]amount) []podRow {
	node := map[string]string{}
	for _, o := range pods {
		node[k8s.Namespace(o)+"/"+k8s.Name(o)] = k8s.Text(o, "spec", "nodeName")
	}
	rows := []podRow{}
	for _, o := range samples {
		all := nodes[node[k8s.Namespace(o)+"/"+k8s.Name(o)]]
		if all.cpu <= 0 || all.memory <= 0 {
			continue
		}
		var used amount
		for _, container := range k8s.Items(o, "containers") {
			one := amountOf(container, "usage")
			used.cpu, used.memory = used.cpu+one.cpu, used.memory+one.memory
		}
		rows = append(rows, podRow{k8s.Namespace(o), k8s.Name(o), percent(used.cpu, all.cpu), percent(used.memory, all.memory)})
	}
	slices.SortFunc(rows, func(a, b podRow) int {
		return cmp.Or(loose.Compare(a.Namespace, b.Namespace), loose.Compare(a.Name, b.Name))
	})
	return rows
}
