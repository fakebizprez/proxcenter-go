package k8snetwork

import (
	"context"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
)

var windows = []string{"15m", "1h", "24h"}

// place is a workload as Istio names it.
type place struct{ namespace, name string }

// pair is what Istio measured from one workload to another.
type pair struct {
	from, to              place  // empty for one outside the mesh
	service               string // that was called
	protocol              string
	requests, errors, tls float64 // tls has the requests and the connections
	connections           float64
	p95                   *float64 // milliseconds
}

var pairLabels = []string{"source_workload", "source_workload_namespace", "destination_workload", "destination_workload_namespace", "destination_service"}

// readIstio reads the metrics Istio's proxies give to Prometheus.
func readIstio(ctx context.Context, client *k8s.Client, at *k8sfind.Service, window string) ([]*pair, error) {
	by := strings.Join(pairLabels, ", ")
	queries := []string{
		"sum by (reporter, " + by + ", request_protocol, response_code, grpc_response_status, connection_security_policy) (increase(istio_requests_total[" + window + "]))",
		"sum by (reporter, " + by + ", connection_security_policy) (increase(istio_tcp_connections_opened_total[" + window + "]))",
		"histogram_quantile(0.95, sum by (le, " + by + `) (rate(istio_request_duration_milliseconds_bucket{reporter="destination"}[` + window + "])))",
	}
	answers, failed := make([]any, len(queries)), make([]error, len(queries))
	k8sfind.Each(len(queries), len(queries), func(i int) {
		answers[i], failed[i] = at.Get(ctx, client, "api/v1/query", map[string][]string{"query": {queries[i]}}, 20*time.Second, 4<<20)
	})
	for _, err := range failed {
		if err != nil {
			return nil, err
		}
	}
	return pairsOf(answers[0], answers[1], answers[2]), nil
}

func samples(answer any) []any {
	if k8s.Text(answer, "status") != "success" {
		return nil
	}
	return k8s.Items(answer, "data", "result")
}

func valueOf(sample any) (float64, bool) {
	v := k8s.Items(sample, "value")
	if len(v) != 2 {
		return 0, false
	}
	text, _ := v[1].(string)
	n, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0, false
	}
	return n, true
}

func pairsOf(requests, connections, latency any) []*pair {
	type key [5]string
	keyOf := func(labels map[string]string) (k key) {
		for i, name := range pairLabels {
			k[i] = labels[name]
		}
		return k
	}
	known := map[key]*pair{}
	var order []*pair
	add := func(answer any, protocol func(map[string]string) string, count func(p *pair, labels map[string]string, n float64)) {
		all := samples(answer)
		// The proxy of the receiver knows best. The sender's counts where there is none.
		received := map[key]bool{}
		for _, s := range all {
			if k8s.Text(s, "metric", "reporter") == "destination" {
				received[keyOf(k8s.Texts(s, "metric"))] = true
			}
		}
		for _, s := range all {
			labels := k8s.Texts(s, "metric")
			k := keyOf(labels)
			if received[k] && labels["reporter"] != "destination" {
				continue
			}
			p := known[k]
			if p == nil {
				at := func(ns, name string) place {
					if ns == "" || name == "" || ns == "unknown" || name == "unknown" {
						return place{}
					}
					return place{ns, name}
				}
				p = &pair{from: at(k[1], k[0]), to: at(k[3], k[2]), service: k[4], protocol: protocol(labels)}
				if p.service == "unknown" {
					p.service = ""
				}
				known[k], order = p, append(order, p)
			}
			n, _ := valueOf(s)
			n = max(0, n)
			count(p, labels, n)
			if labels["connection_security_policy"] == "mutual_tls" {
				p.tls += n
			}
		}
	}
	add(requests, func(labels map[string]string) string {
		if labels["request_protocol"] == "" {
			return "http"
		}
		return labels["request_protocol"]
	}, func(p *pair, labels map[string]string, n float64) {
		p.requests += n
		code, _ := strconv.ParseFloat(labels["response_code"], 64)
		if grpc := labels["grpc_response_status"]; code >= 500 || labels["request_protocol"] == "grpc" && grpc != "" && grpc != "0" {
			p.errors += n
		}
	})
	add(connections, func(map[string]string) string { return "tcp" }, func(p *pair, _ map[string]string, n float64) { p.connections += n })
	for _, s := range samples(latency) {
		if p := known[keyOf(k8s.Texts(s, "metric"))]; p != nil {
			if n, ok := valueOf(s); ok {
				p.p95 = new(round(n*10) / 10)
			}
		}
	}
	var out []*pair
	for _, p := range order {
		p.requests, p.errors, p.tls, p.connections = round(p.requests), round(p.errors), round(p.tls), round(p.connections)
		if p.requests > 0 || p.connections > 0 {
			out = append(out, p)
		}
	}
	return out
}

func round(n float64) float64 { return math.Floor(n + 0.5) }
