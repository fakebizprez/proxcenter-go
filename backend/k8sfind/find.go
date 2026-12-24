// Package k8sfind finds what a cluster runs besides Kubernetes itself, such as
// its Prometheus, and asks it through the API server.
//
// Services are found by their labels. Whoever works in a project may give a
// Service any label, so one in the namespace of a project is never taken: it
// would answer for everyone and see every question.
package k8sfind

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sprojects"
)

// kept is how long an answer counts. Such things are seldom installed.
const kept = 5 * time.Minute

type memory struct {
	groups     k8s.Memo[map[string]string]
	openCost   k8s.Memo[*Service]
	prometheus k8s.Memo[*Service]
	relay      k8s.Memo[*Relay]
}

func remember(k *api.Kit) *memory { return api.Shared(k, func() *memory { return &memory{} }) }

// Groups returns the API groups a cluster serves, with the version it prefers.
func Groups(ctx context.Context, k *api.Kit, cl *k8s.Cluster) (map[string]string, error) {
	return remember(k).groups.Get(cl, kept, func() (map[string]string, error) {
		client, err := cl.Client()
		if err != nil {
			return nil, err
		}
		list, err := client.Get(ctx, "/apis")
		if err != nil {
			return nil, err
		}
		out := map[string]string{}
		for _, g := range k8s.Items(list, "groups") {
			version := k8s.Text(g, "preferredVersion", "version")
			if all := k8s.Items(g, "versions"); version == "" && len(all) > 0 {
				version = k8s.Text(all[0], "version")
			}
			if name := k8s.Text(g, "name"); name != "" && version != "" {
				out[name] = version
			}
		}
		return out, nil
	})
}

// Service is a port of a Service.
type Service struct {
	Namespace, Name string
	Port            int64
}

var segment = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

// Get asks a Service for JSON through the proxy of the API server. ProxCenter
// never connects to the network of a cluster itself. A redirect is not followed.
func (s Service) Get(ctx context.Context, client *k8s.Client, path string, q url.Values, timeout time.Duration, limit int64) (any, error) {
	if !segment.MatchString(s.Namespace) || !segment.MatchString(s.Name) {
		return nil, fmt.Errorf("not a Service: %s/%s", s.Namespace, s.Name)
	}
	at := k8s.Path("/api/v1", "namespaces", s.Namespace, "services", s.Name+":"+strconv.FormatInt(s.Port, 10), "proxy") + "/" + path
	raw, err := client.Raw(ctx, k8s.Request{Path: at, Query: q, Timeout: timeout, Stay: true}, limit)
	if err != nil {
		return nil, err
	}
	var v any
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		return nil, fmt.Errorf("%s does not answer with JSON: %w", s.Name, ErrNotJSON)
	}
	return v, nil
}

// ErrNotJSON says that a Service answered something else.
var ErrNotJSON = errors.New("not JSON")

// Each calls do for every index below n, at most some at the same time.
func Each(n, atOnce int, do func(i int)) {
	var all sync.WaitGroup
	slots := make(chan struct{}, atOnce)
	for i := range n {
		slots <- struct{}{}
		all.Go(func() {
			defer func() { <-slots }()
			do(i)
		})
	}
	all.Wait()
}

// All does several things at the same time and returns the first error, in the
// order they are given.
func All(do ...func() error) error {
	failed := make([]error, len(do))
	Each(len(do), len(do), func(i int) { failed[i] = do[i]() })
	for _, err := range failed {
		if err != nil {
			return err
		}
	}
	return nil
}

// services returns the Services with a label that belong to no project.
func services(ctx context.Context, k *api.Kit, cl *k8s.Cluster, selector string, limit int) ([]any, error) {
	client, err := cl.Client()
	if err != nil {
		return nil, err
	}
	list, err := client.List(ctx, "/api/v1/services", url.Values{"labelSelector": {selector}, "limit": {strconv.Itoa(limit)}})
	if err != nil || len(list.Items) == 0 {
		return nil, err
	}
	held, err := k8sprojects.Held(ctx, k.DB, cl.ID)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list.Items, func(o any) bool { return k8s.Namespace(o) == "" || held[k8s.Namespace(o)] }), nil
}

// port returns the port of a Service with this number, or else the first with
// one of the names.
func port(o any, number int64, names ...string) *Service {
	ports := k8s.Items(o, "spec", "ports")
	i := slices.IndexFunc(ports, func(p any) bool { return k8s.Int(p, "port") == number })
	if i < 0 {
		i = slices.IndexFunc(ports, func(p any) bool { return slices.Contains(names, k8s.Text(p, "name")) })
	}
	if i < 0 || k8s.Int(ports[i], "port") == 0 || k8s.Name(o) == "" {
		return nil
	}
	return &Service{k8s.Namespace(o), k8s.Name(o), k8s.Int(ports[i], "port")}
}

// OpenCost returns the API of OpenCost, or nil when the cluster has none.
func OpenCost(ctx context.Context, k *api.Kit, cl *k8s.Cluster) (*Service, error) {
	return remember(k).openCost.Get(cl, kept, func() (*Service, error) {
		found, err := services(ctx, k, cl, "app.kubernetes.io/name=opencost", 10)
		for _, o := range found {
			if s := port(o, 9003, "http"); s != nil {
				return s, nil
			}
		}
		return nil, err
	})
}

// prometheusLabels are how Istio and the community chart label a Prometheus, and
// then how kube-prometheus-stack does.
var prometheusLabels = []string{"app.kubernetes.io/name=prometheus", "app=prometheus", "operated-prometheus=true"}

// PrometheusOf returns the port a Service has for Prometheus, or nil.
func PrometheusOf(o any) *Service { return port(o, 9090, "http", "web", "http-web") }

// Prometheus returns the Prometheus of a cluster, or nil when it has none. The
// one next to Istio goes first.
func Prometheus(ctx context.Context, k *api.Kit, cl *k8s.Cluster) (*Service, error) {
	return remember(k).prometheus.Get(cl, kept, func() (*Service, error) {
		for _, selector := range prometheusLabels {
			found, err := services(ctx, k, cl, selector, 20)
			if err != nil {
				return nil, err
			}
			var first *Service
			for _, o := range found {
				s := PrometheusOf(o)
				if s != nil && (first == nil || s.Namespace == istio && first.Namespace != istio) {
					first = s
				}
			}
			if first != nil {
				return first, nil
			}
		}
		return nil, nil
	})
}

const istio = "istio-system"

// Prometheuses returns every Prometheus of a cluster. The one next to Istio goes
// last, because it often knows nothing but Istio.
func Prometheuses(ctx context.Context, k *api.Kit, cl *k8s.Cluster) ([]Service, error) {
	found, failed := make([][]any, len(prometheusLabels)), make([]error, len(prometheusLabels))
	Each(len(found), len(found), func(i int) { found[i], failed[i] = services(ctx, k, cl, prometheusLabels[i], 20) })
	var first, last []Service
	for i, all := range found {
		if failed[i] != nil {
			return nil, failed[i]
		}
		for _, o := range all {
			s := PrometheusOf(o)
			same := func(have Service) bool { return have.Namespace == s.Namespace && have.Name == s.Name }
			switch {
			case s == nil || slices.ContainsFunc(first, same) || slices.ContainsFunc(last, same):
			case s.Namespace == istio:
				last = append(last, *s)
			default:
				first = append(first, *s)
			}
		}
	}
	return append(first, last...), nil
}

// Relay is where Hubble Relay runs, and the labels of its pods.
type Relay struct{ Namespace, Selector string }

// HubbleRelay returns the Hubble Relay of a cluster, or nil when it has none.
func HubbleRelay(ctx context.Context, k *api.Kit, cl *k8s.Cluster) (*Relay, error) {
	return remember(k).relay.Get(cl, kept, func() (*Relay, error) {
		found, err := services(ctx, k, cl, "k8s-app=hubble-relay", 10)
		for _, o := range found {
			labels := k8s.Texts(o, "spec", "selector")
			var terms []string
			for _, key := range slices.Sorted(maps.Keys(labels)) {
				terms = append(terms, key+"="+labels[key])
			}
			if len(terms) > 0 {
				return &Relay{k8s.Namespace(o), strings.Join(terms, ",")}, nil
			}
		}
		return nil, err
	})
}
