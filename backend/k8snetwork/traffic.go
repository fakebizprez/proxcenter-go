package k8snetwork

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/k8sprojects"
)

func sortedKeys[T any](m map[string]T) []string { return slices.Sorted(maps.Keys(m)) }

// failure is a code of a route about traffic that is not one of the cluster.
type failure string

func (f failure) Error() string { return string(f) }

const (
	noRelay        = "relay"
	noPrometheus   = "prometheus"
	noSelector     = "no_selector"
	systemWorkload = "system_workload"
)

func refuseTraffic(err error) error {
	var f failure
	if errors.As(err, &f) {
		return refuse(string(f))
	}
	return refuse(k8s.Code(err))
}

// traffic returns who talks to whom in a cluster, or from and to one namespace. It
// fails only when no source answers.
func traffic(c *api.Call, cl *k8s.Cluster, client *k8s.Client, namespace, window string) (*graph, error) {
	m, key := remember(c.Kit), keyOf(cl)+":"+namespace+":"+window
	if known, ok := m.graphs.Get(key); ok {
		return known, nil
	}
	ctx := c.Context()
	groups, err := k8sfind.Groups(ctx, c.Kit, cl)
	if err != nil {
		return nil, err
	}
	var relay *k8sfind.Relay
	var prometheus *k8sfind.Service
	if err := k8sfind.All(
		func() (err error) { relay, err = k8sfind.HubbleRelay(ctx, c.Kit, cl); return err },
		func() (err error) {
			if groups["networking.istio.io"] != "" {
				prometheus, err = k8sfind.Prometheus(ctx, c.Kit, cl)
			}
			return err
		}); err != nil {
		return nil, err
	}
	if relay == nil && prometheus == nil {
		return nil, &k8s.Error{Status: http.StatusNotFound}
	}
	var (
		flows           []flow
		pairs           []*pair
		lost            int64
		filters         read[[]policy]
		noFlows, noMesh error
	)
	_ = k8sfind.All(
		func() error {
			if relay != nil {
				if flows, lost, noFlows = readFlows(ctx, client, relay, namespace); errors.Is(noFlows, errRelay) {
					noFlows = failure(noRelay)
				}
			}
			return nil
		},
		func() error {
			if prometheus != nil {
				if pairs, noMesh = readIstio(ctx, client, prometheus, window); noMesh != nil {
					var e *k8s.Error
					if errors.Is(noMesh, k8sfind.ErrNotJSON) || errors.As(noMesh, &e) && e.Status != http.StatusForbidden {
						noMesh = failure(noPrometheus)
					}
				}
			}
			return nil
		},
		func() error { filters = isolating(ctx, c.Kit, cl, client); return nil },
	)
	b := builder{namespace: namespace, policies: filters.value, nodes: map[string]*node{}, edges: map[string]*edge{}, labels: map[place]map[string]string{}}
	b.Coverage, b.Flows, b.Lost, b.Sources = filters.ok, len(flows), lost, []string{}
	for _, source := range []struct {
		name  string
		there bool
		err   error
	}{{"hubble", relay != nil, noFlows}, {"istio", prometheus != nil, noMesh}} {
		switch {
		case source.there && source.err == nil:
			b.Sources = append(b.Sources, source.name)
		case source.there:
			b.Failed = append(b.Failed, source.name)
		}
	}
	if len(b.Sources) == 0 {
		return nil, cmp.Or(noFlows, noMesh)
	}
	if prometheus != nil {
		b.Window = window
	}
	if len(pairs) > 0 && b.Coverage { // Hubble gives the labels of what it sees
		all, _ := workloads(ctx, c.Kit, cl, client)
		for _, w := range all {
			b.labels[place{w.Namespace, w.Name}] = w.Labels
		}
	}
	for _, f := range flows {
		b.addFlow(f)
	}
	b.addPairs(pairs)
	g := b.finish()
	m.graphs.Put(key, g, 15*time.Second)
	return g, nil
}

// isolating returns the policies of a cluster. It keeps them for a minute.
func isolating(ctx context.Context, k *api.Kit, cl *k8s.Cluster, client *k8s.Client) read[[]policy] {
	m := remember(k)
	known, there := m.policies.Get(keyOf(cl))
	if !there {
		all, _, err := readPolicies(ctx, k, cl, client, "")
		known = read[[]policy]{filtering(all), err == nil}
		if ctx.Err() == nil {
			m.policies.Put(keyOf(cl), known, time.Minute)
		}
	}
	return known
}

func showTraffic(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	namespace, window := q.Get("namespace"), "15m"
	if q.Has("window") {
		window = q.Get("window")
	}
	if namespace != "" && !k8s.ValidNamespace(namespace) || !slices.Contains(windows, window) {
		return api.Refuse(http.StatusBadRequest, "invalid_query")
	}
	client, err := cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	g, err := traffic(c, cl, client, namespace, window)
	if err != nil {
		return refuseTraffic(err)
	}
	return c.JSON(http.StatusOK, g)
}

// allowedSource is someone the suggested policy lets in.
type allowedSource struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Namespace string   `json:"namespace,omitempty"`
	Ports     []string `json:"ports"` // none when they are not known, which allows all
}

type skippedSource struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// suggestion is a policy that lets in who reached a workload until now.
type suggestion struct {
	Namespace string          `json:"namespace"`
	Workload  string          `json:"workload"`
	Name      string          `json:"name"`
	Policy    k8s.Object      `json:"policy"`
	Allowed   []allowedSource `json:"allowed"`
	Excluded  []allowedSource `json:"excluded"` // seen, but not wanted
	Skipped   []skippedSource `json:"skipped"`  // a policy cannot name them
	Since     int64           `json:"since,omitempty"`
	Until     int64           `json:"until,omitempty"`
	Window    string          `json:"window,omitempty"`
}

var notInPolicyName = regexp.MustCompile(`[^a-z0-9-]`)

func policyNameFor(workload string) string {
	const end = "-ingress"
	name := k8s.Cut("pxc-"+workload, 63-len(end))
	return strings.TrimRight(notInPolicyName.ReplaceAllString(name, "-"), "-") + end
}

func suggestionFor(g *graph, namespace, workload string, selectors map[place]map[string]string, exclude []string) (*suggestion, error) {
	nodes := map[string]*node{}
	var target *node
	for _, n := range g.Nodes {
		nodes[n.ID] = n
		if target == nil && n.Kind == workloadNode && n.Namespace == namespace && n.Name == workload {
			target = n
		}
	}
	pods := selectors[place{namespace, workload}]
	switch {
	case target == nil:
		return nil, failure(k8s.NotFound)
	case target.System: // it serves every pod, and a few minutes of traffic do not show them all
		return nil, failure(systemWorkload)
	case pods == nil:
		return nil, failure(noSelector)
	}
	s := &suggestion{Namespace: namespace, Workload: workload, Name: policyNameFor(workload), Allowed: []allowedSource{}, Excluded: []allowedSource{}, Skipped: []skippedSource{}, Since: g.Since, Until: g.Until, Window: g.Window}
	rules := []any{}
	for _, e := range g.Edges {
		if e.Target != target.ID || !e.passed() {
			continue
		}
		from := nodes[e.Source]
		peers, reason := peersOf(from, e, namespace, selectors)
		var ports []any
		names := []string{}
		known := false // whether a port of a kind that policies have was seen
		for _, p := range e.Ports {
			if p.Protocol != "TCP" && p.Protocol != "UDP" && p.Protocol != "SCTP" {
				continue
			}
			known = true
			if p.Flows > p.Dropped && p.Port != 0 {
				ports = append(ports, k8s.Object{"protocol": p.Protocol, "port": p.Port})
				names = append(names, p.Protocol+"/"+strconv.FormatInt(p.Port, 10))
			}
		}
		if reason == "" && len(ports) == 0 && !known && e.Flows > e.Dropped && e.Mesh == nil {
			reason = "icmp"
		}
		if reason != "" {
			s.Skipped = append(s.Skipped, skippedSource{from.ID, from.Name, reason})
			continue
		}
		source := allowedSource{from.ID, from.Name, from.Namespace, names}
		if slices.Contains(exclude, from.ID) {
			s.Excluded = append(s.Excluded, source)
			continue
		}
		rule := k8s.Object{"from": peers}
		if len(ports) > 0 {
			rule["ports"] = ports
		}
		s.Allowed, rules = append(s.Allowed, source), append(rules, rule)
	}
	var seen []string
	if g.Since != 0 {
		at := func(ms int64) string { return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z") }
		seen = append(seen, at(g.Since)+" / "+at(g.Until))
	}
	if g.Window != "" {
		seen = append(seen, "istio "+g.Window)
	}
	s.Policy = ingressPolicy(namespace, s.Name, k8s.Object{"matchLabels": pods}, rules)
	k8s.Map(s.Policy, "metadata")["annotations"] = k8s.Object{"proxcenter.io/observed": strings.Join(seen, ", ")}
	return s, nil
}

// passed reports whether traffic got through. Hubble knows. The proxy of a sender
// also counts what a policy then refused.
func (e *edge) passed() bool {
	if e.Flows > 0 {
		return e.Flows > e.Dropped
	}
	return e.Mesh != nil && e.Mesh.Requests+e.Mesh.Connections > 0
}

// peersOf names a source the way a policy does, or says why it cannot.
func peersOf(from *node, e *edge, namespace string, selectors map[place]map[string]string) (peers []any, reason string) {
	switch from.Kind {
	case worldNode:
		for _, address := range e.Remotes {
			if n := networkOf(address); n != "" {
				peers = append(peers, k8s.Object{"ipBlock": k8s.Object{"cidr": n}})
			}
		}
		if len(peers) == 0 {
			return nil, "names"
		}
		return peers, ""
	case identityNode:
		if from.Identity == unmeshed {
			return nil, unmeshed
		}
		return nil, "identity"
	}
	pods := selectors[place{from.Namespace, from.Name}]
	if from.Kind != workloadNode || pods == nil {
		return nil, "noSelector"
	}
	p := k8s.Object{"podSelector": k8s.Object{"matchLabels": pods}}
	if from.Namespace != namespace {
		p["namespaceSelector"] = k8s.Object{"matchLabels": k8s.Object{namespaceLabel: from.Namespace}}
	}
	return []any{p}, ""
}

// suggested works a suggestion out from the traffic of a whole day.
func suggested(c *api.Call, cl *k8s.Cluster, client *k8s.Client, namespace, workload string, exclude []string) (*suggestion, error) {
	var g *graph
	var all []k8sprojects.Workload
	known := false
	if err := k8sfind.All(
		func() (err error) { g, err = traffic(c, cl, client, namespace, "24h"); return err },
		func() error { all, known = workloads(c.Context(), c.Kit, cl, client); return nil },
	); err != nil {
		return nil, err
	}
	if !known {
		return nil, failure(k8s.Forbidden)
	}
	selectors := map[place]map[string]string{}
	for _, w := range all {
		if w.Selector != nil {
			selectors[place{w.Namespace, w.Name}] = w.Selector
		}
	}
	return suggestionFor(g, namespace, workload, selectors, exclude)
}

// targetOf checks what a suggestion is for. exclude has at most 100 ids of nodes.
func targetOf(namespace, workload string, exclude []string, code string) error {
	if !k8s.ValidNamespace(namespace) || !k8s.ValidObject(workload) || len(exclude) > 100 || slices.ContainsFunc(exclude, func(s string) bool { return s == "" || len(s) > 300 }) {
		return api.Refuse(http.StatusBadRequest, code)
	}
	return nil
}

func suggest(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	namespace, workload, exclude := q.Get("namespace"), q.Get("workload"), q["exclude"]
	if err := targetOf(namespace, workload, exclude, "invalid_query"); err != nil {
		return err
	}
	client, err := cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	s, err := suggested(c, cl, client, namespace, workload, exclude)
	if err != nil {
		return refuseTraffic(err)
	}
	return c.JSON(http.StatusOK, s)
}

// applySuggestion writes the policy it works out itself, never one that is sent.
func applySuggestion(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	body := k8s.Body(c)
	namespace, _ := body["namespace"].(string)
	workload, _ := body["workload"].(string)
	exclude := []string{}
	if given, ok := body["exclude"].([]any); ok {
		for _, one := range given {
			id, _ := one.(string)
			exclude = append(exclude, id)
		}
	} else if body["exclude"] != nil {
		exclude = []string{""} // which is refused
	}
	if err := targetOf(namespace, workload, exclude, "invalid_body"); err != nil {
		return err
	}
	client, err := cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	s, err := suggested(c, cl, client, namespace, workload, exclude)
	if err != nil {
		return refuseTraffic(err)
	}
	idsOf := func(all []allowedSource) []string {
		out := []string{}
		for _, a := range all {
			out = append(out, a.ID)
		}
		return out
	}
	entry := audit.Entry{Action: "update", Category: "k8s", ResourceType: auditKind, ResourceID: cl.ID + "/" + namespace + "/" + s.Name, ResourceName: s.Name, Status: audit.Success,
		Details: map[string]any{"cluster": cl.Name, "namespace": namespace, "workload": workload, "allowed": idsOf(s.Allowed), "excluded": idsOf(s.Excluded)}}
	replaced, err := k8sprojects.WritePolicy(c.Context(), client, s.Policy)
	remember(c.Kit).changed(cl.ID, err)
	if err != nil {
		entry.Status, entry.Details["error"] = audit.Failure, codeOf(err)
	} else {
		entry.Details["replaced"] = replaced
	}
	if failed := k8s.Record(c, entry); failed != nil {
		return failed
	}
	if err != nil {
		return refuse(codeOf(err))
	}
	return c.JSON(http.StatusOK, map[string]any{"name": s.Name, "replaced": replaced, "policy": s.Policy})
}

// removeSuggested deletes a policy ProxCenter wrote.
func removeSuggested(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	namespace, name := q.Get("namespace"), q.Get("name")
	if !k8s.ValidNamespace(namespace) || !k8s.ValidObject(name) {
		return api.Refuse(http.StatusBadRequest, "invalid_query")
	}
	if err := removePolicy(c, cl, namespace, name); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]bool{"success": true})
}
