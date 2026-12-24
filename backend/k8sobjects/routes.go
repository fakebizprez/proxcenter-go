// Package k8sobjects shows the objects of a Kubernetes cluster with their events
// and logs and who may do what, applies YAML, and does the daily work on them:
// restart, scale and roll back workloads, delete pods, and cordon and drain nodes.
//
// A member of a project sees the namespaces of the project only. Except for the
// YAML of a member, every call to the cluster is made with the credential of the
// cluster, so the checks here are all there is.
package k8sobjects

import (
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const cluster = "/api/v1/k8s/clusters/{id}"
	node := func(action string) *audit.Route {
		return &audit.Route{Category: "k8s", Action: action, ResourceType: "kubernetesNode", ResourceParam: "node"}
	}
	k.Path(cluster+"/resources", map[string]api.Route{"GET": {Do: resources, Token: "k8s-cluster-resources"}})
	k.Path(cluster+"/events", map[string]api.Route{"GET": {Do: events, Token: "k8s-cluster-events"}})
	k.Path(cluster+"/logs", map[string]api.Route{"GET": {Do: logs}})
	k.Path(cluster+"/access", map[string]api.Route{"GET": {Do: access}})
	k.Path(cluster+"/manifest", map[string]api.Route{"GET": {Do: manifest},
		"POST": {Do: applyManifest, Token: "k8s-cluster-manifest-apply", Audit: &audit.Route{Category: "k8s", ResourceType: "kubernetesResource"}}})
	k.Path(cluster+"/actions", map[string]api.Route{"POST": {Do: act, Token: "k8s-cluster-action", Audit: &audit.Route{Category: "k8s", ResourceType: "kubernetesWorkload", ResourceNameBodyField: "name"}}})
	k.Path(cluster+"/nodes/{node}/cordon", map[string]api.Route{"POST": {Do: cordon, Token: "k8s-node-cordon", Audit: node("cordon")}})
	k.Path(cluster+"/nodes/{node}/drain", map[string]api.Route{"POST": {Do: drain, Token: "k8s-node-drain", Audit: node("drain")}})
}

var (
	errOutside = api.Refuse(http.StatusForbidden, "forbidden")
	errNoRef   = api.Refuse(http.StatusNotFound, "not_found")
	errDown    = api.Refuse(http.StatusBadGateway, "cluster unreachable")
)

// refuse says why the cluster did not give what was asked.
func refuse(err error) error {
	switch k8s.Code(err) {
	case k8s.NotFound:
		return api.Refuse(http.StatusNotFound, "not found")
	case k8s.Forbidden:
		return errOutside
	}
	return errDown
}

// across lists the namespaces of a scope, a few at a time. Every namespace is
// asked for by itself, because a list of all that is cut would lose objects of
// the project. One failure fails all: half a list would pass for a whole one.
func across[T any](namespaces []string, list func(namespace string) (T, error)) ([]T, error) {
	out, failed := make([]T, len(namespaces)), make([]error, len(namespaces))
	slots := make(chan struct{}, 4)
	var all sync.WaitGroup
	for i, ns := range namespaces {
		slots <- struct{}{}
		all.Go(func() {
			defer func() { <-slots }()
			out[i], failed[i] = list(ns)
		})
	}
	all.Wait()
	for _, err := range failed {
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// scoped lists what a caller may see: everything asked for, or that in the
// namespaces of the scope.
func scoped(s k8s.Scope, namespace string, list func(namespace string) (rows, error)) (rows, error) {
	if s.All {
		return list(namespace)
	}
	namespaces := s.Namespaces()
	if namespace != "" {
		if !s.Has(namespace) {
			return rows{}, errOutside
		}
		namespaces = []string{namespace}
	}
	found, err := across(namespaces, list)
	if err != nil {
		return rows{}, err
	}
	out := rows{Items: []Row{}}
	for _, r := range found {
		out.Truncated = out.Truncated || r.Truncated
		for _, item := range r.Items {
			if s.Has(item.Namespace) { // an object of the whole cluster answers in any namespace
				out.Items = append(out.Items, item)
			}
		}
	}
	return out, nil
}

func resources(c *api.Call) error {
	cl, scope, err := k8s.OpenScoped(c, k8s.View)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	kind, namespace, name := q.Get("kind"), q.Get("namespace"), q.Get("name")
	if !k8s.ValidRef(namespace, name) {
		return errNoRef
	}
	client, err := cl.Client()
	if err != nil {
		return errDown
	}
	if of, ok := customKind(kind); ok {
		if name == "" {
			found, err := scoped(scope, namespace, func(ns string) (rows, error) { return listCustom(c.Context(), c.Kit, cl, kind, of, ns) })
			if err == errOutside {
				return err
			}
			if err != nil {
				return refuse(err)
			}
			return c.JSON(http.StatusOK, found)
		}
		if !scope.Has(namespace) {
			return errOutside
		}
		d, err := readCustom(c.Context(), c.Kit, cl, kind, of, namespace, name)
		if err != nil {
			return refuse(err)
		}
		if !scope.Has(d.Ref.Namespace) {
			return errOutside
		}
		return c.JSON(http.StatusOK, map[string]any{"detail": d})
	}
	k := kinds[kind]
	if k == nil {
		return api.Refuse(http.StatusBadRequest, "unknown or unsupported kind")
	}
	// The members of a project see its namespaces, and nothing else of the
	// whole cluster.
	if !scope.All && k.cluster && kind != "namespace" {
		return errOutside
	}
	if name != "" {
		if !k.cluster && namespace == "" {
			return api.Refuse(http.StatusBadRequest, "namespace required for namespaced detail")
		}
		of := namespace
		if kind == "namespace" {
			of = name
		}
		if !scope.Has(of) {
			return errOutside
		}
		d, err := read(c.Context(), client, kind, namespace, name)
		if err != nil {
			return refuse(err)
		}
		return c.JSON(http.StatusOK, map[string]any{"detail": d})
	}
	fetch := func(ns string) (rows, error) { return list(c.Context(), client, kind, ns) }
	var found rows
	if kind == "namespace" {
		if found, err = fetch(""); err == nil {
			found.Items = slices.DeleteFunc(found.Items, func(r Row) bool { return !scope.Has(r.Name) })
		}
	} else {
		found, err = scoped(scope, namespace, fetch)
	}
	if err == errOutside {
		return err
	}
	if err != nil {
		return errDown
	}
	return c.JSON(http.StatusOK, found)
}

// mostEvents is how many events of a namespace are shown.
const mostEvents = 200

type event struct {
	Type    string `json:"type"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
	Object  string `json:"object"`
	Count   int64  `json:"count"`
	First   string `json:"firstSeen"`
	Last    string `json:"lastSeen"`
}

func latest(a, b event) int { return strings.Compare(b.Last, a.Last) }

func events(c *api.Call) error {
	cl, scope, err := k8s.OpenScoped(c, k8s.View)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	namespace, name := q.Get("namespace"), q.Get("name")
	if !k8s.ValidRef(namespace, name) {
		return errNoRef
	}
	client, err := cl.Client()
	if err != nil {
		return errDown
	}
	query := url.Values{}
	if uid := q.Get("uid"); uid != "" {
		query.Set("fieldSelector", "involvedObject.uid="+uid)
	} else if name != "" {
		query.Set("fieldSelector", "involvedObject.name="+name)
	}
	list := func(ns string) ([]event, error) {
		l, err := client.List(c.Context(), kinds["event"].at(ns, ""), query)
		if err != nil {
			return nil, err
		}
		out := make([]event, 0, len(l.Items))
		for _, e := range l.Items {
			out = append(out, event{k8s.String(e, "type"), k8s.String(e, "reason"), k8s.Cut(k8s.String(e, "message"), longest), k8s.String(e, "involvedObject", "kind") + "/" + k8s.String(e, "involvedObject", "name"),
				k8s.Int(e, "count"), k8s.Time(k8s.At(e, "firstTimestamp")), k8s.Time(k8s.At(e, "lastTimestamp"))})
		}
		slices.SortStableFunc(out, latest)
		return out[:min(len(out), mostEvents)], nil
	}
	namespaces := []string{namespace}
	if !scope.All {
		if namespace == "" {
			namespaces = scope.Namespaces()
		} else if !scope.Has(namespace) {
			return errOutside
		}
	}
	found, err := across(namespaces, list)
	if err != nil {
		return errDown
	}
	items := append([]event{}, slices.Concat(found...)...)
	slices.SortStableFunc(items, latest)
	return c.JSON(http.StatusOK, map[string]any{"items": items})
}

const (
	usualLines = 200
	mostLines  = 5000
	mostLog    = 1 << 20 // bytes
)

func logs(c *api.Call) error {
	cl, scope, err := k8s.OpenScoped(c, k8s.View)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	namespace, name, container := q.Get("namespace"), q.Get("pod"), q.Get("container")
	if namespace == "" || name == "" {
		return api.Refuse(http.StatusBadRequest, "namespace and pod required")
	}
	if !k8s.ValidRef(namespace, name) || !k8s.ValidRef("", container) {
		return errNoRef
	}
	if !scope.Has(namespace) {
		return errOutside
	}
	lines, err := strconv.ParseFloat(q.Get("tailLines"), 64)
	if err != nil || math.IsNaN(lines) || lines < 1 {
		lines = usualLines
	}
	entry := audit.Entry{Action: "logs", ResourceType: "kubernetesCluster", ResourceID: cl.ID, ResourceName: cl.Name}
	container, text, err := readLog(c, cl, namespace, name, container, int(min(lines, mostLines)), q.Get("previous") == "1")
	if err != nil {
		entry.Status = audit.Failure
	}
	if err := k8s.Record(c, entry); err != nil {
		return err
	}
	if err != nil {
		return errDown
	}
	short := k8s.Cut(text, mostLog)
	return c.JSON(http.StatusOK, map[string]any{"container": container, "logs": short, "truncated": len(short) < len(text)})
}

// readLog reads the end of the log of a container, the first of its pod when none
// is named.
func readLog(c *api.Call, cl *k8s.Cluster, namespace, name, container string, lines int, previous bool) (of, text string, err error) {
	client, err := cl.Client()
	if err != nil {
		return "", "", err
	}
	at := kinds["pod"].at(namespace, name)
	if container == "" {
		p, err := client.Get(c.Context(), at)
		if err != nil {
			return "", "", err
		}
		if all := k8s.Items(p, "spec", "containers"); len(all) > 0 {
			container = k8s.String(all[0], "name")
		}
	}
	query := url.Values{"tailLines": {strconv.Itoa(lines)}, "limitBytes": {strconv.Itoa(mostLog)}, "previous": {strconv.FormatBool(previous)}}
	if container != "" {
		query.Set("container", container)
	}
	raw, err := client.Raw(c.Context(), k8s.Request{Path: at + "/log", Query: query, Accept: "*/*"}, 2*mostLog)
	return container, strings.ToValidUTF8(string(raw), "\uFFFD"), err
}
