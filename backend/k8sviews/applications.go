package k8sviews

import (
	"cmp"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// workloadLists are what applications are made of, in the order in which their
// workloads are looked at, and then the Services that show which take requests.
var workloadLists = []struct{ kind, path string }{
	{"deployment", "/apis/apps/v1/deployments"}, {"statefulset", "/apis/apps/v1/statefulsets"}, {"daemonset", "/apis/apps/v1/daemonsets"},
	{"cronjob", "/apis/batch/v1/cronjobs"}, {"job", "/apis/batch/v1/jobs"}, {"service", "/api/v1/services"},
}

// applications shows the workloads by application. It is all or nothing: without
// one of the lists, every application could be described wrongly.
func applications(c *api.Call) error {
	_, client, err := open(c, k8s.View)
	if err != nil {
		return err
	}
	lists, failed := make([]k8s.List, len(workloadLists)), make([]error, len(workloadLists))
	k8sfind.Each(len(lists), len(lists), func(i int) {
		if workloadLists[i].kind == "job" { // the runs of CronJobs alone may fill a page
			lists[i], failed[i] = client.All(c.Context(), workloadLists[i].path, nil)
		} else {
			lists[i], failed[i] = client.List(c.Context(), workloadLists[i].path, url.Values{"limit": {"500"}})
		}
	})
	truncated := []string{}
	objects := map[string][]any{}
	for i, l := range lists {
		if failed[i] != nil {
			return k8s.Refuse(failed[i])
		}
		objects[workloadLists[i].kind] = l.Items
		if l.More {
			truncated = append(truncated, workloadLists[i].kind)
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"applications": group(objects), "truncated": truncated})
}

// The healths, the worst first.
var healths = []string{"unhealthy", "degraded", "healthy", "idle"}

type workload struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	UID       string `json:"uid"`
	Ready     int64  `json:"ready"`
	Desired   int64  `json:"desired"`
	Health    string `json:"health"`
	Version   string `json:"version,omitempty"`

	app             string
	labels, podTags map[string]string
	source          source
}

// source is where an application comes from.
type source struct {
	kind string
	ref  *sourceRef
}

type sourceRef struct {
	Tool      string `json:"tool"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// sources are the kinds of source, those that say most first.
var sources = []string{"argocd", "flux", "helm", "label", "ungrouped"}

func (s source) rank() int { return slices.Index(sources, s.kind) }

// instance is an application in one namespace.
type instance struct {
	Namespace string     `json:"namespace"`
	Env       string     `json:"env,omitempty"`
	Health    string     `json:"health"`
	Ready     int64      `json:"ready"`
	Desired   int64      `json:"desired"`
	Versions  []string   `json:"versions"`
	Workloads []workload `json:"workloads"`
	Source    *sourceRef `json:"sourceRef,omitempty"`
}

type application struct {
	Name      string         `json:"name"`
	Source    string         `json:"source"`
	Class     string         `json:"class"` // service, worker or job
	Health    string         `json:"health"`
	System    bool           `json:"system"` // it runs only in namespaces of the system
	Ready     int64          `json:"ready"`
	Desired   int64          `json:"desired"`
	Envs      []string       `json:"envs"`
	Versions  []string       `json:"versions"`
	Instances []instance     `json:"instances"`
	Counts    map[string]int `json:"workloadCounts"`
}

var systemNamespaces = []string{"kube-system", "kube-public", "kube-node-lease", "argocd", "cert-manager", "ingress-nginx", "tigera-operator"}

func isSystem(namespace string) bool {
	return slices.Contains(systemNamespaces, namespace) || strings.HasSuffix(namespace, "-system")
}

var envWords = map[string]string{"dev": "dev", "develop": "dev", "development": "dev", "test": "test", "qa": "qa", "staging": "staging", "stage": "staging",
	"preprod": "preprod", "uat": "uat", "prod": "prod", "production": "prod"}

// envOf reads the environment from a label, or else from the namespace, such as
// shop-prod.
func envOf(labels map[string]string, namespace string) string {
	if label, _ := firstOf(labels, "environment", "env", "app.kubernetes.io/environment"); label != "" {
		return cmp.Or(envWords[strings.ToLower(label)], label)
	}
	for part := range strings.SplitSeq(namespace, "-") {
		if env := envWords[part]; env != "" {
			return env
		}
	}
	return ""
}

// firstOf returns the first of some labels an object has.
func firstOf(labels map[string]string, keys ...string) (value string, ok bool) {
	for _, key := range keys {
		if value, ok := labels[key]; ok {
			return value, true
		}
	}
	return "", false
}

func versionOf(labels map[string]string, template any) string {
	if v := labels["app.kubernetes.io/version"]; v != "" {
		return v
	}
	containers := k8s.Items(template, "spec", "containers")
	if len(containers) == 0 {
		return ""
	}
	image := k8s.Text(containers[0], "image")
	last := image[strings.LastIndex(image, "/")+1:]
	if at := strings.LastIndex(last, ":"); at > 0 && !strings.Contains(image, "@") {
		return last[at+1:]
	}
	return ""
}

func healthOf(ready, desired int64) string {
	switch {
	case desired == 0:
		return "idle"
	case ready == 0:
		return "unhealthy"
	case ready < desired:
		return "degraded"
	}
	return "healthy"
}

// worst returns the worst of some healths.
func worst(of []string) string {
	return slices.MinFunc(append(of, "idle"), func(a, b string) int { return slices.Index(healths, a) - slices.Index(healths, b) })
}

func sourceOf(labels, notes map[string]string) source {
	argo, ok := labels["argocd.argoproj.io/instance"]
	if !ok {
		argo, _, _ = strings.Cut(notes["argocd.argoproj.io/tracking-id"], ":")
	}
	if argo != "" {
		// An application outside Argo CD's own namespace is "<namespace>_<name>".
		if ns, name, ok := strings.Cut(argo, "_"); ok && ns != "" {
			return source{"argocd", &sourceRef{"argocd", name, ns}}
		}
		return source{"argocd", &sourceRef{Tool: "argocd", Name: argo}}
	}
	for _, kind := range []string{"kustomize", "helm"} {
		if name := labels[kind+".toolkit.fluxcd.io/name"]; name != "" {
			return source{"flux", &sourceRef{"flux", name, labels[kind+".toolkit.fluxcd.io/namespace"]}}
		}
	}
	if name := notes["meta.helm.sh/release-name"]; name != "" {
		return source{"helm", &sourceRef{"helm", name, notes["meta.helm.sh/release-namespace"]}}
	}
	if label, _ := firstOf(labels, "app.kubernetes.io/instance", "app.kubernetes.io/name", "app"); label != "" {
		return source{kind: "label"}
	}
	return source{kind: "ungrouped"}
}

func workloadOf(kind string, o any) workload {
	template := k8s.At(o, "spec", "template")
	w := workload{Kind: kind, Name: k8s.Name(o), Namespace: k8s.Namespace(o), UID: k8s.Text(o, "metadata", "uid"), labels: k8s.Texts(o, "metadata", "labels")}
	switch kind {
	case "deployment", "statefulset":
		w.Ready, w.Desired = k8s.Int(o, "status", "readyReplicas"), 1
		if _, ok := k8s.At(o, "spec", "replicas").(json.Number); ok {
			w.Desired = k8s.Int(o, "spec", "replicas")
		}
		w.Health = healthOf(w.Ready, w.Desired)
	case "daemonset":
		w.Ready, w.Desired = k8s.Int(o, "status", "numberReady"), k8s.Int(o, "status", "desiredNumberScheduled")
		w.Health = healthOf(w.Ready, w.Desired)
	case "cronjob":
		template = k8s.At(o, "spec", "jobTemplate", "spec", "template")
		w.Health = map[bool]string{true: "idle", false: "healthy"}[k8s.True(o, "spec", "suspend")]
	case "job":
		w.Health = "healthy"
		if slices.ContainsFunc(k8s.Items(o, "status", "conditions"), func(c any) bool { return k8s.Text(c, "type") == "Failed" && k8s.Text(c, "status") == "True" }) {
			w.Health = "unhealthy"
		}
	}
	w.Version, w.podTags = versionOf(w.labels, template), k8s.Texts(template, "metadata", "labels")
	w.source = sourceOf(w.labels, k8s.Texts(o, "metadata", "annotations"))
	var ok bool
	if w.app, ok = firstOf(w.labels, "app.kubernetes.io/instance", "app.kubernetes.io/name", "app"); !ok {
		w.app = w.Name
	}
	return w
}

// serves reports whether a Service sends requests to the pods of a workload.
func serves(service any, w workload) bool {
	selector := k8s.Map(service, "spec", "selector")
	if len(selector) == 0 || k8s.Namespace(service) != w.Namespace {
		return false
	}
	for key, value := range selector {
		if tag, ok := w.podTags[key]; !ok || tag != value {
			return false
		}
	}
	return true
}

// group puts workloads together by application, as their labels name it.
func group(objects map[string][]any) []application {
	byApp, order := map[string][]workload{}, []string{}
	for _, l := range workloadLists[:5] {
		for _, o := range objects[l.kind] {
			// A Job that a CronJob made is a run of that, and no workload of its own.
			if l.kind == "job" && slices.ContainsFunc(k8s.Items(o, "metadata", "ownerReferences"), func(r any) bool { return k8s.Text(r, "kind") == "CronJob" }) {
				continue
			}
			w := workloadOf(l.kind, o)
			if byApp[w.app] == nil {
				order = append(order, w.app)
			}
			byApp[w.app] = append(byApp[w.app], w)
		}
	}
	out := []application{}
	for _, name := range order {
		out = append(out, applicationOf(name, byApp[name], objects["service"]))
	}
	slices.SortStableFunc(out, func(a, b application) int {
		return cmp.Or(slices.Index(healths, a.Health)-slices.Index(healths, b.Health), loose.Compare(a.Name, b.Name))
	})
	return out
}

func applicationOf(name string, all []workload, services []any) application {
	a := application{Name: name, Source: "ungrouped", Class: "job", System: true, Counts: map[string]int{}, Instances: []instance{}}
	byNamespace := map[string][]workload{}
	for _, w := range all {
		byNamespace[w.Namespace] = append(byNamespace[w.Namespace], w)
		a.Counts[w.Kind]++
		if w.source.rank() < slices.Index(sources, a.Source) {
			a.Source = w.source.kind
		}
		if a.Class == "job" && w.Kind != "job" && w.Kind != "cronjob" {
			a.Class = "worker"
		}
	}
	if a.Class == "worker" && slices.ContainsFunc(all, func(w workload) bool {
		return slices.ContainsFunc(services, func(s any) bool { return serves(s, w) })
	}) {
		a.Class = "service"
	}
	var worstOf, envs, versions []string
	for ns, list := range byNamespace {
		i := instanceOf(ns, list)
		a.Instances = append(a.Instances, i)
		a.System = a.System && isSystem(ns)
		a.Ready += i.Ready
		a.Desired += i.Desired
		worstOf, envs, versions = append(worstOf, i.Health), append(envs, i.Env), append(versions, i.Versions...)
	}
	slices.SortFunc(a.Instances, func(x, y instance) int { return loose.Compare(x.Namespace, y.Namespace) })
	a.Health, a.Envs, a.Versions = worst(worstOf), unique(envs), unique(versions)
	return a
}

func instanceOf(namespace string, all []workload) instance {
	i := instance{Namespace: namespace}
	var worstOf, versions []string
	best := source{kind: "ungrouped"}
	for _, w := range all {
		if i.Env == "" {
			i.Env = envOf(w.labels, namespace)
		}
		if w.source.ref != nil && (best.ref == nil || w.source.rank() < best.rank()) {
			best = w.source
		}
		i.Ready += w.Ready
		i.Desired += w.Desired
		worstOf, versions = append(worstOf, w.Health), append(versions, w.Version)
	}
	i.Source, i.Health, i.Versions = best.ref, worst(worstOf), unique(versions)
	i.Workloads = slices.Clone(all)
	slices.SortStableFunc(i.Workloads, func(a, b workload) int { return cmp.Or(loose.Compare(a.Kind, b.Kind), loose.Compare(a.Name, b.Name)) })
	return i
}

// unique returns the texts that are not empty, each once and sorted.
func unique(texts []string) []string {
	out := []string{}
	for _, t := range texts {
		if t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	slices.SortFunc(out, loose.Compare)
	return out
}
