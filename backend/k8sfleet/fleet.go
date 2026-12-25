// Package k8sfleet looks at all Kubernetes clusters of a tenant at once: what is
// broken in them, a summary of each, and a search for an object by its name.
//
// Everything comes from the clusters when someone asks, and is kept in memory for
// half a minute. Nothing runs in the background, nothing is stored and nothing is
// changed. A cluster that does not answer is shown with the reason and holds up
// nobody for longer than ten seconds.
//
// Someone sees the clusters on which they hold k8s.view. A member of a project does
// not see the cluster here, because its problems name what others run.
package k8sfleet

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sobjects"
)

const (
	age      = 30 * time.Second // of what is shown, at most
	patience = 10 * time.Second // for one cluster
	atOnce   = 16               // clusters that are read together

	mostProblems = 500
	mostRestarts = 5 // of a pod that runs, before it is a problem
)

// What a problem is.
const (
	critical = "critical"
	warning  = "warning"
)

// searched are the kinds that are read, the most important first. Secrets and
// ConfigMaps are not: they are large, and other pages find them.
var searched = []string{"node", "namespace", "deployment", "statefulset", "daemonset", "job", "cronjob", "pvc", "service", "ingress", "pod"}

// Register adds the routes.
func Register(k *api.Kit) {
	const base = "/api/v1/k8s/fleet"
	k.Path(base, map[string]api.Route{"GET": {Do: show}})
	k.Path(base+"/search", map[string]api.Route{"GET": {Do: search}})
}

// Problem is something that is broken now.
type Problem struct {
	Cluster     string `json:"clusterId"`
	ClusterName string `json:"clusterName"`
	Severity    string `json:"severity"`
	Reason      string `json:"reason"`
	Kind        string `json:"kind"`
	Namespace   string `json:"namespace,omitempty"`
	Name        string `json:"name"`
	Detail      string `json:"detail,omitempty"`
	// Pods is how many pods of the object have it, with the name of one.
	Pods int    `json:"pods,omitempty"`
	Pod  string `json:"samplePod,omitempty"`
}

// Object is one that a search found.
type Object struct {
	Cluster     string `json:"clusterId"`
	ClusterName string `json:"clusterName"`
	Kind        string `json:"kind"`
	Namespace   string `json:"namespace,omitempty"`
	Name        string `json:"name"`
	Status      string `json:"status,omitempty"`
}

// look is what was read of a cluster.
type look struct {
	at       time.Time
	failed   string // the code of why it does not answer
	missing  []string
	problems []Problem
	objects  []Object
	counts   map[string]int
}

type memory struct{ k8s.Memo[*look] }

// each reads the clusters that the caller may see.
func each(c *api.Call) ([]k8s.Row, []*look, error) {
	seen, err := k8s.PerimeterOf(c, k8s.View, false)
	if err != nil {
		return nil, nil, err
	}
	rows, err := k8s.ListClusters(c.Context(), c.DB, c.Caller.Tenant)
	if err != nil {
		return nil, nil, err
	}
	rows = slices.DeleteFunc(rows, func(r k8s.Row) bool { return !seen.Has(r.ID) })
	slices.SortFunc(rows, func(a, b k8s.Row) int { return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.ID, b.ID)) })
	kept := api.Shared(c.Kit, func() *memory { return &memory{} })
	looks := make([]*look, len(rows))
	slots := make(chan struct{}, atOnce)
	var all sync.WaitGroup
	for i, r := range rows {
		all.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			cl, err := k8s.Load(c, r.ID)
			if err != nil {
				looks[i] = &look{at: time.Now(), failed: k8s.Code(err)}
				return
			}
			looks[i], _ = kept.Get(cl, age, func() (*look, error) {
				// Others wait for this answer too, so it does not end with this caller.
				ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Context()), patience)
				defer cancel()
				client, err := cl.Client()
				if err != nil {
					return &look{at: time.Now(), failed: k8s.Code(err)}, nil
				}
				return read(ctx, client), nil
			})
		})
	}
	all.Wait()
	return rows, looks, c.Context().Err()
}

func read(ctx context.Context, client *k8s.Client) *look {
	l := &look{at: time.Now().UTC(), counts: map[string]int{}}
	found := make([][]any, len(searched))
	codes := make([]string, len(searched))
	more := make([]bool, len(searched))
	var all sync.WaitGroup
	for i, kind := range searched {
		all.Go(func() {
			list, err := client.All(ctx, k8sobjects.At(kind), nil)
			if err != nil {
				codes[i] = k8s.Code(err)
				return
			}
			found[i], more[i] = list.Items, list.More
		})
	}
	all.Wait()
	of := map[string][]any{}
	for i, kind := range searched {
		if codes[i] != "" || more[i] {
			l.missing = append(l.missing, kind)
		}
		of[kind] = found[i]
		l.counts[kind] = len(found[i])
	}
	// Without its nodes and its pods, nothing can be said about it.
	for _, kind := range []string{"node", "pod"} {
		if code := codes[slices.Index(searched, kind)]; code != "" {
			l.failed = code
			return l
		}
	}
	for _, kind := range searched {
		for _, o := range of[kind] {
			s := k8sobjects.Summary(kind, o)
			l.objects = append(l.objects, Object{Kind: kind, Namespace: k8s.Namespace(o), Name: k8s.Name(o), Status: statusOf(kind, s)})
			if kind != "pod" {
				l.problems = append(l.problems, problems(kind, o, s)...)
			}
		}
	}
	l.problems = append(l.problems, ofPods(of["pod"])...)
	slices.SortStableFunc(l.problems, inOrder)
	return l
}

// statusOf is one word about an object for the list of a search.
func statusOf(kind string, s map[string]string) string {
	switch kind {
	case "node":
		return map[bool]string{true: "Ready", false: "NotReady"}[s["ready"] == "True"]
	case "pod":
		return cmp.Or(s["reason"], s["phase"])
	case "deployment", "statefulset", "daemonset":
		return s["ready"]
	case "service":
		return s["type"]
	}
	return s["status"]
}

// problems returns what is wrong with an object that is not a pod.
func problems(kind string, o any, s map[string]string) []Problem {
	one := func(severity, reason, detail string) []Problem {
		return []Problem{{Severity: severity, Reason: reason, Kind: kind, Namespace: k8s.Namespace(o), Name: k8s.Name(o), Detail: detail}}
	}
	switch kind {
	case "node":
		if s["ready"] != "True" {
			return one(critical, "nodeNotReady", "")
		}
		var out []Problem
		if s["pressure"] != "" {
			out = one(warning, "nodePressure", strings.ReplaceAll(s["pressure"], ",", ", "))
		}
		if s["unschedulable"] == "true" {
			out = append(out, one(warning, "nodeCordoned", "")...)
		}
		return out
	case "deployment", "statefulset", "daemonset":
		a, b, _ := strings.Cut(s["ready"], "/")
		ready, err := strconv.Atoi(a)
		wanted, err2 := strconv.Atoi(b)
		switch {
		case err != nil || err2 != nil || ready >= wanted:
		case ready == 0:
			return one(critical, "workloadDown", s["ready"])
		default:
			return one(warning, "workloadDegraded", s["ready"])
		}
	case "job":
		if s["status"] == "Failed" {
			return one(critical, "jobFailed", "")
		}
	case "pvc":
		if s["status"] == "Pending" {
			return one(warning, "pvcPending", s["storageClass"])
		}
	}
	return nil
}

type trouble struct{ severity, reason string }

// troubles are the words of Kubernetes for what is wrong with a pod.
var troubles = map[string]trouble{
	"CrashLoopBackOff": {critical, "crashLoop"},
	"ImagePullBackOff": {critical, "imagePull"}, "ErrImagePull": {critical, "imagePull"}, "InvalidImageName": {critical, "imagePull"},
	"OOMKilled":                  {critical, "oomKilled"},
	"CreateContainerConfigError": {critical, "configError"}, "CreateContainerError": {critical, "configError"}, "RunContainerError": {critical, "configError"},
	"Evicted": {warning, "evicted"}, "Unschedulable": {warning, "unschedulable"},
}

// podTrouble returns what is wrong with a pod.
func podTrouble(s map[string]string) (t trouble, detail string) {
	if s["phase"] == "Succeeded" {
		return t, ""
	}
	if t, ok := troubles[s["reason"]]; ok {
		return t, ""
	}
	restarts, _ := strconv.Atoi(s["restarts"])
	switch {
	case s["reason"] == "Error" && restarts > 0: // what a pod shows between two starts
		return trouble{critical, "crashLoop"}, ""
	case s["phase"] == "Failed":
		return trouble{critical, "podFailed"}, s["reason"]
	case s["phase"] == "Pending":
		return trouble{warning, "pending"}, ""
	case restarts >= mostRestarts:
		return trouble{warning, "restarting"}, s["restarts"]
	}
	return t, ""
}

// ofPods returns the problems of pods. Pods of one owner with the same problem are
// one problem of their owner.
func ofPods(pods []any) []Problem {
	var out []Problem
	at := map[Problem]int{}
	for _, p := range pods {
		t, detail := podTrouble(k8sobjects.Summary("pod", p))
		if t.reason == "" {
			continue
		}
		one := Problem{Severity: t.severity, Reason: t.reason, Kind: "pod", Namespace: k8s.Namespace(p), Name: k8s.Name(p), Detail: detail, Pods: 1, Pod: k8s.Name(p)}
		kind, name := owner(p)
		if kind == "" {
			out = append(out, one)
			continue
		}
		key := Problem{Reason: t.reason, Kind: kind, Namespace: one.Namespace, Name: name}
		if i, seen := at[key]; seen {
			if out[i].Pods++; detail != out[i].Detail {
				out[i].Detail = ""
			}
			out[i].Kind, out[i].Name = kind, name
			continue
		}
		at[key] = len(out)
		out = append(out, one)
	}
	return out
}

// owner returns the kind and the name of what makes a pod, with the Deployment in
// place of its ReplicaSet.
func owner(p any) (kind, name string) {
	for _, o := range k8s.Items(p, "metadata", "ownerReferences") {
		if !k8s.True(o, "controller") {
			continue
		}
		kind, name = strings.ToLower(k8s.Text(o, "kind")), k8s.Text(o, "name")
		if hash := k8s.Text(p, "metadata", "labels", "pod-template-hash"); kind == "replicaset" && hash != "" {
			return "deployment", strings.TrimSuffix(name, "-"+hash)
		}
	}
	return kind, name
}

// inOrder puts what is critical first, then what others stand on.
func inOrder(a, b Problem) int {
	return cmp.Or(strings.Compare(a.Severity, b.Severity), slices.Index(searched, a.Kind)-slices.Index(searched, b.Kind), strings.Compare(a.Namespace, b.Namespace), strings.Compare(a.Name, b.Name), strings.Compare(a.Reason, b.Reason))
}

// summary is one cluster of the fleet.
type summary struct {
	Cluster  string         `json:"clusterId"`
	Name     string         `json:"clusterName"`
	Critical int            `json:"critical"`
	Warning  int            `json:"warning"`
	Counts   map[string]int `json:"counts"`
	At       time.Time      `json:"at"`
	Error    *string        `json:"error"`
	// Missing are the kinds that could not be read whole.
	Missing []string `json:"missing"`
}

func show(c *api.Call) error {
	rows, looks, err := each(c)
	if err != nil {
		return err
	}
	clusters, all := []summary{}, []Problem{}
	for i, r := range rows {
		l := looks[i]
		s := summary{Cluster: r.ID, Name: r.Name, Counts: l.counts, At: l.at.UTC(), Missing: l.missing}
		if s.Counts == nil {
			s.Counts = map[string]int{}
		}
		if s.Missing == nil {
			s.Missing = []string{}
		}
		if l.failed != "" {
			s.Error = &l.failed
		}
		for _, p := range l.problems {
			if p.Severity == critical {
				s.Critical++
			} else {
				s.Warning++
			}
			p.Cluster, p.ClusterName = r.ID, r.Name
			all = append(all, p)
		}
		clusters = append(clusters, s)
	}
	slices.SortStableFunc(all, func(a, b Problem) int { return strings.Compare(a.Severity, b.Severity) })
	more := len(all) > mostProblems
	if more {
		all = all[:mostProblems]
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"clusters": clusters, "problems": all, "more": more}})
}

func search(c *api.Call) error {
	q := c.R.URL.Query()
	text := strings.ToLower(strings.TrimSpace(q.Get("q")))
	if len(text) < 2 || len(text) > 253 {
		return api.Refuse(http.StatusBadRequest, "invalid_query")
	}
	limit := 50
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			return api.Refuse(http.StatusBadRequest, "invalid_limit")
		}
		limit = n
	}
	kind := q.Get("kind")
	if kind != "" && !slices.Contains(searched, kind) {
		return api.Refuse(http.StatusBadRequest, "invalid_kind")
	}
	rows, looks, err := each(c)
	if err != nil {
		return err
	}
	found, missing := []Object{}, []string{}
	for i, r := range rows {
		if looks[i].failed != "" || len(looks[i].missing) > 0 {
			missing = append(missing, r.Name)
		}
		for _, o := range looks[i].objects {
			if (kind == "" || o.Kind == kind) && strings.Contains(strings.ToLower(o.Name), text) {
				o.Cluster, o.ClusterName = r.ID, r.Name
				found = append(found, o)
			}
		}
	}
	// The name itself first, then names that begin with it.
	rank := func(o Object) int {
		switch name := strings.ToLower(o.Name); {
		case name == text:
			return 0
		case strings.HasPrefix(name, text):
			return 1
		}
		return 2
	}
	slices.SortStableFunc(found, func(a, b Object) int {
		return cmp.Or(rank(a)-rank(b), slices.Index(searched, a.Kind)-slices.Index(searched, b.Kind), strings.Compare(a.Name, b.Name))
	})
	more := len(found) > limit
	if more {
		found = found[:limit]
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"objects": found, "more": more, "incomplete": missing}})
}
