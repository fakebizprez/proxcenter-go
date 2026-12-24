package k8stopology

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// listing is what the cluster gave of one kind.
type listing struct {
	items      []any
	more       bool // the cluster has more than it gave
	unreadable bool
}

// kinds are the lists a graph is made of, by the names the answer uses.
type kinds map[string]*listing

type reference struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	UID       string `json:"uid,omitempty"`
}

// resource is a card of the graph.
type resource struct {
	ID         string     `json:"id"`
	UID        string     `json:"uid"`
	Kind       string     `json:"kind"`
	Name       string     `json:"name"`
	Namespace  string     `json:"namespace,omitempty"`
	Group      string     `json:"groupKey"`
	Subline    *string    `json:"subline,omitempty"`
	Healthy    bool       `json:"healthy"`
	Reason     string     `json:"reason,omitempty"`
	Incomplete bool       `json:"incomplete,omitempty"`
	Synthetic  bool       `json:"synthetic,omitempty"` // made up, such as the pods of a workload
	Detail     *reference `json:"detailRef,omitempty"`
	Pods       *int       `json:"podCount,omitempty"`
	Ready      *int       `json:"healthyCount,omitempty"`
	Completed  *int64     `json:"completed,omitempty"`
	Failed     *int64     `json:"failed,omitempty"`
	Active     *int64     `json:"active,omitempty"`
	Nodes      []string   `json:"nodePlacement,omitzero"`
	Storage    *storage   `json:"storage,omitempty"`
	Restarts   int64      `json:"restarts,omitempty"`
}

type edge struct {
	Source string `json:"source"`
	Target string `json:"target"`
	How    string `json:"rel"`
	Cross  bool   `json:"crossGroup,omitempty"` // from one group to another
}

type group struct {
	Key       string `json:"key"`
	Label     string `json:"label"`
	Namespace string `json:"namespace,omitempty"`
	Count     int    `json:"count"`
	Shared    bool   `json:"shared,omitempty"`
}

// The groups of what several groups use and of what belongs to none.
const (
	shared    = "shared"
	ungrouped = "ungrouped"
)

func id(namespace, kind, name string) string { return namespace + "/" + kind + "/" + name }

// workload is an object that makes pods.
type workload struct {
	kind, namespace, name, uid, group string

	raw    any
	pods   []any
	hidden bool // an old job of a cron job, or the replica set of a deployment
}

func (w *workload) id() string { return id(w.namespace, w.kind, w.name) }

// template returns the spec of the pods it makes, or nil.
func (w *workload) template() any {
	path := []string{"spec", "template", "spec"}
	if w.kind == "cronjob" {
		path = []string{"spec", "jobTemplate", "spec", "template", "spec"}
	}
	if spec := k8s.Map(w.raw, path...); spec != nil {
		return spec
	}
	return nil
}

type graph struct {
	resources []*resource
	edges     []*edge

	every     bool // namespaces
	byID      map[string]*resource
	workloads []*workload
	byUID     map[string]*workload
	named     map[string]group // the groups that a label or a name made
}

func (g *graph) add(r *resource) {
	g.resources = append(g.resources, r)
	if g.byID[r.ID] == nil {
		g.byID[r.ID] = r
	}
}

func (g *graph) connect(source, target, how string) *edge {
	e := &edge{Source: source, Target: target, How: how}
	g.edges = append(g.edges, e)
	return e
}

// groupOf returns the group of an object: its application, or else itself.
func (g *graph) groupOf(o any) string {
	app := k8s.Name(o)
	labels := k8s.Texts(o, "metadata", "labels")
	for _, label := range []string{"app.kubernetes.io/instance", "app.kubernetes.io/name", "app"} {
		if value, ok := labels[label]; ok {
			app = value
			break
		}
	}
	key, namespace := app, k8s.Namespace(o)
	if g.every {
		key = namespace + "/" + app
	}
	g.named[key] = group{Label: app, Namespace: namespace}
	return key
}

// labelled returns the group of an object that has a label for one, or "".
func (g *graph) labelled(o any) string {
	labels := k8s.Texts(o, "metadata", "labels")
	name, ok := labels["app.kubernetes.io/name"]
	if !ok {
		name = labels["app"]
	}
	if name == "" {
		return ""
	}
	return g.groupOf(o)
}

// common returns the only group of a list, or the one of shared things.
func common(groups []string) string {
	switch len(groups) {
	case 0:
		return ungrouped
	case 1:
		return groups[0]
	}
	return shared
}

// include adds a value that is not in a list yet.
func include[T comparable](list []T, value T) []T {
	if slices.Contains(list, value) {
		return list
	}
	return append(list, value)
}

// owner returns the workload that controls an object, or nil.
func (g *graph) owner(o any) *workload {
	refs := k8s.Items(o, "metadata", "ownerReferences")
	if len(refs) == 0 {
		return nil
	}
	i := max(0, slices.IndexFunc(refs, func(r any) bool { return k8s.True(r, "controller") }))
	return g.byUID[k8s.Text(refs[i], "uid")]
}

// ownerOfPod passes over the replica set of a deployment.
func (g *graph) ownerOfPod(pod any) *workload {
	w := g.owner(pod)
	if w != nil && w.kind == "replicaset" {
		if above := g.owner(w.raw); above != nil && above.kind == "deployment" {
			return above
		}
	}
	return w
}

// graphOf draws the objects of a cluster and what they have to do with each
// other. namespace is empty for all of them.
func graphOf(all kinds, namespace string) *graph {
	g := &graph{resources: []*resource{}, edges: []*edge{}, every: namespace == "", byID: map[string]*resource{}, byUID: map[string]*workload{}, named: map[string]group{}}
	for _, kind := range []string{"deployment", "statefulset", "daemonset", "job", "cronjob", "replicaset"} {
		for _, o := range all[kind+"s"].items {
			w := &workload{kind: kind, namespace: k8s.Namespace(o), name: k8s.Name(o), uid: k8s.Text(o, "metadata", "uid"), group: g.groupOf(o), raw: o}
			g.workloads = append(g.workloads, w)
			if w.uid != "" {
				g.byUID[w.uid] = w
			}
		}
	}
	var owners []*workload // in the order of their pods
	var orphans []any
	for _, pod := range all["pods"].items {
		if w := g.ownerOfPod(pod); w != nil {
			w.pods = append(w.pods, pod)
			owners = include(owners, w)
		} else {
			orphans = append(orphans, pod)
		}
	}
	old := g.hide()
	for _, kind := range []string{"deployment", "statefulset", "daemonset", "cronjob", "job", "replicaset"} {
		for _, w := range g.workloads {
			if w.kind == kind && !w.hidden {
				g.draw(w, old[w])
			}
		}
	}
	for _, w := range owners {
		if !w.hidden {
			g.drawPods(w, all["pods"].more)
		}
	}
	for _, pod := range orphans {
		g.drawPod(pod)
	}
	for _, o := range all["services"].items {
		g.drawService(o, all["pods"], all["services"].more)
	}
	for _, o := range all["ingresses"].items {
		g.drawIngress(o)
	}
	g.drawConfigMaps(all["configmaps"].items)
	g.drawReferences(all)
	for _, e := range g.edges {
		if from, to := g.byID[e.Source], g.byID[e.Target]; from != nil && to != nil && from.Group != to.Group {
			e.Cross = true
		}
	}
	return g
}

// hide leaves out the replica sets of deployments, and those without pods, and
// all jobs of a cron job but the running ones and the last one that is done. It
// returns how many jobs that are done each cron job had before.
func (g *graph) hide() map[*workload]int {
	old, visible := map[*workload]int{}, map[string]bool{}
	created := func(w *workload) int64 {
		at, err := time.Parse(time.RFC3339, k8s.Text(w.raw, "metadata", "creationTimestamp"))
		if err != nil {
			return 0
		}
		return at.UnixMilli()
	}
	for _, c := range g.workloads {
		if c.kind != "cronjob" {
			continue
		}
		active := map[string]bool{}
		for _, ref := range k8s.Items(c.raw, "status", "active") {
			uid := k8s.Text(ref, "uid")
			active[uid], visible[uid] = true, true
		}
		var last *workload
		done := 0
		for _, j := range g.workloads {
			ofThis := func(r any) bool { return k8s.Text(r, "uid") == c.uid && k8s.Text(r, "kind") == "CronJob" }
			if j.kind != "job" || active[j.uid] || !slices.ContainsFunc(k8s.Items(j.raw, "metadata", "ownerReferences"), ofThis) ||
				k8s.Text(j.raw, "status", "completionTime") == "" && k8s.Int(j.raw, "status", "succeeded") == 0 {
				continue
			}
			if done++; last == nil || created(j) > created(last) {
				last = j
			}
		}
		if last != nil {
			visible[last.uid], old[c] = true, done-1
		}
	}
	for _, w := range g.workloads {
		above := g.owner(w.raw)
		switch w.kind {
		case "job":
			w.hidden = above != nil && above.kind == "cronjob" && !visible[w.uid]
		case "replicaset":
			// One of a deployment never has pods here.
			w.hidden = len(w.pods) == 0
		}
	}
	return old
}

func (g *graph) draw(w *workload, old int) {
	r := &resource{ID: w.id(), UID: w.uid, Kind: w.kind, Name: w.name, Namespace: w.namespace, Group: w.group, Healthy: true}
	switch w.kind {
	case "cronjob":
		if old > 0 {
			r.Subline = new(fmt.Sprintf("+%d historical", old))
		}
	case "replicaset":
		r.Synthetic = true
	case "job":
		r.Completed, r.Failed, r.Active = new(k8s.Int(w.raw, "status", "succeeded")), new(k8s.Int(w.raw, "status", "failed")), new(k8s.Int(w.raw, "status", "active"))
		r.Healthy = *r.Failed == 0
		if above := g.owner(w.raw); above != nil && above.kind == "cronjob" {
			g.connect(above.id(), r.ID, "owns")
		}
	}
	g.add(r)
}

// drawPods draws the pods of a workload as one card.
func (g *graph) drawPods(w *workload, more bool) {
	r := &resource{ID: id(w.namespace, "podGroup", w.name), UID: "pg:" + w.uid, Kind: "podGroup", Name: w.name, Namespace: w.namespace, Group: w.group, Synthetic: true, Incomplete: more,
		Pods: new(len(w.pods)), Nodes: []string{}, Detail: &reference{w.kind, w.namespace, w.name, w.uid}}
	var ready int
	var completed, failed, active int64
	var trouble, waits string
	job := w.kind == "job" || w.kind == "cronjob"
	for _, pod := range w.pods {
		r.Restarts += restarts(pod)
		if node := k8s.Text(pod, "spec", "nodeName"); node != "" {
			r.Nodes = include(r.Nodes, node)
		}
		if job {
			switch k8s.Text(pod, "status", "phase") {
			case "Succeeded":
				ready++
				completed++
			case "Failed":
				failed++
			default:
				active++
			}
			continue
		}
		if isReady(pod) {
			ready++
		} else if waits == "" {
			waits = waiting(pod)
		}
		if trouble == "" {
			trouble = failure(pod)
		}
	}
	if job {
		r.Completed, r.Failed, r.Active = &completed, &failed, &active
	}
	r.Ready, r.Healthy, r.Reason = &ready, trouble == "", trouble
	if trouble == "" {
		r.Reason = waits
	}
	g.add(r)
	g.connect(w.id(), r.ID, "owns")
}

func (g *graph) drawPod(pod any) {
	r := &resource{ID: id(k8s.Namespace(pod), "pod", k8s.Name(pod)), UID: k8s.Text(pod, "metadata", "uid"), Kind: "pod", Name: k8s.Name(pod), Namespace: k8s.Namespace(pod),
		Group: g.groupOf(pod), Reason: failure(pod), Restarts: restarts(pod)}
	if r.Healthy = r.Reason == ""; r.Healthy && !isReady(pod) {
		r.Reason = waiting(pod)
	}
	g.add(r)
}

// drawService draws a Service and the pods it sends to, by their workloads.
func (g *graph) drawService(o any, pods *listing, more bool) {
	r := &resource{ID: id(k8s.Namespace(o), "svc", k8s.Name(o)), UID: k8s.Text(o, "metadata", "uid"), Kind: "service", Name: k8s.Name(o), Namespace: k8s.Namespace(o), Group: g.labelled(o), Healthy: true}
	selector := k8s.Map(o, "spec", "selector")
	var targets []*workload
	var lone, groups []string
	for _, pod := range pods.items {
		if len(selector) == 0 || k8s.Namespace(pod) != r.Namespace || !carries(pod, selector) {
			continue
		}
		if w := g.ownerOfPod(pod); w != nil {
			targets, groups = include(targets, w), include(groups, w.group)
		} else {
			lone = append(lone, id(r.Namespace, "pod", k8s.Name(pod)))
		}
	}
	if r.Group == "" {
		r.Group = common(groups)
	}
	r.Incomplete = more || pods.more && len(targets) > 0
	g.add(r)
	for _, w := range targets {
		// The target may be a hidden job.
		g.connect(r.ID, w.id(), "selects").Cross = r.Group != w.group
	}
	for _, pod := range lone {
		g.connect(r.ID, pod, "selects")
	}
}

func carries(pod any, selector k8s.Object) bool {
	labels := k8s.Map(pod, "metadata", "labels")
	for key, value := range selector {
		if got, ok := labels[key]; !ok || got != value {
			return false
		}
	}
	return true
}

func (g *graph) drawIngress(o any) {
	r := &resource{ID: id(k8s.Namespace(o), "ingress", k8s.Name(o)), UID: k8s.Text(o, "metadata", "uid"), Kind: "ingress", Name: k8s.Name(o), Namespace: k8s.Namespace(o), Group: g.labelled(o), Healthy: true}
	backends := []any{k8s.At(o, "spec", "defaultBackend")}
	for _, rule := range k8s.Items(o, "spec", "rules") {
		for _, path := range k8s.Items(rule, "http", "paths") {
			if k8s.At(path, "backend", "resource") == nil {
				backends = append(backends, k8s.At(path, "backend"))
			}
		}
	}
	var targets []*resource
	var groups []string
	for _, b := range backends {
		if service := g.byID[id(r.Namespace, "svc", k8s.Text(b, "service", "name"))]; service != nil {
			targets, groups = include(targets, service), include(groups, service.Group)
		}
	}
	if r.Group == "" {
		r.Group = common(groups)
	}
	g.add(r)
	for _, service := range targets {
		g.connect(r.ID, service.ID, "routes")
	}
}

// drawConfigMaps draws those that a workload uses.
func (g *graph) drawConfigMaps(all []any) {
	uses := map[string][]*workload{}
	for _, w := range g.workloads {
		if template := w.template(); template != nil && !w.hidden {
			for _, name := range configMaps(template) {
				key := w.namespace + "/" + name
				uses[key] = append(uses[key], w)
			}
		}
	}
	for _, o := range all {
		by := uses[k8s.Namespace(o)+"/"+k8s.Name(o)]
		if len(by) == 0 {
			continue
		}
		subline := "1 key"
		if n := len(k8s.Map(o, "data")); n != 1 {
			subline = fmt.Sprintf("%d keys", n)
		}
		r := &resource{ID: id(k8s.Namespace(o), "configmap", k8s.Name(o)), UID: k8s.Text(o, "metadata", "uid"), Kind: "configmap", Name: k8s.Name(o), Namespace: k8s.Namespace(o), Group: groupOfUsers(by), Healthy: true, Subline: &subline}
		g.add(r)
		for _, w := range by {
			g.connect(r.ID, w.id(), "configures")
		}
	}
}

func groupOfUsers(all []*workload) string {
	var groups []string
	for _, w := range all {
		groups = include(groups, w.group)
	}
	return common(groups)
}

// groups returns the groups in the order of their first card.
func (g *graph) groups() []*group {
	out, known := []*group{}, map[string]*group{}
	for _, r := range g.resources {
		one := known[r.Group]
		if one == nil {
			one = &group{Key: r.Group, Label: r.Group, Shared: r.Group == shared}
			if named, ok := g.named[r.Group]; ok {
				one.Label, one.Namespace = named.Label, named.Namespace
			}
			known[r.Group] = one
			out = append(out, one)
		}
		one.Count++
	}
	return out
}

// failures are the reasons that do not go away by waiting.
var failures = strings.Fields("CrashLoopBackOff ImagePullBackOff ErrImagePull InvalidImageName Error OOMKilled Failed CreateContainerConfigError CreateContainerError RunContainerError ContainerCannotRun")

func statuses(pod any) []any {
	return slices.Concat(k8s.Items(pod, "status", "initContainerStatuses"), k8s.Items(pod, "status", "containerStatuses"))
}

func restarts(pod any) (n int64) {
	for _, s := range statuses(pod) {
		n += k8s.Int(s, "restartCount")
	}
	return n
}

// failure says why a pod failed, or "".
func failure(pod any) string {
	for _, s := range statuses(pod) {
		for _, state := range []string{"waiting", "terminated"} {
			if reason := k8s.Text(s, "state", state, "reason"); slices.Contains(failures, reason) {
				return reason
			}
		}
	}
	if k8s.Text(pod, "status", "phase") == "Failed" {
		return "Failed"
	}
	return ""
}

func isReady(pod any) bool {
	return k8s.Text(pod, "status", "phase") == "Running" && !slices.ContainsFunc(k8s.Items(pod, "status", "containerStatuses"), func(s any) bool { return !k8s.True(s, "ready") })
}

// waiting says why a pod is not ready yet, or "".
func waiting(pod any) string {
	for _, s := range statuses(pod) {
		if reason := k8s.Text(s, "state", "waiting", "reason"); reason != "" {
			return reason
		}
	}
	for _, c := range k8s.Items(pod, "status", "conditions") {
		if k8s.Text(c, "type") == "PodScheduled" && k8s.Text(c, "status") == "False" {
			if reason := k8s.Text(c, "reason"); reason != "" {
				return reason
			}
			return "Unschedulable"
		}
	}
	switch k8s.Text(pod, "status", "phase") {
	case "Pending":
		return "Pending"
	case "Running":
		return "NotReady" // the caller knows that it is not
	}
	return ""
}
