package k8sobjects

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// what each kind of workload can be told to do.
var actions = map[string][]string{
	"deployment": {"restart", "scale", "rollback"}, "statefulset": {"restart", "scale"}, "daemonset": {"restart"}, "pod": {"delete"},
}

const mostReplicas = 1000

var (
	namespaceForm = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	nameForm      = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)
)

func isName(s string) bool { return len(s) <= 253 && nameForm.MatchString(s) }

// whole returns a number of a body when it is a whole one from low to high.
func whole(v any, low, high float64) (int, bool) {
	n, _ := v.(json.Number)
	f, err := n.Float64()
	if err != nil || f != math.Trunc(f) || f < low || f > high {
		return 0, false
	}
	return int(f), true
}

func act(c *api.Call) error {
	id := c.Param("id")
	scope, err := k8s.ScopeOf(c, k8s.Manage, id)
	if err != nil {
		return err
	}
	bad := func(text string) error { return api.Refuse(http.StatusBadRequest, text) }
	body := k8s.Body(c)
	action, kind, namespace, name := k8s.Text(body, "action"), k8s.Text(body, "kind"), k8s.Text(body, "namespace"), k8s.Text(body, "name")
	if !slices.Contains(actions[kind], action) {
		return bad("action not available for this kind")
	}
	if len(namespace) > 63 || !namespaceForm.MatchString(namespace) {
		return bad("invalid namespace")
	}
	if !isName(name) {
		return bad("invalid name")
	}
	details := map[string]any{"kind": kind, "namespace": namespace}
	number := 0
	switch action {
	case "scale":
		var ok bool
		if number, ok = whole(body["replicas"], 0, mostReplicas); !ok {
			return bad(fmt.Sprintf("replicas must be an integer between 0 and %d", mostReplicas))
		}
		details["replicas"] = number
	case "rollback":
		var ok bool
		if number, ok = whole(body["revision"], 1, math.MaxInt32); !ok {
			return bad("revision must be a positive integer")
		}
		details["revision"] = number
	}
	if !scope.Has(namespace) {
		return k8s.Denied(k8s.Manage)
	}
	cl, err := k8s.Load(c, id)
	if err != nil {
		return err
	}
	client, err := cl.Client()
	var answer map[string]any
	if err == nil {
		at := kinds[kind].at(namespace, name)
		switch action {
		case "restart":
			answer, err = restart(c.Context(), client, at)
		case "scale":
			answer, err = scale(c.Context(), client, at, number)
		case "rollback":
			answer, err = rollBack(c.Context(), client, namespace, at, number)
		case "delete":
			answer, err = map[string]any{"deleted": true}, client.Delete(c.Context(), at)
		}
	}
	entry := audit.Entry{Action: action, ResourceType: "kubernetesWorkload", ResourceID: id + "/" + namespace + "/" + kind + "/" + name, ResourceName: name, Details: details}
	if kind == "pod" {
		entry.ResourceType = "kubernetesPod"
	}
	if err != nil {
		entry.Status, details["error"] = audit.Failure, k8s.Code(err)
	}
	if err := k8s.Record(c, entry); err != nil {
		return err
	}
	if err != nil {
		return k8s.Refuse(err)
	}
	return c.JSON(http.StatusOK, answer)
}

// restart changes a note in the pod template, as kubectl does, so that every pod
// is replaced.
func restart(ctx context.Context, cl *k8s.Client, at string) (map[string]any, error) {
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	_, err := cl.Send(ctx, http.MethodPatch, at, k8s.Object{"spec": k8s.Object{"template": k8s.Object{"metadata": k8s.Object{"annotations": k8s.Object{"kubectl.kubernetes.io/restartedAt": now}}}}}, k8s.StrategicPatch)
	return map[string]any{"restartedAt": now}, err
}

func scale(ctx context.Context, cl *k8s.Client, at string, replicas int) (map[string]any, error) {
	o, err := cl.Send(ctx, http.MethodPatch, at+"/scale", k8s.Object{"spec": k8s.Object{"replicas": replicas}}, k8s.MergePatch)
	if n, has := k8s.At(o, "spec", "replicas").(json.Number); has {
		return map[string]any{"replicas": n}, err
	}
	return map[string]any{"replicas": replicas}, err
}

func revision(o any) int {
	n, _ := strconv.Atoi(k8s.Text(o, "metadata", "annotations", "deployment.kubernetes.io/revision"))
	return n
}

// rollBack puts the pod template of an earlier ReplicaSet back.
func rollBack(ctx context.Context, cl *k8s.Client, namespace, at string, to int) (map[string]any, error) {
	d, err := cl.Get(ctx, at)
	if err != nil {
		return nil, err
	}
	var query url.Values
	if labels := labelSelector(k8s.Object{"matchLabels": k8s.At(d, "spec", "selector", "matchLabels")}); labels != "" {
		query = url.Values{"labelSelector": {labels}}
	}
	sets, err := cl.List(ctx, kinds["replicaset"].at(namespace, ""), query)
	if err != nil {
		return nil, err
	}
	if to == revision(d) {
		return nil, &k8s.Error{Status: http.StatusConflict}
	}
	uid := k8s.Text(d, "metadata", "uid")
	i := slices.IndexFunc(sets.Items, func(rs any) bool {
		return revision(rs) == to && uid != "" && slices.ContainsFunc(k8s.Items(rs, "metadata", "ownerReferences"), func(o any) bool { return k8s.Text(o, "uid") == uid })
	})
	if i < 0 {
		return nil, notFound
	}
	template := k8s.Clone(k8s.Map(sets.Items[i], "spec", "template"))
	if template == nil {
		return nil, notFound
	}
	if labels := k8s.Map(template, "metadata", "labels"); labels != nil {
		delete(labels, "pod-template-hash") // the controller adds it to each ReplicaSet
	}
	_, err = cl.Send(ctx, http.MethodPatch, at, []k8s.Object{{"op": "replace", "path": "/spec/template", "value": template}}, k8s.JSONPatch)
	return map[string]any{"revision": to}, err
}

// openNode checks the right to work on the node in the path.
func openNode(c *api.Call) (name string, err error) {
	if err := k8s.Can(c, k8s.Manage, c.Param("id")); err != nil {
		return "", err
	}
	if name = c.Param("node"); !isName(name) {
		return "", api.Refuse(http.StatusBadRequest, "Invalid node name")
	}
	return name, nil
}

func nodeEntry(c *api.Call, action, node string, details map[string]any, err error) audit.Entry {
	e := audit.Entry{Action: action, ResourceType: "kubernetesNode", ResourceID: c.Param("id") + "/" + node, ResourceName: node, Details: details}
	if err != nil {
		e.Status, details["error"] = audit.Failure, k8s.Code(err)
	}
	return e
}

func nodeAt(name string) string { return kinds["node"].at("", name) }

// setCordon keeps new pods off a node, or lets them on it again, and returns what
// the cluster has after it.
func setCordon(ctx context.Context, cl *k8s.Client, node string, on bool) (bool, error) {
	if _, err := cl.Send(ctx, http.MethodPatch, nodeAt(node), k8s.Object{"spec": k8s.Object{"unschedulable": on}}, k8s.StrategicPatch); err != nil {
		return false, err
	}
	n, err := cl.Get(ctx, nodeAt(node))
	return k8s.True(n, "spec", "unschedulable"), err
}

func cordon(c *api.Call) error {
	node, err := openNode(c)
	if err != nil {
		return err
	}
	on, ok := k8s.Body(c)["unschedulable"].(bool)
	if !ok {
		return api.Refuse(http.StatusBadRequest, "unschedulable must be a boolean")
	}
	cl, err := k8s.Load(c, c.Param("id"))
	if err != nil {
		return err
	}
	client, err := cl.Client()
	var now bool
	if err == nil {
		now, err = setCordon(c.Context(), client, node, on)
	}
	if err := k8s.Record(c, nodeEntry(c, "cordon", node, map[string]any{"unschedulable": on}, err)); err != nil {
		return err
	}
	if err != nil {
		return api.Refuse(http.StatusBadGateway, k8s.Code(err))
	}
	return c.JSON(http.StatusOK, map[string]bool{"unschedulable": now})
}

// placed names a pod.
type placed struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

func (p placed) at() string { return kinds["pod"].at(p.Namespace, p.Name) }

// drained is how far a drain got. The page asks again until nothing remains.
type drained struct {
	Cordoned  bool     `json:"cordoned"`
	Evicted   int      `json:"evicted"`
	Skipped   int      `json:"skipped"`
	Remaining []placed `json:"remaining"`
	Blocked   []placed `json:"blockedByPdb"`
	Failed    []placed `json:"evictionFailures"`
	Why       string   `json:"evictionFailureReason,omitempty"` // of the first that failed
	Volumes   []placed `json:"refusedEmptyDir"`                 // would lose what is in an emptyDir
	Alone     []placed `json:"refusedUnmanaged"`                // nothing would start them again
	Done      bool     `json:"done"`
}

// sortPods picks the pods to evict. Those that have ended, those of the node
// itself and those of a DaemonSet stay.
func sortPods(pods []any, force bool) (evict []placed, d drained) {
	d = drained{Remaining: []placed{}, Blocked: []placed{}, Failed: []placed{}, Volumes: []placed{}, Alone: []placed{}}
	evict = []placed{}
	for _, p := range pods {
		at := placed{k8s.Namespace(p), k8s.Name(p)}
		var controller any
		for _, o := range k8s.Items(p, "metadata", "ownerReferences") {
			if k8s.True(o, "controller") {
				controller = o
				break
			}
		}
		phase := k8s.Text(p, "status", "phase")
		_, mirror := k8s.At(p, "metadata", "annotations", "kubernetes.io/config.mirror").(string)
		scratch := slices.ContainsFunc(k8s.Items(p, "spec", "volumes"), func(v any) bool { return k8s.At(v, "emptyDir") != nil })
		switch {
		case phase == "Succeeded", phase == "Failed", mirror, k8s.Text(controller, "kind") == "DaemonSet":
			d.Skipped++
		case force:
			evict = append(evict, at)
		case scratch:
			d.Volumes = append(d.Volumes, at)
		case controller == nil:
			d.Alone = append(d.Alone, at)
		default:
			evict = append(evict, at)
		}
	}
	return evict, d
}

// drainFor is how long a drain goes on starting evictions, so that it ends before
// a reverse proxy gives up.
const drainFor = 30 * time.Second

func drainNode(ctx context.Context, cl *k8s.Client, node string, force, try bool) (drained, error) {
	started := time.Now()
	if !try {
		if _, err := setCordon(ctx, cl, node, true); err != nil {
			return drained{}, err
		}
	}
	on := func() ([]any, error) {
		l, err := cl.Do(ctx, k8s.Request{Path: kinds["pod"].at("", ""), Query: url.Values{"fieldSelector": {"spec.nodeName=" + node}}})
		return k8s.Items(l, "items"), err
	}
	pods, err := on()
	if err != nil {
		return drained{}, err
	}
	evict, d := sortPods(pods, force)
	if try {
		d.Remaining = evict
		return d, nil
	}
	d.Cordoned = true
	left := []placed{} // as far as is known
	for _, p := range evict {
		if time.Since(started) > drainFor {
			left = append(left, p)
			continue
		}
		_, err := cl.Send(ctx, http.MethodPost, p.at()+"/eviction", k8s.Object{"apiVersion": "policy/v1", "kind": "Eviction", "metadata": k8s.Object{"name": p.Name, "namespace": p.Namespace}}, "")
		var no *k8s.Error
		errors.As(err, &no)
		switch {
		case err == nil, no != nil && no.Status == http.StatusNotFound:
			d.Evicted++
			continue
		case no != nil && no.Status == http.StatusTooManyRequests:
			d.Blocked = append(d.Blocked, p) // by a disruption budget, for now
		default:
			d.Failed = append(d.Failed, p)
			if d.Why == "" {
				d.Why = "eviction failed"
				if no != nil {
					d.Why = "HTTP " + strconv.Itoa(no.Status)
				}
			}
		}
		left = append(left, p)
	}
	// The node is changed by now, so a failure of this read fails nothing.
	if pods, err := on(); err == nil {
		left = slices.DeleteFunc(slices.Clone(evict), func(p placed) bool {
			return !slices.ContainsFunc(pods, func(o any) bool { return k8s.Namespace(o) == p.Namespace && k8s.Name(o) == p.Name })
		})
	}
	d.Remaining = left
	d.Done = len(left)+len(d.Volumes)+len(d.Alone) == 0
	return d, nil
}

func drain(c *api.Call) error {
	node, err := openNode(c)
	if err != nil {
		return err
	}
	body := k8s.Body(c)
	flag := func(name string) (on, ok bool) {
		if body[name] == nil {
			return false, true
		}
		on, ok = body[name].(bool)
		return on, ok
	}
	force, fine := flag("force")
	try, also := flag("dryRun")
	if !fine || !also {
		return api.Refuse(http.StatusBadRequest, "force and dryRun must be booleans")
	}
	if try {
		audit.HasRow(c.Context()) // it only looks, so there is nothing to record
	}
	cl, err := k8s.Load(c, c.Param("id"))
	if err != nil {
		return err
	}
	client, err := cl.Client()
	var d drained
	if err == nil {
		d, err = drainNode(c.Context(), client, node, force, try)
	}
	if !try {
		details := map[string]any{"force": force}
		if err == nil {
			details["evicted"], details["remaining"], details["done"] = d.Evicted, len(d.Remaining), d.Done
		}
		if err := k8s.Record(c, nodeEntry(c, "drain", node, details, err)); err != nil {
			return err
		}
	}
	if err != nil {
		return api.Refuse(http.StatusBadGateway, k8s.Code(err))
	}
	return c.JSON(http.StatusOK, d)
}
