package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Moment is a time that may be missing.
type Moment struct{ time.Time }

// UnmarshalJSON takes anything else than a time for none.
func (m *Moment) UnmarshalJSON(raw []byte) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	text, _ := v.(string)
	m.Time, _ = time.Parse(time.RFC3339, text)
	return nil
}

// KubeRef names an object of a cluster. Kind is a word of the server, such as
// deployment or pvc.
type KubeRef struct{ Cluster, Kind, Namespace, Name string }

// KubeObject is a row of a list. What Summary has depends on the kind.
type KubeObject struct {
	Kind      string            `json:"kind"`
	Namespace string            `json:"namespace"`
	Name      string            `json:"name"`
	Created   Moment            `json:"createdAt"`
	Summary   map[string]string `json:"summary"`
}

// Objects lists the objects of a kind, in one namespace or in all. more says
// that there are others that did not fit.
func (c *Client) Objects(ctx context.Context, cluster, kind, namespace string) (all []KubeObject, more bool, err error) {
	a, err := kubeGet[struct {
		Items     []KubeObject
		Truncated bool
	}](ctx, c, asking(under(cluster, "/resources"), "kind", kind, "namespace", namespace))
	return a.Items, a.Truncated, err
}

// Namespaces lists the names of the namespaces.
func (c *Client) Namespaces(ctx context.Context, cluster string) ([]string, error) {
	all, _, err := c.Objects(ctx, cluster, "namespace", "")
	out := make([]string, 0, len(all))
	for _, o := range all {
		out = append(out, o.Name)
	}
	return out, err
}

// Container is a container of a pod or of a pod template.
type Container struct {
	Name     string   `json:"name"`
	Image    string   `json:"image"`
	Ready    bool     `json:"ready"`
	Restarts int      `json:"restartCount"`
	State    string   `json:"state"`
	Init     bool     `json:"init"`
	Ports    []string `json:"ports"`
	Waiting  *struct {
		Reason  string `json:"reason"`
		Message string `json:"message"`
	} `json:"waiting"`
	Last *struct {
		Reason string `json:"reason"`
		Code   int    `json:"exitCode"`
	} `json:"lastExit"`
	Requests map[string]string `json:"requests"`
	Limits   map[string]string `json:"limits"`
}

// KubeSection is a part of the details: lines, a table or bars.
type KubeSection struct {
	Title string `json:"title"`
	Lines []struct {
		Label string `json:"label"`
		Value string `json:"value"`
	} `json:"rows"`
	Table *struct {
		Columns   []string   `json:"columns"`
		Rows      [][]string `json:"rows"`
		Truncated bool       `json:"truncated"`
	} `json:"table"`
	Bars []struct {
		Label string  `json:"label"`
		Used  string  `json:"used"`
		Hard  string  `json:"hard"`
		Ratio float64 `json:"ratio"`
	} `json:"bars"`
}

// KubePod is a pod of a workload.
type KubePod struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Phase     string `json:"phase"`
	Ready     string `json:"ready"`
	Restarts  int    `json:"restarts"`
	Reason    string `json:"reason"`
}

// KubeDetail is all about one object. The values of a secret are hidden.
type KubeDetail struct {
	Created    Moment            `json:"createdAt"`
	Labels     map[string]Loose  `json:"labels"`
	Summary    map[string]string `json:"summary"`
	YAML       string            `json:"yaml"`
	Containers []Container       `json:"containers"`
	Sections   []KubeSection     `json:"sections"`
	Pods       []KubePod         `json:"pods"`
	MorePods   bool              `json:"podsTruncated"`
	Owners     []struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"owners"`
}

// Object reads one object.
func (c *Client) Object(ctx context.Context, r KubeRef) (*KubeDetail, error) {
	a, err := kubeGet[struct{ Detail *KubeDetail }](ctx, c, asking(under(r.Cluster, "/resources"), "kind", r.Kind, "namespace", r.Namespace, "name", r.Name))
	return a.Detail, err
}

// KubeEvent is something the cluster noted.
type KubeEvent struct {
	Type    string `json:"type"` // Normal or Warning
	Reason  string `json:"reason"`
	Message string `json:"message"`
	Object  string `json:"object"`
	Count   int    `json:"count"`
	Last    Moment `json:"lastSeen"`
}

// KubeEvents lists what happened, the newest first. An empty name is for all.
func (c *Client) KubeEvents(ctx context.Context, cluster, namespace, name string) ([]KubeEvent, error) {
	a, err := kubeGet[struct{ Items []KubeEvent }](ctx, c, asking(under(cluster, "/events"), "namespace", namespace, "name", name))
	return a.Items, err
}

// PodLog reads the end of the log of a container. previous is for the one that
// ran before its last restart.
func (c *Client) PodLog(ctx context.Context, cluster, namespace, pod, container string, previous bool) (string, error) {
	before := ""
	if previous {
		before = "1"
	}
	a, err := kubeGet[struct{ Logs string }](ctx, c, asking(under(cluster, "/logs"), "namespace", namespace, "pod", pod, "container", container, "tailLines", "1000", "previous", before))
	return a.Logs, err
}

// Manifest reads the YAML of an object to change it. It has the true values of a
// secret, and the server notes who read them.
func (c *Client) Manifest(ctx context.Context, r KubeRef) (string, error) {
	a, err := kubeGet[struct{ YAML string }](ctx, c, asking(under(r.Cluster, "/manifest"), "kind", r.Kind, "namespace", r.Namespace, "name", r.Name))
	return a.YAML, err
}

// Applied is what became of an object, or would.
type Applied struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Action    string `json:"action"` // create, update, unchanged or failed
	Before    string `json:"before"`
	After     string `json:"after"`
	Error     string `json:"error"`
	Message   string `json:"message"`
	Pending   bool   `json:"pendingNamespace"`
}

// Problem says why the object was not taken, or "".
func (a Applied) Problem() string {
	if a.Action != "failed" {
		return ""
	}
	if a.Message != "" && a.Error != "conflict" {
		return a.Message
	}
	return said(a.Error)
}

// written has the names of Kubernetes for the kinds that can be changed.
var written = map[string]string{
	"node": "Node", "namespace": "Namespace", "pod": "Pod", "deployment": "Deployment", "statefulset": "StatefulSet", "daemonset": "DaemonSet", "replicaset": "ReplicaSet",
	"job": "Job", "cronjob": "CronJob", "hpa": "HorizontalPodAutoscaler", "service": "Service", "ingress": "Ingress", "networkpolicy": "NetworkPolicy",
	"configmap": "ConfigMap", "secret": "Secret", "pvc": "PersistentVolumeClaim", "pv": "PersistentVolume", "storageclass": "StorageClass",
}

// Apply writes the changed YAML of one object, or with try only tells what would
// change.
func (c *Client) Apply(ctx context.Context, r KubeRef, yaml string, try bool) ([]Applied, error) {
	expect := map[string]any{"kind": written[r.Kind], "name": r.Name}
	if r.Namespace != "" {
		expect["namespace"] = r.Namespace
	}
	return c.apply(ctx, r.Cluster, map[string]any{"yaml": yaml, "mode": "edit", "dryRun": try, "expect": expect})
}

// ImportYAML writes the objects of a text, new ones and others. Those without a
// namespace go to the one given.
func (c *Client) ImportYAML(ctx context.Context, cluster, namespace, yaml string, try bool) ([]Applied, error) {
	return c.apply(ctx, cluster, map[string]any{"yaml": yaml, "mode": "import", "dryRun": try, "namespace": namespace})
}

func (c *Client) apply(ctx context.Context, cluster string, body map[string]any) ([]Applied, error) {
	a, err := kube[struct{ Results []Applied }](ctx, c, http.MethodPost, under(cluster, "/manifest"), body)
	return a.Results, err
}

func (c *Client) act(ctx context.Context, r KubeRef, action string, more map[string]any) error {
	body := map[string]any{"action": action, "kind": r.Kind, "namespace": r.Namespace, "name": r.Name}
	for k, v := range more {
		body[k] = v
	}
	return kubeDo(ctx, c, http.MethodPost, under(r.Cluster, "/actions"), body)
}

// Restart replaces every pod of a workload, one after the other.
func (c *Client) Restart(ctx context.Context, r KubeRef) error { return c.act(ctx, r, "restart", nil) }

// Scale sets how many pods a workload has.
func (c *Client) Scale(ctx context.Context, r KubeRef, replicas int) error {
	return c.act(ctx, r, "scale", map[string]any{"replicas": replicas})
}

// RollBackTo gives a deployment the pods of an earlier revision.
func (c *Client) RollBackTo(ctx context.Context, r KubeRef, revision int) error {
	return c.act(ctx, r, "rollback", map[string]any{"revision": revision})
}

// DeletePod deletes a pod. What owns it starts another.
func (c *Client) DeletePod(ctx context.Context, r KubeRef) error { return c.act(ctx, r, "delete", nil) }

// Revision is an earlier state of a deployment.
type Revision struct {
	Number   int      `json:"revision"`
	Created  Moment   `json:"createdAt"`
	Images   []string `json:"images"`
	Replicas int      `json:"replicas"`
	Current  bool     `json:"current"`
}

// Revisions lists the revisions of a deployment, the newest first.
func (c *Client) Revisions(ctx context.Context, r KubeRef) ([]Revision, error) {
	a, err := kubeGet[struct{ Revisions []Revision }](ctx, c, asking(under(r.Cluster, "/revisions"), "namespace", r.Namespace, "name", r.Name))
	return a.Revisions, err
}

// Cordon keeps new pods off a node, or lets them on it again.
func (c *Client) Cordon(ctx context.Context, cluster, node string, off bool) error {
	return kubeDo(ctx, c, http.MethodPost, under(cluster, "/nodes", node)+"/cordon", map[string]any{"unschedulable": off})
}

// PodName names a pod.
type PodName struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

// Drained is how far a node was emptied.
type Drained struct {
	Evicted   int       `json:"evicted"`
	Skipped   int       `json:"skipped"`
	Remaining []PodName `json:"remaining"`
	Blocked   []PodName `json:"blockedByPdb"`
	Failed    []PodName `json:"evictionFailures"`
	Volumes   []PodName `json:"refusedEmptyDir"`  // would lose files kept only on the node
	Alone     []PodName `json:"refusedUnmanaged"` // nothing would start them again
	Done      bool      `json:"done"`
}

// Drain moves the pods off a node as far as it gets in half a minute. force also
// takes those that lose something by it. With try nothing happens.
func (c *Client) Drain(ctx context.Context, cluster, node string, force, try bool) (Drained, error) {
	return kube[Drained](ctx, c, http.MethodPost, under(cluster, "/nodes", node)+"/drain", map[string]any{"force": force, "dryRun": try})
}

// NodeGuest is the guest a node runs on.
type NodeGuest struct {
	Node        string `json:"node"`
	Link        string `json:"link"`
	ClusterName string `json:"connectionName"`
	On          string `json:"pveNode"`
	VMID        int    `json:"vmid"`
	Type        string `json:"type"`
}

// NodeGuests tells which guests the nodes run on.
func (c *Client) NodeGuests(ctx context.Context, cluster string) ([]NodeGuest, error) {
	a, err := kubeGet[struct{ Nodes []NodeGuest }](ctx, c, under(cluster, "/node-vms"))
	return a.Nodes, err
}

// OpenPodShell opens a terminal in a container, with the first shell it has. ctx
// is only for opening it.
func (c *Client) OpenPodShell(ctx context.Context, cluster, namespace, pod, container string) (*Shell, error) {
	var a struct{ SessionID string }
	var err error
	for _, shell := range []string{"sh", "bash", "ash"} {
		a, err = kube[struct{ SessionID string }](ctx, c, http.MethodPost, under(cluster, "/exec"), map[string]any{"namespace": namespace, "pod": pod, "container": container, "shell": shell})
		var no *Error
		if !errors.As(err, &no) || !strings.Contains(string(no.Body), "shell_not_found") {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	conn, err := c.connect(ctx, "/ws/k8s-exec/"+url.PathEscape(a.SessionID))
	if err != nil {
		return nil, err
	}
	s := &Shell{conn: conn}
	s.ctx, s.stop = context.WithCancel(context.Background())
	return s, nil
}
