package k8stopology

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sinfra"
)

// storage is where a volume is. Proxmox is set when its driver put it there.
type storage struct {
	Driver  string `json:"driver"`
	Proxmox *place `json:"proxmox,omitempty"`
}

type place struct {
	Region  string `json:"region"`
	Node    string `json:"node"`
	Storage string `json:"storage"`
}

func containers(spec any) []any {
	return slices.Concat(k8s.Items(spec, "containers"), k8s.Items(spec, "initContainers"), k8s.Items(spec, "ephemeralContainers"))
}

// names collects distinct names and leaves out "".
type names []string

func (n *names) add(v any, path ...string) {
	if s := k8s.Text(v, path...); s != "" {
		*n = include(*n, s)
	}
}

// configMaps returns the names of those a pod reads.
func configMaps(spec any) (found names) {
	for _, c := range containers(spec) {
		for _, from := range k8s.Items(c, "envFrom") {
			found.add(from, "configMapRef", "name")
		}
		for _, env := range k8s.Items(c, "env") {
			found.add(env, "valueFrom", "configMapKeyRef", "name")
		}
	}
	for _, v := range k8s.Items(spec, "volumes") {
		found.add(v, "configMap", "name")
		for _, from := range k8s.Items(v, "projected", "sources") {
			found.add(from, "configMap", "name")
		}
	}
	return found
}

// secrets returns the names of those a pod reads. Their content is never read.
func secrets(spec any) (found names) {
	for _, c := range containers(spec) {
		for _, from := range k8s.Items(c, "envFrom") {
			found.add(from, "secretRef", "name")
		}
		for _, env := range k8s.Items(c, "env") {
			found.add(env, "valueFrom", "secretKeyRef", "name")
		}
	}
	for _, v := range k8s.Items(spec, "volumes") {
		found.add(v, "secret", "secretName")
		for _, from := range k8s.Items(v, "projected", "sources") {
			found.add(from, "secret", "name")
		}
		found.add(v, "csi", "nodePublishSecretRef", "name")
		found.add(v, "azureFile", "secretName")
		for _, plugin := range []string{"cephfs", "rbd", "iscsi", "flexVolume"} {
			found.add(v, plugin, "secretRef", "name")
		}
	}
	for _, s := range k8s.Items(spec, "imagePullSecrets") {
		found.add(s, "name")
	}
	return found
}

func claims(spec any) (found names) {
	for _, v := range k8s.Items(spec, "volumes") {
		found.add(v, "persistentVolumeClaim", "claimName")
	}
	return found
}

// use is an object and the workloads that use it.
type use struct {
	namespace, name string
	by              []*workload
}

func (g *graph) uses(of func(spec any) names) []*use {
	var out []*use
	known := map[string]*use{}
	for _, w := range g.workloads {
		template := w.template()
		if template == nil || w.hidden {
			continue
		}
		// The claims of a stateful set are only in its pods.
		specs := []any{template}
		for _, pod := range w.pods {
			specs = append(specs, k8s.At(pod, "spec"))
		}
		for _, spec := range specs {
			for _, name := range of(spec) {
				key := w.namespace + "/" + name
				if known[key] == nil {
					known[key] = &use{namespace: w.namespace, name: name}
					out = append(out, known[key])
				}
				known[key].by = include(known[key].by, w)
			}
		}
	}
	return out
}

var noSecret = regexp.MustCompile(`secret "([^"]+)" not found`)

// missing returns the Secrets that pods wait for because there are none, as
// "namespace/name".
func missing(pods []any) map[string]bool {
	out := map[string]bool{}
	for _, pod := range pods {
		for _, s := range statuses(pod) {
			if m := noSecret.FindStringSubmatch(k8s.Text(s, "state", "waiting", "message")); m != nil {
				out[k8s.Namespace(pod)+"/"+m[1]] = true
			}
		}
	}
	return out
}

// drawReferences draws the Secrets, claims with their volumes, and autoscalers of
// the workloads.
func (g *graph) drawReferences(all kinds) {
	gone := missing(all["pods"].items)
	for _, u := range g.uses(secrets) {
		key := id(u.namespace, "secret", u.name)
		r := &resource{ID: key, UID: key, Kind: "secret", Name: u.name, Namespace: u.namespace, Group: groupOfUsers(u.by), Healthy: true}
		if gone[u.namespace+"/"+u.name] {
			r.Healthy, r.Reason = false, "NotFound"
		}
		g.add(r)
		for _, w := range u.by {
			g.connect(r.ID, w.id(), "configures")
		}
	}
	volumes, bound := map[string]any{}, map[string]any{}
	for _, o := range all["pvs"].items {
		volumes[k8s.Name(o)] = o
	}
	for _, o := range all["pvcs"].items {
		bound[k8s.Namespace(o)+"/"+k8s.Name(o)] = o
	}
	for _, u := range g.uses(claims) {
		g.drawClaim(u, bound[u.namespace+"/"+u.name], volumes, all["pvcs"].more || all["pvcs"].unreadable)
	}
	for _, o := range all["hpas"].items {
		g.drawAutoscaler(o)
	}
}

func join(parts ...string) *string {
	return new(strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), " · "))
}

func (g *graph) drawClaim(u *use, claim any, volumes map[string]any, unsure bool) {
	key := id(u.namespace, "pvc", u.name)
	r := &resource{ID: key, UID: key, Kind: "pvc", Name: u.name, Namespace: u.namespace, Group: groupOfUsers(u.by), Detail: &reference{Kind: "pvc", Namespace: u.namespace, Name: u.name}}
	phase := "Missing"
	switch {
	case claim != nil:
		if s := k8s.Text(claim, "metadata", "uid"); s != "" {
			r.UID = s
		}
		if s := k8s.Text(claim, "status", "phase"); s != "" {
			phase = s
		}
		size := k8s.String(claim, "status", "capacity", "storage")
		if size == "" {
			size = k8s.String(claim, "spec", "resources", "requests", "storage")
		}
		if line := join(size, k8s.Text(claim, "spec", "storageClassName")); *line != "" {
			r.Subline = line
		}
	case unsure:
		// It may be there, so it is neither well nor missing.
		phase, r.Incomplete = "Bound", true
	}
	if r.Healthy = phase == "Bound"; !r.Healthy {
		r.Reason = phase
	}
	g.add(r)
	for _, w := range u.by {
		g.connect(w.id(), r.ID, "mounts")
	}
	volume := volumes[k8s.Text(claim, "spec", "volumeName")]
	if phase != "Bound" || volume == nil {
		return
	}
	v := volumeOf(volume, r.Group)
	if g.byID[v.ID] == nil {
		g.add(v)
	}
	g.connect(r.ID, v.ID, "claims")
}

func volumeOf(o any, group string) *resource {
	key, class, driver := id("", "pv", k8s.Name(o)), k8s.Text(o, "spec", "storageClassName"), k8s.Text(o, "spec", "csi", "driver")
	r := &resource{ID: key, UID: key, Kind: "pv", Name: k8s.Name(o), Group: group, Subline: join(k8s.String(o, "spec", "capacity", "storage"), class), Storage: &storage{Driver: driver}, Detail: &reference{Kind: "pv", Name: k8s.Name(o)}}
	if uid := k8s.Text(o, "metadata", "uid"); uid != "" {
		r.UID = uid
	}
	switch phase := k8s.Text(o, "status", "phase"); phase {
	case "Bound", "Available":
		r.Healthy = true
	case "":
		r.Reason = "Unknown"
	default:
		r.Reason = phase
	}
	if driver == "" {
		r.Storage.Driver = class
	}
	if parts := strings.Split(k8s.Text(o, "spec", "csi", "volumeHandle"), "/"); driver == k8sinfra.Driver && len(parts) == 4 && !slices.Contains(parts, "") {
		r.Storage.Proxmox = &place{parts[0], parts[1], parts[2]}
	}
	return r
}

func (g *graph) drawAutoscaler(o any) {
	namespace, name := k8s.Namespace(o), k8s.Name(o)
	target := g.byID[id(namespace, strings.ToLower(k8s.Text(o, "spec", "scaleTargetRef", "kind")), k8s.Text(o, "spec", "scaleTargetRef", "name"))]
	if target == nil {
		return
	}
	number := func(otherwise string, path ...string) string {
		if s := k8s.String(o, path...); s != "" {
			return s
		}
		return otherwise
	}
	r := &resource{ID: id(namespace, "hpa", name), UID: k8s.Text(o, "metadata", "uid"), Kind: "hpa", Name: name, Namespace: namespace, Group: target.Group, Healthy: true,
		Subline: new(fmt.Sprintf("%s–%s · %s", number("1", "spec", "minReplicas"), number("?", "spec", "maxReplicas"), number("0", "status", "currentReplicas")))}
	for _, c := range k8s.Items(o, "status", "conditions") {
		if kind := k8s.Text(c, "type"); (kind == "AbleToScale" || kind == "ScalingActive") && k8s.Text(c, "status") == "False" {
			if r.Healthy, r.Reason = false, k8s.Text(c, "reason"); r.Reason == "" {
				r.Reason = kind
			}
			break
		}
	}
	g.add(r)
	g.connect(r.ID, target.ID, "scales")
}
