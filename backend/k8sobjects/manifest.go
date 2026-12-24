package k8sobjects

import (
	"context"
	"encoding/base64"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8saccess"
)

const (
	mostYAML      = 1 << 20 // bytes
	mostDocuments = 50
	mostMessage   = 500
	// manager is who Kubernetes notes as the writer of a field.
	manager = "proxcenter"
)

// written has the names Kubernetes gives the kinds that can be edited.
var written = map[string]string{
	"node": "Node", "namespace": "Namespace", "pod": "Pod", "deployment": "Deployment", "statefulset": "StatefulSet", "daemonset": "DaemonSet", "replicaset": "ReplicaSet",
	"job": "Job", "cronjob": "CronJob", "hpa": "HorizontalPodAutoscaler", "pdb": "PodDisruptionBudget", "service": "Service", "ingress": "Ingress", "networkpolicy": "NetworkPolicy",
	"configmap": "ConfigMap", "secret": "Secret", "pvc": "PersistentVolumeClaim", "pv": "PersistentVolume", "storageclass": "StorageClass", "serviceaccount": "ServiceAccount",
	"role": "Role", "clusterrole": "ClusterRole", "rolebinding": "RoleBinding", "clusterrolebinding": "ClusterRoleBinding", "resourcequota": "ResourceQuota", "limitrange": "LimitRange",
}

// refusal is why a text is not applied, with a code of its own.
type refusal struct {
	status        int
	code, message string
}

func (r *refusal) Error() string { return r.code }

func (r *refusal) refuse() error {
	return &api.Refusal{Status: r.status, Body: struct {
		Error   string `json:"error"`
		Message string `json:"message,omitempty"`
	}{r.code, r.message}}
}

// readable returns bytes as text when people can edit them so.
func readable(raw []byte) (string, bool) {
	odd := func(r rune) bool { return r < ' ' && r != '\t' && r != '\n' && r != '\r' }
	return string(raw), utf8.Valid(raw) && strings.IndexFunc(string(raw), odd) < 0
}

// editable is an object the way people edit it, without what the cluster itself
// writes. The version stays, so that an edit of an object that changed meanwhile
// is refused. What is text in a Secret is shown as text.
func editable(o k8s.Object) k8s.Object {
	o = k8s.Clone(o)
	delete(o, "status")
	if meta := k8s.Map(o, "metadata"); meta != nil {
		for _, key := range []string{"managedFields", "uid", "creationTimestamp", "generation", "selfLink"} {
			delete(meta, key)
		}
	}
	data := k8s.Map(o, "data")
	if k8s.Text(o, "kind") != "Secret" || data == nil {
		return o
	}
	plain := k8s.Map(o, "stringData")
	if plain == nil {
		plain = k8s.Object{}
	}
	for key, value := range data {
		raw, err := base64.StdEncoding.DecodeString(k8s.String(value))
		if text, ok := readable(raw); ok && err == nil {
			plain[key] = text
			delete(data, key)
		}
	}
	o["stringData"] = plain
	if len(data) == 0 {
		delete(o, "data")
	}
	return o
}

// text writes an object with the plain values of a Secret at the end.
func text(o k8s.Object) string {
	if o["stringData"] == nil {
		return k8s.YAML(o, 0)
	}
	out := k8s.Pairs{}
	for _, key := range slices.Sorted(maps.Keys(o)) {
		if key != "stringData" {
			out = append(out, k8s.Pair{Key: key, Value: o[key]})
		}
	}
	return k8s.YAML(append(out, k8s.Pair{Key: "stringData", Value: o["stringData"]}), 0)
}

// manifest answers with the YAML of an object to edit, with its true values.
func manifest(c *api.Call) error {
	cl, scope, err := k8s.OpenScoped(c, k8s.Manage)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	kind, namespace, name := q.Get("kind"), q.Get("namespace"), q.Get("name")
	if kind == "" || name == "" {
		return api.Refuse(http.StatusBadRequest, "invalid_request")
	}
	if !k8s.ValidRef(namespace, name) {
		return errNoRef
	}
	if known := kinds[kind]; !scope.All && (known == nil || known.cluster || !scope.Has(namespace)) {
		return api.Refuse(http.StatusForbidden, "out_of_project")
	}
	o, err := original(c.Context(), c.Kit, cl, kind, namespace, name)
	if kind == "secret" {
		entry := audit.Entry{Action: "read", ResourceType: "kubernetesSecret", ResourceID: cl.ID + "/" + namespace + "/" + name, ResourceName: name, Details: map[string]any{"cluster": cl.Name, "reason": "edit yaml"}}
		if namespace != "" {
			entry.Details["namespace"] = namespace
		}
		if err != nil {
			entry.Status = audit.Failure
		}
		if err := k8s.Record(c, entry); err != nil {
			return err
		}
	}
	if err != nil {
		return k8s.Refuse(err)
	}
	return c.JSON(http.StatusOK, map[string]string{"yaml": text(editable(o))})
}

// original reads an object of a kind people can edit.
func original(ctx context.Context, k *api.Kit, cl *k8s.Cluster, kind, namespace, name string) (k8s.Object, error) {
	var version string
	is := written[kind]
	if is != "" {
		path := kinds[kind].path
		version = strings.TrimPrefix(strings.TrimPrefix(path[:strings.LastIndex(path, "/")], "/api/"), "/apis/")
	} else {
		of, ok := customKind(kind)
		if !ok {
			return nil, notFound
		}
		d, err := of.definition(ctx, k, cl)
		if err != nil {
			return nil, notFound // as Node does, whatever the reason
		}
		version, is = of.group+"/"+of.version, d.Kind
	}
	client, err := cl.Client()
	if err != nil {
		return nil, err
	}
	at, err := (&k8s.Kinds{Client: client}).Find(ctx, version, is)
	if err != nil {
		return nil, err
	}
	if namespace == "" {
		namespace = "default"
	}
	return client.Get(ctx, at.At(namespace, name))
}

// parse returns the objects in a text.
func parse(yaml string) ([]k8s.Object, error) {
	if len(yaml) > mostYAML {
		return nil, &refusal{http.StatusRequestEntityTooLarge, "too_large", ""}
	}
	documents, err := k8s.ParseYAML(yaml)
	if err != nil {
		return nil, &refusal{http.StatusBadRequest, "invalid_yaml", k8s.Cut(err.Error(), mostMessage)}
	}
	var out []k8s.Object
	for _, d := range documents {
		if d == nil {
			continue
		}
		items := []any{d}
		if inner := k8s.Items(d, "items"); inner != nil && k8s.Text(d, "kind") == "List" {
			items = inner
		}
		for _, item := range items {
			o, _ := item.(k8s.Object)
			ns := k8s.At(o, "metadata", "namespace")
			if _, isText := ns.(string); k8s.Text(o, "apiVersion") == "" || k8s.Text(o, "kind") == "" || k8s.String(o, "metadata", "name") == "" || ns != nil && !isText {
				return nil, &refusal{http.StatusBadRequest, "not_an_object", ""}
			}
			out = append(out, o)
		}
	}
	if len(out) > mostDocuments {
		return nil, &refusal{http.StatusBadRequest, "too_many", ""}
	}
	return out, nil
}

// applied is what became of an object, or would in a dry run.
type applied struct {
	Version   string  `json:"apiVersion"`
	Kind      string  `json:"kind"`
	Name      string  `json:"name"`
	Namespace string  `json:"namespace,omitempty"`
	Action    string  `json:"action"` // create, update, unchanged or failed
	Before    *string `json:"before,omitempty"`
	After     *string `json:"after,omitempty"`
	Error     string  `json:"error,omitempty"`
	Message   *string `json:"message,omitempty"`
	// Pending says that the namespace is made by the same text, so the cluster
	// could not check the object yet.
	Pending bool `json:"pendingNamespace,omitempty"`
}

func failed(a applied, doing string, err error) applied {
	said := doing + "fetch failed"
	var e *k8s.Error
	switch {
	case errors.As(err, &e):
		said = e.Message
	case errors.Is(err, k8s.ErrNoKind):
		said = err.Error()
	}
	said = k8s.Cut(said, mostMessage)
	a.Action, a.Error, a.Message = "failed", k8s.Code(err), &said
	return a
}

// job is one text to apply.
type job struct {
	edit, dry bool
	namespace string // for the objects of an import that have none
	expect    k8s.Object
	member    *member
}

// apply writes the objects of a text to a cluster, each once. An edit replaces
// one object and is refused when it changed since it was read. An import takes
// over the fields someone else wrote.
func apply(ctx context.Context, client *k8s.Client, yaml string, j job) ([]applied, error) {
	objects, err := parse(yaml)
	if err != nil {
		return nil, err
	}
	if j.edit {
		if len(objects) != 1 {
			return nil, &refusal{http.StatusBadRequest, "not_one_object", ""}
		}
		if e, o := j.expect, objects[0]; e != nil && (k8s.Text(o, "kind") != e["kind"] || k8s.String(o, "metadata", "name") != e["name"] || k8s.Namespace(o) != k8s.Text(e, "namespace")) {
			return nil, &refusal{http.StatusBadRequest, "other_object", ""}
		}
		j.namespace = ""
	}
	find := &k8s.Kinds{Client: client}
	if j.member != nil {
		if err := j.member.check(ctx, find, objects, j.namespace); err != nil {
			return nil, err
		}
	}
	// What others need goes first.
	first := map[string]int{"Namespace": 0, "CustomResourceDefinition": 1}
	slices.SortStableFunc(objects, func(a, b k8s.Object) int { return rank(first, a) - rank(first, b) })
	made := map[string]bool{} // the namespaces a dry run cannot make
	out := []applied{}
	for _, o := range objects {
		a := one(ctx, client, find, o, j, made)
		if a.Kind == "Namespace" && a.Action == "create" {
			made[a.Name] = true
		}
		out = append(out, a)
	}
	return out, nil
}

func rank(of map[string]int, o k8s.Object) int {
	if n, ok := of[k8s.Text(o, "kind")]; ok {
		return n
	}
	return len(of)
}

func one(ctx context.Context, client *k8s.Client, find *k8s.Kinds, o k8s.Object, j job, made map[string]bool) applied {
	a := applied{Version: k8s.Text(o, "apiVersion"), Kind: k8s.Text(o, "kind"), Name: k8s.String(o, "metadata", "name"), Namespace: k8s.Namespace(o)}
	at, err := find.Find(ctx, a.Version, a.Kind)
	if err != nil {
		return failed(a, "Failed to fetch resource metadata for "+a.Version+"/"+a.Kind+": ", err)
	}
	meta := k8s.Map(o, "metadata")
	if at.Namespaced && a.Namespace == "" {
		a.Namespace = j.namespace
		meta["namespace"] = "default"
		if a.Namespace != "" {
			meta["namespace"] = a.Namespace
		}
	}
	path := at.At(k8s.Namespace(o), a.Name)
	was, err := client.Get(ctx, path)
	if err != nil && !k8s.IsNotFound(err) {
		return failed(a, "", err)
	}
	r := k8s.Request{Method: http.MethodPut, Path: path, Query: url.Values{"fieldManager": {manager}}, Body: o}
	if !j.edit {
		r.Method, r.Type = http.MethodPatch, k8s.ApplyPatch
		r.Query.Set("force", "true")
	}
	if j.dry {
		r.Query.Set("dryRun", "All")
	}
	now, err := client.Do(ctx, r)
	if err != nil {
		if j.dry && made[a.Namespace] && k8s.IsNotFound(err) {
			a.Action, a.Pending = "create", true
			return a
		}
		return failed(a, "", err)
	}
	now = comparable(now)
	switch {
	case was == nil:
		a.Action = "create"
	case reflect.DeepEqual(comparable(was), now):
		a.Action = "unchanged"
	default:
		a.Action = "update"
	}
	if j.dry {
		before, after := "", text(masked(now, was))
		if was != nil {
			before = text(masked(comparable(was), nil))
		}
		a.Before, a.After = &before, &after
	}
	return a
}

// comparable leaves out what changes with every write.
func comparable(o k8s.Object) k8s.Object {
	o = editable(o)
	delete(k8s.Map(o, "metadata"), "resourceVersion")
	return o
}

// masked hides the values of a Secret and says which differ from those of was. A
// dry run is not audited as a read, so it must not be a way to read a Secret.
func masked(o, was k8s.Object) k8s.Object {
	if k8s.Text(o, "kind") != "Secret" {
		return o
	}
	fields := []string{"data", "stringData"}
	value := func(o k8s.Object, key string) (string, bool) {
		for _, field := range fields {
			if v, ok := k8s.Map(o, field)[key]; ok {
				return field + ":" + k8s.String(v), true
			}
		}
		return "", false
	}
	if was != nil {
		was = editable(was)
	}
	o = maps.Clone(o)
	for _, field := range fields {
		if k8s.Map(o, field) == nil {
			continue
		}
		hidden := k8s.Object{}
		for key := range k8s.Map(o, field) {
			hidden[key] = "[redacted]"
			before, had := value(was, key)
			if now, _ := value(o, key); had && before != now {
				hidden[key] = "[redacted, changed]"
			}
		}
		o[field] = hidden
	}
	return o
}

// applyManifest writes YAML to a cluster. ProxCenter's own credential writes for
// those who manage the whole cluster. A member of a project writes as itself, so
// that the cluster keeps it within its rights.
func applyManifest(c *api.Call) error {
	cl, scope, err := k8s.OpenScoped(c, k8s.Manage)
	if err != nil {
		return err
	}
	body := k8s.Body(c)
	yaml, isText := body["yaml"].(string)
	mode := k8s.Text(body, "mode")
	if !isText || mode != "edit" && mode != "import" {
		return api.Refuse(http.StatusBadRequest, "invalid_request")
	}
	j := job{edit: mode == "edit", dry: body["dryRun"] != false, namespace: k8s.Text(body, "namespace")}
	if e := k8s.Map(body, "expect"); e != nil {
		_, hasKind := e["kind"].(string)
		_, hasName := e["name"].(string)
		if hasKind && hasName {
			j.expect = e
		}
	}
	client, err := cl.Client()
	var as string
	if !scope.All {
		if j.member, client, err = memberOf(c, cl, scope); err != nil {
			return err
		}
		as = j.member.as
	}
	if err != nil {
		return k8s.Refuse(err)
	}
	results, err := apply(c.Context(), client, yaml, j)
	var no *refusal
	if errors.As(err, &no) {
		return no.refuse()
	}
	if err != nil {
		return err
	}
	source := "yaml"
	if body["source"] == "form" {
		source = "form"
	}
	for _, a := range results {
		if j.dry {
			break
		}
		e := audit.Entry{Action: "update", ResourceType: "kubernetesResource", ResourceID: cl.ID + "/" + a.Namespace + "/" + a.Kind + "/" + a.Name, ResourceName: a.Name,
			Details: map[string]any{"cluster": cl.Name, "mode": mode, "source": source, "apiVersion": a.Version, "kind": a.Kind, "result": a.Action}}
		if a.Action == "create" {
			e.Action = "create"
		}
		for key, value := range map[string]string{"namespace": a.Namespace, "error": a.Error, "actingAs": as} {
			if value != "" {
				e.Details[key] = value
			}
		}
		if a.Action == "failed" {
			e.Status = audit.Failure
		}
		if err := k8s.Record(c, e); err != nil {
			return err
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"results": results})
}

// memberOf returns the limits of a member of projects, and a client that acts as
// that member.
func memberOf(c *api.Call, cl *k8s.Cluster, scope k8s.Scope) (*member, *k8s.Client, error) {
	id, grants, err := k8saccess.ActAs(c.Context(), c.Kit, cl, c.Caller.UserID, c.Caller.Email)
	for _, known := range []error{k8saccess.ErrRelayOff, k8saccess.ErrNoRights, k8saccess.ErrTooMany} {
		if errors.Is(err, known) {
			return nil, nil, api.Refuse(http.StatusForbidden, known.Error())
		}
	}
	if errors.Is(err, k8saccess.ErrBindings) {
		return nil, nil, api.Refuse(http.StatusBadGateway, k8saccess.ErrBindings.Error())
	}
	if err != nil {
		return nil, nil, err
	}
	m := &member{as: id.User, scope: scope, writes: map[string]bool{}, nodePort: cl.MemberNodePort, balancer: cl.MemberLoadBalancer}
	for _, ns := range grants.Writable() {
		if scope.Has(ns) {
			m.writes[ns] = true
		}
	}
	if len(m.writes) == 0 {
		return nil, nil, api.Refuse(http.StatusForbidden, "member_read_only")
	}
	client, err := cl.Client()
	if err == nil {
		client, err = client.As(id)
	}
	if err != nil {
		return nil, nil, api.Refuse(http.StatusForbidden, k8saccess.ErrRelayOff.Error())
	}
	return m, client, nil
}
