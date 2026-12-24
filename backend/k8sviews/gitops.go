package k8sviews

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
)

// gitKind is a kind of object of Argo CD or Flux.
type gitKind struct{ name, tool, group, plural string }

var gitKinds = []gitKind{
	{"Application", "argocd", "argoproj.io", "applications"},
	{"ApplicationSet", "argocd", "argoproj.io", "applicationsets"},
	{"AppProject", "argocd", "argoproj.io", "appprojects"},
	{"Kustomization", "flux", "kustomize.toolkit.fluxcd.io", "kustomizations"},
	{"HelmRelease", "flux", "helm.toolkit.fluxcd.io", "helmreleases"},
	{"GitRepository", "flux", fluxSources, "gitrepositories"},
}

const fluxSources = "source.toolkit.fluxcd.io"

// at returns the path of the objects of a kind, or of one of them.
func (g gitKind) at(version string, rest ...string) string {
	if len(rest) == 0 {
		return k8s.Path("/apis", g.group, version, g.plural)
	}
	return k8s.Path("/apis", g.group, version, "namespaces", rest[0], g.plural, rest[1])
}

type gitFailure struct {
	Kind string `json:"kind"`
	Code string `json:"errorCode"`
}

// listGitOps shows every object of Argo CD and Flux in one form.
func listGitOps(c *api.Call) error {
	cl, client, err := open(c, k8s.View)
	if err != nil {
		return err
	}
	groups, err := k8sfind.Groups(c.Context(), c.Kit, cl)
	if err != nil {
		return k8s.Refuse(err)
	}
	served := slices.DeleteFunc(slices.Clone(gitKinds), func(g gitKind) bool { return groups[g.group] == "" })
	lists, errs := make([]k8s.List, len(served)), make([]error, len(served))
	k8sfind.Each(len(served), len(served), func(i int) {
		lists[i], errs[i] = client.List(c.Context(), served[i].at(groups[served[i].group]), first(500))
	})
	tools, objects, truncated, failed := map[string]bool{}, map[string][]any{}, false, []gitFailure{}
	for i, kind := range served {
		if k8s.IsNotFound(errs[i]) {
			continue // such as Argo Rollouts without Argo CD
		}
		tools[kind.tool] = true
		if errs[i] != nil {
			failed = append(failed, gitFailure{kind.name, k8s.Code(errs[i])})
			continue
		}
		objects[kind.name] = append([]any{}, lists[i].Items...)
		truncated = truncated || lists[i].More
	}
	// Nothing at all could be read, for one reason: that is the answer.
	if len(failed) > 0 && len(objects) == 0 && !slices.ContainsFunc(failed, func(f gitFailure) bool { return f.Code != failed[0].Code }) {
		return k8s.Refuse(errs[slices.IndexFunc(errs, func(err error) bool { return err != nil && !k8s.IsNotFound(err) })])
	}
	return c.JSON(http.StatusOK, map[string]any{"argocd": tools["argocd"], "flux": tools["flux"], "rows": gitRows(objects), "truncated": truncated, "failed": failed})
}

// gitTarget is the object that the path names.
type gitTarget struct {
	cl              *k8s.Cluster
	client          *k8s.Client
	kind            gitKind
	namespace, name string
}

func openGitOps(c *api.Call, permission string) (t gitTarget, err error) {
	if t.cl, t.client, err = open(c, permission); err != nil {
		return t, err
	}
	i := slices.IndexFunc(gitKinds, func(g gitKind) bool { return g.name == c.Param("kind") })
	t.namespace, t.name = c.Param("namespace"), c.Param("name")
	if i < 0 || !k8s.ValidNamespace(t.namespace) || !k8s.ValidObject(t.name) {
		return t, bad("invalid_target")
	}
	t.kind = gitKinds[i]
	return t, nil
}

var errMissing = &k8s.Error{Status: http.StatusNotFound}

// read returns the object and the path it is at.
func (t gitTarget) read(c *api.Call) (o k8s.Object, version string, err error) {
	groups, err := k8sfind.Groups(c.Context(), c.Kit, t.cl)
	if err != nil {
		return nil, "", err
	}
	if version = groups[t.kind.group]; version == "" {
		return nil, "", errMissing
	}
	o, err = t.client.Get(c.Context(), t.kind.at(version, t.namespace, t.name))
	return o, version, err
}

func showGitOps(c *api.Call) error {
	t, err := openGitOps(c, k8s.View)
	if err != nil {
		return err
	}
	o, version, err := t.read(c)
	if err != nil {
		return k8s.Refuse(err)
	}
	objects := map[string][]any{t.kind.name: {o}}
	if t.kind.name == "AppProject" { // to count its applications. Zero when they cannot be read.
		apps, _ := t.client.List(c.Context(), gitKinds[0].at(version), first(500))
		objects["Application"] = apps.Items
	}
	return c.JSON(http.StatusOK, gitDetailOf(t.kind, o, objects))
}

// changeGitOps asks Argo CD or Flux to sync, suspend or resume an object. The
// tool does the work.
func changeGitOps(c *api.Call) error {
	t, err := openGitOps(c, k8s.Manage)
	if err != nil {
		return err
	}
	action := k8s.Text(k8s.Body(c), "action")
	if !slices.Contains([]string{"sync", "suspend", "resume"}, action) {
		return bad("invalid_action")
	}
	entry := audit.Entry{Action: "update", ResourceType: "kubernetesGitOps", ResourceID: t.cl.ID + "/" + t.namespace + "/" + t.kind.name + "/" + t.name, ResourceName: t.name,
		Details: map[string]any{"cluster": t.cl.Name, "kind": t.kind.name, "namespace": t.namespace, "operation": action}}
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	asked, refused, err := t.change(c, action, now)
	if err != nil || refused != "" {
		if k8s.IsNotFound(err) {
			return k8s.Refuse(err)
		}
		entry.Status, entry.Details["error"] = audit.Failure, cmp.Or(refused, k8s.Code(err))
		if err := k8s.Record(c, entry); err != nil {
			return err
		}
		if refused != "" {
			return api.Refuse(http.StatusConflict, refused)
		}
		return k8s.Refuse(err)
	}
	if err := k8s.Record(c, entry); err != nil {
		return err
	}
	out := map[string]string{}
	if asked {
		out["requestedAt"] = now
	}
	return c.JSON(http.StatusOK, out)
}

// change sends what an action takes. asked says that the tool answers for the
// moment now, and refused why the object does not allow the action.
func (t gitTarget) change(c *api.Call, action, now string) (asked bool, refused string, err error) {
	o, version, err := t.read(c)
	if err != nil {
		return false, "", err
	}
	row := gitRows(map[string][]any{t.kind.name: {o}})[0]
	if !slices.Contains(row.Actions, action) {
		if action == "sync" && row.Operating {
			return false, "busy", nil
		}
		return false, "not_allowed", nil
	}
	var patch k8s.Object
	if t.kind.tool == "argocd" {
		patch = argoPatch(o, action)
	} else {
		patch, asked = fluxPatch(action, now)
		if action == "sync" {
			t.refreshSource(c.Context(), c, o, now)
		}
	}
	// The object must be the one that was looked at.
	k8s.Map(patch, "metadata")["resourceVersion"] = k8s.At(o, "metadata", "resourceVersion")
	_, err = t.client.Do(c.Context(), asProxCenter(t.kind.at(version, t.namespace, t.name), patch))
	return asked, "", err
}

func asProxCenter(path string, patch k8s.Object) k8s.Request {
	return k8s.Request{Method: http.MethodPatch, Path: path, Query: map[string][]string{"fieldManager": {"proxcenter"}}, Body: patch, Type: k8s.MergePatch}
}

const (
	keptPolicy = "proxcenter.io/suspended-automated" // what an Application synced by itself before it was suspended
	reconcile  = "reconcile.fluxcd.io/requestedAt"   // Flux acts when it changes
)

// refreshSource has Flux read the source first, as its own command does. The sync
// goes on without it.
func (t gitTarget) refreshSource(ctx context.Context, c *api.Call, o any, now string) {
	kind, namespace, name := fluxSource(t.kind.name, o)
	plural := map[string]string{"GitRepository": "gitrepositories", "OCIRepository": "ocirepositories", "Bucket": "buckets", "HelmChart": "helmcharts"}[kind]
	groups, err := k8sfind.Groups(ctx, c.Kit, t.cl)
	if plural == "" || !k8s.ValidNamespace(namespace) || !k8s.ValidObject(name) || err != nil || groups[fluxSources] == "" {
		return
	}
	source := gitKind{group: fluxSources, plural: plural}
	_, _ = t.client.Do(ctx, asProxCenter(source.at(groups[fluxSources], namespace, name), k8s.Object{"metadata": k8s.Object{"annotations": k8s.Object{reconcile: now}}}))
}

// automated are the parts of a sync policy that ProxCenter keeps.
type automated struct {
	Prune      *bool `json:"prune,omitempty"`
	SelfHeal   *bool `json:"selfHeal,omitempty"`
	AllowEmpty *bool `json:"allowEmpty,omitempty"`
}

func automatedOf(v any) automated {
	flag := func(key string) *bool {
		if b, ok := k8s.At(v, key).(bool); ok {
			return &b
		}
		return nil
	}
	return automated{flag("prune"), flag("selfHeal"), flag("allowEmpty")}
}

// keptOf returns the policy an Application had before it was suspended.
func keptOf(o any) (automated, bool) {
	var v map[string]any
	err := json.Unmarshal([]byte(k8s.Text(o, "metadata", "annotations", keptPolicy)), &v)
	return automatedOf(v), err == nil && v != nil
}

func argoPatch(o any, action string) k8s.Object {
	policy := k8s.Map(o, "spec", "syncPolicy")
	now := k8s.Map(policy, "automated")
	set := func(note, policy any) k8s.Object {
		meta := k8s.Object{}
		if note != false {
			meta["annotations"] = k8s.Object{keptPolicy: note}
		}
		return k8s.Object{"metadata": meta, "spec": k8s.Object{"syncPolicy": k8s.Object{"automated": policy}}}
	}
	switch {
	case action == "suspend":
		raw, _ := json.Marshal(automatedOf(now))
		return set(string(raw), nil)
	case action == "resume" && now["enabled"] == false:
		return set(false, k8s.Object{"enabled": true})
	case action == "resume":
		kept, _ := keptOf(o)
		return set(nil, kept)
	}
	// The options of the application go with it: without them Argo CD would ignore
	// such as CreateNamespace=true.
	sync := k8s.Object{"syncStrategy": k8s.Object{"hook": k8s.Object{}}}
	var options []string
	for _, option := range k8s.Items(policy, "syncOptions") {
		if s, ok := option.(string); ok {
			options = append(options, s)
		}
	}
	if options != nil {
		sync["syncOptions"] = options
	}
	operation := k8s.Object{"initiatedBy": k8s.Object{"username": "proxcenter"}, "info": []any{k8s.Object{"name": "Reason", "value": "Sync requested from ProxCenter"}}, "sync": sync}
	if retry := k8s.Map(policy, "retry"); retry != nil {
		operation["retry"] = retry
	}
	return k8s.Object{"metadata": k8s.Object{}, "operation": operation}
}

func fluxPatch(action, now string) (patch k8s.Object, asked bool) {
	patch = k8s.Object{"metadata": k8s.Object{}}
	if action != "sync" {
		patch["spec"] = k8s.Object{"suspend": action == "suspend"}
	}
	if action != "suspend" {
		patch["metadata"] = k8s.Object{"annotations": k8s.Object{reconcile: now}}
		asked = true
	}
	return patch, asked
}
