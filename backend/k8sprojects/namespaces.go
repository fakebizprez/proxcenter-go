package k8sprojects

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const (
	namespacesPath = "/api/v1/namespaces"
	mostCounted    = 500
)

// contents is how many objects of each kind a namespace has.
type contents struct {
	Pods         int  `json:"pods"`
	Running      int  `json:"podsRunning"`
	Deployments  int  `json:"deployments"`
	StatefulSets int  `json:"statefulsets"`
	DaemonSets   int  `json:"daemonsets"`
	Services     int  `json:"services"`
	Volumes      int  `json:"volumes"`
	Truncated    bool `json:"truncated"` // there are more
}

// state is a namespace as people see it.
type state struct {
	Name        string            `json:"name"`
	Phase       string            `json:"phase"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	Reserved    map[string]string `json:"reserved"`
	Level       *string           `json:"podSecurity"`
	Quota       *Quota            `json:"quota"` // the one ProxCenter wrote
	OtherQuotas []string          `json:"otherQuotas"`
	Contents    *contents         `json:"contents"` // nil when not all could be counted
	Releases    []string          `json:"helmReleases"`
	GitOps      *string           `json:"gitops"`
	Protected   bool              `json:"protected"`
	Brick       *string           `json:"brick"` // what ProxCenter installed in it
	Project     *k8s.Project      `json:"project"`
}

func editable(m map[string]string) map[string]string {
	m = maps.Clone(m)
	maps.DeleteFunc(m, func(key, _ string) bool { return isReserved(key) })
	return m
}

func namespacePath(name string, more ...string) string {
	return k8s.Path(append([]string{namespacesPath, name}, more...)...)
}

func read(ctx context.Context, client *k8s.Client, name string) (*state, error) {
	o, err := client.Get(ctx, namespacePath(name))
	if err != nil {
		return nil, err
	}
	labels, annotations := k8s.Texts(o, "metadata", "labels"), k8s.Texts(o, "metadata", "annotations")
	s := &state{Name: name, Phase: k8s.String(o, "status", "phase"), Labels: editable(labels), Annotations: editable(annotations), Reserved: map[string]string{}, OtherQuotas: []string{}, Protected: isProtected(name)}
	all := maps.Clone(labels)
	maps.Copy(all, annotations)
	gitops := ""
	for key, value := range all {
		if isReserved(key) {
			s.Reserved[key] = value
		}
		tool, _, _ := strings.Cut(key, "/")
		switch {
		case tool == "argocd.argoproj.io" && key != tool:
			gitops = "argocd"
		case gitops == "" && key != tool && (tool == "toolkit.fluxcd.io" || strings.HasSuffix(tool, ".toolkit.fluxcd.io")):
			gitops = "flux"
		}
	}
	if gitops != "" {
		s.GitOps = &gitops
	}
	if level := labels[levelLabel]; level == privileged || forProject(&level) {
		s.Level = &level
	}
	var wait sync.WaitGroup
	wait.Go(func() {
		quotas, _ := client.List(ctx, namespacePath(name, "resourcequotas"), nil)
		for _, q := range quotas.Items {
			if k8s.Name(q) == quotaName {
				s.Quota = quotaOf(q)
			} else if k8s.Name(q) != "" {
				s.OtherQuotas = append(s.OtherQuotas, k8s.Name(q))
			}
		}
	})
	s.Contents, s.Releases = count(ctx, client, name)
	wait.Wait()
	return s, nil
}

// count counts what a namespace has, from lists that hold only names.
func count(ctx context.Context, client *k8s.Client, name string) (*contents, []string) {
	var n contents
	into := []struct {
		kind, fields, labels string
		n                    *int
	}{
		{"pods", "", "", &n.Pods}, {"pods", "status.phase=Running", "", &n.Running}, {"services", "", "", &n.Services}, {"persistentvolumeclaims", "", "", &n.Volumes},
		{"deployments", "", "", &n.Deployments}, {"statefulsets", "", "", &n.StatefulSets}, {"daemonsets", "", "", &n.DaemonSets},
		{"secrets", "type=helm.sh/release.v1", "owner=helm", nil},
	}
	lists, failed := make([]k8s.Object, len(into)), make([]error, len(into))
	var wait sync.WaitGroup
	for i, of := range into {
		path := namespacePath(name, of.kind)
		if strings.HasSuffix(of.kind, "sets") || of.kind == "deployments" {
			path = k8s.Path("/apis/apps/v1", "namespaces", name, of.kind)
		}
		q := url.Values{"limit": {strconv.Itoa(mostCounted)}}
		if of.fields != "" {
			q.Set("fieldSelector", of.fields)
		}
		if of.labels != "" {
			q.Set("labelSelector", of.labels)
		}
		wait.Go(func() {
			lists[i], failed[i] = client.Do(ctx, k8s.Request{Path: path, Query: q, Accept: "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"})
		})
	}
	wait.Wait()
	releases := []string{}
	for i, of := range into {
		items := k8s.Items(lists[i], "items")
		if of.n == nil {
			for _, o := range items {
				if release := k8s.Text(o, "metadata", "labels", "name"); release != "" && !slices.Contains(releases, release) {
					releases = append(releases, release)
				}
			}
			failed[i] = nil // releases are extra
			continue
		}
		*of.n = len(items)
		n.Truncated = n.Truncated || k8s.Text(lists[i], "metadata", "continue") != ""
	}
	slices.SortFunc(releases, loose.Compare)
	if errors.Join(failed...) != nil {
		return nil, releases
	}
	return &n, releases
}

// applyQuota writes the quota of a namespace, and the requests of containers that
// have none, which a quota would refuse. Without a quota both go.
func applyQuota(ctx context.Context, client *k8s.Client, namespace string, q *Quota) error {
	quotas, limits := namespacePath(namespace, "resourcequotas"), namespacePath(namespace, "limitranges")
	if q == nil {
		for _, path := range []string{k8s.Path(quotas, quotaName), k8s.Path(limits, defaultsName)} {
			if err := client.Delete(ctx, path); err != nil && !k8s.IsNotFound(err) {
				return err
			}
		}
		return nil
	}
	meta := func(name string) k8s.Object {
		return k8s.Object{"name": name, "namespace": namespace, "labels": k8s.Object{managedLabel: managed}}
	}
	body := k8s.Object{"metadata": meta(quotaName), "spec": k8s.Object{"hard": q.hard()}}
	have, err := client.Get(ctx, k8s.Path(quotas, quotaName))
	switch {
	case err == nil:
		k8s.Map(body, "metadata")["resourceVersion"] = k8s.Text(have, "metadata", "resourceVersion")
		_, err = client.Send(ctx, http.MethodPut, k8s.Path(quotas, quotaName), body, "")
	case k8s.IsNotFound(err):
		_, err = client.Send(ctx, http.MethodPost, quotas, body, "")
	}
	if err != nil {
		return err
	}
	_, err = client.Send(ctx, http.MethodPost, limits, k8s.Object{"metadata": meta(defaultsName), "spec": k8s.Object{"limits": []any{
		k8s.Object{"type": "Container", "defaultRequest": k8s.Object{"cpu": "100m", "memory": "128Mi"}}}}}, "")
	if k8s.Code(err) == k8s.Conflict {
		return nil // people may have changed it
	}
	return err
}

// makeNamespace creates a namespace and then its quota. When only the quota
// fails, the namespace stays and quotaErr says why.
func makeNamespace(ctx context.Context, client *k8s.Client, name string, s settings, project string) (quotaErr, err error) {
	labels := maps.Clone(s.labels)
	if s.level != nil {
		labels[levelLabel] = *s.level
	}
	if project != "" {
		labels[projectLabel] = project
	}
	if _, err := client.Send(ctx, http.MethodPost, namespacesPath, k8s.Object{"metadata": k8s.Object{"name": name, "labels": labels, "annotations": s.annotations}}, ""); err != nil {
		return nil, err
	}
	if s.quota == nil {
		return nil, nil
	}
	return applyQuota(ctx, client, name, s.quota), nil
}

// changes returns a merge patch from what is there to what people want. Keys of
// Kubernetes itself are left alone.
func changes(have, want map[string]string) k8s.Object {
	out := k8s.Object{}
	for key := range editable(have) {
		if _, ok := want[key]; !ok {
			out[key] = nil
		}
	}
	for key, value := range want {
		if now, ok := have[key]; !ok || now != value {
			out[key] = value
		}
	}
	return out
}

func changeNamespace(ctx context.Context, client *k8s.Client, name string, s settings) error {
	o, err := client.Get(ctx, namespacePath(name))
	if err != nil {
		return err
	}
	have := k8s.Texts(o, "metadata", "labels")
	labels := changes(have, s.labels)
	level, has := have[levelLabel]
	switch {
	case s.level == nil && has:
		labels[levelLabel] = nil
	case s.level != nil && *s.level != level:
		labels[levelLabel] = *s.level
	}
	patch := k8s.Object{"metadata": k8s.Object{"labels": labels, "annotations": changes(k8s.Texts(o, "metadata", "annotations"), s.annotations)}}
	if _, err := client.Send(ctx, http.MethodPatch, namespacePath(name), patch, k8s.MergePatch); err != nil {
		return err
	}
	return applyQuota(ctx, client, name, s.quota)
}

// label writes a label on a namespace, or takes it away.
func label(ctx context.Context, client *k8s.Client, namespace, key string, value any) error {
	_, err := client.Send(ctx, http.MethodPatch, namespacePath(namespace), k8s.Object{"metadata": k8s.Object{"labels": k8s.Object{key: value}}}, k8s.MergePatch)
	return err
}

// hold gives a namespace that joins a project a level its members may have. Pods
// that run already go on.
func hold(ctx context.Context, client *k8s.Client, namespace string) (raised bool, err error) {
	o, err := client.Get(ctx, namespacePath(namespace))
	if err != nil {
		return false, err
	}
	if level := k8s.Text(o, "metadata", "labels", levelLabel); forProject(&level) {
		return false, nil
	}
	return true, label(ctx, client, namespace, levelLabel, baseline)
}
