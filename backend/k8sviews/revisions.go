package k8sviews

import (
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

const revisionNote = "deployment.kubernetes.io/revision"

var leadingNumber = regexp.MustCompile(`^\s*[+-]?\d+`)

// revisionOf returns the revision of a Deployment or one of its ReplicaSets.
func revisionOf(o any) (n int, ok bool) {
	n, err := strconv.Atoi(strings.TrimSpace(leadingNumber.FindString(k8s.Text(o, "metadata", "annotations", revisionNote))))
	return n, err == nil
}

type revision struct {
	Number   int      `json:"revision"`
	Created  string   `json:"createdAt"`
	Images   []string `json:"images"`
	Replicas int64    `json:"replicas"`
	Current  bool     `json:"current"`
}

// revisions shows what a Deployment can be rolled back to, the newest first.
func revisions(c *api.Call) error {
	cl, scope, err := k8s.OpenScoped(c, k8s.View)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	namespace, name := q.Get("namespace"), q.Get("name")
	if !k8s.ValidNamespace(namespace) || !k8s.ValidName(name) {
		return bad("namespace and name required")
	}
	if !scope.Has(namespace) {
		return api.Refuse(http.StatusForbidden, "forbidden")
	}
	client, err := cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	const apps = "/apis/apps/v1"
	d, err := client.Get(c.Context(), k8s.Path(apps, "namespaces", namespace, "deployments", name))
	if err != nil {
		return k8s.Refuse(err)
	}
	var query url.Values
	if labels := k8s.Texts(d, "spec", "selector", "matchLabels"); len(labels) > 0 {
		var terms []string
		for _, key := range slices.Sorted(maps.Keys(labels)) {
			terms = append(terms, key+"="+labels[key])
		}
		query = url.Values{"labelSelector": {strings.Join(terms, ",")}}
	}
	sets, err := client.List(c.Context(), k8s.Path(apps, "namespaces", namespace, "replicasets"), query)
	if err != nil {
		return k8s.Refuse(err)
	}
	out := []revision{}
	uid := k8s.Text(d, "metadata", "uid")
	current, _ := revisionOf(d)
	for _, set := range sets.Items {
		if uid == "" || !slices.ContainsFunc(k8s.Items(set, "metadata", "ownerReferences"), func(o any) bool { return k8s.Text(o, "uid") == uid }) {
			continue
		}
		n, _ := revisionOf(set)
		out = append(out, revision{n, k8s.Time(k8s.At(set, "metadata", "creationTimestamp")), imagesOf(k8s.At(set, "spec", "template")), k8s.Int(set, "status", "replicas"), n == current})
	}
	slices.SortStableFunc(out, func(a, b revision) int { return b.Number - a.Number })
	return c.JSON(http.StatusOK, map[string]any{"revisions": out})
}

// imagesOf returns the images of a pod template.
func imagesOf(template any) []string {
	out := []string{}
	for _, container := range k8s.Items(template, "spec", "containers") {
		if image := k8s.Text(container, "image"); image != "" {
			out = append(out, image)
		}
	}
	return out
}
