// Package k8shelm shows the Helm releases of a Kubernetes cluster as Helm itself
// stores them: what is installed, its history, its values and manifest without
// secrets, how a deployment gets on, and what it holds on Proxmox.
//
// A member of a project sees the releases in the namespaces of the project. The
// installation and the other changes of releases need the closed orchestrator and
// are not here.
package k8shelm

import (
	"cmp"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const releases = "/api/v1/k8s/clusters/{id}/helm/releases"
	const one = releases + "/{namespace}/{name}"
	k.Path(releases, map[string]api.Route{"GET": {Do: list, Token: "k8s-helm-releases"}, "POST": {InNode: true}})
	k.Path(one, map[string]api.Route{"GET": {Do: history, Token: "k8s-helm-release-history"}})
	k.Path(one+"/progress", map[string]api.Route{"GET": {Do: progress, Token: "k8s-helm-release-progress"}})
	k.Path(one+"/proxmox", map[string]api.Route{"GET": {Do: onProxmox, Token: "k8s-helm-release-proxmox"}})
	k.Path(one+"/revisions/{revision}", map[string]api.Route{"GET": {Do: revision, Token: "k8s-helm-release-revision"}})
	k.Path(one+"/source", map[string]api.Route{"GET": {Do: source, Token: "k8s-helm-release-source"}})
}

type row struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	summary
	Revisions int  `json:"revisions"`
	Pending   bool `json:"pending,omitempty"` // only its name was read so far
}

// list shows every release with its newest revision.
func list(c *api.Call) error {
	cl, scope, err := k8s.OpenScoped(c, k8s.View)
	if err != nil {
		return err
	}
	client, err := cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	namespaces := []string{""} // everywhere
	if !scope.All {
		namespaces = scope.Namespaces()
	}
	rows, truncated := []row{}, false
	var latest []stored
	for _, ns := range namespaces {
		all, more, err := revisions(c.Context(), client, ns, "")
		if err != nil {
			return k8s.Refuse(err)
		}
		truncated = truncated || more
		for _, revisions := range all {
			s := revisions[0]
			latest = append(latest, s)
			rows = append(rows, row{Namespace: s.namespace, Name: s.release, Revisions: len(revisions), Pending: true, summary: summary{Revision: s.revision, Status: s.status, Updated: s.created}})
		}
	}
	for s, known := range summarizeAll(c.Context(), c.Kit, cl, client, latest) {
		i := slices.Index(latest, s)
		rows[i].summary, rows[i].Pending = known, false
	}
	slices.SortFunc(rows, func(a, b row) int {
		return cmp.Or(loose.Compare(a.Namespace, b.Namespace), loose.Compare(a.Name, b.Name))
	})
	return c.JSON(http.StatusOK, map[string]any{"releases": rows, "truncated": truncated})
}

// target is the release in the path.
type target struct {
	cl              *k8s.Cluster
	client          *k8s.Client
	namespace, name string
}

func open(c *api.Call) (t target, err error) {
	t.namespace, t.name = c.Param("namespace"), c.Param("name")
	cl, scope, err := k8s.OpenScoped(c, k8s.View)
	if err != nil {
		return t, err
	}
	if !k8s.ValidNamespace(t.namespace) || !validRelease(t.name) {
		return t, api.Refuse(http.StatusBadRequest, "invalid_release")
	}
	if !scope.Has(t.namespace) {
		return t, k8s.Denied(k8s.View)
	}
	t.cl = cl
	if t.client, err = cl.Client(); err != nil {
		return t, k8s.Refuse(err)
	}
	return t, nil
}

func history(c *api.Call) error {
	t, err := open(c)
	if err != nil {
		return err
	}
	all, _, err := revisions(c.Context(), t.client, t.namespace, t.name)
	if err != nil {
		return k8s.Refuse(err)
	}
	have := all[t.namespace+"/"+t.name]
	if len(have) == 0 {
		return k8s.Refuse(errGone)
	}
	known := summarizeAll(c.Context(), c.Kit, t.cl, t.client, have)
	var out struct {
		Revisions []summary `json:"revisions"`
		Flux      string    `json:"fluxOwner,omitempty"`
	}
	out.Flux = have[0].flux
	for _, s := range have {
		one, ok := known[s]
		if !ok {
			one = summary{Revision: s.revision, Status: s.status, Updated: s.created}
		}
		out.Revisions = append(out.Revisions, one)
	}
	return c.JSON(http.StatusOK, out)
}

type hook struct {
	Name   string   `json:"name"`
	Kind   string   `json:"kind"`
	Events []string `json:"events"`
}

var revisionParam = regexp.MustCompile(`^\d{1,6}$`)

// revision shows one revision whole, with masks for its secrets.
func revision(c *api.Call) error {
	t, err := open(c)
	if err != nil {
		return err
	}
	number, _ := strconv.Atoi(c.Param("revision"))
	if !revisionParam.MatchString(c.Param("revision")) || number < 1 {
		return api.Refuse(http.StatusBadRequest, "invalid_revision")
	}
	o, err := read(c.Context(), t.client, t.namespace, "sh.helm.release.v1."+t.name+".v"+strconv.Itoa(number))
	if err != nil {
		return refuse(err)
	}
	if !isRelease(o, t.namespace, t.name) {
		return k8s.Refuse(errGone)
	}
	defaults := k8s.Map(o, "chart", "values")
	secrets := secretsOf(o)
	out := struct {
		summary
		Namespace string  `json:"namespace"`
		Name      string  `json:"name"`
		Notes     string  `json:"notes"`
		Values    string  `json:"values"`         // those people gave
		Computed  string  `json:"computedValues"` // with the defaults of the chart
		Manifest  *string `json:"manifest"`       // nil when it cannot be read, and so not masked
		Hooks     []hook  `json:"hooks"`
	}{summary: summarize(o, stored{revision: number, status: "unknown"}), Namespace: t.namespace, Name: t.name, Notes: redactNotes(k8s.String(o, "info", "notes"), secrets), Hooks: []hook{}}
	if given := config(o); len(given) > 0 {
		out.Values = k8s.YAML(k8s.RedactValues(given, nil), 0)
	}
	if merged := coalesce(defaults, config(o)); len(merged) > 0 {
		out.Computed = k8s.YAML(inOrder(k8s.RedactValues(merged, nil), defaults), 0)
	}
	if text, ok := redactManifest(k8s.String(o, "manifest"), secrets); ok {
		out.Manifest = &text
	}
	for _, h := range k8s.Items(o, "hooks") {
		if len(out.Hooks) == 100 {
			break
		}
		out.Hooks = append(out.Hooks, hook{k8s.String(h, "name"), k8s.String(h, "kind"), k8s.Strings(h, "events")})
	}
	return c.JSON(http.StatusOK, out)
}

type chartSource struct {
	Type  string `json:"type"`
	Repo  string `json:"repo"`
	Chart string `json:"chart"`
}

// source shows where the chart of a release came from, and the values people gave
// it, for the form of an upgrade.
func source(c *api.Call) error {
	t, err := open(c)
	if err != nil {
		return err
	}
	o, err := newest(c.Context(), t.client, t.namespace, t.name)
	if err != nil {
		return refuse(err)
	}
	// Someone may have installed another chart under the name since.
	from := &chartSource{Type: "artifacthub"}
	err = c.DB.QueryRow(c.Context(), `SELECT repo, chart FROM k8s_helm_release_sources WHERE tenant_id = $1 AND cluster_id = $2 AND namespace = $3 AND release = $4 AND source_type = $5`,
		t.cl.Tenant, t.cl.ID, t.namespace, t.name, from.Type).Scan(&from.Repo, &from.Chart)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && from.Chart != k8s.Text(o, "chart", "metadata", "name") {
		from, err = nil, nil
	}
	if err != nil {
		return err
	}
	values := ""
	if given := config(o); len(given) > 0 {
		values = k8s.HelmYAML(k8s.RedactValues(given, nil))
	}
	return c.JSON(http.StatusOK, map[string]any{"source": from, "values": values})
}
