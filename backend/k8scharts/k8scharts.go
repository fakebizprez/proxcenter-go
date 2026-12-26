// Package k8scharts installs, upgrades, rolls back and uninstalls Helm charts,
// and finds them on Artifact Hub. See docs/kubernetes-build.md for why it uses the
// Helm library, and for what keeps that in bounds.
//
//   - hub.go finds and downloads charts, only from the internet
//   - helm.go is the library, which reaches a cluster only through backend/k8s
//   - values.go puts secrets back that people saw as masks
//   - this file has the routes, and the runs in the background
//
// A member of projects does all this as themselves: the cluster keeps them to the
// rights of their role, and the limits of k8sobjects hold for what the chart
// makes.
package k8scharts

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8shelm"
	"github.com/fakebizprez/proxcenter-go/backend/k8sobjects"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/outside"
)

type helm struct {
	web  *outside.Web
	runs *k8sruns.Engine
	room chan struct{} // for charts that are read at the same time
}

// Register adds the routes.
func Register(k *api.Kit) {
	h := &helm{web: outside.Of(k), runs: k8sruns.Of(k), room: make(chan struct{}, 4)}
	const base = "/api/v1/k8s/clusters/{id}/helm"
	const one = base + "/releases/{namespace}/{name}"
	row := func(action string) *audit.Route {
		// The values may hold secrets.
		return &audit.Route{Category: "k8s", ResourceType: "kubernetesHelmRelease", ResourceParam: "id", Action: action, OmitRequestBody: true}
	}
	k.Path(base+"/catalog/search", map[string]api.Route{"GET": {Do: h.find, Token: "k8s-helm-catalog-search"}})
	k.Path(base+"/catalog/package", map[string]api.Route{"GET": {Do: h.showPackage, Token: "k8s-helm-catalog-package"}})
	k.Path(base+"/chart/inspect", map[string]api.Route{"POST": {Do: h.inspect, Token: "k8s-helm-chart-inspect", NoAudit: "It only reads a chart from the catalogue"}})
	k.Path(base+"/releases", map[string]api.Route{"GET": {Do: k8shelm.List, Token: "k8s-helm-releases"}, "POST": {Do: h.install, Token: "k8s-helm-release-install", Audit: row("install")}})
	k.Path(one+"/upgrade", map[string]api.Route{"POST": {Do: h.upgrade, Token: "k8s-helm-release-upgrade", Audit: row("upgrade")}})
	k.Path(one+"/rollback", map[string]api.Route{"POST": {Do: h.rollback, Token: "k8s-helm-rollback", Audit: row("rollback")}})
	k.Path(one+"/uninstall", map[string]api.Route{"POST": {Do: h.uninstall, Token: "k8s-helm-uninstall", Audit: row("uninstall")}})
	h.runs.Add("helm", k8sruns.Kind{Do: h.step, Hides: true, May: func(c *api.Call, v *k8sruns.View, _ bool) error {
		if v.Cluster == nil || v.Namespace == nil {
			return k8s.Denied(k8s.Manage)
		}
		s, err := k8s.ScopeOf(c, k8s.Manage, *v.Cluster)
		if err == nil && !s.Has(*v.Namespace) {
			err = k8s.Denied(k8s.Manage)
		}
		return err
	}})
}

func bad(code string) error { return api.Refuse(http.StatusBadRequest, code) }

// explain answers for the errors that have a code of their own.
func explain(err error) error {
	var m *misplaced
	switch {
	case errors.As(err, &m):
		return &api.Refusal{Status: http.StatusBadRequest, Body: map[string]string{"error": m.Error(), "path": m.path}}
	case errors.Is(err, errNoChart):
		return api.Refuse(http.StatusNotFound, errNoChart.Error())
	case errors.Is(err, errChanged):
		return api.Refuse(http.StatusConflict, errChanged.Error())
	case errors.Is(err, errValues):
		return bad(errValues.Error())
	case errors.Is(err, errBadChart):
		return api.Refuse(http.StatusBadGateway, errBadChart.Error())
	case errors.Is(err, errHub):
		return &api.Refusal{Status: http.StatusBadGateway, Body: map[string]string{"error": errHub.Error(), "message": err.Error()}}
	}
	return err
}

// The catalogue is the same for everybody, so the members of projects see it too.
func browses(c *api.Call) error {
	_, _, err := k8s.OpenScoped(c, k8s.View)
	return err
}

func (h *helm) find(c *api.Call) error {
	if err := browses(c); err != nil {
		return err
	}
	q := c.R.URL.Query()
	text, page := strings.TrimSpace(q.Get("q")), 1
	if p := q.Get("page"); p != "" {
		page, _ = strconv.Atoi(p)
	}
	if len(text) < 2 || len(text) > 200 || page < 1 || page > 500 {
		return bad("invalid_request")
	}
	on := func(name string) bool { return q.Get(name) == "true" || q.Get(name) == "1" }
	all, total, err := h.search(c.Context(), text, page, on("official"), on("verified"))
	if err != nil {
		return explain(err)
	}
	return c.JSON(http.StatusOK, map[string]any{"charts": all, "total": total, "page": page, "pageSize": pageSize})
}

func (h *helm) showPackage(c *api.Call) error {
	if err := browses(c); err != nil {
		return err
	}
	q := c.R.URL.Query()
	s, version := Source{"artifacthub", q.Get("repo"), q.Get("chart")}, q.Get("version")
	if !s.valid() || version != "" && !versionPattern.MatchString(version) {
		return bad("invalid_request")
	}
	p, err := h.about(c.Context(), s, version)
	if err != nil {
		return explain(err)
	}
	type one struct {
		Version    string    `json:"version"`
		AppVersion string    `json:"appVersion"`
		Prerelease bool      `json:"prerelease"`
		At         time.Time `json:"createdAt"`
	}
	versions, images := []one{}, []string{}
	for _, v := range p.Versions {
		versions = append(versions, one{v.Version, v.AppVersion, v.Prerelease, time.Unix(v.At, 0).UTC()})
	}
	slices.SortStableFunc(versions, func(a, b one) int { return b.At.Compare(a.At) })
	for _, i := range p.Images {
		images = append(images, i.Image)
	}
	return c.JSON(http.StatusOK, map[string]any{"repo": s.Repo, "chart": s.Chart, "version": p.Version, "appVersion": p.AppVersion, "description": p.Description, "publisher": p.Repository.publisher(),
		"home": p.Home, "readme": cut(p.Readme, longestText), "official": p.Official || p.Repository.Official, "verified": p.Repository.Verified, "deprecated": p.Deprecated, "versions": versions[:min(len(versions), 200)], "images": images})
}

// readBody reads a body of up to 2 MB.
func readBody(c *api.Call, to any) error {
	d := json.NewDecoder(http.MaxBytesReader(c.W, c.R.Body, 2<<20))
	err := d.Decode(to)
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		return api.Refuse(http.StatusRequestEntityTooLarge, "body_too_large")
	}
	if err != nil {
		return bad("invalid_request")
	}
	return nil
}

// inspect reads a chart: what it is, its values with their comments, and the
// digest that an installation must name.
func (h *helm) inspect(c *api.Call) error {
	if err := browses(c); err != nil {
		return err
	}
	var in struct {
		Source  Source `json:"source"`
		Version string `json:"version"`
	}
	if err := readBody(c, &in); err != nil {
		return err
	}
	if !in.Source.valid() || in.Version != "" && !versionPattern.MatchString(in.Version) {
		return bad("invalid_request")
	}
	select {
	case h.room <- struct{}{}:
		defer func() { <-h.room }()
	case <-c.Context().Done():
		return c.Context().Err()
	}
	archive, digest, p, err := h.download(c.Context(), in.Source, in.Version)
	if err != nil {
		return explain(err)
	}
	chart, err := Load(archive)
	if err != nil {
		return explain(err)
	}
	m, values := chart.Metadata, ""
	for _, f := range chart.Raw {
		if f.Name == "values.yaml" && len(f.Data) <= largeValues {
			values = strings.ToValidUTF8(string(f.Data), "\uFFFD")
		}
	}
	needs := []string{}
	for _, d := range chart.Dependencies() {
		needs = append(needs, d.Name()+" "+d.Metadata.Version)
	}
	return c.JSON(http.StatusOK, map[string]any{"source": in.Source, "name": m.Name, "version": p.Version, "appVersion": m.AppVersion, "description": m.Description, "kubeVersion": m.KubeVersion,
		"digest": digest, "values": values, "schema": len(chart.Schema) > 0, "dependencies": needs, "crds": len(chart.CRDObjects())})
}

// What a run is to do.
type plan struct {
	Op            string `json:"op"` // install, upgrade, rollback or uninstall
	Source        Source `json:"source"`
	Version       string `json:"version,omitempty"`
	Digest        string `json:"digest,omitempty"`
	Was           string `json:"was,omitempty"` // the name of the chart that is upgraded
	MakeNamespace bool   `json:"makeNamespace,omitempty"`
	Revision      int    `json:"revision,omitempty"`
	KeepHistory   bool   `json:"keepHistory,omitempty"`
	Member        bool   `json:"member,omitempty"` // it is done as a member of projects
	Namespace     string `json:"namespace"`
	Release       string `json:"release"`
}

// Own are the namespaces that belong to the add-ons of ProxCenter.
var Own = []string{"csi-proxmox", "metallb-system", "kyverno", "cnpg-system"}

// writer is who may change releases in a namespace.
type writer struct {
	cl     *k8s.Cluster
	member *k8sobjects.Member // nil with rights on the whole cluster
}

func (h *helm) writer(c *api.Call, namespace, release string) (w writer, err error) {
	cl, scope, err := k8s.OpenScoped(c, k8s.Manage)
	if err != nil {
		return w, err
	}
	if !k8s.ValidNamespace(namespace) || !k8shelm.ValidRelease(release) {
		return w, bad("invalid_release")
	}
	if !scope.Has(namespace) {
		return w, k8s.Denied(k8s.Manage)
	}
	var ours bool
	if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM k8s_velero_settings WHERE cluster_id = $1)`, cl.ID).Scan(&ours); err != nil {
		return w, err
	}
	if slices.Contains(Own, namespace) || strings.HasPrefix(namespace, k8s.DatabaseSpaces) || ours && namespace == "velero" {
		return w, api.Refuse(http.StatusConflict, "managed_by_infra")
	}
	w.cl = cl
	if !scope.All {
		if w.member, err = k8sobjects.MemberOf(c, cl, scope); err != nil {
			return w, err
		}
		if !w.member.Writes(namespace) {
			return w, api.Refuse(http.StatusForbidden, "member_read_only")
		}
	}
	return w, nil
}

var digestForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type asked struct {
	Source    Source `json:"source"`
	Version   string `json:"version"`
	Digest    string `json:"digest"`
	Values    string `json:"values"`
	Namespace string `json:"namespace"`
	Release   string `json:"release"`
	Make      bool   `json:"createNamespace"`
}

func (a asked) check() error {
	if !a.Source.valid() || !versionPattern.MatchString(a.Version) || !digestForm.MatchString(a.Digest) {
		return bad("invalid_request")
	}
	return nil
}

func (h *helm) install(c *api.Call) error {
	var in asked
	if err := readBody(c, &in); err != nil {
		return err
	}
	w, err := h.writer(c, in.Namespace, in.Release)
	if err != nil {
		return err
	}
	if err := in.check(); err != nil {
		return err
	}
	values, err := readValues(in.Values)
	if err == nil {
		_, err = restore(values, nil, nil, "")
	}
	if err != nil {
		return explain(err)
	}
	client, err := w.cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	_, err = k8shelm.Newest(c.Context(), client, in.Namespace, in.Release)
	if err == nil {
		return api.Refuse(http.StatusConflict, "release_exists")
	}
	if !k8s.IsNotFound(err) {
		return k8s.Refuse(err)
	}
	if in.Make && w.member != nil {
		return api.Refuse(http.StatusForbidden, "out_of_project")
	}
	return h.start(c, w, "Install", plan{Op: "install", Source: in.Source, Version: in.Version, Digest: in.Digest, MakeNamespace: in.Make, Namespace: in.Namespace, Release: in.Release}, values)
}

func (h *helm) upgrade(c *api.Call) error {
	in := asked{}
	if err := readBody(c, &in); err != nil {
		return err
	}
	in.Namespace, in.Release = c.Param("namespace"), c.Param("name")
	w, err := h.writer(c, in.Namespace, in.Release)
	if err != nil {
		return err
	}
	if err := in.check(); err != nil {
		return err
	}
	values, err := readValues(in.Values)
	if err != nil {
		return explain(err)
	}
	now, err := h.current(c, w, in.Namespace, in.Release)
	if err != nil {
		return err
	}
	real, _ := numbers(k8shelm.Values(now)).(map[string]any)
	full, err := restore(values, k8s.RedactValues(real, nil), real, "")
	if err != nil {
		return explain(err)
	}
	return h.start(c, w, "Upgrade", plan{Op: "upgrade", Source: in.Source, Version: in.Version, Digest: in.Digest, Was: k8s.Text(now, "chart", "metadata", "name"), Namespace: in.Namespace, Release: in.Release}, full.(map[string]any))
}

func (h *helm) current(c *api.Call, w writer, namespace, release string) (k8s.Object, error) {
	client, err := w.cl.Client()
	if err != nil {
		return nil, k8s.Refuse(err)
	}
	now, err := k8shelm.Newest(c.Context(), client, namespace, release)
	if err != nil {
		return nil, k8s.Refuse(err)
	}
	return now, nil
}

func (h *helm) rollback(c *api.Call) error {
	var in struct {
		Revision int `json:"revision"`
	}
	if err := readBody(c, &in); err != nil {
		return err
	}
	namespace, release := c.Param("namespace"), c.Param("name")
	w, err := h.writer(c, namespace, release)
	if err != nil {
		return err
	}
	if in.Revision < 1 {
		return bad("invalid_revision")
	}
	now, err := h.current(c, w, namespace, release)
	if err != nil {
		return err
	}
	return h.start(c, w, "Roll back", plan{Op: "rollback", Revision: in.Revision, Namespace: namespace, Release: release}, k8shelm.Values(now))
}

func (h *helm) uninstall(c *api.Call) error {
	var in struct {
		Keep bool `json:"keepHistory"`
	}
	if err := readBody(c, &in); err != nil {
		return err
	}
	namespace, release := c.Param("namespace"), c.Param("name")
	w, err := h.writer(c, namespace, release)
	if err != nil {
		return err
	}
	now, err := h.current(c, w, namespace, release)
	if err != nil {
		return err
	}
	return h.start(c, w, "Uninstall", plan{Op: "uninstall", KeepHistory: in.Keep, Namespace: namespace, Release: release}, k8shelm.Values(now))
}

// start begins a run and writes who asked for what, without the values.
func (h *helm) start(c *api.Call, w writer, title string, p plan, values map[string]any) error {
	details := map[string]any{"cluster": w.cl.Name, "namespace": p.Namespace, "release": p.Release, "operation": p.Op}
	if w.member != nil {
		p.Member, details["actingAs"] = true, w.member.User()
	}
	if p.Source.Chart != "" {
		details["chart"], details["version"] = p.Source.Repo+"/"+p.Source.Chart, p.Version
	}
	if p.Revision > 0 {
		details["revision"] = p.Revision
	}
	steps := map[string][]k8sruns.Step{
		"install":   {{Key: "fetch", Title: "Download the chart"}, {Key: "apply", Title: "Install it"}, {Key: "wait", Title: "Wait until it runs"}},
		"upgrade":   {{Key: "fetch", Title: "Download the chart"}, {Key: "apply", Title: "Upgrade the release"}, {Key: "wait", Title: "Wait until it runs"}},
		"rollback":  {{Key: "apply", Title: "Go back to revision " + strconv.Itoa(p.Revision)}, {Key: "wait", Title: "Wait until it runs"}},
		"uninstall": {{Key: "apply", Title: "Delete what the release made"}},
	}[p.Op]
	id := ids.UUID()
	_, err := h.runs.Start(c, k8sruns.New{ID: id, Kind: "helm", Title: title + " " + p.Release, Target: p.Namespace + "/" + p.Release, Lock: "release:" + w.cl.ID + "/" + p.Namespace + "/" + p.Release,
		Cluster: w.cl.ID, Namespace: p.Namespace, Plan: p, Secret: values, Steps: steps}, nil)
	if err != nil {
		return err
	}
	details["run"] = id
	if err := k8s.Record(c, audit.Entry{Action: p.Op, ResourceType: "kubernetesHelmRelease", ResourceID: w.cl.ID + "/" + p.Namespace + "/" + p.Release, ResourceName: p.Release, Details: details}); err != nil {
		return err
	}
	return k8sruns.Started(c, id)
}

// step does a part of a run.
func (h *helm) step(r *k8sruns.Run, step string) error {
	var p plan
	var values map[string]any
	if err := errors.Join(r.Plan(&p), r.Secret(&values)); err != nil {
		return err
	}
	values, _ = numbers(values).(map[string]any)
	secrets := map[string]bool{}
	k8s.RedactValues(values, secrets)
	for s := range secrets {
		r.Hide(s)
	}
	cl, err := k8s.Load(r.Call, r.Cluster)
	if err != nil {
		return err
	}
	to := Release{Namespace: p.Namespace, Name: p.Release, Warn: func(text string) { r.Warn("The cluster warns: %s", text) }}
	if to.Client, err = cl.Client(); err != nil {
		return err
	}
	if p.Member {
		scope, err := k8s.ScopeOf(r.Call, k8s.Manage, cl.ID)
		if err != nil {
			return err
		}
		m, err := k8sobjects.MemberOf(r.Call, cl, scope)
		if err != nil {
			return err
		}
		to.Client, to.Check = m.Client, func(manifest string) error {
			docs, err := k8s.ParseYAML(manifest)
			if err != nil {
				return errors.New("what the chart makes cannot be read")
			}
			return m.Check(r.Through(), docs, p.Namespace)
		}
	}
	switch step {
	case "fetch":
		archive, digest, _, err := h.download(r.Context(), p.Source, p.Version)
		if err != nil {
			return words(err)
		}
		if digest != p.Digest {
			return words(errChanged)
		}
		chart, err := Load(archive)
		if err != nil {
			return err
		}
		if p.Was != "" && chart.Metadata.Name != p.Was {
			return errors.New("The release was made with the chart “" + p.Was + "”, and this is “" + chart.Metadata.Name + "”. Another chart could show the secrets of the release, so it is not used.")
		}
		r.Say("%s %s, %s", chart.Metadata.Name, chart.Metadata.Version, digest)
		r.Held = chart
		return nil
	case "wait":
		manifest, _ := r.Held.(string)
		return Ready(r, to.Client, manifest, p.Namespace)
	}
	return h.apply(r, cl, to, p, values)
}

// words is an error of the catalogue as a user reads it.
func words(err error) error {
	switch {
	case errors.Is(err, errChanged):
		return errors.New("The chart is not the one you looked at: its digest is another one now. Look at it again.")
	case errors.Is(err, errNoChart):
		return errors.New("The chart is not in the catalogue any more.")
	}
	return err
}

// apply has Helm do its work. What is sent is seen through, so that Helm can
// write down in the cluster how it ended.
func (h *helm) apply(r *k8sruns.Run, cl *k8s.Cluster, to Release, p plan, values map[string]any) error {
	switch p.Op {
	case "install", "upgrade":
		chart, ok := r.Held.(*Chart)
		if !ok {
			return errors.New("the chart is not there")
		}
		var manifest string
		var err error
		if p.Op == "install" {
			manifest, err = to.Install(r.Through(), chart, values, p.MakeNamespace)
		} else {
			manifest, err = to.Upgrade(r.Through(), chart, values)
		}
		if err != nil {
			return err
		}
		r.Held = manifest
		_, err = r.DB.Exec(r.Through(), `INSERT INTO k8s_helm_release_sources (id, tenant_id, cluster_id, namespace, release, source_type, repo, chart, updated_by, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (cluster_id, namespace, release) DO UPDATE SET source_type = excluded.source_type, repo = excluded.repo, chart = excluded.chart, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			ids.CUID(), cl.Tenant, cl.ID, p.Namespace, p.Release, p.Source.Type, p.Source.Repo, p.Source.Chart, k8s.By(r.Call), time.Now().UTC())
		return err
	case "rollback":
		if to.Check != nil {
			old, err := k8shelm.Revision(r.Through(), to.Client, p.Namespace, p.Release, p.Revision)
			if err != nil {
				return err
			}
			if err := to.Check(k8shelm.WholeManifest(old)); err != nil {
				return err
			}
		}
		if err := to.Rollback(p.Revision); err != nil {
			return err
		}
		now, err := k8shelm.Newest(r.Through(), to.Client, p.Namespace, p.Release)
		if err == nil {
			r.Held = k8s.Text(now, "manifest")
		}
		return err
	}
	stays, err := to.Uninstall(p.KeepHistory)
	if err != nil {
		return err
	}
	if stays = strings.TrimSpace(stays); stays != "" {
		r.Warn("%s", stays)
	}
	if !p.KeepHistory {
		_, err = r.DB.Exec(r.Through(), `DELETE FROM k8s_helm_release_sources WHERE cluster_id = $1 AND namespace = $2 AND release = $3`, cl.ID, p.Namespace, p.Release)
	}
	return err
}

// Ready waits until the workloads of a manifest run.
func Ready(r *k8sruns.Run, client *k8s.Client, manifest, namespace string) error {
	var left []string
	err := r.Until(readyWithin, readyEvery, "Not everything runs", func() (bool, error) {
		now, err := Waiting(r.Context(), client, manifest, namespace)
		if err != nil {
			if r.Check() != nil {
				return false, r.Check()
			}
			r.Warn("The cluster did not answer: %s", err)
			return false, nil
		}
		if !slices.Equal(now, left) && len(now) > 0 {
			r.Say("Waiting for %s", strings.Join(now, ", "))
		}
		left = now
		return len(now) == 0, nil
	})
	if err != nil && len(left) > 0 && r.Check() == nil {
		return errors.New(err.Error() + ": " + strings.Join(left, ", ") + ". What was installed stays. Look at its pods and events.")
	}
	return err
}

var readyWithin, readyEvery = 10 * time.Minute, 3 * time.Second
