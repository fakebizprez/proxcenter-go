package k8sviews

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const (
	trivyGroup   = "aquasecurity.github.io"
	reportLimit  = 2000
	readAtOnce   = 50 // reports read whole for one answer. The rest come with the next.
	metadataOnly = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
)

// severity counts the findings of a report. Each is nil until it is read.
type severity struct {
	Critical *float64 `json:"critical,omitempty"`
	High     *float64 `json:"high,omitempty"`
	Medium   *float64 `json:"medium,omitempty"`
	Low      *float64 `json:"low,omitempty"`
	Unknown  *float64 `json:"unknown,omitempty"`
}

// report is what Trivy Operator found in one container of a workload.
type report struct {
	Namespace    string `json:"namespace"`
	Name         string `json:"name"`
	WorkloadKind string `json:"workloadKind"`
	WorkloadName string `json:"workloadName"`
	// ReplicaSet is what was scanned, when the workload is the Deployment it
	// belongs to.
	ReplicaSet string `json:"replicaSet,omitempty"`
	Container  string `json:"container"`
	Image      string `json:"image,omitempty"`
	severity
	Scanned string `json:"scannedAt,omitempty"`
	Pending bool   `json:"pending,omitempty"` // only its name was read so far
}

type finding struct {
	ID        string   `json:"id"`
	Severity  string   `json:"severity"`
	Package   string   `json:"package"`
	Installed string   `json:"installed"`
	Fixed     string   `json:"fixed,omitempty"`
	Title     string   `json:"title,omitempty"`
	Link      string   `json:"link,omitempty"`
	Score     *float64 `json:"score,omitempty"`
}

type wholeReport struct {
	report
	Digest   string    `json:"digest,omitempty"`
	OS       string    `json:"os,omitempty"`
	Scanner  string    `json:"scanner,omitempty"`
	Findings []finding `json:"vulnerabilities"`
}

// summaries keeps what was read of a report until the report changes, because a
// whole one can be large.
type summaries struct {
	mu  sync.Mutex
	all map[string]report
}

func (s *summaries) get(key string) (report, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.all[key]
	return r, ok
}

func (s *summaries) keep(key string, r report) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.all) >= 10_000 {
		clear(s.all)
	}
	s.all[key] = r
}

// trivy returns where the reports of a cluster are.
func trivy(c *api.Call, cl *k8s.Cluster) (version string, err error) {
	groups, err := k8sfind.Groups(c.Context(), c.Kit, cl)
	if err != nil {
		return "", k8s.Refuse(err)
	}
	if groups[trivyGroup] == "" {
		return "", api.Refuse(http.StatusNotFound, k8s.NotFound)
	}
	return groups[trivyGroup], nil
}

func partial(ctx context.Context, client *k8s.Client, path string) (k8s.Object, error) {
	return client.Do(ctx, k8s.Request{Path: path, Query: first(reportLimit), Accept: metadataOnly})
}

// vulnerabilities lists the reports of a cluster, the worst first.
func vulnerabilities(c *api.Call) error {
	cl, client, err := open(c, k8s.View)
	if err != nil {
		return err
	}
	version, err := trivy(c, cl)
	if err != nil {
		return err
	}
	list, err := partial(c.Context(), client, k8s.Path("/apis", trivyGroup, version, "vulnerabilityreports"))
	if err != nil {
		return k8s.Refuse(err)
	}
	kept := api.Shared(c.Kit, func() *summaries { return &summaries{all: map[string]report{}} })
	rows, keys := []report{}, []string{}
	var missing []int
	for _, o := range k8s.Items(list, "items") {
		r := nameReport(o)
		if r.Namespace == "" || r.Name == "" {
			continue
		}
		key := cl.ID + "/" + r.Namespace + "/" + r.Name + "/" + k8s.Text(o, "metadata", "resourceVersion")
		have, ok := kept.get(key)
		if ok {
			r = have
		} else {
			r.Pending = true
			missing = append(missing, len(rows))
		}
		rows, keys = append(rows, r), append(keys, key)
	}
	missing = missing[:min(len(missing), readAtOnce)]
	k8sfind.Each(len(missing), 4, func(i int) {
		at := missing[i]
		o, err := client.Get(c.Context(), k8s.Path("/apis", trivyGroup, version, "namespaces", rows[at].Namespace, "vulnerabilityreports", rows[at].Name))
		if err == nil {
			rows[at] = summarize(o)
			kept.keep(keys[at], rows[at])
		}
	})
	if slices.ContainsFunc(rows, func(r report) bool { return r.WorkloadKind == "ReplicaSet" }) {
		// Without the owners, the ReplicaSets keep their own names.
		if sets, err := partial(c.Context(), client, "/apis/apps/v1/replicasets"); err == nil {
			owners := deploymentsOf(k8s.Items(sets, "items"))
			for i := range rows {
				rows[i].nameDeployment(owners)
			}
		}
	}
	slices.SortStableFunc(rows, worse)
	return c.JSON(http.StatusOK, map[string]any{"rows": rows, "truncated": k8s.Text(list, "metadata", "continue") != ""})
}

func worse(a, b report) int {
	n := func(p *float64) float64 {
		if p == nil {
			return -1
		}
		return *p
	}
	return cmp.Or(cmp.Compare(n(b.Critical), n(a.Critical)), cmp.Compare(n(b.High), n(a.High)), cmp.Compare(n(b.Medium), n(a.Medium)), cmp.Compare(n(b.Low), n(a.Low)),
		loose.Compare(a.Namespace, b.Namespace), loose.Compare(a.Name, b.Name))
}

// vulnerabilityReport shows one report with every finding.
func vulnerabilityReport(c *api.Call) error {
	cl, client, err := open(c, k8s.View)
	if err != nil {
		return err
	}
	namespace, name := c.Param("namespace"), c.Param("name")
	if !k8s.ValidNamespace(namespace) || !k8s.ValidObject(name) {
		return bad("invalid_target")
	}
	version, err := trivy(c, cl)
	if err != nil {
		return err
	}
	o, err := client.Get(c.Context(), k8s.Path("/apis", trivyGroup, version, "namespaces", namespace, "vulnerabilityreports", name))
	if err != nil {
		return k8s.Refuse(err)
	}
	out := wholeReportOf(o)
	if out.WorkloadKind == "ReplicaSet" {
		if set, err := client.Get(c.Context(), k8s.Path("/apis/apps/v1", "namespaces", namespace, "replicasets", out.WorkloadName)); err == nil {
			out.nameDeployment(deploymentsOf([]any{set}))
		}
	}
	return c.JSON(http.StatusOK, out)
}

// nameReport returns what the metadata of a report says.
func nameReport(o any) report {
	labels := k8s.Texts(o, "metadata", "labels")
	return report{Namespace: k8s.Namespace(o), Name: k8s.Name(o), WorkloadKind: labels["trivy-operator.resource.kind"], WorkloadName: labels["trivy-operator.resource.name"], Container: labels["trivy-operator.container.name"]}
}

func number(v any, path ...string) (float64, bool) {
	n, ok := k8s.At(v, path...).(json.Number)
	f, err := n.Float64()
	return f, ok && err == nil
}

func summarize(o any) report {
	r := nameReport(o)
	if repository := k8s.Text(o, "report", "artifact", "repository"); repository != "" {
		// Docker leaves its own registry out too.
		if server := k8s.Text(o, "report", "registry", "server"); server != "" && server != "index.docker.io" {
			repository = server + "/" + repository
		}
		if tag := k8s.Text(o, "report", "artifact", "tag"); tag != "" {
			repository += ":" + tag
		}
		r.Image = repository
	}
	count := func(key string) *float64 {
		n, ok := number(o, "report", "summary", key)
		if !ok || n < 0 {
			n = 0
		}
		return &n
	}
	r.severity = severity{count("criticalCount"), count("highCount"), count("mediumCount"), count("lowCount"), count("unknownCount")}
	r.Scanned = cmp.Or(k8s.Text(o, "report", "updateTimestamp"), k8s.Text(o, "metadata", "creationTimestamp"))
	return r
}

// severities are the words of Trivy, the worst first.
var severities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}

func wholeReportOf(o any) wholeReport {
	r := k8s.At(o, "report")
	out := wholeReport{report: summarize(o), Digest: k8s.Text(r, "artifact", "digest"), Findings: []finding{},
		OS: strings.TrimSpace(k8s.Text(r, "os", "family") + " " + k8s.Text(r, "os", "name")), Scanner: strings.TrimSpace(k8s.Text(r, "scanner", "name") + " " + k8s.Text(r, "scanner", "version"))}
	for _, v := range k8s.Items(r, "vulnerabilities") {
		f := finding{ID: k8s.Text(v, "vulnerabilityID"), Severity: k8s.Text(v, "severity"), Package: k8s.Text(v, "resource"), Installed: k8s.Text(v, "installedVersion"),
			Fixed: k8s.Text(v, "fixedVersion"), Title: k8s.Text(v, "title"), Score: score(v)}
		if f.ID == "" {
			continue
		}
		if !slices.Contains(severities, f.Severity) {
			f.Severity = "UNKNOWN"
		}
		// A page makes a link of it, so it must be one of the web.
		if u, err := url.Parse(k8s.Text(v, "primaryLink")); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
			f.Link = k8s.Text(v, "primaryLink")
		}
		out.Findings = append(out.Findings, f)
	}
	value := func(f finding) float64 {
		if f.Score == nil {
			return -1
		}
		return *f.Score
	}
	slices.SortStableFunc(out.Findings, func(a, b finding) int {
		return cmp.Or(slices.Index(severities, a.Severity)-slices.Index(severities, b.Severity), cmp.Compare(value(b), value(a)), loose.Compare(a.ID, b.ID), loose.Compare(a.Package, b.Package))
	})
	return out
}

// score returns the score of a finding, or else the first of those that others
// gave it.
func score(v any) *float64 {
	if n, ok := number(v, "score"); ok {
		return &n
	}
	given := k8s.Map(v, "cvss")
	for _, by := range slices.Sorted(maps.Keys(given)) {
		if n, ok := number(given[by], "V3Score"); ok {
			return &n
		}
	}
	return nil
}

// deploymentsOf returns the Deployment of each ReplicaSet, by namespace and name.
func deploymentsOf(sets []any) map[string]string {
	out := map[string]string{}
	for _, set := range sets {
		for _, owner := range k8s.Items(set, "metadata", "ownerReferences") {
			if k8s.Text(owner, "kind") == "Deployment" && k8s.True(owner, "controller") {
				out[k8s.Namespace(set)+"/"+k8s.Name(set)] = k8s.Text(owner, "name")
				break
			}
		}
	}
	return out
}

// nameDeployment names the Deployment instead of its ReplicaSet, whose name
// changes with each release.
func (r *report) nameDeployment(owners map[string]string) {
	if d := owners[r.Namespace+"/"+r.WorkloadName]; r.WorkloadKind == "ReplicaSet" && d != "" {
		r.WorkloadKind, r.WorkloadName, r.ReplicaSet = "Deployment", d, r.WorkloadName
	}
}
