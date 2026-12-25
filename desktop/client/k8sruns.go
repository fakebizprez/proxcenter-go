package client

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
)

// KubeRun is long work on a cluster, such as an install.
type KubeRun struct {
	ID          string        `json:"id"`
	Kind        string        `json:"kind"`
	Title       string        `json:"title"`
	Target      string        `json:"target"`
	Cluster     string        `json:"clusterId"`
	ClusterName string        `json:"clusterName"`
	Status      string        `json:"status"` // running, done, undone, failed, stopped or interrupted
	Undoing     bool          `json:"undoing"`
	Problem     string        `json:"error"`
	By          string        `json:"startedBy"`
	Created     Moment        `json:"createdAt"`
	Finished    Moment        `json:"finishedAt"`
	CanStop     bool          `json:"canStop"`
	CanGoOn     bool          `json:"canContinue"`
	CanUndo     bool          `json:"canUndo"`
	Steps       []Step        `json:"steps"`
	Lines       []KubeRunLine `json:"lines"`
}

// Step is a part of a run.
type Step struct {
	Title    string `json:"title"`
	Status   string `json:"status"` // waiting, running, done, failed or undone
	Started  Moment `json:"startedAt"`
	Finished Moment `json:"finishedAt"`
}

// KubeRunLine is a line of the log of a run.
type KubeRunLine struct {
	Number int    `json:"number"`
	At     Moment `json:"at"`
	Level  string `json:"level"`
	Text   string `json:"text"`
}

const runs = kubernetes + "/runs"

// KubeRuns lists the newest runs, of one cluster or of all.
func (c *Client) KubeRuns(ctx context.Context, cluster string) ([]KubeRun, error) {
	a, err := kubeGet[struct{ Data []KubeRun }](ctx, c, asking(runs, "cluster", cluster))
	return a.Data, err
}

// KubeRun reads one run with its steps, and the lines of its log after a number.
func (c *Client) KubeRun(ctx context.Context, id string, after int) (KubeRun, error) {
	a, err := kubeGet[struct{ Data KubeRun }](ctx, c, runs+"/"+url.PathEscape(id)+"?after="+strconv.Itoa(after))
	return a.Data, err
}

// The things to do with a run.
const (
	StopRun = "stop"
	GoOnRun = "continue"
	UndoRun = "undo"
)

// ChangeRun stops a run, lets it go on or undoes it.
func (c *Client) ChangeRun(ctx context.Context, id, what string) error {
	return kubeDo(ctx, c, http.MethodPost, runs+"/"+url.PathEscape(id)+"/"+what, nil)
}

// begin asks for something that becomes a run, and returns its id.
func begin(ctx context.Context, c *Client, method, path string, body any) (string, error) {
	a, err := kube[struct{ Data struct{ RunID string } }](ctx, c, method, path, body)
	return a.Data.RunID, err
}

// Chart is one that can be installed.
type Chart struct {
	Repo        string `json:"repo"`
	Publisher   string `json:"publisher"`
	Name        string `json:"chart"`
	Version     string `json:"version"`
	AppVersion  string `json:"appVersion"`
	Description string `json:"description"`
	Stars       int    `json:"stars"`
	Official    bool   `json:"official"`
	Verified    bool   `json:"verified"`
	Deprecated  bool   `json:"deprecated"`
}

// SearchCharts asks the catalogue. The server does it, not this computer.
func (c *Client) SearchCharts(ctx context.Context, cluster, text string, verified bool) (all []Chart, total int, err error) {
	only := ""
	if verified {
		only = "true"
	}
	a, err := kubeGet[struct {
		Charts []Chart
		Total  int
	}](ctx, c, asking(under(cluster, "/helm/catalog/search"), "q", text, "verified", only))
	return a.Charts, a.Total, err
}

// ChartInfo is what the catalogue says about a chart.
type ChartInfo struct {
	Version  string `json:"version"`
	Home     string `json:"home"`
	Readme   string `json:"readme"`
	Versions []struct {
		Version    string `json:"version"`
		AppVersion string `json:"appVersion"`
		Prerelease bool   `json:"prerelease"`
	} `json:"versions"`
}

// Chart reads about a chart.
func (c *Client) Chart(ctx context.Context, cluster, repo, chart string) (ChartInfo, error) {
	return kubeGet[ChartInfo](ctx, c, asking(under(cluster, "/helm/catalog/package"), "repo", repo, "chart", chart))
}

// ChartDetail is the package of a chart. The digest goes back with an install, so
// that the package that was looked at is the one that runs.
type ChartDetail struct {
	Version     string   `json:"version"`
	AppVersion  string   `json:"appVersion"`
	Description string   `json:"description"`
	Digest      string   `json:"digest"`
	Values      string   `json:"values"`
	Needs       []string `json:"dependencies"`
	Kinds       int      `json:"crds"`
}

func chartSource(repo, chart string) map[string]any {
	return map[string]any{"type": "artifacthub", "repo": repo, "chart": chart}
}

// LookAtChart downloads a chart to the server and reads it.
func (c *Client) LookAtChart(ctx context.Context, cluster, repo, chart, version string) (ChartDetail, error) {
	return kube[ChartDetail](ctx, c, http.MethodPost, under(cluster, "/helm/chart/inspect"), map[string]any{"source": chartSource(repo, chart), "version": version})
}

// ChartUse is a chart with the values for a release.
type ChartUse struct {
	Repo, Chart, Version, Digest, Values string
	Namespace, Release                   string
	Make                                 bool // the namespace
}

func (u ChartUse) body() map[string]any {
	return map[string]any{"source": chartSource(u.Repo, u.Chart), "version": u.Version, "digest": u.Digest, "values": u.Values, "namespace": u.Namespace, "release": u.Release, "createNamespace": u.Make}
}

// InstallChart starts to install a chart.
func (c *Client) InstallChart(ctx context.Context, cluster string, u ChartUse) (run string, err error) {
	return begin(ctx, c, http.MethodPost, under(cluster, "/helm/releases"), u.body())
}

// UpgradeRelease starts to bring a release to a version, or to other values.
func (c *Client) UpgradeRelease(ctx context.Context, cluster string, u ChartUse) (run string, err error) {
	return begin(ctx, c, http.MethodPost, under(cluster, "/helm/releases", u.Namespace, u.Release)+"/upgrade", u.body())
}

// RollBackRelease starts to bring back an earlier revision.
func (c *Client) RollBackRelease(ctx context.Context, cluster, namespace, name string, revision int) (run string, err error) {
	return begin(ctx, c, http.MethodPost, under(cluster, "/helm/releases", namespace, name)+"/rollback", map[string]any{"revision": revision})
}

// UninstallRelease starts to delete what a release made.
func (c *Client) UninstallRelease(ctx context.Context, cluster, namespace, name string) (run string, err error) {
	return begin(ctx, c, http.MethodPost, under(cluster, "/helm/releases", namespace, name)+"/uninstall", map[string]any{})
}

// ReleaseSource says which chart a release came from, when ProxCenter installed it,
// and the values that people gave, with their secrets masked.
func (c *Client) ReleaseSource(ctx context.Context, cluster, namespace, name string) (repo, chart, values string, err error) {
	a, err := kubeGet[struct {
		Source *struct{ Repo, Chart string }
		Values string
	}](ctx, c, under(cluster, "/helm/releases", namespace, name)+"/source")
	if a.Source != nil {
		repo, chart = a.Source.Repo, a.Source.Chart
	}
	return repo, chart, a.Values, err
}
