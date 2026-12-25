package k8scharts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"helm.sh/helm/v4/pkg/action"
	chart "helm.sh/helm/v4/pkg/chart/v2"
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	"helm.sh/helm/v4/pkg/kube"
	"helm.sh/helm/v4/pkg/release"
	releasev1 "helm.sh/helm/v4/pkg/release/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// Chart is a chart that was read from its archive.
type Chart = chart.Chart

var errBadChart = errors.New("invalid_chart")

// Load reads the archive of a chart, which the library unpacks within limits.
func Load(archive []byte) (*Chart, error) {
	c, err := loader.LoadArchive(bytes.NewReader(archive))
	if err == nil {
		err = c.Validate()
	}
	if err == nil && c.Metadata.Type != "" && c.Metadata.Type != "application" {
		err = errors.New("a chart of this type cannot be installed")
	}
	if err == nil {
		wanted := make([]string, 0, len(c.Metadata.Dependencies))
		for _, d := range c.Metadata.Dependencies {
			wanted = append(wanted, d.Name)
		}
		for _, have := range c.Dependencies() {
			wanted = slices.DeleteFunc(wanted, func(name string) bool { return name == have.Name() })
		}
		if len(wanted) > 0 {
			err = fmt.Errorf("the chart does not contain %s", strings.Join(wanted, ", "))
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errBadChart, err)
	}
	return c, nil
}

// way is how the library reaches a cluster: only through our own client, with its
// checks and its identity.
type way struct {
	client    *k8s.Client
	namespace string
	warn      func(string)

	once   sync.Once
	cached discovery.CachedDiscoveryInterface
	err    error
}

func (w *way) ToRESTConfig() (*rest.Config, error) {
	return &rest.Config{Host: w.client.Address(), Transport: w.client, ContentConfig: rest.ContentConfig{ContentType: "application/json", AcceptContentTypes: "application/json"}, UserAgent: "proxcenter", QPS: 50, Burst: 100, WarningHandler: warnings(w.warn)}, nil
}

func (w *way) ToDiscoveryClient() (discovery.CachedDiscoveryInterface, error) {
	w.once.Do(func() {
		conf, _ := w.ToRESTConfig()
		var d *discovery.DiscoveryClient
		if d, w.err = discovery.NewDiscoveryClientForConfig(conf); w.err == nil {
			w.cached = memory.NewMemCacheClient(d)
		}
	})
	return w.cached, w.err
}

func (w *way) ToRESTMapper() (meta.RESTMapper, error) {
	d, err := w.ToDiscoveryClient()
	if err != nil {
		return nil, err
	}
	return restmapper.NewDeferredDiscoveryRESTMapper(d), nil
}

func (w *way) ToRawKubeConfigLoader() clientcmd.ClientConfig {
	return clientcmd.NewDefaultClientConfig(clientcmdapi.Config{}, &clientcmd.ConfigOverrides{
		ClusterInfo: clientcmdapi.Cluster{Server: w.client.Address()}, Context: clientcmdapi.Context{Namespace: w.namespace}})
}

// warnings takes what the API server warns about.
type warnings func(string)

func (w warnings) HandleWarningHeader(code int, _ string, text string) {
	if code == 299 && text != "" && w != nil {
		w(text)
	}
}

// Release is a release of a chart in a cluster.
type Release struct {
	Client          *k8s.Client
	Namespace, Name string
	// Warn hears what the cluster warns about. It may be nil.
	Warn func(string)
	// Check may refuse what a chart makes before anything of it is applied. The
	// CRDs of the chart are then left out. It may be nil.
	Check func(manifest string) error
}

// checker shows Check exactly what the library is about to apply.
type checker func(manifest string) error

func (c checker) Run(rendered *bytes.Buffer) (*bytes.Buffer, error) {
	return rendered, c(rendered.String())
}

// hooksWithin is how long the hooks of a chart may take.
const hooksWithin = 10 * time.Minute

func (r Release) open() (*action.Configuration, error) {
	conf := action.NewConfiguration(action.ConfigurationSetLogger(slog.DiscardHandler))
	if err := conf.Init(&way{client: r.Client, namespace: r.Namespace, warn: r.Warn}, r.Namespace, "secret"); err != nil {
		return nil, err
	}
	return conf, nil
}

func releaseOf(r release.Releaser, err error) (*releasev1.Release, error) {
	v, _ := r.(*releasev1.Release)
	if err == nil && v == nil {
		err = errors.New("Helm made no release")
	}
	return v, err
}

// Install installs a chart and returns its manifest. It does not wait until the
// workloads are ready: see Ready. makeNamespace also makes the namespace.
func (r Release) Install(ctx context.Context, c *Chart, values map[string]any, makeNamespace bool) (manifest string, err error) {
	conf, err := r.open()
	if err != nil {
		return "", err
	}
	i := action.NewInstall(conf)
	i.ReleaseName, i.Namespace, i.CreateNamespace = r.Name, r.Namespace, makeNamespace
	i.Timeout, i.WaitStrategy, i.ServerSideApply = hooksWithin, kube.HookOnlyStrategy, true
	i.DisableOpenAPIValidation = true // the cluster checks each object as it applies it
	if r.Check != nil {
		i.PostRenderer, i.SkipCRDs = checker(r.Check), true
	}
	done, err := releaseOf(i.RunWithContext(ctx, c, values))
	if done != nil {
		manifest = done.Manifest
	}
	return manifest, err
}

// Upgrade changes a release to a chart and values, and returns its manifest. It
// needs a release that is not in the middle of something.
func (r Release) Upgrade(ctx context.Context, c *Chart, values map[string]any) (manifest string, err error) {
	conf, err := r.open()
	if err != nil {
		return "", err
	}
	u := action.NewUpgrade(conf)
	u.Namespace, u.Timeout, u.WaitStrategy, u.ServerSideApply = r.Namespace, hooksWithin, kube.HookOnlyStrategy, "auto"
	u.ResetValues, u.MaxHistory, u.DisableOpenAPIValidation = true, 10, true
	if r.Check != nil {
		u.PostRenderer, u.SkipCRDs = checker(r.Check), true
	}
	done, err := releaseOf(u.RunWithContext(ctx, r.Name, c, values))
	if done != nil {
		manifest = done.Manifest
	}
	return manifest, err
}

// Rollback puts back what a revision had.
func (r Release) Rollback(revision int) error {
	conf, err := r.open()
	if err != nil {
		return err
	}
	b := action.NewRollback(conf)
	b.Version, b.Timeout, b.WaitStrategy, b.ServerSideApply, b.MaxHistory = revision, hooksWithin, kube.HookOnlyStrategy, "auto", 10
	return b.Run(r.Name)
}

// Uninstall deletes what a release made. A chart may say of some objects that
// they stay.
func (r Release) Uninstall(keepHistory bool) (stays string, err error) {
	conf, err := r.open()
	if err != nil {
		return "", err
	}
	u := action.NewUninstall(conf)
	u.KeepHistory, u.Timeout, u.WaitStrategy, u.DeletionPropagation = keepHistory, hooksWithin, kube.HookOnlyStrategy, "background"
	done, err := u.Run(r.Name)
	if done != nil {
		stays = done.Info
	}
	return stays, err
}

// workloads are the kinds that Ready looks at.
var workloads = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true}

// Waiting lists the workloads of a manifest that are not ready.
func Waiting(ctx context.Context, client *k8s.Client, manifest, namespace string) (all []string, err error) {
	docs, err := k8s.ParseYAML(manifest)
	if err != nil {
		return nil, err
	}
	kinds := k8s.Kinds{Client: client}
	for _, d := range docs {
		kind, version := k8s.Text(d, "kind"), k8s.Text(d, "apiVersion")
		if !workloads[kind] || !strings.HasPrefix(version, "apps/") {
			continue
		}
		at, err := kinds.Find(ctx, version, kind)
		if err != nil {
			return nil, err
		}
		ns := k8s.Namespace(d)
		if ns == "" {
			ns = namespace
		}
		o, err := client.Get(ctx, at.At(ns, k8s.Name(d)))
		if err != nil && !k8s.IsNotFound(err) {
			return nil, err
		}
		if err != nil || !ready(kind, o) {
			all = append(all, kind+" "+k8s.Name(d))
		}
	}
	return all, nil
}

func ready(kind string, o k8s.Object) bool {
	n := func(path ...string) int64 { return k8s.Int(o, path...) }
	if n("status", "observedGeneration") < n("metadata", "generation") {
		return false
	}
	if kind == "DaemonSet" {
		want := n("status", "desiredNumberScheduled")
		return n("status", "observedGeneration") > 0 && n("status", "updatedNumberScheduled") >= want && n("status", "numberReady") >= want
	}
	want := int64(1)
	if k8s.At(o, "spec", "replicas") != nil {
		want = n("spec", "replicas")
	}
	return n("status", "updatedReplicas") >= want && n("status", "readyReplicas") >= want
}
