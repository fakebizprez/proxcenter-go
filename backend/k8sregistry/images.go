package k8sregistry

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	hubHost  = "docker.io"
	maxItems = 500 // of one kind in a cluster

	fresh     = 30 * time.Second
	refreshed = 5 * time.Second // the least time between two reads
)

// normalHost is a host as the names of images have it. Docker Hub has several.
func normalHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, scheme := range []string{"https://", "http://"} {
		host = strings.TrimPrefix(host, scheme)
	}
	switch host = strings.TrimRight(host, "/"); host {
	case "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com":
		return hubHost
	}
	return host
}

// reference is the name of an image, read the way container runtimes do.
type reference struct{ host, repository, tag, digest string }

func parseImage(s string) (r reference, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsFunc(s, unicode.IsSpace) {
		return r, false
	}
	s, r.digest, _ = strings.Cut(s, "@")
	if colon := strings.LastIndexByte(s, ':'); colon > strings.LastIndexByte(s, '/') {
		s, r.tag = s[:colon], s[colon+1:]
	}
	r.host = hubHost
	if first, rest, more := strings.Cut(s, "/"); more && (strings.ContainsAny(first, ".:") || first == "localhost") {
		r.host, s = normalHost(first), rest
	}
	if s == "" || strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") || strings.Contains(s, "//") {
		return r, false
	}
	r.repository = strings.ToLower(s)
	if r.host == hubHost && !strings.Contains(s, "/") {
		r.repository = "library/" + r.repository
	}
	return r, true
}

// use is a container that runs an image.
type use struct {
	ClusterID   string `json:"clusterId"`
	ClusterName string `json:"clusterName"`
	Kind        string `json:"kind"`
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	Container   string `json:"container"`
	Image       string `json:"image"`
	Tag         string `json:"tag,omitempty"`
	Digest      string `json:"digest,omitempty"`

	host, repository string
}

// scanned is how one cluster was read.
type scanned struct {
	ClusterID   string `json:"clusterId"`
	ClusterName string `json:"clusterName"`
	OK          bool   `json:"ok"`
	Truncated   bool   `json:"truncated"`
	Error       string `json:"error,omitempty"`
}

// index is what the clusters of a tenant run.
type index struct {
	mu       sync.Mutex
	uses     []use
	clusters []scanned
	at       time.Time
}

type indexes struct {
	mu  sync.Mutex
	all map[string]*index // by tenant
}

func (i *indexes) of(tenant string) *index {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.all == nil {
		i.all = map[string]*index{}
	}
	if i.all[tenant] == nil {
		i.all[tenant] = &index{}
	}
	return i.all[tenant]
}

// read returns what the clusters of the caller's tenant run, and when that was
// so. It asks the clusters again after a while.
func (i *indexes) read(c *api.Call, refresh bool) ([]use, []scanned, time.Time, error) {
	x := i.of(c.Caller.Tenant)
	x.mu.Lock()
	defer x.mu.Unlock()
	if age := time.Since(x.at); age < fresh && (!refresh || age < refreshed) {
		return x.uses, x.clusters, x.at, nil
	}
	// The others wait for this answer, so it does not end with this request.
	now := &api.Call{Kit: c.Kit, W: c.W, R: c.R.WithContext(context.WithoutCancel(c.Context())), Caller: c.Caller}
	uses, clusters, err := acrossClusters(now, func(string) bool { return true }, imagesOf)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	x.uses, x.clusters, x.at = uses, clusters, time.Now()
	return x.uses, x.clusters, x.at, nil
}

// acrossClusters reads the clusters of the caller's tenant that may let in,
// three at a time. A cluster that fails is no failure of the whole.
func acrossClusters[T any](c *api.Call, may func(id string) bool, read func(context.Context, *k8s.Client, k8s.Row) ([]T, bool, error)) ([]T, []scanned, error) {
	rows, err := k8s.ListClusters(c.Context(), c.DB, c.Caller.Tenant)
	if err != nil {
		return nil, nil, err
	}
	var of []k8s.Row
	for _, row := range rows {
		if may(row.ID) {
			of = append(of, row)
		}
	}
	found, how, failed := make([][]T, len(of)), make([]scanned, len(of)), make([]error, len(of))
	slots := make(chan struct{}, 3)
	var all sync.WaitGroup
	for i, row := range of {
		slots <- struct{}{}
		all.Go(func() {
			defer func() { <-slots }()
			how[i] = scanned{ClusterID: row.ID, ClusterName: row.Name}
			cl, err := k8s.Load(c, row.ID)
			if err == k8s.ErrNoCluster {
				how[i].Error = k8s.NotFound
				return
			}
			if err != nil {
				failed[i] = err
				return
			}
			client, err := cl.Client()
			if err == nil {
				defer client.Close()
				found[i], how[i].Truncated, err = read(c.Context(), client, row)
			}
			if err != nil {
				found[i], how[i].Truncated, how[i].Error = nil, false, k8s.Code(err)
				return
			}
			how[i].OK = true
		})
	}
	all.Wait()
	var out []T
	for i := range of {
		if failed[i] != nil {
			return nil, nil, failed[i]
		}
		out = append(out, found[i]...)
	}
	return out, how, nil
}

func listSome(ctx context.Context, cl *k8s.Client, path string, more ...string) (k8s.List, error) {
	ctx, cancel := context.WithTimeout(ctx, k8s.Deadline)
	defer cancel()
	q := map[string][]string{"limit": {"500"}}
	for i := 0; i < len(more); i += 2 {
		q[more[i]] = []string{more[i+1]}
	}
	return cl.List(ctx, path, q)
}

// imagesOf returns the images in the workloads of a cluster, one kind after the
// other. A job that a cron job has made counts for the cron job.
func imagesOf(ctx context.Context, cl *k8s.Client, of k8s.Row) (out []use, cut bool, err error) {
	template := []string{"spec", "template", "spec"}
	for _, kind := range []struct {
		name, path string
		spec       []string
	}{
		{"deployment", "/apis/apps/v1/deployments", template}, {"statefulset", "/apis/apps/v1/statefulsets", template}, {"daemonset", "/apis/apps/v1/daemonsets", template},
		{"cronjob", "/apis/batch/v1/cronjobs", append([]string{"spec", "jobTemplate"}, template...)}, {"job", "/apis/batch/v1/jobs", template},
	} {
		found, err := listSome(ctx, cl, kind.path)
		if err != nil {
			return nil, false, err
		}
		cut = cut || found.More
		for _, o := range found.Items {
			if kind.name == "job" && ownedByCronJob(o) {
				continue
			}
			spec := k8s.Map(o, kind.spec...)
			for _, field := range []string{"initContainers", "containers"} {
				for _, container := range k8s.Items(spec, field) {
					image := k8s.Text(container, "image")
					ref, ok := parseImage(image)
					if !ok {
						continue
					}
					out = append(out, use{of.ID, of.Name, kind.name, k8s.Namespace(o), k8s.Name(o), k8s.Text(container, "name"), image, ref.tag, ref.digest, ref.host, ref.repository})
				}
			}
		}
	}
	return out, cut, nil
}

func ownedByCronJob(o any) bool {
	for _, owner := range k8s.Items(o, "metadata", "ownerReferences") {
		if k8s.Text(owner, "kind") == "CronJob" {
			return true
		}
	}
	return false
}

// usage shows which workloads run the images of a registry, in the clusters the
// caller sees.
func (i *indexes) usage(c *api.Call) error {
	r, sees, err := readable(c)
	if err != nil {
		return err
	}
	all, clusters, at, err := i.read(c, c.R.URL.Query().Get("refresh") == "1")
	if err != nil {
		return err
	}
	host, uses, shown := normalHost(r.Host), map[string][]use{}, []scanned{}
	for _, u := range all {
		if u.host == host && sees.Has(u.ClusterID) {
			uses[u.repository] = append(uses[u.repository], u)
		}
	}
	for _, cluster := range clusters {
		if sees.Has(cluster.ClusterID) {
			shown = append(shown, cluster)
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"uses": uses, "clusters": shown, "readAt": web.Time{Time: at}})
}
