package k8sprojects

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const (
	// Isolation is the policy that lets into a namespace of a project only the
	// project and the cluster's own namespaces.
	Isolation = "proxcenter-project-isolation"
	// SameProject is the rule people add by hand to let in the project.
	SameProject = "proxcenter-allow-same-project"
)

// ErrForeign says that someone else wrote a policy of that name, so it is neither
// replaced nor deleted.
var ErrForeign = errors.New("foreign_policy")

func policyPath(namespace string, name ...string) string {
	return k8s.Path(append([]string{"/apis/networking.k8s.io/v1", "namespaces", namespace, "networkpolicies"}, name...)...)
}

func isOurs(o any) bool {
	return k8s.Text(o, "metadata", "labels", managedLabel) == managed
}

// PolicyFor returns a policy of ProxCenter that lets some namespaces in. They are
// named one by one, with the label that only the API server sets.
func PolicyFor(namespace, name string, from []string) k8s.Object {
	return k8s.Object{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": k8s.Object{"name": name, "namespace": namespace, "labels": k8s.Object{managedLabel: managed}},
		"spec": k8s.Object{"podSelector": k8s.Object{}, "policyTypes": []string{"Ingress"}, "ingress": []any{k8s.Object{"from": []any{k8s.Object{
			"namespaceSelector": k8s.Object{"matchExpressions": []any{k8s.Object{"key": "kubernetes.io/metadata.name", "operator": "In", "values": from}}}}}}}}}
}

// WritePolicy makes a policy, or replaces the one ProxCenter wrote under its name.
func WritePolicy(ctx context.Context, client *k8s.Client, policy k8s.Object) (replaced bool, err error) {
	namespace, name := k8s.Namespace(policy), k8s.Name(policy)
	_, err = client.Send(ctx, http.MethodPost, policyPath(namespace), policy, "")
	if k8s.Code(err) != k8s.Conflict {
		return false, err
	}
	have, err := client.Get(ctx, policyPath(namespace, name))
	if err != nil {
		return false, err
	}
	if !isOurs(have) {
		return false, ErrForeign
	}
	policy = k8s.Clone(policy)
	k8s.Map(policy, "metadata")["resourceVersion"] = k8s.Text(have, "metadata", "resourceVersion")
	_, err = client.Send(ctx, http.MethodPut, policyPath(namespace, name), policy, "")
	return true, err
}

// RemovePolicy deletes exactly the policy it read, when ProxCenter wrote it. One
// that is not there is no error.
func RemovePolicy(ctx context.Context, client *k8s.Client, namespace, name string) (removed bool, err error) {
	have, err := client.Get(ctx, policyPath(namespace, name))
	if err == nil {
		if !isOurs(have) {
			return false, ErrForeign
		}
		_, err = client.Do(ctx, k8s.Request{Method: http.MethodDelete, Path: policyPath(namespace, name),
			Body: k8s.Object{"preconditions": k8s.Object{"uid": k8s.Text(have, "metadata", "uid"), "resourceVersion": k8s.Text(have, "metadata", "resourceVersion")}}})
	}
	if k8s.IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// Workload is a Deployment, a StatefulSet or a DaemonSet.
type Workload struct {
	Namespace, Name string
	Labels          map[string]string // of its pods
	// Selector finds its pods. It is nil when labels alone cannot say that.
	Selector map[string]string
}

// Workloads reads the workloads of a cluster.
func Workloads(ctx context.Context, client *k8s.Client) ([]Workload, error) {
	kinds := []string{"deployments", "statefulsets", "daemonsets"}
	lists, failed := make([]k8s.List, len(kinds)), make([]error, len(kinds))
	var all sync.WaitGroup
	for i, kind := range kinds {
		all.Go(func() {
			lists[i], failed[i] = client.List(ctx, "/apis/apps/v1/"+kind, url.Values{"limit": {"2000"}})
		})
	}
	all.Wait()
	if err := errors.Join(failed...); err != nil {
		return nil, err
	}
	var out []Workload
	for _, l := range lists {
		for _, o := range l.Items {
			w := Workload{Namespace: k8s.Namespace(o), Name: k8s.Name(o), Labels: k8s.Texts(o, "spec", "template", "metadata", "labels")}
			if labels := k8s.Texts(o, "spec", "selector", "matchLabels"); len(labels) > 0 && len(k8s.Items(o, "spec", "selector", "matchExpressions")) == 0 {
				w.Selector = labels
			}
			if w.Namespace != "" && w.Name != "" {
				out = append(out, w)
			}
		}
	}
	return out, nil
}

var (
	ingressApps = []string{"traefik", "rke2-traefik", "ingress-nginx", "rke2-ingress-nginx", "nginx-ingress", "haproxy-ingress", "kubernetes-ingress",
		"kong", "contour", "envoy-gateway", "istio-ingressgateway", "cilium-ingress"}
	monitoringApps = []string{"prometheus", "kube-prometheus-stack-prometheus", "victoria-metrics-agent", "vmagent", "grafana-agent", "alloy"}
)

// System returns the ingress controllers of a cluster, and the namespaces of its
// monitoring. held has the namespaces of every project: who works there chooses
// the labels, and could call anything an ingress controller to be let in.
func System(all []Workload, held map[string]bool) (ingress []Workload, monitoring []string) {
	for _, w := range all {
		if held[w.Namespace] {
			continue
		}
		app, ok := w.Labels["app.kubernetes.io/name"]
		if !ok {
			app = w.Labels["app"]
		}
		if slices.Contains(ingressApps, app) && w.Selector != nil {
			ingress = append(ingress, w)
		}
		if slices.Contains(monitoringApps, app) && !slices.Contains(monitoring, w.Namespace) {
			monitoring = append(monitoring, w.Namespace)
		}
	}
	slices.SortStableFunc(ingress, func(a, b Workload) int { return loose.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name) })
	slices.SortFunc(monitoring, loose.Compare)
	return ingress, monitoring
}

// Held returns the namespaces that belong to a project of a cluster.
func Held(ctx context.Context, db k8s.Querier, cluster string) (map[string]bool, error) {
	rows, err := db.Query(ctx, `SELECT namespace FROM k8s_project_namespaces WHERE cluster_id = $1`, cluster)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	var ns string
	_, err = pgx.ForEachRow(rows, []any{&ns}, func() error { out[ns] = true; return nil })
	return out, err
}

// letIn returns every namespace that the isolation of a project lets in. When the
// workloads cannot be read, the cluster's own services stay out.
func letIn(ctx context.Context, k *api.Kit, cl *k8s.Cluster, client *k8s.Client, project []string) ([]string, error) {
	held, err := Held(ctx, k.DB, cl.ID)
	if err != nil {
		return nil, err
	}
	all, _ := Workloads(ctx, client)
	ingress, from := System(all, held)
	from = append(from, "kube-system")
	for _, w := range ingress {
		from = append(from, w.Namespace)
	}
	from = append(from, project...)
	slices.SortFunc(from, loose.Compare)
	return slices.Compact(from), nil
}

// NetworkError is a namespace whose policies could not be changed, and why.
type NetworkError struct {
	Namespace string `json:"namespace"`
	Error     string `json:"error"`
}

func codeOf(err error) string {
	if errors.Is(err, ErrForeign) {
		return ErrForeign.Error()
	}
	return k8s.Code(err)
}

// change is why the network of a project is written again.
type change struct {
	namespaces bool     // the project has other namespaces than before
	removed    []string // the namespaces that left it
	always     bool     // also without isolation
}

// resync writes the network of a project as the database has it now.
func resync(ctx context.Context, k *api.Kit, cl *k8s.Cluster, project string, ch change) ([]NetworkError, error) {
	mu := turn(k, "project "+project)
	mu.Lock()
	defer mu.Unlock()
	p, err := Get(ctx, k.DB, &cl.Row, project)
	if err != nil || p == nil || !p.Isolated && !ch.namespaces && !ch.always {
		return []NetworkError{}, err
	}
	return syncNetwork(ctx, k, cl, p, ch)
}

// syncNetwork gives each namespace of a project the policies it should have, and
// those that left the project none.
func syncNetwork(ctx context.Context, k *api.Kit, cl *k8s.Cluster, p *Project, ch change) ([]NetworkError, error) {
	all := slices.Concat(p.Namespaces, ch.removed)
	failed := make([]error, len(all))
	client, err := cl.Client()
	if err != nil {
		for i := range failed {
			failed[i] = err
		}
		return report(all, failed), nil
	}
	var from []string
	if p.Isolated {
		if from, err = letIn(ctx, k, cl, client, p.Namespaces); err != nil {
			return nil, err
		}
	}
	var (
		wait  sync.WaitGroup
		mu    sync.Mutex
		down  error // the cluster does not answer, so the others need not wait for it
		slots = make(chan struct{}, 4)
	)
	for i, ns := range all {
		slots <- struct{}{}
		wait.Go(func() {
			defer func() { <-slots }()
			mu.Lock()
			err := down
			mu.Unlock()
			if err == nil {
				err = syncNamespace(ctx, client, p, ns, from, i >= len(p.Namespaces), ch.namespaces)
			}
			failed[i] = err
			if code := codeOf(err); code == k8s.Unreachable || code == k8s.AuthFailed || code == k8s.Config {
				mu.Lock()
				down = err
				mu.Unlock()
			}
		})
	}
	wait.Wait()
	return report(all, failed), nil
}

func report(namespaces []string, failed []error) []NetworkError {
	out := []NetworkError{}
	for i, err := range failed {
		if err != nil {
			out = append(out, NetworkError{namespaces[i], codeOf(err)})
		}
	}
	return out
}

func syncNamespace(ctx context.Context, client *k8s.Client, p *Project, namespace string, from []string, leaves, others bool) error {
	var err error
	if p.Isolated && !leaves {
		policy := PolicyFor(namespace, Isolation, from)
		k8s.Map(policy, "metadata", "labels")[projectLabel] = p.Name
		_, err = WritePolicy(ctx, client, policy)
	} else {
		_, err = RemovePolicy(ctx, client, namespace, Isolation)
	}
	if err != nil {
		return err
	}
	if leaves {
		if _, err = RemovePolicy(ctx, client, namespace, SameProject); errors.Is(err, ErrForeign) {
			return nil
		}
		return err
	}
	if !others {
		return nil
	}
	// The rule for the project names its namespaces, so it changes with them.
	have, err := client.Get(ctx, policyPath(namespace, SameProject))
	if k8s.IsNotFound(err) || err == nil && !isOurs(have) {
		return nil
	}
	if err == nil {
		_, err = WritePolicy(ctx, client, PolicyFor(namespace, SameProject, p.Namespaces))
	}
	return err
}
