package k8snetwork

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/k8spolicies"
	"github.com/fakebizprez/proxcenter-go/backend/k8sprojects"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const (
	auditKind = "kubernetesNetworkPolicy"
	most      = 2000 // policies in one list
)

// Register adds the routes.
func Register(k *api.Kit) {
	const cluster = "/api/v1/k8s/clusters/{id}"
	audited := &audit.Route{Category: "k8s", ResourceType: auditKind}
	k.Path(cluster+"/policies/network", map[string]api.Route{"GET": {Do: show}, "POST": {Do: write, Audit: audited}, "DELETE": {Do: remove, Audit: audited}})
	k.Path(cluster+"/traffic", map[string]api.Route{"GET": {Do: showTraffic, Token: "k8s-traffic"}})
	k.Path(cluster+"/traffic/policy", map[string]api.Route{
		"GET":    {Do: suggest, Token: "k8s-traffic-policy"},
		"POST":   {Do: applySuggestion, Token: "k8s-traffic-policy-apply", Audit: audited},
		"DELETE": {Do: removeSuggested, Token: "k8s-traffic-policy-remove", Audit: audited},
	})
}

// memory keeps what is read again and again while someone looks at the traffic.
// It is dropped when ProxCenter changes a policy.
type memory struct {
	workloads k8sfind.Cache[read[[]k8sprojects.Workload]]
	policies  k8sfind.Cache[read[[]policy]]
	graphs    k8sfind.Cache[*graph]
}

// read is what was read, or that it cannot be.
type read[T any] struct {
	value T
	ok    bool
}

func remember(k *api.Kit) *memory { return api.Shared(k, func() *memory { return &memory{} }) }

// changed forgets what is known of a cluster after a change, unless the cluster
// said that it did nothing.
func (m *memory) changed(cluster string, err error) {
	if err != nil && codeOf(err) != k8s.Unreachable {
		return
	}
	m.workloads.Forget(cluster)
	m.policies.Forget(cluster)
	m.graphs.Forget(cluster)
}

func keyOf(cl *k8s.Cluster) string { return cl.ID + ":" + strconv.Itoa(cl.Version) }

// workloads returns the workloads of a cluster. ok is false when they cannot be
// read.
func workloads(ctx context.Context, k *api.Kit, cl *k8s.Cluster, client *k8s.Client) ([]k8sprojects.Workload, bool) {
	m := remember(k)
	known, there := m.workloads.Get(keyOf(cl))
	if !there {
		all, err := k8sprojects.Workloads(ctx, client)
		known = read[[]k8sprojects.Workload]{all, err == nil}
		if ctx.Err() == nil {
			m.workloads.Put(keyOf(cl), known, time.Minute)
		}
	}
	return known.value, known.ok
}

// raw is a policy as the cluster has it.
type raw struct {
	kind   string
	object any
}

// readPolicies reads the policies of a cluster, or of one namespace.
func readPolicies(ctx context.Context, k *api.Kit, cl *k8s.Cluster, client *k8s.Client, namespace string) (all []raw, more bool, err error) {
	groups, err := k8sfind.Groups(ctx, k, cl)
	if err != nil {
		return nil, false, err
	}
	of := func(group, plural string) string {
		if namespace == "" {
			return group + "/" + plural
		}
		return k8s.Path(group, "namespaces", namespace, plural)
	}
	kinds := []raw{{networkPolicy, of("/apis/networking.k8s.io/v1", "networkpolicies")}}
	if version := groups["cilium.io"]; version != "" {
		group := k8s.Path("/apis", "cilium.io", version)
		kinds = append(kinds, raw{ciliumPolicy, of(group, "ciliumnetworkpolicies")})
		if namespace == "" {
			kinds = append(kinds, raw{ciliumCluster, group + "/ciliumclusterwidenetworkpolicies"})
		}
	}
	lists, failed := make([]k8s.List, len(kinds)), make([]error, len(kinds))
	k8sfind.Each(len(kinds), len(kinds), func(i int) {
		lists[i], failed[i] = client.List(ctx, kinds[i].object.(string), map[string][]string{"limit": {strconv.Itoa(most)}})
	})
	if err := cmp.Or(failed...); err != nil {
		return nil, false, err
	}
	for i, l := range lists {
		more = more || len(l.Items) >= most
		for _, o := range l.Items {
			all = append(all, raw{kinds[i].kind, o})
		}
	}
	return all, more, nil
}

func filtering(all []raw) []policy {
	out := []policy{}
	for _, r := range all {
		out = append(out, policiesOf(r.kind, r.object)...)
	}
	return out
}

type protection struct {
	Total     int `json:"total"`
	Protected int `json:"protected"`
}

type policyRow struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Origin    string `json:"origin"` // isolation, proxcenter, external or cilium
	Ingress   bool   `json:"ingress"`
	Egress    bool   `json:"egress"`
	Removable bool   `json:"removable"`
}

type projectOf struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Isolated bool   `json:"isolation"`
}

type namespaceRow struct {
	Name      string            `json:"name"`
	Labels    map[string]string `json:"labels"`
	Project   *projectOf        `json:"project"`
	State     string            `json:"state"`
	Isolation *string           `json:"isolation"` // how the policy of the project's isolation is
	Apps      *protection       `json:"apps"`      // nil when the workloads cannot be read
	Policies  []policyRow       `json:"policies"`
}

type controller struct {
	Namespace string `json:"namespace"`
	Workload  string `json:"workload,omitempty"`
}

type systemView struct {
	Namespaces []string     `json:"namespaces"`
	Ingress    []controller `json:"ingress"`
}

type network struct {
	Namespaces []namespaceRow `json:"namespaces"`
	Isolating  []policy       `json:"isolating"`
	System     systemView     `json:"system"`
	Editable   []string       `json:"editable"`
	Reapply    []string       `json:"reapply"` // projects whose isolation the caller may write again
	Guarded    bool           `json:"guardedByKyverno"`
	Truncated  bool           `json:"truncated"`
	Scope      string         `json:"scope"`
}

// writer says where a caller writes rules: in the namespaces of a cluster with the
// right to manage it, or in those of the projects they own.
func writer(c *api.Call, cluster string) (k8s.Scope, error) {
	var refused *api.Refusal
	err := k8s.Can(c, k8s.Manage, cluster)
	if err == nil {
		return k8s.Scope{All: true}, nil
	}
	if !errors.As(err, &refused) {
		return k8s.Scope{}, err
	}
	scope, err := k8s.ScopeOf(c, k8s.Namespaces, cluster)
	if errors.As(err, &refused) {
		return k8s.Scope{}, nil
	}
	return scope, err
}

// show reads the namespaces the caller sees, and how each filters what comes in.
func show(c *api.Call) error {
	cl, scope, err := k8s.OpenScoped(c, k8s.View)
	if err != nil {
		return err
	}
	client, err := cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	projects, err := k8sprojects.List(c.Context(), c.DB, &cl.Row)
	if err != nil {
		return err
	}
	if !scope.All {
		projects = slices.DeleteFunc(projects, func(p k8sprojects.Project) bool { return !scope.HasProject(p.ID) })
	}
	may, err := writer(c, cl.ID)
	if err != nil {
		return err
	}
	guarded, err := guards(c, cl)
	if err != nil {
		return err
	}
	held, err := k8sprojects.Held(c.Context(), c.DB, cl.ID)
	if err != nil {
		return err
	}
	spaces, policies, more, err := readNetwork(c, cl, client, scope)
	if err != nil {
		return k8s.Refuse(err)
	}
	all, known := workloads(c.Context(), c.Kit, cl, client)
	ingress, monitoring := k8sprojects.System(all, held)

	isolating := filtering(policies)
	out := network{Namespaces: []namespaceRow{}, Isolating: []policy{}, System: systemView{letIn(ingress, monitoring), []controller{}}, Editable: []string{}, Reapply: []string{}, Guarded: guarded, Truncated: more, Scope: "projects"}
	if scope.All {
		out.Scope = "cluster"
	}
	for _, w := range ingress {
		one := controller{Namespace: w.Namespace}
		if scope.All { // a member is not told what runs outside their projects
			one.Workload = w.Name
		}
		out.System.Ingress = append(out.System.Ingress, one)
	}
	for _, o := range spaces {
		row := namespaceRow{Name: k8s.Name(o), Labels: k8s.Texts(o, "metadata", "labels"), State: stateOf(k8s.Name(o), isolating), Policies: []policyRow{}}
		if row.Labels == nil {
			row.Labels = map[string]string{}
		}
		var isolation any
		for _, r := range policies {
			if k8s.Namespace(r.object) != row.Name {
				continue
			}
			if r.kind == networkPolicy && k8s.Name(r.object) == k8sprojects.Isolation {
				isolation = r.object
			}
			row.Policies = append(row.Policies, rowOf(r))
		}
		slices.SortStableFunc(row.Policies, func(a, b policyRow) int { return loose.Compare(a.Name, b.Name) })
		if i := slices.IndexFunc(projects, func(p k8sprojects.Project) bool { return slices.Contains(p.Namespaces, row.Name) }); i >= 0 {
			p := projects[i]
			row.Project = &projectOf{p.ID, p.Name, p.Isolated}
			if p.Isolated {
				row.Isolation = new(drift(isolation, slices.Concat(p.Namespaces, out.System.Namespaces)))
			}
		}
		if known {
			row.Apps = protectionOf(row.Name, all, isolating)
		}
		if (may.All || may.Has(row.Name)) && !slices.Contains(k8sprojects.Protected, row.Name) {
			out.Editable = append(out.Editable, row.Name)
		}
		out.Namespaces = append(out.Namespaces, row)
	}
	for _, p := range projects {
		if p.Isolated && (may.All || may.HasProject(p.ID)) {
			out.Reapply = append(out.Reapply, p.ID)
		}
	}
	for _, p := range isolating {
		// One for the whole cluster is for a member only when it is about their pods.
		if p.Namespace == nil && scope.All || slices.ContainsFunc(out.Namespaces, func(n namespaceRow) bool { return p.reaches(n.Name) }) {
			out.Isolating = append(out.Isolating, p)
		}
	}
	c.W.Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusOK, out)
}

// guards reports whether Kyverno keeps everyone but ProxCenter from changing the
// policies of an isolation.
func guards(c *api.Call, cl *k8s.Cluster) (bool, error) {
	installed, _, err := k8spolicies.Engine(c.Context(), c.DB, &cl.Row)
	if err != nil || !installed {
		return false, err
	}
	s, err := k8spolicies.Load(c.Context(), c.DB, &cl.Row)
	r := s.Rules["protect-proxcenter-objects"]
	return r.Enabled && r.Mode == k8spolicies.Enforce, err
}

// readNetwork reads the namespaces in a scope and the policies in them. For a
// member it reads each namespace on its own.
func readNetwork(c *api.Call, cl *k8s.Cluster, client *k8s.Client, scope k8s.Scope) (spaces []any, policies []raw, more bool, err error) {
	if scope.All {
		var list k8s.List
		err = k8sfind.All(
			func() (err error) {
				list, err = client.List(c.Context(), "/api/v1/namespaces", map[string][]string{"limit": {strconv.Itoa(most)}})
				return err
			},
			func() (err error) {
				policies, more, err = readPolicies(c.Context(), c.Kit, cl, client, "")
				return err
			})
		spaces = list.Items
		more = more || len(spaces) >= most
	} else {
		names := scope.Namespaces()
		found, theirs, cut, failed := make([]any, len(names)), make([][]raw, len(names)), make([]bool, len(names)), make([]error, 2*len(names))
		k8sfind.Each(2*len(names), 8, func(i int) {
			ns := names[i/2]
			if i%2 == 1 {
				theirs[i/2], cut[i/2], failed[i] = readPolicies(c.Context(), c.Kit, cl, client, ns)
				return
			}
			o, err := client.Get(c.Context(), k8s.Path("/api/v1/namespaces", ns))
			if err == nil {
				found[i/2] = o
			} else if !k8s.IsNotFound(err) {
				failed[i] = err
			}
		})
		err = cmp.Or(failed...)
		for i := range names {
			policies, more = append(policies, theirs[i]...), more || cut[i]
			if found[i] != nil {
				spaces = append(spaces, found[i])
			}
		}
	}
	slices.SortFunc(spaces, func(a, b any) int { return loose.Compare(k8s.Name(a), k8s.Name(b)) })
	return spaces, policies, more, err
}

func rowOf(r raw) policyRow {
	row := policyRow{Name: k8s.Name(r.object), Kind: r.kind, Origin: "cilium"}
	if r.kind == networkPolicy {
		switch {
		case k8s.Text(r.object, "metadata", "labels", managedLabel) != managed:
			row.Origin = "external"
		case row.Name == k8sprojects.Isolation:
			row.Origin = "isolation"
		default:
			row.Origin, row.Removable = "proxcenter", isPreset(row.Name)
		}
	}
	for _, p := range policiesOf(r.kind, r.object) {
		row.Ingress, row.Egress = row.Ingress || p.Ingress, row.Egress || p.Egress
	}
	return row
}

// letIn returns the namespaces that an isolated project still lets in.
func letIn(ingress []k8sprojects.Workload, monitoring []string) []string {
	out := append([]string{"kube-system"}, monitoring...)
	for _, w := range ingress {
		out = append(out, w.Namespace)
	}
	slices.SortFunc(out, loose.Compare)
	return slices.Compact(out)
}

func protectionOf(namespace string, all []k8sprojects.Workload, policies []policy) *protection {
	out := protection{}
	for _, w := range all {
		if w.Namespace == namespace {
			out.Total++
			if len(isolationOf(namespace, w.Labels, policies).Ingress) > 0 {
				out.Protected++
			}
		}
	}
	return &out
}

// drift compares the policy of an isolation with the one ProxCenter would write.
func drift(found any, from []string) string {
	spec := k8s.Map(found, "spec")
	rules := k8s.Items(spec, "ingress")
	switch {
	case found == nil:
		return "missing"
	case k8s.Text(found, "metadata", "labels", managedLabel) != managed:
		return "foreign"
	case !empty(spec["podSelector"]), !slices.Equal(k8s.Strings(spec, "policyTypes"), []string{"Ingress"}), len(k8s.Items(spec, "egress")) > 0, len(rules) != 1:
		return "changed"
	}
	peers := k8s.Items(rules[0], "from")
	if len(k8s.Items(rules[0], "ports")) > 0 || len(peers) != 1 || k8s.At(peers[0], "ipBlock") != nil || k8s.At(peers[0], "podSelector") != nil {
		return "changed"
	}
	names := k8s.Items(peers[0], "namespaceSelector", "matchExpressions")
	if len(k8s.Map(peers[0], "namespaceSelector", "matchLabels")) > 0 || len(names) != 1 || k8s.Text(names[0], "key") != namespaceLabel || k8s.Text(names[0], "operator") != "In" {
		return "changed"
	}
	have, want := k8s.Strings(names[0], "values"), slices.Clone(from)
	slices.Sort(have)
	slices.Sort(want)
	if !slices.Equal(slices.Compact(have), slices.Compact(want)) {
		return "changed"
	}
	return "ok"
}

// empty reports whether a selector takes everything.
func empty(v any) bool {
	return v == nil || k8s.Map(v) != nil && len(k8s.Map(v, "matchLabels")) == 0 && len(k8s.Items(v, "matchExpressions")) == 0
}

// target returns the namespace of a change. Who may only look at the cluster is
// told that they may not write, and nothing about the namespace.
func target(c *api.Call) (cl *k8s.Cluster, body k8s.Object, namespace string, err error) {
	cl, _, err = k8s.OpenScoped(c, k8s.View)
	if err != nil {
		return nil, nil, "", err
	}
	may, err := writer(c, cl.ID)
	if err != nil {
		return nil, nil, "", err
	}
	body = k8s.Body(c)
	namespace, _ = body["namespace"].(string)
	switch {
	case !k8s.ValidNamespace(namespace):
		err = api.Refuse(http.StatusBadRequest, "invalid_name")
	case !may.Has(namespace):
		err = k8s.Denied(k8s.Namespaces)
	case slices.Contains(k8sprojects.Protected, namespace):
		err = api.Refuse(http.StatusConflict, "protected")
	}
	return cl, body, namespace, err
}

// codeOf returns the code of a change that failed.
func codeOf(err error) string {
	if errors.Is(err, k8sprojects.ErrForeign) {
		return k8sprojects.ErrForeign.Error()
	}
	return k8s.Code(err)
}

func refuse(code string) error {
	status := map[string]int{"foreign_policy": http.StatusConflict, "not_in_project": http.StatusConflict, "no_ingress_controller": http.StatusConflict, k8s.Conflict: http.StatusConflict,
		k8s.NotFound: http.StatusNotFound, k8s.Forbidden: http.StatusForbidden, noSelector: http.StatusUnprocessableEntity, systemWorkload: http.StatusUnprocessableEntity}[code]
	return api.Refuse(cmp.Or(status, http.StatusBadGateway), code)
}

// write puts one of the simple rules in a namespace, or replaces it.
func write(c *api.Call) error {
	cl, body, namespace, err := target(c)
	if err != nil {
		return err
	}
	p, wrong := parsePreset(body)
	if wrong != "" {
		return api.Refuse(http.StatusBadRequest, wrong)
	}
	client, err := cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	var project []string
	var ingress []k8sprojects.Workload
	switch p.what {
	case sameProject:
		of, err := k8sprojects.Of(c.Context(), c.DB, &cl.Row, namespace)
		if err != nil {
			return err
		}
		if of != nil {
			full, err := k8sprojects.Get(c.Context(), c.DB, &cl.Row, of.ID)
			if err != nil {
				return err
			}
			if full != nil {
				project = full.Namespaces
			}
		}
	case fromIngress:
		held, err := k8sprojects.Held(c.Context(), c.DB, cl.ID)
		if err != nil {
			return err
		}
		all, _ := workloads(c.Context(), c.Kit, cl, client)
		ingress, _ = k8sprojects.System(all, held)
	}
	entry := audit.Entry{Action: "create", Category: "k8s", ResourceType: auditKind, ResourceID: cl.ID + "/" + namespace + "/" + p.name(), ResourceName: p.name(), Status: audit.Success,
		Details: map[string]any{"cluster": cl.Name, "namespace": namespace, "preset": p.what}}
	if p.cidr != "" {
		entry.Details["cidr"], entry.Details["ports"] = p.cidr, p.ports
	}
	o, code := p.policy(namespace, project, ingress)
	replaced := false
	if code == "" {
		if replaced, err = k8sprojects.WritePolicy(c.Context(), client, o); err != nil {
			code = codeOf(err)
		}
		remember(c.Kit).changed(cl.ID, err)
	}
	status := http.StatusCreated
	if replaced && code == "" {
		entry.Action, status = "update", http.StatusOK
	}
	if code != "" {
		entry.Status, entry.Details["error"] = audit.Failure, code
	}
	if err := k8s.Record(c, entry); err != nil {
		return err
	}
	if code != "" {
		return refuse(code)
	}
	return c.JSON(status, map[string]any{"name": p.name(), "replaced": replaced})
}

// remove deletes one of the simple rules.
func remove(c *api.Call) error {
	cl, body, namespace, err := target(c)
	if err != nil {
		return err
	}
	name, _ := body["name"].(string)
	if !isPreset(name) {
		return api.Refuse(http.StatusBadRequest, "not_removable")
	}
	if err := removePolicy(c, cl, namespace, name); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]string{"removed": name})
}

// removePolicy deletes a policy ProxCenter wrote, and says so in the audit log.
func removePolicy(c *api.Call, cl *k8s.Cluster, namespace, name string) error {
	entry := audit.Entry{Action: "delete", Category: "k8s", ResourceType: auditKind, ResourceID: cl.ID + "/" + namespace + "/" + name, ResourceName: name, Status: audit.Success,
		Details: map[string]any{"cluster": cl.Name, "namespace": namespace}}
	client, err := cl.Client()
	removed := false
	if err == nil {
		removed, err = k8sprojects.RemovePolicy(c.Context(), client, namespace, name)
		remember(c.Kit).changed(cl.ID, err)
	}
	code := codeOf(err)
	if err == nil && !removed {
		code = k8s.NotFound
	}
	if code != "" {
		entry.Status, entry.Details["error"] = audit.Failure, code
	}
	if err := k8s.Record(c, entry); err != nil {
		return err
	}
	if code != "" {
		return refuse(code)
	}
	return nil
}
