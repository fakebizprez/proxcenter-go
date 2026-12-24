// Package k8skyverno shows the admission rules of a Kubernetes cluster, which
// Kyverno judges, and what breaks them, and lets people set ProxCenter's own.
package k8skyverno

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/k8sinfra"
	"github.com/fakebizprez/proxcenter-go/backend/k8spolicies"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const kind = "kubernetesPolicies" // in the audit log

// Register adds the routes.
func Register(k *api.Kit) {
	const policies = "/api/v1/k8s/clusters/{id}/policies"
	k.Path(policies, map[string]api.Route{
		"GET": {Do: show},
		"PUT": {Do: save, Audit: &audit.Route{Category: "k8s", ResourceType: kind, ResourceParam: "id"}},
	})
	k.Path(policies+"/violations", map[string]api.Route{"GET": {Do: showViolations}})
}

// policy is a policy as the cluster has it.
type policy struct {
	Name    string   `json:"name"`
	Ready   *bool    `json:"ready"` // Kyverno took it
	Message string   `json:"message,omitempty"`
	Actions []string `json:"actions"`
}

func policyOf(o any) policy {
	status := k8s.Map(o, "status", "conditionStatus")
	conditions, ok := k8s.At(status, "conditions").([]any)
	if !ok {
		conditions = k8s.Items(o, "status", "conditions")
	}
	p := policy{Name: k8s.Name(o), Actions: k8s.Strings(o, "spec", "validationActions")}
	i := slices.IndexFunc(conditions, func(c any) bool { return k8s.Text(c, "status") == "False" })
	if ready, ok := status["ready"].(bool); ok {
		p.Ready = &ready
	} else if len(conditions) > 0 {
		p.Ready = new(i < 0)
	}
	if i >= 0 {
		p.Message = k8s.Cut(k8s.String(conditions[i], "message"), 500)
	}
	return p
}

type listing struct {
	Ours      map[string]policy `json:"ours"`     // by rule
	External  []policy          `json:"external"` // of others, never changed here
	Truncated bool              `json:"truncated"`
}

func policies(ctx context.Context, client *k8s.Client) (l listing, err error) {
	l = listing{Ours: map[string]policy{}, External: []policy{}}
	list, err := client.List(ctx, k8spolicies.Path, map[string][]string{"limit": {"500"}})
	if err != nil {
		return l, err
	}
	l.Truncated = list.More
	for _, o := range list.Items {
		if rule := k8spolicies.RuleOf(o); rule != "" {
			l.Ours[rule] = policyOf(o)
		} else {
			l.External = append(l.External, policyOf(o))
		}
	}
	slices.SortStableFunc(l.External, func(a, b policy) int { return strings.Compare(a.Name, b.Name) })
	return l, nil
}

type brick struct {
	Status   string  `json:"status"`
	Version  *string `json:"version"`
	Replicas float64 `json:"replicas"`
	Mirror   any     `json:"mirror"`
}

func show(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	client, err := cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	bricks, err := k8sinfra.Bricks(c.Context(), c.DB, &cl.Row)
	if err != nil {
		return err
	}
	var installed *brick
	for _, b := range bricks {
		if b.Brick == "kyverno" {
			var options map[string]any
			_ = json.Unmarshal(b.Options, &options) // it may be null
			installed = &brick{b.Status, b.Version, 1, options["mirror"]}
			if n, ok := options["replicas"].(float64); ok {
				installed.Replicas = n
			}
		}
	}
	settings, err := k8spolicies.Load(c.Context(), c.DB, &cl.Row)
	if err != nil {
		return err
	}
	listed, err := policies(c.Context(), client)
	if err != nil && !k8s.IsNotFound(err) {
		return k8s.Refuse(err)
	}
	presence := "absent"
	counts, total := map[string]int{}, 0
	var unread *string
	if err == nil {
		presence = "foreign"
		if installed != nil && installed.Status == "installed" {
			presence = "proxcenter"
		}
		v, err := violations(c, cl, client, k8s.Scope{All: true})
		if err != nil {
			unread = new(k8s.Code(err))
		}
		counts, total = v.byRule(), len(v.Violations)
	}
	c.W.Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusOK, map[string]any{
		"presence": presence, "brick": installed, "settings": settings, "exposure": exposure(cl), "policies": listed, "counts": counts, "violationCount": total,
		"reportsError": unread, "canManage": presence == "proxcenter" && k8s.Can(c, k8s.Manage, cl.ID) == nil,
	})
}

func exposure(cl *k8s.Cluster) k8spolicies.Exposure {
	return k8spolicies.Exposure{NodePort: cl.MemberNodePort, LoadBalancer: cl.MemberLoadBalancer}
}

// save writes the rules to the cluster, and then keeps them.
func save(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	want, ok := k8spolicies.Parse(k8s.Body(c))
	if !ok {
		return api.Refuse(http.StatusBadRequest, "invalid_request")
	}
	installed, _, err := k8spolicies.Engine(c.Context(), c.DB, &cl.Row)
	if err != nil {
		return err
	}
	if !installed {
		return api.Refuse(http.StatusConflict, "kyverno_not_installed")
	}
	before, err := k8spolicies.Load(c.Context(), c.DB, &cl.Row)
	if err != nil {
		return err
	}
	changed, rules := []string{}, map[string]k8spolicies.Rule{}
	for _, id := range k8spolicies.Rules {
		if !reflect.DeepEqual(before.Rules[id], want.Rules[id]) {
			changed, rules[id] = append(changed, id), want.Rules[id]
		}
	}
	entry := audit.Entry{Action: "update", Category: "k8s", ResourceType: kind, ResourceID: cl.ID, ResourceName: cl.Name, Status: audit.Success}
	applied, removed, err := k8spolicies.Apply(c.Context(), c.Kit, cl, want, c.Caller.UserID, exposure(cl))
	remember(c.Kit).Forget(cl.ID) // the reports change with the policies
	var refused *k8spolicies.Refused
	if errors.As(err, &refused) {
		entry.Status, entry.Details = audit.Failure, map[string]any{"error": refused.Code, "changed": changed}
		answer := map[string]string{"error": refused.Code}
		for key, value := range map[string]string{"rule": refused.Rule, "missing": refused.Missing, "errorCode": k8s.Code(refused.Err)} {
			if value != "" {
				answer[key] = value
			}
		}
		if refused.Rule != "" {
			entry.Details["rule"] = refused.Rule
		}
		if err := k8s.Record(c, entry); err != nil {
			return err
		}
		status := map[string]int{"incomplete": http.StatusBadRequest, "cluster": http.StatusBadGateway}[refused.Code]
		return c.JSON(cmp.Or(status, http.StatusConflict), answer)
	}
	if err != nil {
		return err
	}
	applied, removed = append([]string{}, applied...), append([]string{}, removed...) // never null
	entry.Details = map[string]any{"changed": changed, "rules": rules, "failClosed": want.FailClosed, "applied": applied, "removed": removed}
	if err := k8s.Record(c, entry); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"applied": applied, "removed": removed})
}

// violation is what a report says about one resource and one rule of a policy that
// it did not pass.
type violation struct {
	Policy    string    `json:"policy"`
	Rule      *string   `json:"rule"` // of ProxCenter
	Result    string    `json:"result"`
	Message   string    `json:"message"`
	Namespace string    `json:"namespace"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Version   string    `json:"apiVersion"`
	At        *web.Time `json:"at,omitempty"`
}

type view struct {
	Violations []violation `json:"violations"`
	Truncated  bool        `json:"truncated"`
	At         web.Time    `json:"readAt"`
}

func violationsOf(report any) (out []violation) {
	results := k8s.Items(report, "results")
	about := k8s.At(report, "scope")
	if k8s.Map(about) == nil {
		for _, r := range results {
			if of := k8s.Items(r, "resources"); len(of) > 0 {
				about = of[0]
				break
			}
		}
	}
	if k8s.Map(about) == nil {
		return nil
	}
	for _, r := range results {
		result, name := k8s.Text(r, "result"), k8s.Text(r, "policy")
		if result != "fail" && result != "warn" && result != "error" {
			continue
		}
		v := violation{Policy: name, Result: result, Message: k8s.Cut(k8s.Text(r, "message"), 1000), Namespace: cmp.Or(k8s.Text(about, "namespace"), k8s.Namespace(report)),
			Kind: k8s.Text(about, "kind"), Name: k8s.Text(about, "name"), Version: k8s.Text(about, "apiVersion")}
		if rule, ok := strings.CutPrefix(name, "pxc-"); ok && slices.Contains(k8spolicies.Rules, rule) {
			v.Rule = &rule
		}
		if at, err := json.Number(k8s.String(r, "timestamp", "seconds")).Float64(); err == nil && at > 0 {
			v.At = &web.Time{Time: time.UnixMilli(int64(at * 1000))}
		}
		out = append(out, v)
	}
	return out
}

// byRule counts the resources that break each of ProxCenter's rules.
func (v view) byRule() map[string]int {
	counts, seen := map[string]int{}, map[string]bool{}
	for _, one := range v.Violations {
		if one.Rule == nil {
			continue
		}
		if key := strings.Join([]string{*one.Rule, one.Namespace, one.Kind, one.Name}, "/"); !seen[key] {
			seen[key] = true
			counts[*one.Rule]++
		}
	}
	return counts
}

func remember(k *api.Kit) *k8sfind.Cache[view] {
	return api.Shared(k, func() *k8sfind.Cache[view] { return &k8sfind.Cache[view]{} })
}

// violations reads the reports of the namespaces in a scope, and those about the
// cluster for who sees all of it. It keeps them for a minute.
func violations(c *api.Call, cl *k8s.Cluster, client *k8s.Client, scope k8s.Scope) (view, error) {
	const reports = "/apis/wgpolicyk8s.io/v1alpha2"
	paths, key := []string{reports + "/policyreports", reports + "/clusterpolicyreports"}, cl.ID+":"+strconv.Itoa(cl.Version)+":"
	if !scope.All {
		paths = nil
		for _, ns := range scope.Namespaces() {
			paths = append(paths, k8s.Path(reports, "namespaces", ns, "policyreports"))
			key += "," + ns
		}
	}
	if known, ok := remember(c.Kit).Get(key); ok {
		return known, nil
	}
	lists, failed := make([]k8s.List, len(paths)), make([]error, len(paths))
	k8sfind.Each(len(paths), 4, func(i int) {
		lists[i], failed[i] = client.List(c.Context(), paths[i], map[string][]string{"limit": {"2000"}})
	})
	v := view{Violations: []violation{}, At: web.Time{Time: time.Now()}}
	for i, l := range lists {
		if k8s.IsNotFound(failed[i]) { // Kyverno is not there, or still starts
			return view{Violations: []violation{}, At: v.At}, nil
		}
		if failed[i] != nil {
			return v, failed[i]
		}
		v.Truncated = v.Truncated || l.More
		for _, report := range l.Items {
			if scope.All || scope.Has(k8s.Namespace(report)) {
				v.Violations = append(v.Violations, violationsOf(report)...)
			}
		}
	}
	slices.SortStableFunc(v.Violations, func(a, b violation) int {
		return cmp.Or(strings.Compare(a.Policy, b.Policy), strings.Compare(a.Namespace, b.Namespace), strings.Compare(a.Kind, b.Kind), strings.Compare(a.Name, b.Name))
	})
	remember(c.Kit).Put(key, v, time.Minute)
	return v, nil
}

func showViolations(c *api.Call) error {
	cl, scope, err := k8s.OpenScoped(c, k8s.View)
	if err != nil {
		return err
	}
	client, err := cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	v, err := violations(c, cl, client, scope)
	if err != nil {
		return k8s.Refuse(err)
	}
	c.W.Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusOK, struct {
		view
		Scope string `json:"scope"`
	}{v, map[bool]string{true: "cluster", false: "projects"}[scope.All]})
}
