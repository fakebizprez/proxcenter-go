// Package k8spolicies keeps the admission rules ProxCenter offers on a cluster
// where it installed Kyverno, and writes them there. Each rule is one
// ValidatingPolicy that carries ProxCenter's label, and no other policy is ever
// touched.
//
// The routes about policies are in backend/k8skyverno. The exposure of Services by the
// members of projects needs this, because one of the rules follows it.
package k8spolicies

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// Rules are the ids of the rules, in the order they are written.
var Rules = []string{"allowed-registries", "disallow-latest", "require-resources", exposureRule, "disallow-default-namespace", "required-labels", "pod-security", protectRule}

const (
	exposureRule = "service-exposure"
	protectRule  = "protect-proxcenter-objects"
)

// Enforce refuses what breaks a rule. Audit only reports it.
const (
	Audit   = "Audit"
	Enforce = "Enforce"
)

// Rule is how one rule is set.
type Rule struct {
	Enabled bool   `json:"enabled"`
	Mode    string `json:"mode"`
	// Params depend on the rule: registries, cpuLimit, labels or level.
	Params   map[string]any `json:"params"`
	Excluded []string       `json:"excluded"` // namespaces it leaves alone, besides the system ones
}

func (r Rule) list(key string) []string { l, _ := r.Params[key].([]string); return l }

// Settings are the rules of a cluster.
type Settings struct {
	Rules map[string]Rule `json:"rules"`
	// FailClosed refuses what Kyverno could not judge.
	FailClosed bool `json:"failClosed"`
}

// Exposure is which Services the members of projects may make besides those that
// stay inside the cluster.
type Exposure struct {
	NodePort     bool `json:"nodePort"`
	LoadBalancer bool `json:"loadBalancer"`
}

// ExposureOf returns what the members of the projects of a cluster may make.
func ExposureOf(cl *k8s.Cluster) Exposure {
	return Exposure{NodePort: cl.MemberNodePort, LoadBalancer: cl.MemberLoadBalancer}
}

const mostEntries = 20

var (
	namespaceForm = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	registryForm  = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,252}[a-z0-9])?(:\d{1,5})?(/[a-z0-9]([a-z0-9._-]{0,126}[a-z0-9])?)*$`)
	labelForm     = regexp.MustCompile(`^([a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?/)?[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`)
)

// ValidRegistry reports whether a text names a registry, or a folder in one.
func ValidRegistry(s string) bool { return registryForm.MatchString(s) }

func list(v any, form *regexp.Regexp) ([]string, bool) {
	out := []string{}
	if v == nil {
		return out, true
	}
	l, ok := v.([]any)
	if !ok || len(l) > mostEntries {
		return nil, false
	}
	for _, item := range l {
		s, _ := item.(string)
		if s = strings.TrimSpace(s); !form.MatchString(s) {
			return nil, false
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, true
}

func params(rule string, given k8s.Object) (map[string]any, bool) {
	switch rule {
	case "allowed-registries":
		l, ok := list(given["registries"], registryForm)
		return map[string]any{"registries": l}, ok
	case "required-labels":
		l, ok := list(given["labels"], labelForm)
		return map[string]any{"labels": l}, ok
	case "require-resources":
		on, ok := given["cpuLimit"].(bool)
		return map[string]any{"cpuLimit": on}, ok || given["cpuLimit"] == nil
	case "pod-security":
		level, _ := given["level"].(string)
		if given["level"] == nil {
			level = "baseline"
		}
		return map[string]any{"level": level}, level == "baseline" || level == "restricted"
	}
	return map[string]any{}, true
}

// Parse reads the settings in a request or in the database. A rule that is not
// named is off. ok is false when anything is not as it should be.
func Parse(body k8s.Object) (s Settings, ok bool) {
	given := k8s.Map(body, "rules")
	closed, isBool := body["failClosed"].(bool)
	if given == nil || !isBool && body["failClosed"] != nil {
		return s, false
	}
	for id := range given {
		if !slices.Contains(Rules, id) {
			return s, false
		}
	}
	s = Settings{Rules: map[string]Rule{}, FailClosed: closed}
	for _, id := range Rules {
		r := Rule{Mode: Audit, Excluded: []string{}}
		one, named := given[id]
		if named {
			mode := k8s.Text(one, "mode")
			enabled, isBool := k8s.At(one, "enabled").(bool)
			if p := k8s.At(one, "params"); !isBool || mode != Audit && mode != Enforce || p != nil && k8s.Map(p) == nil {
				return s, false
			}
			r.Enabled, r.Mode = enabled, mode
			if id != "disallow-default-namespace" { // it is about one namespace
				if r.Excluded, ok = list(k8s.At(one, "excluded"), namespaceForm); !ok {
					return s, false
				}
			}
		}
		if r.Params, ok = params(id, k8s.Map(one, "params")); !ok {
			return s, false
		}
		s.Rules[id] = r
	}
	return s, true
}

// Load returns the settings of a cluster. All rules are off when it has none.
func Load(ctx context.Context, db k8s.Querier, cl *k8s.Row) (Settings, error) {
	var raw []byte
	var closed bool
	err := db.QueryRow(ctx, `SELECT rules, fail_closed FROM k8s_policy_settings WHERE cluster_id = $1 AND tenant_id = $2`, cl.ID, cl.Tenant).Scan(&raw, &closed)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Settings{}, err
	}
	var rules k8s.Object
	if err := json.Unmarshal(raw, &rules); err != nil || rules == nil {
		rules = k8s.Object{}
	}
	s, ok := Parse(k8s.Object{"rules": rules, "failClosed": closed})
	if !ok {
		s, _ = Parse(k8s.Object{"rules": k8s.Object{}, "failClosed": closed})
	}
	return s, nil
}

// Save stores the settings of a cluster. by is empty when a route changed them on
// the way to something else.
func Save(ctx context.Context, db k8s.Querier, cl *k8s.Row, s Settings, by string) error {
	_, err := db.Exec(ctx, `INSERT INTO k8s_policy_settings (cluster_id, tenant_id, rules, fail_closed, updated_by, updated_at) VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6)
		ON CONFLICT (cluster_id) DO UPDATE SET tenant_id = $2, rules = $3, fail_closed = $4, updated_by = NULLIF($5, ''), updated_at = $6`,
		cl.ID, cl.Tenant, s.Rules, s.FailClosed, by, time.Now().UTC())
	return err
}

// Engine returns whether ProxCenter installed Kyverno in a cluster, and how many
// replicas judge requests there.
func Engine(ctx context.Context, db k8s.Querier, cl *k8s.Row) (installed bool, replicas float64, err error) {
	var options k8s.Object
	err = db.QueryRow(ctx, `SELECT status = 'installed', options FROM k8s_infra_bricks WHERE cluster_id = $1 AND tenant_id = $2 AND brick = 'kyverno'`, cl.ID, cl.Tenant).Scan(&installed, &options)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, 1, nil
	}
	replicas, ok := options["replicas"].(float64)
	if !ok {
		replicas = 1
	}
	return installed, replicas, err
}

// ExposureState says whether the cluster itself holds the members of projects to
// their exposure: "off", Audit or Enforce.
func ExposureState(ctx context.Context, db k8s.Querier, cl *k8s.Row) (string, error) {
	installed, _, err := Engine(ctx, db, cl)
	if err != nil {
		return "", err
	}
	s, err := Load(ctx, db, cl)
	if r := s.Rules[exposureRule]; installed && r.Enabled {
		return r.Mode, err
	}
	return "off", err
}

// Refused is why settings cannot go to a cluster. Nothing was written then,
// unless the cluster itself refused one of the policies.
type Refused struct {
	Code    string // incomplete, identity_unknown, fail_closed_needs_replicas or cluster
	Rule    string
	Missing string // the list that is empty
	Err     error  // of the cluster
}

func (r *Refused) Error() string { return "policies refused: " + r.Code }

func (r *Refused) Unwrap() error { return r.Err }

// Apply writes the policies of the settings to a cluster, takes away those of
// rules that are off, and then stores the settings. It returns the rules whose
// policies it wrote and deleted.
func Apply(ctx context.Context, k *api.Kit, cl *k8s.Cluster, s Settings, by string, e Exposure) (applied, removed []string, err error) {
	_, replicas, err := Engine(ctx, k.DB, &cl.Row)
	if err != nil {
		return nil, nil, err
	}
	client, err := cl.Client()
	if err != nil {
		return nil, nil, &Refused{Code: "cluster", Err: err}
	}
	who := identity(ctx, client)
	if s.FailClosed && replicas < 3 {
		return nil, nil, &Refused{Code: "fail_closed_needs_replicas"}
	}
	for _, id := range Rules {
		r := s.Rules[id]
		if !r.Enabled {
			continue
		}
		for rule, key := range map[string]string{"allowed-registries": "registries", "required-labels": "labels"} {
			if id == rule && len(r.list(key)) == 0 {
				return nil, nil, &Refused{Code: "incomplete", Rule: id, Missing: key}
			}
		}
		if exempt(id) && who == "" {
			return nil, nil, &Refused{Code: "identity_unknown", Rule: id}
		}
	}
	if applied, removed, err = write(ctx, client, s, who, e); err != nil {
		return nil, nil, &Refused{Code: "cluster", Err: err}
	}
	return applied, removed, Save(ctx, k.DB, &cl.Row, s, by)
}

// Follow writes the rules again for another exposure of the members' Services,
// before that is stored. It does nothing, and says so, when the cluster does not
// hold them to it.
func Follow(ctx context.Context, k *api.Kit, cl *k8s.Cluster, e Exposure) (done bool, err error) {
	state, err := ExposureState(ctx, k.DB, &cl.Row)
	if err != nil || state == "off" {
		return false, err
	}
	s, err := Load(ctx, k.DB, &cl.Row)
	if err != nil {
		return false, err
	}
	_, _, err = Apply(ctx, k, cl, s, "", e)
	return true, err
}

// identity returns who ProxCenter's credential is in the cluster, or nothing when
// that cannot be told.
func identity(ctx context.Context, client *k8s.Client) string {
	const kind = "SelfSubjectReview"
	o, err := client.Send(ctx, http.MethodPost, "/apis/authentication.k8s.io/v1/selfsubjectreviews", k8s.Object{"apiVersion": "authentication.k8s.io/v1", "kind": kind}, "")
	if err != nil {
		return ""
	}
	return k8s.Text(o, "status", "userInfo", "username")
}

// Path is where a cluster keeps its policies.
const Path = "/apis/policies.kyverno.io/v1/validatingpolicies"

// RuleOf returns the rule of a policy ProxCenter wrote, or nothing.
func RuleOf(o any) string {
	labels := k8s.Texts(o, "metadata", "labels")
	rule := labels[ruleLabel]
	if labels[managedLabel] != managed || !slices.Contains(Rules, rule) || k8s.Name(o) != prefix+rule {
		return ""
	}
	return rule
}

func write(ctx context.Context, client *k8s.Client, s Settings, who string, e Exposure) (applied, removed []string, err error) {
	have, err := client.List(ctx, Path, url.Values{"limit": {"500"}})
	if err != nil {
		return nil, nil, err
	}
	for _, id := range Rules {
		if !s.Rules[id].Enabled {
			continue
		}
		if _, err := client.Do(ctx, k8s.Request{Method: http.MethodPatch, Path: k8s.Path(Path, prefix+id), Query: url.Values{"fieldManager": {managed}, "force": {"true"}},
			Body: Policy(id, s, who, e), Type: k8s.ApplyPatch}); err != nil {
			return nil, nil, err
		}
		applied = append(applied, id)
	}
	gone := map[string]bool{}
	for _, o := range have.Items {
		if id := RuleOf(o); id != "" && !s.Rules[id].Enabled {
			gone[id] = true
		}
	}
	removed = slices.Sorted(maps.Keys(gone))
	for _, id := range removed {
		if err := client.Delete(ctx, k8s.Path(Path, prefix+id)); err != nil && !k8s.IsNotFound(err) {
			return nil, nil, err
		}
	}
	return applied, removed, nil
}
