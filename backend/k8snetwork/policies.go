// Package k8snetwork shows which network policies filter the traffic of a
// Kubernetes cluster and who talks to whom in it, and writes simple policies.
//
// It replaces and deletes only policies with ProxCenter's label. What it knows of
// the traffic comes from Hubble and from Istio, whichever the cluster runs.
package k8snetwork

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const (
	managedLabel   = "app.kubernetes.io/managed-by"
	managed        = "proxcenter"
	namespaceLabel = "kubernetes.io/metadata.name" // set by the API server only

	networkPolicy = "NetworkPolicy"
	ciliumPolicy  = "CiliumNetworkPolicy"
	ciliumCluster = "CiliumClusterwideNetworkPolicy" // of no namespace
)

type requirement struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values"`
}

type selector struct {
	Labels      map[string]string `json:"matchLabels"`
	Expressions []requirement     `json:"matchExpressions"`
}

var source = regexp.MustCompile(`^(k8s|any|container|reserved|cidr|unspec):`)

// bare takes away what Cilium puts before a label to say where it is from.
func bare(key string) string { return key[len(source.FindString(key)):] }

// selectorOf reads a selector, or nil when it is not a proper one. A policy with
// such a selector is left out, because a guess could call pods protected.
func selectorOf(v any) *selector {
	s := &selector{map[string]string{}, []requirement{}}
	if v == nil {
		return s
	}
	o, ok := v.(k8s.Object)
	if !ok {
		return nil
	}
	for key, value := range k8s.Map(o, "matchLabels") {
		if s.Labels[bare(key)], ok = value.(string); !ok {
			return nil
		}
	}
	for _, e := range k8s.Items(o, "matchExpressions") {
		r := requirement{bare(k8s.Text(e, "key")), k8s.Text(e, "operator"), k8s.Strings(e, "values")}
		if _, ok := k8s.At(e, "key").(string); !ok || !slices.Contains([]string{"In", "NotIn", "Exists", "DoesNotExist"}, r.Operator) {
			return nil
		}
		s.Expressions = append(s.Expressions, r)
	}
	return s
}

// all reports whether a selector takes everything.
func (s *selector) all() bool { return len(s.Labels) == 0 && len(s.Expressions) == 0 }

func (s *selector) matches(labels map[string]string) bool {
	for key, value := range s.Labels {
		if have, ok := labels[key]; !ok || have != value {
			return false
		}
	}
	for _, r := range s.Expressions {
		value, has := labels[r.Key]
		var fits bool
		switch r.Operator {
		case "Exists":
			fits = has
		case "DoesNotExist":
			fits = !has
		case "In":
			fits = has && slices.Contains(r.Values, value)
		case "NotIn":
			fits = !has || !slices.Contains(r.Values, value)
		}
		if !fits {
			return false
		}
	}
	return true
}

// peer is someone a rule lets in.
type peer struct {
	Namespaces *selector `json:"namespaces"` // nil for the policy's own
	Pods       *selector `json:"pods"`       // nil for all
	CIDR       string    `json:"cidr,omitempty"`
}

type rule struct {
	From  []peer `json:"from"` // nil for everyone
	Ports bool   `json:"ports"`
}

// policy is one that filters what pods get or send. A policy of Cilium with
// several rules is several of these.
type policy struct {
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Namespace *string   `json:"namespace"` // nil for the whole cluster
	Selector  *selector `json:"selector"`
	Ingress   bool      `json:"ingress"`
	Egress    bool      `json:"egress"`
	Managed   bool      `json:"managed,omitempty"` // ProxCenter wrote it
	Rules     *[]rule   `json:"ingressRules,omitempty"`
}

func (p policy) full() string {
	if p.Namespace == nil {
		return p.Name
	}
	return *p.Namespace + "/" + p.Name
}

// rulesOf reads the rules of a policy for what comes in. ok is false when one is
// not a proper rule.
func rulesOf(v any) (out []rule, ok bool) {
	out = []rule{}
	if v == nil {
		return out, true
	}
	all, ok := v.([]any)
	if !ok {
		return nil, false
	}
	for _, one := range all {
		r := rule{Ports: len(k8s.Items(one, "ports")) > 0}
		from := k8s.At(one, "from")
		peers, isList := from.([]any)
		if from != nil && !isList {
			return nil, false
		}
		for _, raw := range peers {
			o, _ := raw.(k8s.Object)
			if o == nil {
				return nil, false
			}
			var p peer
			if block := o["ipBlock"]; block != nil {
				if p.CIDR, ok = k8s.At(block, "cidr").(string); !ok {
					return nil, false
				}
			} else {
				for name, into := range map[string]**selector{"namespaceSelector": &p.Namespaces, "podSelector": &p.Pods} {
					if v, there := o[name]; there {
						if *into = selectorOf(v); *into == nil {
							return nil, false
						}
					}
				}
			}
			r.From = append(r.From, p)
		}
		out = append(out, r)
	}
	return out, true
}

// policiesOf reads an object of one of the three kinds.
func policiesOf(kind string, o any) []policy {
	name, ok := k8s.At(o, "metadata", "name").(string)
	if !ok {
		return nil
	}
	p := policy{Kind: kind, Name: name}
	if kind != ciliumCluster {
		ns := k8s.Namespace(o)
		if ns == "" {
			return nil
		}
		p.Namespace = &ns
	}
	if kind == networkPolicy {
		spec := k8s.Map(o, "spec")
		if p.Selector = selectorOf(spec["podSelector"]); spec == nil || p.Selector == nil {
			return nil
		}
		types := k8s.Strings(spec, "policyTypes")
		if _, given := spec["policyTypes"].([]any); !given {
			if types = []string{"Ingress"}; spec["egress"] != nil {
				types = append(types, "Egress")
			}
		}
		p.Ingress, p.Egress, p.Managed = slices.Contains(types, "Ingress"), slices.Contains(types, "Egress"), k8s.Text(o, "metadata", "labels", managedLabel) == managed
		if p.Ingress {
			if rules, ok := rulesOf(spec["ingress"]); ok {
				p.Rules = &rules
			}
		}
		return []policy{p}
	}
	var out []policy
	for _, one := range append([]any{k8s.At(o, "spec")}, k8s.Items(o, "specs")...) {
		spec, _ := one.(k8s.Object)
		if spec["nodeSelector"] != nil || spec["endpointSelector"] == nil { // the first is about nodes, not pods
			continue
		}
		has := func(names ...string) bool {
			return slices.ContainsFunc(names, func(name string) bool { _, ok := spec[name]; return ok })
		}
		p.Selector, p.Ingress, p.Egress = selectorOf(spec["endpointSelector"]), has("ingress", "ingressDeny"), has("egress", "egressDeny")
		if p.Selector != nil && (p.Ingress || p.Egress) {
			out = append(out, p)
		}
	}
	return out
}

// isolation names the policies that filter the traffic of pods.
type isolation struct {
	Ingress []string `json:"ingress"`
	Egress  []string `json:"egress"`
	Managed []string `json:"managed,omitempty"` // those ProxCenter wrote
}

func isolationOf(namespace string, labels map[string]string, all []policy) *isolation {
	own := maps.Clone(labels)
	if own == nil {
		own = map[string]string{}
	}
	own["io.kubernetes.pod.namespace"] = namespace // as Cilium has it
	out := isolation{[]string{}, []string{}, nil}
	for _, p := range all {
		if p.Namespace != nil && *p.Namespace != namespace || !p.Selector.matches(own) {
			continue
		}
		if p.Ingress {
			out.Ingress = append(out.Ingress, p.full())
		}
		if p.Egress {
			out.Egress = append(out.Egress, p.full())
		}
		if p.Managed && !slices.Contains(out.Managed, p.full()) {
			out.Managed = append(out.Managed, p.full())
		}
	}
	for _, l := range [][]string{out.Ingress, out.Egress, out.Managed} {
		slices.SortStableFunc(l, loose.Compare)
	}
	return &out
}

// labelsOf reads labels as Hubble writes them, such as "k8s:app=cart".
func labelsOf(all []string) map[string]string {
	out := map[string]string{}
	for _, l := range all {
		key, value, _ := strings.Cut(l, "=")
		out[bare(key)] = value
	}
	return out
}

// reaches reports whether a policy may filter what comes into the pods of a
// namespace.
func (p policy) reaches(namespace string) bool {
	if p.Namespace != nil {
		return *p.Namespace == namespace
	}
	of, ok := p.Selector.Labels["io.kubernetes.pod.namespace"]
	return !ok || of == namespace
}

// stateOf says how a namespace filters what comes in: open, isolated or, when only
// some of its pods are, partial.
func stateOf(namespace string, all []policy) string {
	state := "open"
	for _, p := range all {
		if p.Ingress && p.reaches(namespace) {
			if p.Selector.all() {
				return "isolated"
			}
			state = "partial"
		}
	}
	return state
}
