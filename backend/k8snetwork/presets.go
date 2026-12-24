package k8snetwork

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sprojects"
)

// The simple rules people can write. Each lets something in to all pods of a
// namespace, and has a fixed name.
const (
	denyAll       = "deny-all"
	sameNamespace = "same-namespace"
	sameProject   = "same-project"
	fromIngress   = "from-ingress"
	fromAddresses = "cidr"
)

var presetNames = map[string]string{
	denyAll: "proxcenter-deny-all", sameNamespace: "proxcenter-allow-same-namespace", sameProject: k8sprojects.SameProject, fromIngress: "proxcenter-allow-ingress-controller",
}

type portRule struct {
	Protocol string `json:"protocol"`
	Port     int64  `json:"port"`
}

// preset is a rule someone asks for.
type preset struct {
	what  string
	cidr  string
	ports []portRule
}

// parsePreset returns the code of what is wrong with a request, or nothing.
func parsePreset(body k8s.Object) (p preset, wrong string) {
	p.what, _ = body["preset"].(string)
	if p.what != fromAddresses {
		if presetNames[p.what] == "" {
			return p, "invalid_preset"
		}
		return p, ""
	}
	p.cidr, _ = body["cidr"].(string)
	if !isNetwork(p.cidr) {
		return p, "invalid_cidr"
	}
	p.cidr, p.ports = strings.ToLower(p.cidr), []portRule{}
	if body["ports"] == nil {
		return p, ""
	}
	given, ok := body["ports"].([]any)
	if !ok || len(given) > 10 {
		return p, "invalid_ports"
	}
	for _, one := range given {
		r := portRule{Protocol: "TCP"}
		if v := k8s.At(one, "protocol"); v != nil {
			r.Protocol, _ = v.(string)
		}
		n, _ := k8s.At(one, "port").(json.Number)
		port, err := n.Float64()
		if r.Port = int64(port); err != nil || port != float64(r.Port) || r.Port < 1 || r.Port > 65535 || r.Protocol != "TCP" && r.Protocol != "UDP" {
			return p, "invalid_ports"
		}
		if !slices.Contains(p.ports, r) {
			p.ports = append(p.ports, r)
		}
	}
	return p, ""
}

// isNetwork reports whether a text is a network with its length. Kubernetes takes
// no IPv4 address inside one of IPv6, and no zone.
func isNetwork(s string) bool {
	p, err := netip.ParsePrefix(s)
	return err == nil && (p.Addr().Is4() || !strings.Contains(s, "."))
}

var notInName = regexp.MustCompile(`[^0-9a-f]+`)

// name is the name of the policy: for addresses, one for each network and ports.
func (p preset) name() string {
	if p.what != fromAddresses {
		return presetNames[p.what]
	}
	name := "proxcenter-allow-cidr-" + strings.Trim(notInName.ReplaceAllString(p.cidr, "-"), "-")
	for _, r := range p.ports {
		name += fmt.Sprintf("-%s%d", strings.ToLower(r.Protocol), r.Port)
	}
	return name
}

var addressName = regexp.MustCompile(`^proxcenter-allow-cidr-[a-z0-9-]{0,199}[a-z0-9]$`)

// isPreset reports whether a policy has the name of such a rule.
func isPreset(name string) bool {
	for _, n := range presetNames {
		if n == name {
			return true
		}
	}
	return addressName.MatchString(name)
}

// policy builds the policy of a rule. project has the namespaces of the project
// that the namespace belongs to.
func (p preset) policy(namespace string, project []string, ingress []k8sprojects.Workload) (o k8s.Object, wrong string) {
	in := []any{}
	switch p.what {
	case sameNamespace:
		in = append(in, k8s.Object{"from": []any{k8s.Object{"podSelector": k8s.Object{}}}})
	case sameProject:
		if len(project) == 0 {
			return nil, "not_in_project"
		}
		return k8sprojects.PolicyFor(namespace, p.name(), project), ""
	case fromIngress:
		if len(ingress) == 0 {
			return nil, "no_ingress_controller"
		}
		var from []any
		for _, w := range ingress {
			from = append(from, k8s.Object{"podSelector": k8s.Object{"matchLabels": w.Selector},
				"namespaceSelector": k8s.Object{"matchExpressions": []any{k8s.Object{"key": namespaceLabel, "operator": "In", "values": []string{w.Namespace}}}}})
		}
		in = append(in, k8s.Object{"from": from})
	case fromAddresses:
		r := k8s.Object{"from": []any{k8s.Object{"ipBlock": k8s.Object{"cidr": p.cidr}}}}
		if len(p.ports) > 0 {
			r["ports"] = p.ports
		}
		in = append(in, r)
	}
	return ingressPolicy(namespace, p.name(), k8s.Object{}, in), ""
}

// ingressPolicy is a policy of ProxCenter for what comes in.
func ingressPolicy(namespace, name string, pods k8s.Object, rules []any) k8s.Object {
	return k8s.Object{"apiVersion": "networking.k8s.io/v1", "kind": networkPolicy,
		"metadata": k8s.Object{"name": name, "namespace": namespace, "labels": k8s.Object{managedLabel: managed}},
		"spec":     k8s.Object{"podSelector": pods, "policyTypes": []string{"Ingress"}, "ingress": rules}}
}
