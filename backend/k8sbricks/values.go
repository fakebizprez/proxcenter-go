package k8sbricks

import (
	"context"
	"embed"
	"encoding/json"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8scharts"
	"github.com/fakebizprez/proxcenter-go/backend/k8sinfra"
)

//go:embed charts/*.tgz
var charts embed.FS

// addOn is a brick as this program installs it.
type addOn struct {
	title   string
	file    string
	version string // of what the chart installs
	k8scharts.Fixed
}

var addOns = map[string]*addOn{
	"csi": {"the Proxmox storage driver", "proxmox-csi-plugin-0.5.18.tgz", "0.23.0",
		k8scharts.Fixed{SHA256: "f64350da1dc4e75fa79b1dcac50da8663eb74cc0bc1737ce395b94638a7cb7b0", Namespace: "csi-proxmox", Release: "proxmox-csi-plugin", Privileged: true}},
	"metallb": {"MetalLB", "metallb-0.16.2.tgz", "0.16.2",
		k8scharts.Fixed{SHA256: "96667a810bdf9b9d1e6d320af16a4e66c63ba56301bc21005e645cd7a1c298a4", Namespace: "metallb-system", Release: "metallb", Privileged: true}},
	"kyverno": {"Kyverno", "kyverno-3.10.0.tgz", "1.20.0",
		k8scharts.Fixed{SHA256: "55961392dc0821eb367323f0e9585c061dd4407ef7ada921bd56ea1642c2a301", Namespace: "kyverno", Release: "kyverno"}},
	"databases": {"what databases need", "cloudnative-pg-0.30.0.tgz", "1.31.0",
		k8scharts.Fixed{SHA256: "993da831f6ef8dd38b8d22da88a4c21fc4d5a520c02a1ceee4cde4f593e77c3c", Namespace: OperatorSpace, Release: "cloudnative-pg"}},
}

// barman is the second chart of the add-on for databases: the plugin that writes
// their backups. It must be in the namespace of the operator.
var barman = &addOn{"the backup plugin", "plugin-barman-cloud-0.9.0.tgz", "0.16.0",
	k8scharts.Fixed{SHA256: "7fb78e89f25c18737e5649ae3c5e840065052f89757d541eaf310a1706ebd7dd", Namespace: OperatorSpace, Release: "plugin-barman-cloud"}}

func init() {
	for _, a := range append(slices.Collect(maps.Values(addOns)), barman) {
		data, err := charts.ReadFile("charts/" + a.file)
		if err != nil {
			panic(err)
		}
		a.Archive = data
	}
}

// Versions are what this program installs, by brick.
func Versions() map[string]string {
	out := map[string]string{}
	for name, a := range addOns {
		out[name] = a.version
	}
	return out
}

const defaultClass = "storageclass.kubernetes.io/is-default-class"

var notSlug = regexp.MustCompile(`[^a-z0-9-]+`)
var dashes = regexp.MustCompile(`-+`)

func slug(s string) string {
	return strings.Trim(dashes.ReplaceAllString(notSlug.ReplaceAllString(strings.ToLower(s), "-"), "-"), "-")
}

// classOf is the storage class of a storage.
func classOf(storage string) string {
	name := "proxmox-" + slug(storage)
	return strings.TrimSuffix(name[:min(len(name), 63)], "-")
}

// csiValues are the values of the chart of the storage driver.
func csiValues(url string, insecure bool, tokenID, secret, region string, storages []string, standard string) map[string]any {
	classes := []any{}
	for _, s := range storages {
		class := map[string]any{"name": classOf(s), "storage": s, "fstype": "ext4"}
		if s == standard {
			class["annotations"] = map[string]any{defaultClass: "true"}
		}
		classes = append(classes, class)
	}
	return map[string]any{
		"config":       map[string]any{"clusters": []any{map[string]any{"url": url, "insecure": insecure, "token_id": tokenID, "token_secret": secret, "region": region}}},
		"storageClass": classes,
	}
}

// metallbValues leave out the part that speaks BGP, because the addresses are
// announced on the local network.
func metallbValues() map[string]any {
	return map[string]any{"frrk8s": map[string]any{"enabled": false}, "speaker": map[string]any{"frr": map[string]any{"enabled": false}}}
}

func kyvernoValues(o kyvernoOptions) map[string]any {
	excluded := []any{}
	names := append([]string{"kube-system"}, o.Excluded...)
	slices.Sort(names)
	for _, n := range slices.Compact(names) {
		excluded = append(excluded, n)
	}
	off := map[string]any{"enabled": false}
	v := map[string]any{
		// The chart would let the admins of a namespace write policies there. A
		// project owner could then change the quota that ProxCenter writes.
		"rbac":                 map[string]any{"roles": map[string]any{"aggregate": map[string]any{"admin": false, "view": true}}},
		"admissionController":  map[string]any{"replicas": o.Replicas},
		"backgroundController": off, "cleanupController": off,
		// The scan reports nothing for a rule that names a resource it may not read.
		"reportsController": map[string]any{"enabled": true, "rbac": map[string]any{"clusterRole": map[string]any{"extraResources": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"pods/ephemeralcontainers"}}}}}},
		"config": map[string]any{"excludeKyvernoNamespace": true, "webhooks": map[string]any{"namespaceSelector": map[string]any{"matchExpressions": []any{
			map[string]any{"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": excluded}}}}},
	}
	if o.Mirror != "" {
		v["global"] = map[string]any{"image": map[string]any{"registry": o.Mirror}}
	}
	return v
}

// Span is a range of IPv4 addresses.
type Span struct{ first, last netip.Addr }

const mostAddresses = 256

func number(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func spanOf(p netip.Prefix) Span {
	p = p.Masked()
	first, last := p.Addr(), p.Addr().As4()
	n := number(first) + uint32(uint64(1)<<(32-p.Bits())-1)
	last = [4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	return Span{first, netip.AddrFrom4(last)}
}

// parseRange reads "first-last" or a network. what says why it is no range for
// MetalLB, or is empty.
func parseRange(text string) (s Span, what string) {
	text = strings.TrimSpace(text)
	if strings.Contains(text, ":") {
		return s, "not_ipv4"
	}
	if strings.Contains(text, "/") {
		p, err := netip.ParsePrefix(text)
		if err != nil {
			return s, "invalid_format"
		}
		if p.Bits() < 24 {
			return s, "too_large"
		}
		return spanOf(p), ""
	}
	a, b, two := strings.Cut(text, "-")
	first, err := netip.ParseAddr(strings.TrimSpace(a))
	last, err2 := netip.ParseAddr(strings.TrimSpace(b))
	switch {
	case !two || err != nil || err2 != nil || !first.Is4() || !last.Is4():
		return s, "invalid_format"
	case last.Less(first):
		return s, "reversed"
	case number(last)-number(first) >= mostAddresses:
		return s, "too_large"
	}
	return Span{first, last}, ""
}

// Has reports whether an address is in the range.
func (s Span) Has(a netip.Addr) bool { return a.Is4() && !a.Less(s.first) && !s.last.Less(a) }

func (s Span) meets(other Span) bool { return !other.last.Less(s.first) && !s.last.Less(other.first) }

func (s Span) String() string { return s.first.String() + "-" + s.last.String() }

// fits checks that a range is in a network and has none of the reserved addresses.
func (s Span) fits(cidr string, reserved []string) (what, address string) {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil || !p.Addr().Is4() {
		return "invalid_subnet", ""
	}
	all := spanOf(p)
	if s.first.Less(all.first) || all.last.Less(s.last) {
		return "outside_subnet", ""
	}
	if p.Bits() <= 30 { // smaller ones have no address of the network itself
		reserved = append(slices.Clone(reserved), all.first.String(), all.last.String())
	}
	for _, r := range reserved {
		if a, err := netip.ParseAddr(r); err == nil && s.Has(a.Unmap()) {
			return "reserved", r
		}
	}
	return "", ""
}

// pool and announcement are what MetalLB hands out, and how it tells the network.
// One that is not for everybody gives an address only to a Service that names it.
func pool(name string, s Span, everybody bool) k8s.Object {
	spec := k8s.Object{"addresses": []any{s.String()}}
	if !everybody {
		spec["autoAssign"] = false
	}
	return k8s.Object{"apiVersion": "metallb.io/v1beta1", "kind": "IPAddressPool", "metadata": metallbMeta(name), "spec": spec}
}

func announcement(name string) k8s.Object {
	return k8s.Object{"apiVersion": "metallb.io/v1beta1", "kind": "L2Advertisement", "metadata": metallbMeta(name), "spec": k8s.Object{"ipAddressPools": []any{name}}}
}

func metallbMeta(name string) k8s.Object {
	return k8s.Object{"name": name, "namespace": "metallb-system", "labels": k8s.Object{k8s.ManagedBy: "proxcenter"}}
}

// HandsOut returns the ranges that MetalLB gives to Services in a cluster, to any
// and to databases. There is none without the MetalLB of ProxCenter.
func HandsOut(ctx context.Context, db k8s.Querier, cl *k8s.Row) ([]Span, error) {
	bricks, err := k8sinfra.Bricks(ctx, db, cl)
	if err != nil {
		return nil, err
	}
	var out []Span
	for _, brick := range []string{"metallb", "databases"} {
		if s, ok := rangeOf(bricks, brick); ok {
			out = append(out, s)
		}
	}
	return out, nil
}

// rangeOf returns the addresses that a brick was given.
func rangeOf(bricks []k8sinfra.Brick, name string) (s Span, ok bool) {
	for _, b := range bricks {
		var o struct{ Range string }
		if b.Brick == name && json.Unmarshal(b.Options, &o) == nil {
			s, what := parseRange(o.Range)
			return s, what == ""
		}
	}
	return s, false
}
