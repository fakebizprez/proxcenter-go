package k8sfind

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// What gives a Service of the type LoadBalancer its address.

const definitions = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions"

// CiliumPools and MetalLBPools are the custom kinds that hold such addresses.
const (
	CiliumPools  = "ciliumloadbalancerippools.cilium.io"
	MetalLBPools = "ipaddresspools.metallb.io"
)

var disabled = regexp.MustCompile(`^--disable=.*\bservicelb\b`)

// K3sBalancer reports whether a node is one of k3s that runs its own load
// balancer, which it does unless told not to. Only servers are told: a worker
// says "agent", and nothing about the balancer. Node took each worker for one that
// runs it.
func K3sBalancer(node any) bool {
	if !strings.Contains(k8s.Text(node, "status", "nodeInfo", "kubeletVersion"), "+k3s") {
		return false
	}
	var args []string
	_ = json.Unmarshal([]byte(k8s.Text(node, "metadata", "annotations", "k3s.io/node-args")), &args)
	if len(args) > 0 && args[0] == "agent" {
		return false
	}
	for i, a := range args {
		if disabled.MatchString(a) || a == "--disable" && i+1 < len(args) && slices.Contains(strings.Split(args[i+1], ","), "servicelb") {
			return false
		}
	}
	return true
}

// KubeVIP reports whether a DaemonSet is kube-vip that looks after Services.
func KubeVIP(set any) bool {
	return slices.ContainsFunc(k8s.Items(set, "spec", "template", "spec", "containers"), func(c any) bool {
		return slices.ContainsFunc(k8s.Items(c, "env"), func(e any) bool { return k8s.Text(e, "name") == "svc_enable" && k8s.Text(e, "value") == "true" })
	})
}

// Cilium reports whether Cilium hands out addresses, which it does only when it
// has a pool. definition is that of CiliumPools, or nil.
func Cilium(ctx context.Context, client *k8s.Client, definition any) (bool, error) {
	versions := k8s.Items(definition, "spec", "versions")
	i := slices.IndexFunc(versions, func(v any) bool { return k8s.True(v, "served") && k8s.True(v, "storage") })
	if i < 0 {
		i = slices.IndexFunc(versions, func(v any) bool { return k8s.True(v, "served") })
	}
	if i < 0 || k8s.Text(versions[i], "name") == "" {
		return false, nil
	}
	pools, err := client.List(ctx, k8s.Path("/apis", "cilium.io", k8s.Text(versions[i], "name"), "ciliumloadbalancerippools"), url.Values{"limit": {"1"}})
	return len(pools.Items) > 0, err
}

// Definition reads the definition of a custom kind. It is nil when the cluster
// has none.
func Definition(ctx context.Context, client *k8s.Client, name string) (k8s.Object, error) {
	o, err := client.Get(ctx, k8s.Path(definitions, name))
	if k8s.IsNotFound(err) {
		return nil, nil
	}
	return o, err
}

// Balancer reports whether anything gives a load balancer its address.
func Balancer(ctx context.Context, client *k8s.Client) (bool, error) {
	var (
		nodes, sets     k8s.List
		metallb, cilium k8s.Object
		limit           = url.Values{"limit": {"500"}}
	)
	if err := All(
		func() (err error) { nodes, err = client.List(ctx, "/api/v1/nodes", limit); return err },
		func() (err error) {
			sets, err = client.List(ctx, "/apis/apps/v1/namespaces/kube-system/daemonsets", limit)
			return err
		},
		func() (err error) { metallb, err = Definition(ctx, client, MetalLBPools); return err },
		func() (err error) { cilium, err = Definition(ctx, client, CiliumPools); return err },
	); err != nil {
		return false, err
	}
	if metallb != nil || slices.ContainsFunc(nodes.Items, K3sBalancer) || slices.ContainsFunc(sets.Items, KubeVIP) {
		return true, nil
	}
	return Cilium(ctx, client, cilium)
}
