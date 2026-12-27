package k8sbricks

import (
	"context"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// This file is about a MetalLB that others installed.

// controller finds the version in the name of an image, such as
// quay.io/metallb/controller:v0.14.9 or bitnami/metallb-controller:0.14.9-debian-12-r0.
var controller = regexp.MustCompile(`(?:^|/)metallb[/-]controller:v?(\d+)\.(\d+)\.(\d+)`)

// leastMetalLB is the first version that knows the annotations metallb.io/address-pool and
// metallb.io/loadBalancerIPs. An older one ignores them without a word, and gives an
// address from any pool.
var leastMetalLB = []int{0, 14, 9}

// MetalLBKnows reports whether the MetalLB of a cluster knows how a Service asks for a
// pool. sure is false when no image says which version it is.
func MetalLBKnows(ctx context.Context, client *k8s.Client) (knows, sure bool, err error) {
	all, err := client.All(ctx, "/apis/apps/v1/deployments", nil)
	if err != nil {
		return false, false, err
	}
	for _, d := range all.Items {
		for _, c := range k8s.Items(d, "spec", "template", "spec", "containers") {
			m := controller.FindStringSubmatch(k8s.Text(c, "image"))
			if m == nil {
				continue
			}
			version := make([]int, 3)
			for i := range version {
				version[i], _ = strconv.Atoi(m[i+1])
			}
			if slices.Compare(version, leastMetalLB) < 0 {
				return false, true, nil
			}
			sure = true
		}
	}
	return true, sure, nil
}

// InPool reports whether an address is one of a pool of MetalLB.
func InPool(ctx context.Context, client *k8s.Client, pool, address string) (bool, error) {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return false, nil
	}
	all, err := client.All(ctx, "/apis/metallb.io/v1beta1/ipaddresspools", nil)
	if err != nil {
		return false, err
	}
	for _, p := range all.Items {
		if k8s.Name(p) != pool {
			continue
		}
		for _, one := range k8s.Items(p, "spec", "addresses") {
			text, _ := one.(string)
			if net, err := netip.ParsePrefix(strings.TrimSpace(text)); err == nil && net.Contains(ip) {
				return true, nil
			}
			a, b, _ := strings.Cut(text, "-")
			first, err := netip.ParseAddr(strings.TrimSpace(a))
			last, err2 := netip.ParseAddr(strings.TrimSpace(b))
			if err == nil && err2 == nil && first.BitLen() == ip.BitLen() && !ip.Less(first) && !last.Less(ip) {
				return true, nil
			}
		}
	}
	return false, nil
}
