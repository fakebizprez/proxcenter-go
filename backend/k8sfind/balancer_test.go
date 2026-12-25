package k8sfind

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

func TestK3sBalancer(t *testing.T) {
	for args, want := range map[string]bool{
		`["server"]`:                       true,
		"":                                 true,
		`["server","--disable","traefik"]`: true,
		`["server","--disable","traefik","--disable","servicelb"]`: false,
		`["server","--disable","traefik,servicelb"]`:               false,
		`["agent"]`: false,
	} {
		node := k8s.Object{"metadata": k8s.Object{"annotations": k8s.Object{"k3s.io/node-args": args}}, "status": k8s.Object{"nodeInfo": k8s.Object{"kubeletVersion": "v1.37.4+k3s1"}}}
		if got := K3sBalancer(node); got != want {
			t.Errorf("%s: %v", args, got)
		}
	}
	if K3sBalancer(k8s.Object{"status": k8s.Object{"nodeInfo": k8s.Object{"kubeletVersion": "v1.37.4"}}}) {
		t.Error("a node without k3s")
	}
}
