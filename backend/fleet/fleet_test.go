package fleet

import (
	"slices"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// A role reaches a shared storage from any of its nodes, and a local one only
// on its own.
func TestOwnStorages(t *testing.T) {
	entry := func(node, name string) Row {
		return Row{"type": "storage", "node": node, "storage": name, "disk": 1.0, "maxdisk": 2.0}
	}
	rows := []Row{entry("n1", "local"), entry("n2", "local"), entry("n1", "nfs"), entry("n2", "nfs"), entry("n1", "alone")}
	configs := []Row{{"storage": "nfs", "type": "nfs"}, {"storage": "local", "type": "dir"}, {"storage": "alone", "type": "dir"}}
	for scope, want := range map[authz.Scope][]string{
		{Type: "connection", Target: "c"}:    {"n1/local", "n2/local", "n1/nfs", "n2/nfs", "n1/alone"},
		{Type: "connection", Target: "d"}:    {},
		{Type: "node", Target: "c:n2"}:       {"n2/local", "n1/nfs", "n2/nfs"},
		{Type: "storage", Target: "c:local"}: {"n1/local", "n2/local"},
		{Type: "pool", Target: "apps"}:       {},
	} {
		var g authz.Grants
		g.Add(scope, "storage.view")
		got := []string{}
		for _, r := range OwnStorages(tenant.ScopeOf(g, "storage.view"), "c", rows, configs) {
			got = append(got, Text(r["node"])+"/"+Text(r["storage"]))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%v: got %v, want %v", scope, got, want)
		}
	}
}

func TestUptime(t *testing.T) {
	for want, s := range map[string]float64{"0s": -5, "0m": 59, "59m": 3599, "1h 0m": 3600, "1d 1h": 90061} {
		if got := Uptime(s); got != want {
			t.Errorf("%v: got %s, want %s", s, got, want)
		}
	}
}
