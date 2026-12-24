package authz

import (
	"reflect"
	"testing"
)

func on(scopeType, target string, permissions ...string) Grants {
	var g Grants
	g.Add(Scope{scopeType, target}, permissions...)
	return g
}

func TestCan(t *testing.T) {
	vm := VM("c1", "pve1", "qemu", "110")
	tests := []struct {
		name       string
		grants     Grants
		permission string
		resource   Resource
		want       bool
	}{
		{"super admin", SuperAdmin(), "vm.view", vm, true},
		{"no grants", Grants{}, "vm.view", vm, false},
		{"global", on("global", "", "vm.view"), "vm.view", vm, true},
		{"other permission", on("global", "", "vm.view"), "vm.start", vm, false},
		{"empty permission", on("global", "", "vm.view"), "", vm, false},

		{"connection covers its VM", on("connection", "c1", "vm.view"), "vm.view", vm, true},
		{"connection prefix is not a match", on("connection", "c", "vm.view"), "vm.view", vm, false},
		{"connection covers its storage", on("connection", "c1", "storage.upload"), "storage.upload", Storage("c1", "local"), true},
		{"node covers its VM", on("node", "c1:pve1", "vm.view"), "vm.view", vm, true},
		{"node prefix is not a match", on("node", "c1:pve", "vm.view"), "vm.view", vm, false},
		{"node does not cover its connection", on("node", "c1:pve1", "connection.view"), "connection.view", Connection("c1"), false},
		{"VM covers itself", on("vm", vm.ID, "vm.view"), "vm.view", vm, true},
		{"VM does not cover another", on("vm", vm.ID, "vm.view"), "vm.view", VM("c1", "pve1", "qemu", "999"), false},
		{"tag", on("tag", "db", "vm.view"), "vm.view", Resource{Kind: KindVM, ID: vm.ID, Tags: []string{"web", "db"}}, true},
		{"tag not resolved", on("tag", "db", "vm.view"), "vm.view", vm, false},
		{"pool", on("pool", "prod", "vm.view"), "vm.view", Resource{Kind: KindVM, ID: vm.ID, Pool: "prod"}, true},
		{"pool without a name", on("pool", "", "vm.view"), "vm.view", vm, false},

		{"storage covers itself", on("storage", "c1:local", "storage.upload"), "storage.upload", Storage("c1", "local"), true},
		{"storage on another connection", on("storage", "c1:local", "storage.upload"), "storage.upload", Storage("c2", "local"), false},
		{"storage does not open a node of that name", on("storage", "c1:pve1", "storage.upload"), "storage.upload", Node("c1", "pve1"), false},
		{"node does not open a storage of that name", on("node", "c1:backup", "storage.upload"), "storage.upload", Storage("c1", "backup"), false},
		{"VM does not open a storage of that name", on("vm", "c1:backup", "storage.upload"), "storage.upload", Storage("c1", "backup"), false},

		{"cluster covers itself", on("k8s_cluster", "a", "k8s.view"), "k8s.view", Resource{Kind: KindK8sCluster, ID: "a"}, true},
		{"cluster covers its namespace", on("k8s_cluster", "a", "k8s.view"), "k8s.view", Resource{Kind: KindK8sCluster, ID: "a:shop"}, true},
		{"cluster prefix is not a match", on("k8s_cluster", "a", "k8s.view"), "k8s.view", Resource{Kind: KindK8sCluster, ID: "ab"}, false},
		{"cluster does not cover the tenant", on("k8s_cluster", "a", "k8s.manage"), "k8s.manage", Resource{Kind: KindK8sTenant, ID: "t"}, false},
		{"cluster carries no VM permission", on("k8s_cluster", "c1", "vm.view"), "vm.view", vm, false},
		{"connection carries no Kubernetes permission", on("connection", "a", "k8s.view"), "k8s.view", Resource{Kind: KindK8sCluster, ID: "a"}, false},

		{"unnamed resource needs a global grant", on("connection", "c1", "vm.view"), "vm.view", Resource{}, false},
		{"incomplete VM name", on("connection", "c1", "vm.view"), "vm.view", VM("c1", "", "qemu", "110"), false},
		{"unknown scope type", on("galaxy", "c1", "vm.view"), "vm.view", vm, false},
		{"unresolved inherit scope", on("inherit", "", "vm.view"), "vm.view", vm, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.grants.Can(tt.permission, tt.resource); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// Node allows this: someone who manages one connection could create others.
func TestNarrowGrantIsNeverGlobal(t *testing.T) {
	for _, scope := range []Scope{{"connection", "c1"}, {"node", "c1:pve1"}, {"vm", "c1:pve1:qemu:1"}, {"tag", "db"}, {"pool", "p"}, {"storage", "c1:local"}} {
		var g Grants
		g.Add(scope, "connection.manage", "vm.create", "admin.users")
		for _, p := range []string{"connection.manage", "vm.create", "admin.users", "admin.users.view"} {
			if g.CanGlobally(p) {
				t.Errorf("%s on %v counts as global", p, scope)
			}
		}
		if got := g.ScopesFor("vm.create"); !reflect.DeepEqual(got, []Scope{scope}) {
			t.Errorf("scopes %v, want only %v", got, scope)
		}
	}
	if !on("global", "", "connection.manage").CanGlobally("connection.manage") || !SuperAdmin().CanGlobally("x.y") {
		t.Error("a global grant was refused")
	}
	if got := (Grants{}).ScopesFor("vm.view"); got != nil {
		t.Errorf("no grants give scopes %v", got)
	}
}

func TestHierarchy(t *testing.T) {
	for _, tt := range []struct {
		held, asked string
		want        bool
	}{
		{"vm.config", "vm.config.media", true},
		{"vm.config", "vm.config.nic.link", true},
		{"vm.config.nic", "vm.config.nic.link", true},
		{"vm.config", "vm.config.nic.mac", false},
		{"vm.config.nic", "vm.config.nic.vlan", false},
		{"vm.config.nic.mac", "vm.config.nic.mac", true},
		{"vm.config.media", "vm.config", false},
		{"admin.users", "admin.users.view", true},
		{"admin.users.view", "admin.users", false},
		{"admin", "admin.users", false},
	} {
		if got := on("global", "", tt.held).CanGlobally(tt.asked); got != tt.want {
			t.Errorf("%s gives %s: %v, want %v", tt.held, tt.asked, got, tt.want)
		}
	}
}

func TestEffectiveScopes(t *testing.T) {
	global, inherit, tag := Scope{Type: "global"}, Scope{Type: "inherit"}, Scope{"tag", "db"}
	for _, tt := range []struct {
		name     string
		assigned Scope
		defaults string
		want     []Scope
	}{
		{"explicit scope wins", Scope{"vm", "x"}, `[{"scopeType":"tag","scopeTarget":"db"}]`, []Scope{{"vm", "x"}}},
		{"inherits", inherit, `[{"scopeType":"tag","scopeTarget":"db"}]`, []Scope{tag}},
		{"no defaults", inherit, ``, []Scope{global}},
		{"null defaults", inherit, `null`, []Scope{global}},
		{"empty defaults", inherit, `[]`, []Scope{global}},
		{"drops a damaged entry", inherit, `[{"scopeType":"tag","scopeTarget":"db"},{"scopeTarget":"x"},7]`, []Scope{tag}},
		{"all damaged grants nothing", inherit, `[{"scopeTarget":"x"}]`, nil},
		{"not a list grants nothing", inherit, `{"scopeType":"global"}`, nil},
	} {
		if got := effectiveScopes(tt.assigned, parseDefaultScopes([]byte(tt.defaults))); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}
