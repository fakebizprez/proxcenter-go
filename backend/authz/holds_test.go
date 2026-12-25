package authz

import (
	"strings"
	"testing"
)

func TestMissing(t *testing.T) {
	var g Grants
	g.Add(Scope{Type: ScopeGlobal}, "vm.view", "vm.config")
	g.Add(Scope{Type: ScopeConnection, Target: "c1"}, "vm.start", "storage.view")
	g.Add(Scope{Type: ScopeNode, Target: "c2:n1"}, "vm.stop")
	g.Add(Scope{Type: ScopeTag, Target: "web"}, "vm.stop")
	g.Add(Scope{Type: ScopeK8sCluster, Target: "k1"}, "k8s.view")
	for name, tt := range map[string]struct {
		permissions string
		scope       Scope
		missing     string
	}{
		"held globally":              {"vm.view", Scope{Type: ScopeGlobal}, ""},
		"child of a permission":      {"vm.config.media", Scope{Type: ScopeGlobal}, ""},
		"never by a parent":          {"vm.config.nic.mac", Scope{Type: ScopeGlobal}, "vm.config.nic.mac"},
		"held on one connection":     {"vm.view vm.start", Scope{Type: ScopeGlobal}, "vm.start"},
		"the same connection":        {"vm.start", Scope{ScopeConnection, "c1"}, ""},
		"another connection":         {"vm.start", Scope{ScopeConnection, "c2"}, "vm.start"},
		"a similar connection":       {"vm.start", Scope{ScopeConnection, "c11"}, "vm.start"},
		"a node of the connection":   {"vm.start", Scope{ScopeNode, "c1:n1"}, ""},
		"a VM of the connection":     {"vm.start", Scope{ScopeVM, "c1:n1:qemu:1"}, ""},
		"a storage":                  {"storage.view", Scope{ScopeStorage, "c1:local"}, ""},
		"the connection of the node": {"vm.stop", Scope{ScopeConnection, "c2"}, "vm.stop"},
		"the same tag":               {"vm.stop", Scope{ScopeTag, "web"}, ""},
		"another tag":                {"vm.stop", Scope{ScopeTag, "db"}, "vm.stop"},
		"a tag for a connection":     {"vm.start", Scope{ScopeTag, "web"}, "vm.start"},
		"the same cluster":           {"k8s.view", Scope{ScopeK8sCluster, "k1"}, ""},
		"every cluster":              {"k8s.view", Scope{Type: ScopeGlobal}, "k8s.view"},
		"what a scope cannot carry":  {"k8s.view vm.delete", Scope{ScopeK8sProject, "p1"}, "k8s.view"},
		"a scope without a target":   {"vm.start", Scope{Type: ScopeConnection}, "vm.start"},
	} {
		if got := strings.Join(g.Missing(strings.Fields(tt.permissions), []Scope{tt.scope}), " "); got != tt.missing {
			t.Errorf("%s: missing %q, want %q", name, got, tt.missing)
		}
	}
	if got := SuperAdmin().Missing([]string{"vm.view", "vm.config.nic.mac"}, []Scope{{Type: ScopeGlobal}}); len(got) != 0 {
		t.Errorf("a super admin misses %v", got)
	}
	if got := (Grants{}).Missing([]string{"vm.view"}, RoleScopes(Scope{Type: ScopeInherit}, []byte(`[{"scopeType":"vm","scopeTarget":"c:n:qemu:1"}]`))); len(got) != 1 {
		t.Errorf("got %v", got)
	}
}

func TestCovers(t *testing.T) {
	grants := func(scope Scope, permissions ...string) (g Grants) { g.Add(scope, permissions...); return g }
	everywhere, c1 := Scope{Type: ScopeGlobal}, Scope{ScopeConnection, "c1"}
	mine := grants(everywhere, "admin.users", "vm.config")
	mine.Add(c1, "vm.start")
	for name, tt := range map[string]struct {
		theirs Grants
		want   bool
	}{
		"nothing":              {Grants{}, true},
		"the same":             {mine, true},
		"less":                 {grants(c1, "vm.config.media", "vm.start"), true},
		"part of a connection": {grants(Scope{ScopeNode, "c1:n1"}, "vm.start"), true},
		"another permission":   {grants(everywhere, "admin.users", "vm.view"), false},
		"a wider scope":        {grants(everywhere, "vm.start"), false},
		"another connection":   {grants(Scope{ScopeConnection, "c2"}, "vm.start"), false},
		"a super admin":        {SuperAdmin(), false},
	} {
		if got := mine.Covers(tt.theirs); got != tt.want {
			t.Errorf("%s: %v", name, got)
		}
		if !SuperAdmin().Covers(tt.theirs) {
			t.Errorf("%s: not covered by a super admin", name)
		}
	}
}

func TestChanges(t *testing.T) {
	for permissions, want := range map[string]bool{
		"": false, "vm.view": false, "backup.job.view": false, "sdn.vnet.view": false, "storage.content": false, "admin.audit": false, "vm.view admin.users.view": false,
		"vm.console": true, "vm.view vm.start": true, "admin.users": true, "k8s.exec": true, "something.new": true,
	} {
		var g Grants
		g.Add(Scope{Type: ScopeGlobal}, strings.Fields(permissions)...)
		if got := g.Changes(); got != want {
			t.Errorf("%q: %v", permissions, got)
		}
	}
	var g Grants
	g.Add(Scope{Type: ScopeVM, Target: "c:n:qemu:1"}, "vm.start")
	if !g.Changes() || !SuperAdmin().Changes() {
		t.Error("a right on one guest, or that of a super admin")
	}
}
