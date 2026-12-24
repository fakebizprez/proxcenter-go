package principal

import (
	"context"
	"encoding/json"
	"testing"
)

func TestHolds(t *testing.T) {
	token := Principal{Kind: Token, Permissions: []string{"vm.view", "vm.config", "k8s.view"}}
	for permission, want := range map[string]bool{
		"vm.view": true, "k8s.view": true, "vm.config.media": true, "vm.delete": false, "": false,
		// These two must be granted by name.
		"vm.config.nic.mac": false, "vm.config.nic.vlan": false,
	} {
		if got := token.Holds(permission); got != want {
			t.Errorf("Holds(%q) = %v", permission, got)
		}
	}
	if (Principal{Kind: Session, Permissions: []string{"vm.view"}}).Holds("vm.view") {
		t.Error("a session holds a token permission")
	}
}

func TestConnections(t *testing.T) {
	for _, tt := range []struct {
		c    Connections
		has  bool
		json string
	}{
		{Connections{}, false, `[]`},
		{Connections{All: true}, true, `null`},
		{Connections{IDs: []string{"c1"}}, true, `["c1"]`},
		{Connections{IDs: []string{"c10"}}, false, `["c10"]`},
	} {
		if got := tt.c.Has("c1"); got != tt.has {
			t.Errorf("%+v.Has(c1) = %v", tt.c, got)
		}
		if b, err := json.Marshal(tt.c); err != nil || string(b) != tt.json {
			t.Errorf("%+v: %s, %v", tt.c, b, err)
		}
	}
}

func TestContext(t *testing.T) {
	if _, ok := From(context.Background()); ok {
		t.Error("found a caller in an empty context")
	}
	if p, ok := From(With(context.Background(), Principal{TokenID: "t1"})); !ok || p.TokenID != "t1" {
		t.Errorf("got %+v, %v", p, ok)
	}
}
