package rbac

import (
	"slices"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

func TestIncludes(t *testing.T) {
	s := func(kind, target string) authz.Scope { return authz.Scope{Type: kind, Target: target} }
	for _, test := range []struct {
		outer, inner authz.Scope
		want         bool
	}{
		{s("global", ""), s("tag", "x"), true},
		{s("inherit", ""), s("inherit", ""), true},
		{s("inherit", ""), s("vm", "c1:n:qemu:1"), false},
		{s("connection", "c1"), s("vm", "c1:n:qemu:1"), true},
		{s("connection", "c1"), s("storage", "c1:local"), true},
		{s("connection", "c1"), s("node", "c10:n"), false},
		{s("connection", "c1"), s("global", ""), false},
		{s("connection", "c1"), s("tag", "c1:x"), false},
		{s("node", "c1:n"), s("vm", "c1:n:qemu:1"), true},
		{s("node", "c1:n"), s("connection", "c1"), false},
		{s("vm", "c1:n:qemu:1"), s("node", "c1:n"), false},
	} {
		if got := includes(test.outer, test.inner); got != test.want {
			t.Errorf("includes(%v, %v) = %v, want %v", test.outer, test.inner, got, test.want)
		}
	}
}

func TestReach(t *testing.T) {
	now, desk, tenant := time.Now(), "service_desk", "tenant"
	customers := []string{"a", "b", "c"}
	for name, test := range map[string]struct {
		d    deskAssignment
		want []string
	}{
		"everywhere":      {deskAssignment{Audience: &desk, PublishAll: true, AllTenants: true}, customers},
		"where published": {deskAssignment{Audience: &desk, Published: []string{"b", "gone"}, AllTenants: true}, []string{"b"}},
		"a list narrows":  {deskAssignment{Audience: &desk, Published: []string{"a", "b"}, Tenants: []string{"b", "c"}}, []string{"b"}},
		"another kind":    {deskAssignment{Audience: &tenant, PublishAll: true, AllTenants: true}, []string{}},
		"no audience":     {deskAssignment{PublishAll: true, AllTenants: true}, []string{}},
		"ended":           {deskAssignment{Audience: &desk, PublishAll: true, AllTenants: true, Expires: &web.Time{Time: now}}, []string{}},
	} {
		if got := test.d.reach(customers, now); !slices.Equal(got, test.want) {
			t.Errorf("%s: got %v, want %v", name, got, test.want)
		}
	}
}

func TestParseWidgets(t *testing.T) {
	if _, sent := parseWidgets(map[string]any{}); sent {
		t.Error("nothing was sent")
	}
	if w, sent := parseWidgets(map[string]any{"widget_overrides": map[string]any{"hidden": []any{" "}}}); w != nil || !sent {
		t.Errorf("got %s, %v", w, sent)
	}
}

func TestFieldsKeepTheirOrder(t *testing.T) {
	if got := fieldsOf([]byte(`{"name": "x", "color": {"a": 1}, "audience": null, "name": "y"}`)); !slices.Equal(got, []string{"name", "color", "audience"}) {
		t.Errorf("got %v", got)
	}
}
