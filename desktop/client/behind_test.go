package client

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// What the original did not have stands at the end of the catalogue.
func TestLaterRights(t *testing.T) {
	raw, err := os.ReadFile("../../backend/seed/catalogue.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalogue struct{ Permissions []Right }
	if err := json.Unmarshal(raw, &catalogue); err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(catalogue.Permissions, func(r Right) bool { return r.ID == "sdn.vnet.delete" })
	var got []string
	for _, r := range catalogue.Permissions[at+1:] {
		got = append(got, r.ID)
	}
	if !slices.Equal(got, later) {
		t.Errorf("the catalogue ends with %q, and this package knows %q", got, later)
	}
}

func TestBehind(t *testing.T) {
	c, _, _ := signedIn(t)
	ctx := t.Context()
	all, err := c.Roles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	role := func(name string) Role {
		t.Helper()
		i := slices.IndexFunc(all, func(r Role) bool { return r.Name == name })
		if i < 0 {
			t.Fatalf("no role %s", name)
		}
		return all[i]
	}
	// as copies the rights of a role as they were before, without some and with others.
	as := func(name string, without int, with ...string) Role {
		out := Role{Name: "Ours"}
		for _, v := range role(name).Rights {
			if !slices.Contains(later, v.ID) {
				out.Rights = append(out.Rights, v)
			}
		}
		out.Rights = out.Rights[without:]
		for _, id := range with {
			out.Rights = append(out.Rights, Right{ID: id})
		}
		return out
	}
	views := []string{"balancer.view", "costs.view", "database.view", "dns.view", "publicip.view"}
	everything := slices.Sorted(slices.Values(later))
	for name, tt := range map[string]struct {
		role  Role
		like  string // or "" for none
		lacks []string
	}{
		"a copy of an administrator":     {as("Tenant Admin", 0), "Tenant Admin", everything},
		"a copy that lost some rights":   {as("Tenant Admin", 5), "Tenant Admin", everything},
		"a copy with more":               {as("Tenant Admin", 0, "node.manage"), "Tenant Admin", everything},
		"a copy that got a part":         {as("Tenant Viewer", 0, "costs.view", "dns.view"), "Tenant Viewer", []string{"balancer.view", "database.view", "publicip.view"}},
		"a copy of an operator":          {as("Tenant Operator", 0), "Tenant Operator", views},
		"a copy of who runs machines":    {as("VM Admin", 0), "VM Admin", []string{"vm.walls"}},
		"a copy that has all of it":      {as("Tenant Viewer", 0, views...), "", nil},
		"a copy of a role without any":   {as("Viewer", 0), "", nil},
		"a small role":                   {Role{Rights: []Right{{ID: "vm.view"}, {ID: "costs.view"}}}, "", nil},
		"a role without a right":         {Role{}, "", nil},
		"a built-in role lacks nothing":  {role("Tenant Admin"), "", nil},
		"only a right that came later":   {Role{Rights: []Right{{ID: "costs.view"}}}, "", nil},
		"everything, as a super admin's": {Role{Rights: []Right{{ID: "*"}}}, "", nil},
	} {
		got := tt.role.Behind(all)
		if (got == nil) != (tt.like == "") || got != nil && (got.Like.Name != tt.like || !slices.Equal(got.Lacks, tt.lacks)) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
