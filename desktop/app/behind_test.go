package app

import (
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// A copy of a built-in role from before an update shows what it lacks, and gets it
// only when a person saves it.
func TestRolesBehind(t *testing.T) {
	w, c, _, _ := ada(t)
	ctx := t.Context()
	all, err := c.Roles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	find := func(name string) client.Role {
		t.Helper()
		all, err := c.Roles(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r := pick(all, func(r client.Role) string { return r.Name }, name)
		if r == nil {
			t.Fatalf("no role %s", name)
		}
		return *r
	}
	copied := client.Role{Name: "Our administrators", Rights: pick(all, func(r client.Role) string { return r.ID }, "role_tenant_admin").Rights}
	since := []string{"costs.", "dns.", "database.", "balancer.", "publicip.", "vm.walls", "vm.firewall"}
	copied.Rights = slices.DeleteFunc(slices.Clone(copied.Rights), func(v client.Right) bool {
		return slices.ContainsFunc(since, func(p string) bool { return strings.HasPrefix(v.ID, p) })
	})
	for _, r := range []client.Role{copied, {Name: "Looker", Rights: []client.Right{{ID: "vm.view"}}}} {
		if _, err := c.DefineRole(ctx, r, false); err != nil {
			t.Fatal(err)
		}
	}

	w.click("Rights")
	w.until("Choose one to see what it lacks: “Our administrators”", true)
	w.picture("roles-behind")
	w.click("Looker")
	w.click("Add new rights") // is off
	w.until("Looker", true)
	w.click("Our administrators")
	w.until("“Our administrators” is like the built-in role “Tenant Admin”, and lacks rights that came with an update: balancer.manage, balancer.view, costs.manage", true)
	w.until("nobody gives a right they do not hold", true)
	w.picture("role-behind")
	w.click("Add new rights")
	w.until("Rights chosen: "+itoa(len(copied.Rights)+12), true)
	if r := find("Our administrators"); len(r.Rights) != len(copied.Rights) {
		t.Errorf("changed before it was saved: %d rights", len(r.Rights))
	}
	w.until("Reading…", false)
	w.click("Save")
	w.until("“Our administrators” is saved", true)
	w.until("Choose one to see what it lacks", false)
	if r := find("Our administrators"); len(r.Rights) != len(copied.Rights)+12 {
		t.Errorf("saved with %d rights", len(r.Rights))
	}
	w.tracked()
}
