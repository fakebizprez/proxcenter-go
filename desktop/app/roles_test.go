package app

import (
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

func TestRolesForCustomers(t *testing.T) {
	w, c, _, _ := ada(t)
	ctx := t.Context()
	for _, name := range []string{"Acme", "Globex"} {
		if err := c.SaveTenant(ctx, client.Tenant{Name: name, Slug: strings.ToLower(name), Kind: client.Datacenters}); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.AddAccount(ctx, "Bob", "bob@example.test", password); err != nil {
		t.Fatal(err)
	}
	role := func(name string) client.Role {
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
	right := func(id string) {
		w.until("Reading…", false)
		w.overwrite("Search rights", id)
		w.click(id)
	}

	// A role for the help desk, that one customer gets.
	w.click("Rights")
	w.until("Operator", true)
	w.click("New role")
	w.click("Save")
	w.until("Give the role a name.", true)
	w.fill("Name", "First line")
	w.click("Your help desk")
	w.click("Chosen customers")
	w.until("Reading…", false)
	w.click("Save")
	w.until("Choose at least one customer", true)
	w.until("Globex", true)
	w.click("Acme")
	w.choose("Only", "For guests with a tag")
	w.choose("Which", "web")
	w.click("Add this place")
	w.until("For guests tagged web", true)
	right("vm.view")
	right("connection.manage")
	w.picture("role-desk")
	w.click("Save")
	w.until("cannot be given to a role published to tenants: connection.manage", true)
	w.click("connection.manage")
	w.click("Save")
	w.until("“First line” is saved", true)
	acme := tenantCalled(t, c, "Acme")
	if r := role("First line"); r.Audience != client.ForDesk || r.Everyone || len(r.Tenants) != 1 || r.Tenants[0] != acme.ID || len(r.Holds) != 1 || r.Holds[0] != (client.Hold{Kind: client.OneTag, Target: "web"}) || len(r.Rights) != 1 {
		t.Errorf("saved %+v", r)
	}

	// Someone gets it.
	w.click("Help desk")
	w.until("Nobody.", true)
	w.click("Add someone")
	w.until("Reading…", false)
	w.choose("Who", "Bob")
	w.choose("Role", "First line")
	w.click("Chosen customers")
	w.until("Acme", true)
	w.until("Globex", false)
	w.click("Every customer the role is for")
	w.click("Only until a day")
	w.picture("helper")
	w.click("Save")
	w.until("all: Acme", true)
	w.picture("helpers")
	w.click("Bob")
	w.click("Take away")
	w.click("Go on")
	w.until("Nobody.", true)

	// A role customers give to their people. Without it at Acme, one loses it.
	w.click("Roles")
	w.click("New role")
	w.fill("Name", "Auditor")
	w.click("Customers")
	right("vm.view")
	w.click("Save")
	w.until("“Auditor” is saved", true)
	customer(t, c, acme, "cleo@acme.test", role("Auditor").ID)
	w.click("Refresh")
	w.until("customers", true)
	w.click("Auditor")
	w.click("Change")
	w.click("Chosen customers")
	w.until("Globex", true)
	w.click("Globex")
	w.click("Save")
	w.until("Acme (1)", true)
	w.picture("role-lost")
	w.click("Cancel")
	if r := role("Auditor"); !r.Everyone || r.Users != 1 {
		t.Errorf("changed before it was confirmed: %+v", r)
	}
	w.click("Save")
	w.until("Acme (1)", true)
	w.click("Go on")
	w.until("Who it is for", false)
	if r := role("Auditor"); r.Everyone || r.Users != 0 || r.Tenants[0] == acme.ID {
		t.Errorf("changed %+v", r)
	}
	w.tracked()
}
