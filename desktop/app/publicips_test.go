package app

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// addressed opens the window of a provider with the cluster of NewAddressed and the
// datacenter "Shop" of the tenant Acme.
func addressed(t *testing.T) (w *window, c *client.Client, pve *lab.Cluster, cluster string) {
	t.Helper()
	server, db := servertest.StartAddressed(t)
	pve = servertest.NewAddressed(t)
	pve.Purges = true
	w, c, cluster = adaOn(t, server, db, pve.Connection("Lab"))
	if err := c.SaveTenant(t.Context(), client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	servertest.Walled(t, db, tenantCalled(t, c, "Acme").ID, cluster)
	w.until("4 of 4", true)
	return w, c, pve, cluster
}

// assign puts an address on the machine web.
func assign(t *testing.T, c *client.Client, pool, address string) string {
	t.Helper()
	return servertest.Assign(t, func(method, path string, body any) (map[string]any, error) {
		a, err := client.Send[struct{ Data map[string]any }](t.Context(), c, method, path, body)
		return a.Data, err
	}, pool, address, 100)
}

func TestPublicAddressesPage(t *testing.T) {
	w, c, pve, _ := addressed(t)
	ctx := t.Context()
	w.click("Public addresses")
	w.until("No pools.", true)

	// The form stays open until the server takes the pool.
	w.click("Add a pool")
	w.fill("Name", "Main")
	w.takes("Cluster", "Lab")
	w.fill("Bridge or VNet", "vmbr7")
	w.fill("Network of the addresses", "203.0.113.0")
	w.click("Save")
	w.until("Write the network of the addresses as 203.0.113.0/24.", true)
	w.overwrite("Network of the addresses", "203.0.113.0/24")
	w.fill("Gateway", "203.0.113.1")
	w.fill("First address for tenants", "203.0.113.10")
	w.fill("Last address for tenants", "203.0.113.20")
	w.fill("Reserved addresses", "203.0.113.15, router")
	w.click("Save")
	w.until("“router” is no IPv4 address.", true)
	w.overwrite("Reserved addresses", "203.0.113.15, 203.0.113.2")
	w.fill("DNS servers", "192.0.2.53")
	w.click("Save")
	w.until("No node has the network", true)
	w.until("Hours an address rests", true)
	w.overwrite("Bridge or VNet", "vmbr1")
	w.fill("VLAN", "200")
	w.picture("publicips-new")
	w.click("Save")
	w.until("“Main” is saved", true)
	w.until("vmbr1, VLAN 200", true)
	w.until("203.0.113.10 – 203.0.113.20", true)
	w.picture("publicips-pools")
	all, err := c.PublicPools(ctx)
	if err != nil || len(all) != 1 || len(all[0].Reserved) != 2 || all[0].RestHours != 24 || all[0].Free != 8 {
		t.Fatalf("%+v %v", all, err)
	}

	// Who may take some, and what is in use already.
	w.click("Main")
	w.click("Details")
	w.until("Nobody has an address of this pool.", true)
	w.until("These nodes do not have the network: pve2.", true)
	w.until("203.0.113.2, 203.0.113.15", true)
	w.tab("Used without ProxCenter")
	w.until("machine router (110) on pve1, card net1", true)
	w.until("node pve1", true)
	w.until("machine app (102) on pve1", true)
	w.picture("publicips-in-use")
	w.tab("Who may take some")
	w.until("No datacenter may take addresses yet.", true)
	w.click("Let a datacenter take some")
	w.takes("Datacenter", "Shop of Acme")
	w.overwrite("Addresses it may have", "many")
	w.click("Save")
	w.until("Say how many addresses it may have.", true)
	w.overwrite("Addresses it may have", "2")
	w.picture("publicips-grant")
	w.click("Save")
	w.until("The datacenter may have 2 addresses", true)
	w.until("0 of 2", true)

	// Who has which.
	id := assign(t, c, all[0].ID, "203.0.113.10")
	w.click("Refresh")
	w.until("1 of 2", true)
	w.picture("publicips-grants")
	w.click("Shop")
	w.click("Take it away")
	w.until("It is refused while it has some.", true)
	w.click("Go on")
	w.until("still has addresses of this pool: 203.0.113.10", true)
	w.tab("Who has which")
	w.until("on a guest", true)
	w.until("ada@example.test", true)
	w.picture("publicips-holders")

	// The server refuses to settle an address whose guest surely has it. When nobody can
	// ask the node, a person decides, and types the address.
	settle := func() {
		t.Helper()
		w.exactly("203.0.113.10")
		w.click("203.0.113.10")
		w.click("Settle")
		w.until("web (100) on pve1, card net1", true)
		w.click("Settle it") // is off until the address is typed
		w.until("Settle 203.0.113.10?", true)
		w.fill("Type the address to go on", "203.0.113.10")
	}
	settle()
	w.picture("publicips-settle")
	w.click("Settle it")
	w.until("still has the card. Take the address off instead.", true)
	pve.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if strings.Contains(path, "/100/") {
			return &lab.Trouble{Status: 595, Message: "No route to host"}
		}
		return nil
	}
	w.click("Look at the cluster")
	w.until("The last look did not see everything: The guest 100 web cannot be read: Proxmox says: No route to host.", true)
	w.picture("publicips-trouble")
	settle()
	w.click("Settle it")
	w.until("203.0.113.10 is settled", true)
	w.until("no guest has it", true)
	pve.Trouble = nil

	// Who had it before.
	if _, err := client.Send[any](ctx, c, http.MethodDelete, "/api/v1/vdcs/v1/public-ips/"+id, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := w.db.Exec(ctx, `UPDATE public_ips SET taken_at = taken_at - interval '3 hours', given_back_at = given_back_at - interval '2 hours'`); err != nil {
		t.Fatal(err)
	}
	w.click("Refresh")
	w.until("rests until", true)
	w.exactly("203.0.113.10")
	w.click("203.0.113.10")
	w.click("Who had it before")
	w.until("Who had 203.0.113.10", true)
	w.until("Shop of Acme", true)
	w.picture("publicips-history")
	w.overwrite("Address", "nothing")
	w.click("Look it up")
	w.until("“nothing” is no IPv4 address.", true)
	w.overwrite("Address", "203.0.113.11")
	w.click("Look it up")
	w.until("Nobody.", true)
	w.overwrite("Address", "203.0.113.10")
	w.click("At one moment") // the last full hour, when nobody had it
	w.picture("publicips-moment")
	w.click("Look it up")
	w.until("Who had 203.0.113.10 at ", true)
	w.until("Nobody.", true)

	w.click("Back")
	w.exactly("Main")
	w.click("Main")
	w.click("Change")
	w.until("Change “Main”", true)
	w.scrolls(900)
	w.overwrite("Hours an address rests", "48")
	w.picture("publicips-change")
	w.click("Save")
	w.until("Change “Main”", false)
	if all, err := c.PublicPools(ctx); err != nil || len(all) != 1 || all[0].RestHours != 48 || len(all[0].Reserved) != 2 || *all[0].VLAN != 200 {
		t.Errorf("changed %+v %v", all, err)
	}
	w.exactly("Main")
	w.click("Main")
	w.click("Delete")
	w.until("Who had one before stays known.", true)
	w.fill("Type its name to go on", "Main")
	w.click("Delete it")
	w.until("No pools.", true)
	w.tracked()

	bob := customer(t, c, tenantCalled(t, c, "Acme"), "bob@example.test", "role_tenant_admin")
	bob.click("Public addresses")
	bob.until("Only the provider of this server sees this page.", true)
}

// Somebody of the provider who may only look changes nothing.
func TestPublicAddressesLook(t *testing.T) {
	w, c, _, cluster := addressed(t)
	ctx := t.Context()
	if err := c.SavePublicPool(ctx, c.Once(nil), mainPool(cluster)); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('looks', 'looks', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('looks', 'admin.settings.view')`,
	} {
		if _, err := w.db.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	lea := customer(t, c, client.Tenant{ID: client.Provider}, "lea@example.test", "looks")
	lea.click("Public addresses")
	lea.exactly("Main")
	lea.click("Main")
	lea.click("Add a pool")
	lea.click("Change")
	lea.click("Delete")
	lea.Advance(0)
	for _, dialog := range []string{"Hours an address rests", "Delete the pool “Main”?"} {
		if lea.HasText(dialog) {
			t.Errorf("who may only look gets %q", dialog)
		}
	}
	lea.click("Details")
	lea.until("Nobody has an address of this pool.", true)
	lea.tab("Who may take some")
	lea.click("Let a datacenter take some")
	lea.Advance(0)
	if lea.HasText("Addresses it may have") {
		t.Error("who may only look can let somebody take addresses")
	}
}

func mainPool(cluster string) client.PublicPool {
	return client.PublicPool{Name: "Main", Cluster: cluster, Network: "vmbr1", VLAN: new(200), CIDR: "203.0.113.0/24", Gateway: "203.0.113.1", First: "203.0.113.10", Last: "203.0.113.20", RestHours: 24}
}

// A public address keeps a guest where it is. The app says so in words, and never with
// the code of the server.
func TestPublicAddressStaysBehind(t *testing.T) {
	w, c, pve, cluster := addressed(t)
	ctx := t.Context()
	if err := c.SavePublicPool(ctx, c.Once(nil), mainPool(cluster)); err != nil {
		t.Fatal(err)
	}
	all, err := c.PublicPools(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("%+v %v", all, err)
	}
	if err := c.GrantPublic(ctx, all[0], "v1", 1); err != nil {
		t.Fatal(err)
	}
	assign(t, c, all[0].ID, "203.0.113.10")

	w.click("Virtual datacenters")
	w.exactly("Shop")
	w.click("Shop")
	w.click("Details")
	w.click("Its guests")
	w.until("web", true)
	w.click("web")
	w.click("Move to another datacenter")
	w.until("It has a public address, which stays with its cluster. Take the address off first.", true)
	w.until("PUBLIC_ADDRESS", false)
	w.picture("publicips-blocked")
	w.click("Cancel")

	w.click("Guests")
	w.until("router", true)
	w.click("web")
	w.click("Details")
	w.click("Move")
	w.until("Move “web”", true)
	w.click("pve2")
	w.click("Move it")
	w.until("the node pve2 does not have that network. Choose another node, or take the address off first.", true)
	w.click("Copy")
	w.until("A public address stays with “web”. The copy gets none.", true)
	w.picture("publicips-copy")
	w.click("Cancel")

	pve.Change(100, func(g *lab.Guest) { g.Status = "stopped" })
	w.click("Back")
	w.click("Refresh")
	w.until("stopped", true)
	w.click("web")
	w.click("Details")
	w.click("Delete")
	w.fill("Type its name to go on", "web")
	w.click("Delete it")
	w.until("keeps the public address 203.0.113.10, and it still costs.", true)
	w.picture("publicips-deleted")
}
