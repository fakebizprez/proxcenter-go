package app

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"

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

// can checks which buttons work.
func (w *window) can(works bool, names ...string) {
	w.t.Helper()
	w.Advance(0)
	for _, name := range names {
		if v, ok := w.AccessByRole(ui.RoleButton, name); !ok || v.Disabled == works {
			w.t.Errorf("the button %q works: %v, want %v (it is there: %v)", name, !v.Disabled, works, ok)
		}
	}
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
	w.exactly("203.0.113.10")
	w.click("203.0.113.10")
	w.can(true, "Who had it before")
	w.can(false, "Settle") // no guest has it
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

// Somebody of the provider who may only look changes nothing: with every row chosen that a
// button is for, only the buttons of somebody who may change things work.
func TestPublicAddressesLook(t *testing.T) {
	w, c, _, cluster := addressed(t)
	ctx := t.Context()
	p := made(t, c, cluster)
	if err := c.GrantPublic(ctx, p, "v1", 2); err != nil {
		t.Fatal(err)
	}
	assign(t, c, p.ID, "203.0.113.10")
	for _, sql := range []string{
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('looks', 'looks', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('looks', 'admin.settings.view')`,
	} {
		if _, err := w.db.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	lea := customer(t, c, client.Tenant{ID: client.Provider}, "lea@example.test", "looks")
	for _, one := range []struct {
		*window
		may bool
	}{{w, true}, {lea, false}} {
		one.click("Public addresses")
		one.exactly("Main")
		one.click("Main")
		one.can(true, "Details")
		one.can(one.may, "Add a pool", "Change", "Look at the cluster", "Delete")
		one.click("Details")
		one.exactly("203.0.113.10")
		one.click("203.0.113.10")
		one.can(true, "Who had it before")
		one.can(one.may, "Look at the cluster", "Settle")
		one.tab("Who may take some")
		one.exactly("Shop")
		one.click("Shop")
		one.can(one.may, "Let a datacenter take some", "Change", "Take it away")
	}
}

// made is the pool of mainPool, once the server has it.
func made(t *testing.T, c *client.Client, cluster string) client.PublicPool {
	t.Helper()
	if err := c.SavePublicPool(t.Context(), c.Once(nil), mainPool(cluster)); err != nil {
		t.Fatal(err)
	}
	all, err := c.PublicPools(t.Context())
	if err != nil || len(all) != 1 {
		t.Fatalf("%+v %v", all, err)
	}
	return all[0]
}

// What another provider reserves while the form is open stays reserved.
func TestPublicPoolOpenTwice(t *testing.T) {
	w, c, _, cluster := addressed(t)
	p := made(t, c, cluster)
	w.click("Public addresses")
	w.exactly("Main")
	w.click("Main")
	w.click("Change")
	w.until("Change “Main”", true)
	p.Reserved = []string{"203.0.113.10"}
	if err := c.SavePublicPool(t.Context(), nil, p); err != nil {
		t.Fatal(err)
	}
	rest := func() {
		t.Helper()
		w.scrolls(900)
		w.overwrite("Hours an address rests", "48")
		w.click("Save")
	}
	rest()
	w.until("Somebody else changed this pool since you opened it.", true)
	w.until("Change “Main”", true)
	w.picture("publicips-changed")
	w.click("Cancel")
	w.until("Change “Main”", false)
	w.exactly("8") // free, without the one that is reserved now
	w.click("Main")
	w.click("Change")
	w.until("Change “Main”", true)
	rest()
	w.until("Change “Main”", false)
	if all, err := c.PublicPools(t.Context()); err != nil || all[0].RestHours != 48 || !slices.Equal(all[0].Reserved, p.Reserved) {
		t.Errorf("saved %+v %v", all, err)
	}
}

// Nothing looks as if it was free or clean while nobody knows.
func TestPublicPoolUnknown(t *testing.T) {
	w, c, pve, cluster := addressed(t)
	p := made(t, c, cluster)
	pve.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if strings.Contains(path, "/100/") {
			return &lab.Trouble{Status: 595, Message: "No route to host"}
		}
		return nil
	}
	p.First = "203.0.113.11" // what was found for the range before counts no more
	if err := c.SavePublicPool(t.Context(), nil, p); err != nil {
		t.Fatal(err)
	}
	const why = "Nobody can take an address before a look has seen everything. The last one did not: The guest 100 web cannot be read: Proxmox says: No route to host."
	w.click("Public addresses")
	w.until(why, true)
	w.exactly("–") // what is free
	w.click("Main")
	w.click("Details")
	w.until("how many are free is not known", true)
	w.tab("Used without ProxCenter")
	w.until("Nobody knows yet what is in use on this network.", true)
	w.until(why, true)
	w.picture("publicips-unknown")
	for _, text := range []string{"None.", "last good look at", "router", "app (102)"} {
		if w.HasText(text) {
			t.Errorf("it shows %q", text)
		}
	}

	pve.Trouble = nil
	w.click("Look at the cluster")
	w.until("machine router (110) on pve1, card net1", true)
	w.until(why, false)
	if _, err := w.db.Exec(t.Context(), `UPDATE public_ip_pools SET looked_at = looked_at - interval '2 days'`); err != nil {
		t.Fatal(err)
	}
	const old = "Nobody can take an address now, because the last good look at the cluster is older than a day."
	w.click("Back")
	w.until(old, true)
	w.exactly("–")
	w.picture("publicips-paused")
	w.click("Main")
	w.click("Details")
	w.until(old, true)
	if _, err := w.db.Exec(t.Context(), `UPDATE public_ip_pools SET problem = 'The node pve2 is off.'`); err != nil {
		t.Fatal(err)
	}
	w.click("Back")
	w.until(old+" The one after it did not see everything: The node pve2 is off.", true)
}

// The address of a balancer is not for its datacenter to use, and can be on two machines.
func TestPublicAddressOfBalancer(t *testing.T) {
	w, c, _, cluster := addressed(t)
	p := made(t, c, cluster)
	servertest.Balanced(t, w.db, p.ID, cluster)
	w.click("Public addresses")
	w.exactly("Main")
	w.click("Main")
	w.click("Details")
	w.exactly("goes on a load balancer")
	w.click("203.0.113.11")
	w.click("Settle")
	for _, text := range []string{"The load balancer keeps the address", "have it renewed", "lb-1 (120) on pve1, card net1", "lb-2 (121) on pve1, card net1", "The work on it stopped."} {
		w.until(text, true)
	}
	if w.HasText("can put it on another guest") {
		t.Error("the dialog promises the address to the datacenter")
	}
	w.fill("Type the address to go on", "203.0.113.11")
	w.picture("publicips-settle-balancer")
	w.click("Settle it")
	w.until("203.0.113.11 is settled", true)
	w.exactly("a load balancer has it")
	w.click("203.0.113.11")
	w.can(false, "Settle")

	// A list that is not complete says so.
	if _, err := w.db.Exec(t.Context(), `INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, taken_at, given_back_at, rest_until, busy)
		SELECT 'm' || n, '203.0.113.13', $1, 'Main', 'v1', 'Shop', 'acme', 'Acme', 'x', '2026-01-01', '2026-01-02', '2026-01-02', false FROM generate_series(1, 1001) n`, p.ID); err != nil {
		t.Fatal(err)
	}
	w.tab("Who had one")
	w.overwrite("Address", "203.0.113.13")
	w.click("Look it up")
	w.until("There are more than these 1000. Choose a moment too.", true)
	w.picture("publicips-more")
	w.overwrite("Address", "203.0.113.11")
	w.click("Look it up")
	w.until("still has it", true)
	w.until("There are more than these", false)
}

func mainPool(cluster string) client.PublicPool {
	return client.PublicPool{Name: "Main", Cluster: cluster, Network: "vmbr1", VLAN: new(200), CIDR: "203.0.113.0/24", Gateway: "203.0.113.1", First: "203.0.113.10", Last: "203.0.113.20", RestHours: 24}
}

// A public address keeps a guest where it is. The app says so in words, and never with
// the code of the server.
func TestPublicAddressStaysBehind(t *testing.T) {
	w, c, pve, cluster := addressed(t)
	ctx := t.Context()
	p := made(t, c, cluster)
	if err := c.GrantPublic(ctx, p, "v1", 1); err != nil {
		t.Fatal(err)
	}
	assign(t, c, p.ID, "203.0.113.10")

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
