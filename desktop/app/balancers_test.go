package app

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestBalancerPlatformsPage(t *testing.T) {
	s := servertest.StartBalancing(t)
	ctx := t.Context()
	c, fingerprint := connected(t, s.Server)
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	w := windowOf(t, c, fingerprint)
	exec := func(sql string) {
		t.Helper()
		if _, err := s.DB.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	stored := func() client.BalancerPlatform {
		t.Helper()
		all, err := c.BalancerPlatforms(ctx)
		if err != nil || len(all) != 1 {
			t.Fatalf("%+v %v", all, err)
		}
		return all[0]
	}

	// The form stays until the server has taken it.
	w.click("Load balancers")
	w.until("Not set up", true)
	w.click("lab")
	w.click("Details")
	w.until("Nobody has said yet where the machines of load balancers stand.", true)
	w.click("Set it up")
	w.until("Tenants can make load balancers here", true)
	w.overwrite("A datacenter may have", "many")
	w.click("Save")
	w.until("Choose the three storages and the network with internet.", true)
	w.picture("balancers-form")
	w.scrolls(2000)
	w.takes("Network with internet", "vmbr0")
	w.click("Save")
	w.until("Say how many a datacenter may have", true)
	w.scrolls(-2000)
	w.overwrite("A datacenter may have", "5")
	w.overwrite("Pool", "vdc-mine")
	w.scrolls(2000)
	w.click("A fixed address")
	w.scrolls(2000)
	w.click("Save")
	w.until("Type the fixed address, or let the machine ask for one.", true)
	w.fill("Address", "10.9.0.5/24")
	w.fill("Gateway", "10.9.0.1")
	w.fill("Name servers", "10.9.0.1")
	w.picture("balancers-form-end")
	w.click("Save")
	w.until("Pools that begin with vdc- belong to virtual datacenters.", true)
	if stored().Set {
		t.Error("the settings were taken with the pool of a tenant")
	}
	w.scrolls(-2000)
	w.overwrite("Pool", "pxc-balancers")
	w.click("Save")
	w.until("The settings of “lab” are saved", true)
	w.until("There is no template for pve1, pve2", true)
	if p := stored(); p.Most != 5 || len(p.Nodes) != 2 || p.Storage != "disks" || p.Images != "local" || p.Snippets != "local" || p.Network.Bridge != "vmbr0" || p.Network.Gateway != "10.9.0.1" || !p.Offered {
		t.Errorf("stored %+v", p)
	}
	w.picture("balancers-settings")

	// The template: a machine without internet, taken back, and then one with it.
	s.Offline.Store(true)
	w.click("Template")
	w.until("There is no template yet.", true)
	w.click("Make the template")
	w.until("Then the templates that it made before are deleted.", true)
	w.click("Go on")
	w.until("You can close this.", true)
	w.until("Made the machine", true)
	w.picture("balancers-work")
	w.click("Stop")
	w.ends("Stopped")
	w.click("Undo")
	w.until("What this work made is destroyed again", true)
	w.click("Go on") // of the question, which lies above that of the work
	w.ends("Undone")
	w.click("Close")
	s.Offline.Store(false)
	w.click("Make the template")
	w.click("Go on")
	w.ends("Done")
	w.until("Everything that is needed is there.", true)
	w.picture("balancers-work-done")
	w.click("Close")
	w.until("Nobody can make one now", false)
	w.until("HAProxy 2.", true)
	w.picture("balancers-template")
	if p := stored(); !p.Ready || len(p.Templates) != 2 {
		t.Errorf("%+v", p)
	}

	// A template of the provider stays named when something else changes.
	s.Lab.Put(9100, lab.Guest{Kind: "qemu", Node: "pve1", Config: map[string]any{"name": "mine", "template": 1, "smbios1": "uuid=mine", "agent": "enabled=1", "scsi0": "disks:base-9100-disk-0,size=8G", "ide2": "disks:vm-9100-cloudinit,media=cdrom"}})
	w.click("How it is set")
	w.click("Set it up")
	w.until("Tenants can make load balancers here", true)
	w.scrolls(2000)
	w.fill("Templates of yours", "9100")
	w.click("Save")
	w.until("Seldom needed", false)
	w.exactly("9100")
	w.click("Set it up")
	w.until("Tenants can make load balancers here", true)
	w.overwrite("A datacenter may have", "4")
	w.click("Save")
	w.until("Seldom needed", false)
	w.exactly("4, unless it has a limit of its own")
	if p := stored(); p.Most != 4 || len(p.Own()) != 1 || p.Own()[0] != 9100 || p.Network.Address != "10.9.0.5/24" {
		t.Errorf("stored %+v", p)
	}
	w.click("Template")
	w.exactly("you")
	if err := c.SaveBalancerPlatform(ctx, stored()); err != nil { // it lacks HAProxy
		t.Fatal(err)
	}

	// How many one datacenter may have.
	w.click("Limits")
	w.until("A datacenter may have 4 load balancers, unless it has a number here.", true)
	w.click("Set a limit")
	w.takes("Datacenter", "Shop of Acme")
	w.overwrite("Load balancers it may have", "1")
	w.picture("balancers-limit")
	w.click("Save")
	w.until("The datacenter may have 1 load balancer", true)
	w.exactly("Shop")
	w.exactly("Acme")
	w.picture("balancers-limits")
	if p := stored(); len(p.Limits) != 1 || p.Limits[0].Most != 1 {
		t.Errorf("%+v", p.Limits)
	}
	w.click("Shop")
	w.click("Take the limit away")
	w.until("“Shop” may have as many as the others", true)
	if p := stored(); len(p.Limits) != 0 {
		t.Errorf("%+v", p.Limits)
	}
	w.click("Back")

	// Those of all tenants, with their machines.
	w.click("Those of all tenants")
	w.until("No tenant has a load balancer.", true)
	ann := customer(t, c, tenantCalled(t, c, "Acme"), "ann@example.test", "role_tenant_admin")
	if _, err := client.Send[struct{}](ctx, ann.app.client, http.MethodPost, "/api/v1/vdcs/v1/balancers", s.Order("web-shop", 2)); err != nil {
		t.Fatal(err)
	}
	until := func(what string, fits func(client.TenantBalancer) bool) client.TenantBalancer {
		t.Helper()
		for end := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
			all, err := c.TenantBalancers(ctx)
			if err != nil || len(all) != 1 || time.Now().After(end) {
				t.Fatalf("%+v %v, want one that %s", all, err, what)
			}
			if fits(all[0]) {
				return all[0]
			}
		}
	}
	serves := func(b client.TenantBalancer) bool { return b.State == "serving" }
	b := until("serves", serves)
	w.click("Refresh")
	w.exactly("web-shop")
	w.exactly("203.0.113.10")
	w.exactly(whereabouts(b))
	w.click("web-shop")
	w.click("Start its machines") // is off
	w.until("Start the machines of", false)
	w.picture("balancers-all")
	w.click("Details")
	w.until("small, 2 machines", true)
	w.until("Make the balancer: done", true)
	w.until("“Shop” of Acme, on lab", true)
	w.picture("balancers-one")
	w.click("Close")

	// One of its machines is off, and another file was changed by hand.
	s.Lab.Change(b.Guests[0].VMID, func(g *lab.Guest) { g.Status = "stopped" })
	s.Lab.Open(b.Guests[1].VMID, func(in *lab.Inside) { in.Files["/etc/haproxy/haproxy.cfg"] += "# mine\n" })
	if _, err := client.Get[struct{}](ctx, ann.app.client, "/api/v1/vdcs/v1/balancers/"+b.ID+"/health"); err != nil {
		t.Fatal(err)
	}
	until("lacks a machine", func(b client.TenantBalancer) bool { return b.State == "degraded" && b.Guests[0].How == "off" })
	w.click("Refresh")
	w.until("serves partly", true)
	w.until("Somebody has changed the machine "+itoa(b.Guests[1].VMID)+" by hand.", true)
	w.picture("balancers-degraded")
	w.click("Details")
	w.until("Somebody has changed the file of HAProxy.", true)
	w.picture("balancers-one-degraded")
	w.click("Close")
	w.click("Start its machines")
	w.until("Somebody may have switched one off for a reason", true)
	w.click("Go on")
	w.until("The machines of “web-shop” have started", true)
	w.until("serves partly", false)
	if s.Lab.Guest(b.Guests[0].VMID).Status != "running" {
		t.Error("it did not start")
	}
	// A new machine may get the number of an old one, but never its identifier.
	identity := func(g client.BalancerGuest) any { return s.Lab.Guest(g.VMID).Config["smbios1"] }
	before := []any{identity(b.Guests[0]), identity(b.Guests[1])}
	w.click("Renew its machines")
	w.until("open connections break", true)
	w.click("Go on")
	w.until("“web-shop” gets new machines", true)
	b = until("serves after its renewal", func(b client.TenantBalancer) bool { return serves(b) && b.Work != nil && b.Work.Status == "done" })
	for _, g := range b.Guests {
		if slices.Contains(before, identity(g)) {
			t.Errorf("the machine %d is an old one", g.VMID)
		}
	}

	// After an import. A look that is not true any more does not end the pause.
	exec(`UPDATE balancer_platforms SET paused = true`)
	w.click("Clusters")
	w.until("Rests since an import", true)
	w.picture("balancers-clusters")
	w.click("lab")
	w.click("Set it up") // is off
	w.until("Tenants can make load balancers here", false)
	w.click("Details")
	w.until("Load balancers rest here since the configuration was imported.", true)
	w.click("After an import")
	w.until("All machines are as they are stored.", true)
	exec(`UPDATE balancers SET listeners = jsonb_set(listeners, '{0,port}', '81')`)
	w.click("Let them go on")
	w.until("Both would change the same machines.", true)
	w.picture("balancers-resume")
	w.click("Go on")
	w.until("Something has changed since you looked.", true)
	w.until("runs something else than what is stored. It will get what is stored.", true)
	w.picture("balancers-compare")
	if !stored().Paused {
		t.Error("it goes on after an old look")
	}
	w.click("Let them go on")
	w.click("Go on")
	w.until("The load balancers on “lab” go on", true)
	w.until("Load balancers rest here", false)
	w.until("Let them go on", false)
	if stored().Paused {
		t.Error("it still rests")
	}
	w.tracked()

	ann.click("Load balancers")
	ann.until("Only the provider of this server sees this page.", true)
}

// Who only looks after the settings sees all of it, and changes nothing.
func TestBalancersOnlySeen(t *testing.T) {
	s := servertest.StartBalancing(t)
	ctx := t.Context()
	c, _ := connected(t, s.Server)
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('looks', 'Looks', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('looks', 'admin.settings.view'), ('looks', 'vm.view'), ('looks', 'connection.view')`,
		`INSERT INTO balancer_platforms (connection_id, offered, nodes, storage, images, snippets, pool, first_number, most, network, paused, created_at, updated_at) VALUES ('lab', true, '{pve1}', 'disks', 'local', 'local', 'pxc-balancers', 9000, 3, '{"bridge": "vmbr0"}', true, now(), now())`,
	} {
		if _, err := s.DB.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	w := customer(t, c, client.Tenant{ID: client.Provider}, "lena@example.test", "looks")
	w.click("Load balancers")
	w.until("Rests since an import", true)
	w.click("lab")
	w.click("Details")
	w.click("After an import")
	w.until("All machines are as they are stored.", true)
	w.click("Let them go on") // is off
	w.until("Both would change the same machines.", false)
	w.click("Limits")
	w.click("Set a limit")
	w.until("Load balancers it may have", false)
	w.click("Template")
	w.click("Make the template")
	w.until("Then the templates that it made before are deleted.", false)
}
