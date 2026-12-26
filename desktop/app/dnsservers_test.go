package app

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

func TestDNSServersPage(t *testing.T) {
	server, db := servertest.StartDB(t)
	w, c, cluster := adaOn(t, server, db, servertest.NewCluster(t).Connection())
	ctx := t.Context()
	if err := c.SaveTenant(ctx, client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	acme := tenantCalled(t, c, "Acme")
	if _, err := db.Exec(ctx, `INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('shop', $1, $2, 'Shop', 'shop', 'p')`, acme.ID, cluster); err != nil {
		t.Fatal(err)
	}
	pdns := dnstest.New(t)
	pdns.Put("example.org", "")

	w.click("DNS servers")
	w.until("No DNS servers.", true)
	w.click("Add a server")
	w.fill("Name", "Main")
	w.fill("Address of its API", pdns.URL)
	w.fill("Key of the API", "wrong")
	w.fill("Name servers", "ns1.example.net, ns2.example.net")
	w.fill("Contact", "hostmaster@example.net")
	w.fill("Parent domains", "customers.example.net")
	w.picture("dns-new")
	w.click("Save")
	w.until("“Main” is saved", true)
	w.until("not looked at yet", true)
	w.click("Main")
	w.click("Test it")
	w.until("Wrong", true)
	w.click("Close")
	w.click("Change")
	w.until("Leave it empty to keep the one that is set.", true)
	w.fill("Key of the API", pdns.Key)
	w.click("Save")
	w.until("Change “Main”", false)
	for all, err := c.DNSServers(ctx); ; all, err = c.DNSServers(ctx) { // the message is the one of before
		if err != nil || len(all) != 1 {
			t.Fatalf("%+v %v", all, err)
		}
		if _, checks, err := c.TestDNSServer(ctx, all[0]); err == nil && checks[0].State == "ok" {
			if all[0].Keep.Most != 86400 || all[0].HoldDays != 90 || all[0].Start.Contact != "hostmaster@example.net" {
				t.Errorf("stored %+v", all[0])
			}
			break
		}
		w.Frame()
	}
	w.click("Test it")
	w.until("The API answers, and takes the key", true)
	w.picture("dns-test")
	w.click("Close")
	w.picture("dns-servers")

	// Zones in which tenants name their addresses. The route says why one is refused.
	pdns.Put("113.0.203.in-addr.arpa", "")
	reverse := func(typed, says string) {
		t.Helper()
		w.click("Change")
		w.until("Change “Main”", true)
		w.scrolls(400)
		w.overwrite("Reverse zones", typed)
		if typed == "" {
			w.Key(0, ui.KeyBackspace)
		}
		w.click("Save")
		w.until(says, true)
	}
	w.click("Change")
	w.until("Each tenant with a public address in them can set its reverse name", true)
	w.until("such as 113.0.203.in-addr.arpa for 203.0.113.0/24", true)
	w.scrolls(400)
	w.picture("dns-reverse")
	w.click("Cancel")
	reverse("203.0.113.0/24", "A reverse zone is that of a whole network")
	reverse("0.203.in-addr.arpa, 113.0.203.in-addr.arpa", "and another zone in the list have the same addresses")
	stored := func(want ...string) client.DNSServer {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); ; w.Frame() { // the message can be the one of before
			all, err := c.DNSServers(ctx)
			if err == nil && len(all) == 1 && slices.Equal(all[0].ReverseZones, want) {
				return all[0]
			}
			if time.Now().After(end) {
				t.Fatalf("reverse zones %+v %v, want %q", all, err, want)
			}
		}
	}
	other := stored()
	other.ID, other.Name, other.Parents, other.ReverseZones = "", "Other", nil, []string{"100.51.198.in-addr.arpa"}
	if err := c.SaveDNSServer(ctx, c.Once(nil), other, pdns.Key); err != nil {
		t.Fatal(err)
	}
	reverse("100.51.198.in-addr.arpa", "The DNS server Other has the names of the addresses in 100.51.198.in-addr.arpa already")
	if _, err := db.Exec(ctx, `DELETE FROM dns_servers WHERE name = 'Other'`); err != nil {
		t.Fatal(err)
	}
	reverse("113.0.203.IN-ADDR.arpa.", "“Main” is saved")
	main := stored("113.0.203.in-addr.arpa")
	w.click("Test it")
	w.until("The serial of 113.0.203.in-addr.arpa does not grow with a change", true)
	w.click("Close")
	if _, err := db.Exec(ctx, `INSERT INTO dns_links (id, server_id, zone_id, reverse_zone, vdc_id, name, type, kind, target, content, ttl, seen, asked, done, created_at) VALUES ('ptr', $1, NULL, '113.0.203.in-addr.arpa', 'shop', '10.113.0.203.in-addr.arpa', 'PTR', 'public-ip', 'x', 'www.example.org.', 3600, 'x', 1, 1, now())`, main.ID); err != nil {
		t.Fatal(err)
	}
	reverse("", "Tenants have set 1 names of addresses there")
	stored("113.0.203.in-addr.arpa")
	if _, err := db.Exec(ctx, `DELETE FROM dns_links`); err != nil {
		t.Fatal(err)
	}
	reverse("", "“Main” is saved")
	stored()
	pdns.Drop("113.0.203.in-addr.arpa")

	// Who may use it.
	w.click("Details")
	w.until("No datacenter may use it yet.", true)
	w.click("Let a datacenter use it")
	w.takes("Datacenter", "Shop of Acme")
	w.overwrite("Domains it may have", "2")
	w.click("customers.example.net")
	w.picture("dns-grant")
	w.click("Save")
	w.until("The datacenter may have 2 domains", true)
	w.until("0 of 2", true)
	w.picture("dns-grants")

	// A domain that is on the server already, and one below the parent domain.
	w.click("Domains")
	w.until("nobody here", true)
	w.click("example.org")
	w.click("Give this one")
	w.takes("Datacenter", "Shop of Acme")
	w.fill("Why it gets the domain", "They showed the bill of the registrar.")
	w.picture("dns-vouch")
	w.click("Give it")
	w.until("The datacenter has “example.org” now", true)
	w.until("you vouched for it", true)
	w.until("nobody here", false)
	w.click("Give a domain to a datacenter")
	w.fill("Domain", "web.customers.example.net")
	w.takes("Datacenter", "Shop of Acme")
	w.fill("Why it gets the domain", "It was theirs before.")
	w.click("Give it")
	w.until("The datacenter has “web.customers.example.net” now", true)
	w.exactly("web.customers.example.net")
	w.picture("dns-zones")
	w.click("web.customers.example.net")
	w.click("Delete")
	w.until("so nothing below it answers any more, mail too.", true)
	w.click("Delete it") // is off until the name is typed
	w.until("Delete the domain “web.customers.example.net”?", true)
	if pdns.Zone("web.customers.example.net") == nil {
		t.Error("deleted without its name")
	}
	w.fill("Type its name to go on", "web.customers.example.net")
	w.click("Delete it")
	w.until("“web.customers.example.net” is deleted", true)
	if pdns.Zone("web.customers.example.net") != nil || pdns.Zone("example.org") == nil {
		t.Error("the wrong zone is gone")
	}
	w.click("Held names")
	w.until("Shop of Acme", true)
	w.picture("dns-held")
	w.click("web.customers.example.net")
	w.click("Let everybody have it")
	w.until("Whoever takes the name next gets them.", true)
	w.click("Go on")
	w.until("No name is held.", true)

	// While the server is away, what is known shows. While it rests, nothing changes.
	pdns.Down(true)
	w.click("Domains")
	w.until("The server does not answer, so only what ProxCenter knows shows", true)
	w.until("example.org", true)
	pdns.Down(false)
	w.click("Back")
	w.exactly("Main")
	w.click("Main")
	w.click("Delete")
	w.fill("Type its name to go on", "Main")
	w.click("Delete it")
	w.until("is still used by the zones example.org", true)
	w.click("Pause it")
	w.until("nobody can change them until you let it go on", true)
	w.click("Go on")
	w.until("“Main” rests", true)
	w.until("Let it go on", true)
	w.picture("dns-rests")
	w.click("Let it go on")
	w.until("a second copy of ProxCenter would change the zones of the first one", true)
	w.click("Go on")
	w.until("“Main” goes on", true)
	if all, err := c.DNSServers(ctx); err != nil || all[0].Paused {
		t.Errorf("%+v %v", all, err)
	}
	w.tracked()
	if text := strings.Join(w.Texts(), " "); strings.Contains(text, pdns.Key) {
		t.Error("the key shows")
	}

	bob := customer(t, c, acme, "bob@example.test", "role_tenant_admin")
	bob.click("DNS servers")
	bob.until("Only the provider of this server sees this page.", true)
}
