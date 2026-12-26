package portal_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
)

// namesOpen has the zone shop.cust.net, the pool of public addresses and the zone for
// their names.
func namesOpen(t *testing.T) (*portaltest.Stage, *nameServers, string) {
	s, pool := opening(t)
	d := openDNS(s)
	d.lets(portaltest.Production, 5)
	d.has(portaltest.Production, "shop", "shop.cust.net", records("www.shop.cust.net", "A", "198.51.100.7"), records("strange.shop.cust.net", "A", "203.0.113.19"))
	d.admin("PUT", "/admin/dns-servers/"+d.id, map[string]any{"name": "Box 7", "apiUrl": d.URL, "nameServers": []string{"ns1.provider.com", "ns2.provider.com"},
		"soa": map[string]string{"contact": "hostmaster@provider.com"}, "reverseZones": []string{"113.0.203.in-addr.arpa"}})
	d.Put("113.0.203.in-addr.arpa", "", records("11.113.0.203.in-addr.arpa", "PTR", "host-11.provider.com."))
	return s, d, pool
}

func TestFollowPages(t *testing.T) {
	s, d, pool := namesOpen(t)
	ip := taken(s, pool, "203.0.113.10")
	taken(s, pool, "203.0.113.11")
	const zone, page = "shop.cust.net", domains + "/production/shop"
	is := func(name, want string) {
		t.Helper()
		if got := fmt.Sprint(d.Contents(zone, name+"."+zone, "A")); got != want {
			t.Errorf("%s is %s, want %s", name, got, want)
		}
	}
	b := s.As(portaltest.Admin)
	b.Open(page).Has("strange A address 203.0.113.19", "This virtual datacenter does not have 203.0.113.19.").Lacks("does not have 198.51.100.7")

	form := b.Open(page).Follow("New record").Follow("Follow a public address").At(page+"/follow").Has("203.0.113.10", "203.0.113.11", "goes when you give the address back")
	form.Press("Follow it", "name", "").Is(422).Has("Write a name such as www")
	form.Press("Follow it", "name", "api", "address", "none").Is(422).Has("Choose one.")
	form.Press("Follow it", "name", "api").Is(200).At(page).Has("api.shop.cust.net follows 203.0.113.10 from now on.", "Follows the public address 203.0.113.10.").Withholds("Change of api A", "Delete of api A")
	is("api", "[203.0.113.10]")
	b.Open(page + "/records/A/api").Is(403).Has("Let go of what they follow")

	// Records that are there go only after a question.
	d.changed()
	asks := b.Open(page+"/records/A/www").Follow("Follow a public address").Press("Follow it").Is(409).Has("Let www.shop.cust.net follow 203.0.113.10?", "198.51.100.7 goes", "203.0.113.10 comes")
	if d.changed() {
		t.Error("something was written before the answer")
	}
	d.Change(zone, "www."+zone, "A", "198.51.100.8")
	asks = asks.Press("Follow it").Is(409).Has("198.51.100.8 goes")
	is("www", "[198.51.100.8]")
	asks.Press("Follow it").Is(200).At(page)
	is("www", "[203.0.113.10]")

	// Somebody changes it by hand, and then a person lets go.
	d.Change(zone, "www."+zone, "A", "198.51.100.9")
	question := b.Open(page).Has("Somebody changed these records elsewhere").Offers("Follow again of www A").Withholds("Follow again of api A").Follow("Let go of www A").At(page + "/records/A/www/let-go")
	question.Has("Let go of the public address 203.0.113.10?", "stay as they are now").Press("Let go").Is(200).At(page).Has("follow nothing any more").Offers("Change of www A")
	is("www", "[198.51.100.9]")
	b.Open(page + "/records/A/www/let-go").Is(404)

	// What others may.
	for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
		o := s.As(who)
		o.Open(page).Has("Follows the public address 203.0.113.10.").Withholds("Let go of api A")
		for _, path := range []string{"/follow", "/records/A/api/let-go"} {
			o.Open(page + path).Is(403).Has("dns.manage")
		}
		o.Post(page+"/follow", "tenant", "acme", "name", "x", "address", ip[len(ours)+1:]).Is(403)
		o.Post(page+"/records/A/api/let-go", "tenant", "acme").Is(403)
	}
	s.As(portaltest.Neighbor).Open(page + "/follow").Is(404)

	// It goes with the address.
	b.Open(page+"/follow").Press("Follow it", "name", "hand", "address", ip[len(ours)+1:]).At(page)
	b.Open(ip+"/give-back").Has("are taken out as soon as the DNS server takes it", "Those that somebody changed by hand stay.").Press("Give 203.0.113.10 back", "name", "203.0.113.10").Is(200)
	b.Open(page).Has("They can still lead to its address. They are taken out as soon as the DNS server takes it.").Lacks("not written yet")
	// One that was changed by hand stays, and nobody can choose that address again.
	d.Change(zone, "hand."+zone, "A", "203.0.113.10", "198.51.100.9")
	s.Exec(`UPDATE dns_links SET done = asked WHERE name = 'hand.` + zone + `'`)
	b.Open(page).Has("Somebody changed these records elsewhere, so they stay, and can still lead to its address.").Withholds("Follow again of hand A")
}

// A load balancer is offered by its name, for who may see it.
func TestFollowBalancer(t *testing.T) {
	s := portaltest.New(t)
	openBalancers(s)
	d := openDNS(s)
	d.lets(portaltest.Production, 5)
	const zone, page = "shop.cust.net", domains + "/production/shop"
	d.has(portaltest.Production, "shop", zone, records("www."+zone, "A", "198.51.100.7"))
	b := s.As(portaltest.Admin)
	b.Open(page+"/follow").Is(200).Has("You have no public address and no load balancer yet").Offers("Public addresses", "Load balancers")
	at := makeBalancer(s, b, "front")
	front := at[strings.LastIndex(at, "/")+1:]
	var ip string
	if err := s.Kit.DB.QueryRow(s.Context(), `SELECT i.address FROM balancers b JOIN public_ips i ON i.id = b.public_ip_id WHERE b.id = $1`, front).Scan(&ip); err != nil {
		t.Fatal(err)
	}
	is := func(name, want string) {
		t.Helper()
		if got := fmt.Sprint(d.Contents(zone, name+"."+zone, "A")); got != want {
			t.Errorf("%s is %s, want %s", name, got, want)
		}
	}

	form := b.Open(page+"/records/new").Has("or load balancers").Follow("Follow a public address").At(page+"/follow").Has("Load balancer front ("+ip+")", ip+" (load balancer front)")
	form.Press("Follow it", "name", "api", "address", front).Is(200).At(page).
		Has("api.shop.cust.net follows the load balancer front from now on.", "The record goes when you delete the load balancer front.", "Follows the load balancer front.")
	is("api", "["+ip+"]")
	b.Open(page+"/follow?name=www").Press("Follow it", "address", front).Is(409).Has("Let www.shop.cust.net follow the load balancer front?", "198.51.100.7 goes", ip+" comes", "goes when you delete the load balancer front").
		Press("Follow it").Is(200).At(page)
	is("www", "["+ip+"]")
	b.Open(page+"/records/A/www/let-go").Has("Let go of the load balancer front?", "Nothing changes them any more when the load balancer goes.").Press("Let go").Is(200)
	b.Open(at + "/delete").Has("DNS records that follow it are taken out as soon as the DNS server takes it.")

	// Who may see only one of the two is offered only that, and nothing takes the other.
	for id, rights := range map[string][2]string{"names": {"balancer.view", ip + " (load balancer"}, "doors": {"publicip.view", "Load balancer front"}} {
		s.Exec(`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('`+id+`', '`+id+`', now(), now())`,
			`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT '`+id+`', id FROM rbac_permissions WHERE name IN ('vm.view', 'connection.view', 'dns.view', 'dns.manage', '`+rights[0]+`')`)
		s.Person(id, "acme", id)
		s.As(id).Open(page + "/follow").Is(200).Lacks(rights[1]).Has(ip)
	}
	s.As("doors").Open(page+"/follow").Press("Follow it", "name", "x", "address", front).Is(422).Has("Choose one.")
	s.Exec(`DELETE FROM rbac_role_permissions WHERE role_id = 'names' AND permission_id = 'balancer.view'`)
	none := s.As("names")
	none.Open(page + "/records/new").Is(200).Withholds("Follow a public address")
	none.Open(page+"/follow").Is(200).Has("You see no public address and no load balancer here").Lacks(ip, "front").Withholds("Load balancers")
	none.Post(page+"/follow", "tenant", "acme", "name", "x", "address", front).Is(422)
	is("x", "[]")

	// One that is gone is not offered, and its records go with it.
	b.Open(at+"/delete").Press("Delete front", "name", "front").Is(200)
	k8sruns.Of(s.Kit).Wait()
	b.Open(page + "/follow").Lacks("Load balancer front")
	b.Open(page).Has("Follows a load balancer that is gone.", "They can still lead to its address.")
}

func TestReverseNamePages(t *testing.T) {
	s, d, pool := namesOpen(t)
	ip, provided := taken(s, pool, "203.0.113.10"), taken(s, pool, "203.0.113.11")
	name := "/portal/reverse-names/production/" + ip[len(ours)+1:]
	d.world.Host("mail.shop.org", "203.0.113.10")
	d.world.Host("www.bank.org", "198.51.100.1")
	b := s.As(portaltest.Admin)
	form := b.Open(ip).Has("Reverse name", "It has none.").Follow("Set the name").At(name).Has("It has to lead to 203.0.113.10 already.")
	d.changed()
	form.Press("Set it", "name", "").Is(422).Has("Write a name such as mail.example.org.")
	form.Press("Set it", "name", "mail").Is(400).Has(`"mail" is not the whole name of a server`)
	form.Press("Set it", "name", "www.bank.org").Is(409).Has("www.bank.org does not lead to 203.0.113.10.")
	if d.changed() {
		t.Error("something was written")
	}
	form.Press("Set it", "name", "mail.shop.org").Is(200).At(ip).Has("203.0.113.10 is called mail.shop.org now.").Offers("Change the name", "Delete the name")
	if got := d.Contents("113.0.203.in-addr.arpa", "10.113.0.203.in-addr.arpa", "PTR"); fmt.Sprint(got) != "[mail.shop.org.]" {
		t.Errorf("the server has %q", got)
	}
	form.Press("Set it", "name", "mail.shop.org").Is(409).Has("Somebody changed this name meanwhile.")
	// One of the provider can be replaced, and not deleted.
	b.Open(provided).Has("host-11.provider.com").Offers("Change the name").Withholds("Delete the name")

	for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
		o := s.As(who)
		o.Open(ip).Has("mail.shop.org").Withholds("Change the name", "Delete the name")
		o.Open(name).Is(403)
		o.Post(name, "tenant", "acme", "name", "mail.shop.org").Is(403)
		o.Post(name+"/delete", "tenant", "acme").Is(403)
	}
	s.As(portaltest.Neighbor).Open(name).Is(404)

	d.pause(true)
	b.Open(ip).Has("The provider has paused the DNS server").Withholds("Change the name")
	d.pause(false)
	d.Down(true)
	b.Open(ip).Is(200).Has("The DNS server does not answer now.").Withholds("Change the name")
	d.Down(false)
	// A server that hangs does not hold up the page for long, and not at all what refreshes it.
	d.Silent(true)
	begun := time.Now()
	page := b.Open(ip).Is(200).Has("The DNS server does not answer now.").Offers("Put it on a machine")
	if took := time.Since(begun); took > 8*time.Second {
		t.Errorf("the page took %s", took)
	}
	begun = time.Now()
	page.Refresh().Is(200).Lacks("Reverse name")
	if took := time.Since(begun); took > 1500*time.Millisecond {
		t.Errorf("what keeps the page fresh took %s", took)
	}
	d.Silent(false)
	b.Open(ip).Follow("Delete the name").At(name + "/delete").Has("mail.shop.org goes").Press("Delete it").Is(200).At(ip).Has("It has none.")
	b.Open(name + "/delete").Is(404)

	// Where nobody opened names, there is no such part.
	d.Drop("113.0.203.in-addr.arpa")
	b.Open(ip).Is(200).Lacks("Reverse name")
	b.Open(name).Is(409).Has("The provider has not opened names for this address")
}
