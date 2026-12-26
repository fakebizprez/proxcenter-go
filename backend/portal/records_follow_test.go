package portal_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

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
	b.Open(page).Has("They can still lead to an address that is not yours any more. They are taken out as soon as the DNS server takes it.").Lacks("not written yet")
	// One that was changed by hand stays, and nobody can choose that address again.
	d.Change(zone, "hand."+zone, "A", "203.0.113.10", "198.51.100.9")
	s.Exec(`UPDATE dns_links SET done = asked WHERE name = 'hand.` + zone + `'`)
	b.Open(page).Has("Somebody changed these records elsewhere, so they stay, also with an address that is not yours any more. Let go of it, then change or delete them.").Withholds("Follow again of hand A")
}

// balancing has the zone shop.cust.net beside load balancers.
func balancing(t *testing.T) (*portaltest.Stage, *nameServers) {
	s := portaltest.New(t)
	openBalancers(s)
	d := openDNS(s)
	d.lets(portaltest.Production, 5)
	d.has(portaltest.Production, "shop", "shop.cust.net")
	return s, d
}

// A record can follow a load balancer as well, and says so everywhere.
func TestFollowBalancer(t *testing.T) {
	s, d := balancing(t)
	b := s.As(portaltest.Admin)
	at := makeBalancer(s, b, "shop")
	const zone, page = "shop.cust.net", domains + "/production/shop"
	id := at[strings.LastIndex(at, "/")+1:]
	b.Open(page+"/follow").Has("Load balancer shop (203.0.113.10)").Press("Follow it", "name", "www", "address", "balancer/"+id).At(page).
		Has("www.shop.cust.net follows the load balancer shop from now on.", "The record goes when you delete the load balancer.", "Follows the load balancer shop.")
	if got := fmt.Sprint(d.Contents(zone, "www."+zone, "A")); got != "[203.0.113.10]" {
		t.Errorf("the record is %s", got)
	}
	b.Open(page+"/follow").Press("Follow it", "name", "www", "address", "balancer/none").Is(422).Has("Choose one.")
	// What it follows can be another thing with the same address, after a question.
	b.Open(page+"/follow").Press("Follow it", "name", "api", "address", ofBalancer(s, "shop", "public_ip_id")).At(page).Has("Follows the public address 203.0.113.10.")
	b.Open(page+"/follow").Press("Follow it", "name", "api", "address", "balancer/"+id).Is(409).Has("Let api.shop.cust.net follow the load balancer shop?", "It does not follow the public address 203.0.113.10 any more.").Press("Follow it").At(page).Has("api.shop.cust.net follows the load balancer shop")
	b.Open(page + "/records/A/api/let-go").Has("Let go of the load balancer shop?")
	// Who sees no balancers is not offered one.
	s.Person("dns", "acme", "role_tenant_viewer")
	s.Exec(`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('names', 'names', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('names', 'connection.view'), ('names', 'vm.view'), ('names', 'dns.view'), ('names', 'dns.manage'), ('names', 'publicip.view')`,
		`DELETE FROM rbac_user_roles WHERE user_id = 'dns'`)
	s.Give("dns", "acme", "names", "global", "")
	s.As("dns").Open(page + "/follow").Has("203.0.113.10").Lacks("Load balancer shop (")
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
