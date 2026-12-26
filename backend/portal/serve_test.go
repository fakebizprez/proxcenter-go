package portal_test

import (
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

var serve = flag.Duration("serve", 0, "how long TestServe keeps the portal running for a browser")

// TestServe runs the portal with its stand-ins, so that somebody can look at it:
//
//	go test ./backend/portal -v -timeout 2h -run TestServe -serve 1h
//
// Without -serve it only makes what is to be seen, so that this goes on working. It
// writes down the address. It has to be opened as it stands there, because the
// cookies belong to it. The cluster with the databases needs a private address of this
// computer, and without one the test is skipped.
func TestServe(t *testing.T) {
	s := filtering(t)
	s.Lab.Replaces = true
	const day = 24 * time.Hour
	yesterday := time.Now().Add(-day).Unix()
	for vmid, name := range map[int]string{100: "web-01", 101: "db-01"} {
		back(s, portaltest.Production, vmid, name, day, lab.Archive{Config: s.Lab.Guest(vmid).Config})
		back(s, portaltest.Production, vmid, name, 8*day, lab.Archive{Config: s.Lab.Guest(vmid).Config, Check: map[int]string{100: "failed", 101: "none"}[vmid], Protected: vmid == 101})
	}
	s.Lab.Backups(map[string]any{"id": "nightly", "enabled": 1, "schedule": "02:30", "storage": "vault-production", "pool": portaltest.Production, "comment": "Every night", "mode": "snapshot", "prune-backups": "keep-last=3,keep-weekly=4", "next-run": time.Now().Add(5 * time.Hour).Unix()})
	const command = "vzdump 100 101 102 --storage vault-production --mode snapshot --prune-backups keep-last=3,keep-weekly=4 --quiet 1"
	s.Lab.Ran("vzdump", 0, day, 2*time.Minute, "OK", command)
	s.Lab.Ran("vzdump", 0, 2*day, 90*time.Second, "job errors", command)
	s.Lab.Ran("qmstart", 100, 3*day, 3*time.Second, "OK", "")
	s.Lab.Ran("qmsnapshot", 100, 26*time.Hour, 9*time.Second, "unable to reach pve1: no space left on device", "")
	s.Lab.Ran("qmigrate", 101, 2*day, time.Minute, "command 'ssh pve7' failed: exit code 255", "")
	s.Lab.Ran("vzdump", 102, 5*time.Minute, 0, "", "vzdump 102 --storage vault-production")
	s.Exec(`INSERT INTO vdc_ipam_allocations (id, subnet_id, vnet_id, connection_id, vdc_id, ip, ip_int, mac, vmid, hostname, created_at) VALUES
		('one', 'front', 'front', 'lab', 'production', '10.20.0.11', 169082891, 'BC:24:11:00:00:00', 100, 'web-01', now()), ('two', 'front', 'front', 'lab', 'production', '10.20.0.13', 169082893, 'BC:24:11:00:00:0D', 999, 'gone-01', now())`)
	selfService(s, "acme")
	s.Lab.Change(100, func(g *lab.Guest) {
		g.Snapshots = []lab.Snapshot{{Name: "before-update", Description: "Goes when the shop runs.", Time: yesterday, Config: g.Config}}
	})
	// The proof for example.org is published, and that for any other domain is not.
	names := openDNS(s)
	names.lets(portaltest.Production, 5)
	names.lets(portaltest.Staging, 5)
	names.has(portaltest.Production, "shop", "shop.cust.net", records("shop.cust.net", "A", "203.0.113.10"), records("shop.cust.net", "MX", "10 mx1.example.com.", "20 mx2.example.com."),
		records("shop.cust.net", "TXT", `"v=spf1 mx include:_spf.example.com -all"`), records("mail._domainkey.shop.cust.net", "TXT", `"v=DKIM1; k=rsa; p=`+strings.Repeat("MIIBIjANBgkqhkiG9w0B", 11)+`"`),
		records("www.shop.cust.net", "CNAME", "shop.cust.net."), records("*.shop.cust.net", "A", "203.0.113.11", "off 203.0.113.12"), records("_sip._tcp.shop.cust.net", "SRV", "10 5 5060 sip.example.com."))
	names.delegate("example.org", "ns.hoster.net", "_proxcenter-challenge.example.org TXT proxcenter-verification=0123456789abcdef")
	names.delegate("late.org", "ns.hoster.net")
	s.Exec(`INSERT INTO dns_zones (id, server_id, vdc_id, name, mark, state, basis, proof, until, created_at) VALUES ('example', '` + names.id + `', 'production', 'example.org', 'pxc-example', 'waiting', 'proof', 'proxcenter-verification=0123456789abcdef', now() + interval '7 days', now())`)
	servesWalls(s)
	servesCosts(s)
	servesPublicIPs(s)
	servesNames(names)
	servesDatabases(s)
	servesBalancers(s)
	s.Person("long", "acme", "role_tenant_viewer")
	s.Exec(`UPDATE users SET name = 'Maximiliane von Hohenstein-Rothenburg ob der Tauber', email = 'maximiliane.von.hohenstein-rothenburg@subsidiary.example-company.test' WHERE id = 'long'`)
	for _, email := range []string{"ann@example.com", portaltest.Mail(portaltest.Owner)} {
		link, _ := invited(s, email, "role_tenant_viewer")
		t.Logf("the link in the invitation for %s is %s", email, link)
	}
	s.Background()
	t.Logf("open %s/portal for %s, and sign in as %s with the password “%s”. The others are in portaltest.", s.URL, *serve, portaltest.Mail(portaltest.Admin), portaltest.Password)
	time.Sleep(*serve)
}

// servesDatabases makes databases in the states that a page has: one that serves with a
// disk that is nearly full, one that serves and whose last work stopped, one that was never
// made, one that is deleted, and one with the longest name. After that the operator works
// only every ten seconds, so that somebody sees how a page follows the work.
func servesDatabases(s *portaltest.Stage) {
	o := openDatabases(s)
	o.lets(portaltest.Production, 8)
	s.Exec(`INSERT INTO meter_prices (meter, vdc_id, price, monthly, updated_at) VALUES ('database-vcpu', '', 0.0123, false, now()), ('database-ram', '', 0.00217, false, now()), ('database-storage', '', 0.0973, true, now())`,
		`UPDATE database_grants SET vcpus = 100, memory_mb = 524288`, `UPDATE database_platforms SET lets_addresses = true`,
		`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, note, taken_at, busy) SELECT 'way-out', '203.0.113.99', id, name, 'production', 'Production', 'acme', 'Acme GmbH', 'BC:24:11:00:0A:01', 'the way out of the shop', now(), true FROM public_ip_pools WHERE name = 'Main'`)
	b := s.As(portaltest.Admin)
	o.made(b, portaltest.Production, "shop", "allowed", "network:front")
	for i := range 3 {
		o.kube.Answer(fmt.Sprintf("GET /api/v1/nodes/node-of-provider-%d/proxy/stats/summary", i+1), func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"pods":[{"podRef":{"name":"%s-1","namespace":"%s"},"volume":[{"usedBytes":87,"capacityBytes":100,"pvcRef":{"name":"x"}}]}]}`, o.row("shop", "object"), o.row("shop", "namespace"))
		})
	}
	s.Exec(`UPDATE databases SET image = replace(image, ':18.7-', ':18.6-') WHERE name = 'shop'`)
	for _, name := range []string{"reports", "archive", "a-name-that-is-as-long-as-one-may-have-0"} {
		o.made(b, portaltest.Production, name, "size", "large", "instances", "3")
	}
	page := func(name string) string { return databases + "/production/" + o.row(name, "id") }
	b.Open(page("reports")+"/size").Press("Change the size", "size", "huge")
	b.Open(databases+"/production/new").Press("Make the database", "name", "never-made", "size", "huge")
	o.over()
	b.Open(page("archive")+"/delete").Press("Delete archive", "name", "archive")
	o.over()
	go func() {
		for s.Context().Err() == nil {
			o.Rest(true)
			time.Sleep(10 * time.Second)
			o.Rest(false)
		}
	}()
}

// servesWalls gives three machines rules and walls: one that has everything, one whose
// firewall is off with rules that sleep, and one that is only held to its address.
func servesWalls(s *portaltest.Stage) {
	b := s.As(portaltest.Admin)
	s.Lab.Wall(100, entry{"enable": 1, "policy_in": "DROP"},
		entry{"type": "in", "action": "ACCEPT", "enable": 1, "source": "192.0.2.0/24,198.51.100.0/24", "proto": "tcp", "dport": "22", "comment": "from the office and from home"},
		entry{"type": "in", "action": "ACCEPT", "enable": 1, "macro": "HTTPS"},
		entry{"type": "in", "action": "REJECT", "enable": 0, "source": "2001:db8:85a3::8a2e:370:7334", "proto": "udp", "dport": "1000:2000", "sport": "53", "iface": "net0", "comment": "noise"})
	for _, at := range []string{web, box} {
		b.Open(at + "/walls/hold").Press("Hold it to its addresses").At(at)
	}
	b.Open(web+"/walls/extra").Press("Change them", "spoofing.extra.0.address", "10.20.0.50", "spoofing.extra.0.note", "shared with db-01").At(web)
	b.Open(web+"/walls/outbound").Press("Block outbound traffic", "outbound.allowed.0.to", "198.51.100.0/24", "outbound.allowed.0.proto", "tcp", "outbound.allowed.0.ports", "80,443", "outbound.allowed.0.note", "updates of the system").At(web)
	s.Lab.Wall(101, entry{"policy_out": "REJECT"}, entry{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "5432", "source": "10.20.0.0/24", "comment": "postgres"})
}

// servesPublicIPs has addresses in the states that a page has: one that waits for a restart
// and has openings, one that somebody has to set inside the machine, one for a container that
// keeps its own way out, one that no machine uses, one that a step stopped at, one that rests
// and one of a load balancer. After that, putting one on takes as long as it does on nodes.
func servesPublicIPs(s *portaltest.Stage) {
	pool := opensIPs(s, "Main", "203.0.113.10", "203.0.113.40", map[string]int{portaltest.Production: 9, portaltest.Beta: 2})
	opensIPs(s, "A second one with a rather long name", "203.0.113.100", "203.0.113.110", map[string]int{portaltest.Production: 1})
	s.Lab.Put(103, lab.Guest{Kind: "qemu", Status: "running", Pool: portaltest.Production, Config: map[string]any{"name": "mail-01", "smbios1": "uuid=00000000-0000-4000-8000-000000000103", "memory": "1024",
		"net0": "virtio=BC:24:11:00:00:03,bridge=front,firewall=1", "ide2": "disks:vm-103-cloudinit,media=cdrom", "ipconfig0": "ip=10.20.0.14/24,gw=10.20.0.1"}})
	b := s.As(portaltest.Admin)
	open := func(at string, all ...entry) {
		asked[any](s, portaltest.Admin, "PUT", allIPs+"/"+at[len(ours)+1:], entry{"open": all})
	}
	shop, db, box := taken(s, pool, "203.0.113.10"), taken(s, pool, "203.0.113.11"), taken(s, pool, "203.0.113.12")
	open(shop, entry{"proto": "tcp", "ports": "80,443", "note": "the website"}, entry{"proto": "tcp", "ports": "22", "from": "198.51.100.0/24", "note": "from the office"}, entry{"proto": "icmp"})
	b.Open(shop+"/note").Press("Change it", "note", "The website of the shop, also for the partners who fetch their prices there")
	putOn(b, s, shop, "qemu/100", "public")
	putOn(b, s, db, "qemu/101", "public")
	s.Lab.Wall(101, s.Lab.WallOptions(101), append([]entry{{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "25", "comment": "mail"}}, rulesOf(s, 101)...)...)
	putOn(b, s, box, "lxc/102", "own")
	taken(s, pool, "203.0.113.13")
	stopped, edge := taken(s, pool, "203.0.113.14"), taken(s, pool, "203.0.113.15")
	b.Open(taken(s, pool, "203.0.113.16")+"/give-back").Press("Give 203.0.113.16 back", "name", "203.0.113.16")
	publicips.Named("test-balancer", `SELECT 'edge-' || $1::text`)
	s.Exec(`UPDATE public_ips SET owner_kind = 'test-balancer', owner_id = '7' WHERE id = '`+edge[len(ours)+1:]+`'`,
		`UPDATE public_ips SET problem = 'The address could not be put on the guest web-01 (100). Proxmox says: hotplug problem' WHERE id = '`+stopped[len(ours)+1:]+`'`,
		`INSERT INTO public_ip_notes (connection_id, vmid, about, kind, name, tenant_id, message, created_at) VALUES ('lab', 101, 'start', 'qemu', 'db-01', 'acme', 'The restored guest db-01 (101) was not started: Work on this address still goes on.', now())`)
	publicips.Taking = 12 * time.Second
}

// servesNames has a record that follows a public address, one that somebody changed by hand,
// a reverse name of the tenant and one of the provider.
func servesNames(d *nameServers) {
	const zone, page = "shop.cust.net", domains + "/production/shop"
	d.admin("PUT", "/admin/dns-servers/"+d.id, map[string]any{"name": "Box 7", "apiUrl": d.URL, "nameServers": []string{"ns1.provider.com", "ns2.provider.com"},
		"soa": map[string]string{"contact": "hostmaster@provider.com"}, "reverseZones": []string{"113.0.203.in-addr.arpa"}})
	d.Put("113.0.203.in-addr.arpa", "", records("11.113.0.203.in-addr.arpa", "PTR", "host-11.provider.com."))
	d.world.Host("mail."+zone, "203.0.113.10")
	b := d.s.As(portaltest.Admin)
	for _, name := range []string{"api", "old"} {
		b.Open(page+"/follow").Press("Follow it", "name", name).At(page)
	}
	d.Change(zone, "old."+zone, "A", "198.51.100.20")
	b.Open(publicIPs).Follow("203.0.113.10").Follow("Set the name").Press("Set it", "name", "mail."+zone).Is(200)
}

// servesCosts lets the tenant see what it had since two months ago.
func servesCosts(s *portaltest.Stage) {
	from := thisMonth().AddDate(0, -2, 0)
	showsCosts(s, "acme", from, "Without VAT.\nThe invoice counts. Questions about it go to billing@hoster.example.")
	prices(s, `{"currency": "EUR", "rates": {"vcpuHour": 0.0123, "ramGibHour": 0.00217, "storageGibMonth": 0.0973}}`)
	held(s, from, time.Now().UTC())
	s.As(portaltest.Admin).Open(costs+"/production/budget").Press("Set the budget", "amount", "80").At(costs)
}

// servesBalancers has a pair that serves with two certificates, one whose making stopped,
// and room for a third one.
func servesBalancers(s *portaltest.Stage) {
	openBalancers(s)
	s.Exec(`INSERT INTO meter_prices (meter, vdc_id, price, monthly, updated_at) VALUES ('balancer', '', 0.01, false, now()), ('public-ip', '', 0.002, false, now())`,
		`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, note, taken_at, busy) SELECT 'kept', '203.0.113.30', id, name, 'production', 'Production', 'acme', 'Acme GmbH', 'BC:24:11:00:0A:02', 'for the old shop', now(), true FROM public_ip_pools WHERE name = 'Main'`)
	b := s.As(portaltest.Admin)
	for name, until := range map[string]time.Time{"shop": time.Now().AddDate(0, 6, 0), "old-shop": time.Now().AddDate(0, 0, 12), "spare": time.Now().AddDate(1, 0, 0)} {
		cert, key := paper(s.T, until, "www."+name+".example.test", name+".example.test")
		b.Open(papers+"/new").Press("Add it", "name", name, "certificate", cert, "privateKey", key).At(papers)
	}
	at := makeBalancer(s, b, "shop", "machines", "2")
	form := b.Open(at + "/ports/new").Form("Review it")
	var certificates []string
	if err := s.Kit.DB.QueryRow(s.Context(), `SELECT array_agg(id ORDER BY name DESC) FROM balancer_certificates WHERE name <> 'spare'`).Scan(&certificates); err != nil {
		s.Fatal(err)
	}
	form[first("certificates")] = certificates
	for name, value := range map[string]string{"port": "443", "protocol": "https", "who": "these", "sources": "198.51.100.0/24, 192.0.2.7", "targets.0.vmid": "100", "targets.0.port": "8080", "targets.1.address": "10.20.0.12", "targets.1.port": "8080", "targets.1.weight": "3", "check.type": "http", "check.path": "/health", "limit": "2000"} {
		form.Set(first(name), value)
	}
	var typed []string
	for name, all := range form {
		for _, value := range all {
			typed = append(typed, name, value)
		}
	}
	b.Post(at+"/ports/new", typed...).Press("Change shop").At(at)
	k8sruns.Of(s.Kit).Wait()
	b.Open(at+"/name").Press("Keep them", "name", "shop", "note", "The shop, and what belongs to it.\nAsk Ann before you change a port.").At(at)
	for _, vmid := range s.Lab.Holders("203.0.113.10") {
		s.Lab.Open(vmid, func(in *lab.Inside) { in.Checks = map[string]string{"10.20.0.12:8080": "L7STS 503"} })
	}
	before := s.Lab.Trouble
	s.Lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "POST" && strings.HasSuffix(path, "/clone") {
			return &lab.Trouble{Status: 500, Message: "no space"}
		}
		return nil
	}
	b.Open(newOne).Press("Review it", append([]string{"name", "mail"}, aPort...)...).Press("Make mail").Is(200)
	k8sruns.Of(s.Kit).Wait()
	s.Lab.Trouble = before
}
