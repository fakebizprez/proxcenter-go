package portal_test

import (
	"flag"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

var serve = flag.Duration("serve", 0, "how long TestServe keeps the portal running for a browser")

// TestServe runs the portal with its stand-ins, so that somebody can look at it:
//
//	go test ./backend/portal -v -timeout 2h -run TestServe -serve 1h
//
// It writes down the address. It has to be opened as it stands there, because the
// cookies belong to it.
func TestServe(t *testing.T) {
	if *serve == 0 {
		t.Skip("only with -serve")
	}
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
	servesWalls(s)
	servesCosts(s)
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
		`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, note, taken_at, busy) VALUES ('kept', '203.0.113.30', 'main', 'Main', 'production', 'Production', 'acme', 'Acme GmbH', 'BC:24:11:00:0A:01', 'for the old shop', now(), true)`)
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
	b.Open(newOne).Press("Review it", append([]string{"name", "mail"}, asked...)...).Press("Make mail").Is(200)
	k8sruns.Of(s.Kit).Wait()
	s.Lab.Trouble = before
}
