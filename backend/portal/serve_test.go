package portal_test

import (
	"flag"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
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
	servesPublicIPs(s)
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

// servesCosts lets the tenant see what it had since two months ago.
func servesCosts(s *portaltest.Stage) {
	from := thisMonth().AddDate(0, -2, 0)
	showsCosts(s, "acme", from, "Without VAT.\nThe invoice counts. Questions about it go to billing@hoster.example.")
	prices(s, `{"currency": "EUR", "rates": {"vcpuHour": 0.0123, "ramGibHour": 0.00217, "storageGibMonth": 0.0973}}`)
	held(s, from, time.Now().UTC())
	s.As(portaltest.Admin).Open(costs+"/production/budget").Press("Set the budget", "amount", "80").At(costs)
}
