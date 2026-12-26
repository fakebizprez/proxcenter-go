package portal_test

import (
	"flag"
	"strings"
	"testing"
	"time"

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
	s := portaltest.New(t)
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
	t.Logf("open %s/portal for %s, and sign in as %s with the password “%s”. The others are in portaltest.", s.URL, *serve, portaltest.Mail(portaltest.Admin), portaltest.Password)
	time.Sleep(*serve)
}
