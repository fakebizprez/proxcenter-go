package portal_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestNetworksPage(t *testing.T) {
	s := portaltest.New(t)
	near := furnish(s)
	rows := func(s *portaltest.Stage, name string) int {
		s.Helper()
		return s.Count(`SELECT count(*) FROM vdc_vnets WHERE display_name = '` + name + `'`)
	}
	made := func(calls []string) bool {
		return slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "POST /cluster/sdn/vnets") })
	}

	s.Run("who sees what", func(s *portaltest.Stage) {
		s.Exec(`INSERT INTO vdc_ipam_allocations (id, subnet_id, vnet_id, connection_id, vdc_id, ip, ip_int, mac, vmid, hostname, created_at) VALUES
				('one', 'front', 'front', 'lab', 'production', '10.20.0.11', 169082891, 'BC:24:11:00:00:00', 100, 'web-01', '2026-12-01 08:30:00'),
				('two', 'front', 'front', 'lab', 'production', '10.20.0.12', 169082892, 'BC:24:11:00:00:01', 999, 'gone-01', '2026-12-02 08:30:00')`,
			`UPDATE vdc_quotas SET max_vnets = 5 WHERE vdc_id = 'production'`, `UPDATE vdc_vnets SET description = 'For <web> servers' WHERE id = 'front'`)
		for _, who := range []string{portaltest.Admin, portaltest.Operator, portaltest.Viewer} {
			b := s.As(who)
			list := b.Open("/portal").Follow("Networks").Is(200).At("/portal/networks").Has("1 of 5 networks", "Front", "For <web> servers", "10.20.0.0/24", "10.20.0.1", "2 of 253", "Only in Production").Lacks("Hidden", "10.20.2.0", "pve1")
			one := list.Follow("Front").Is(200).At("/portal/networks/production/front").Has("10.20.0.0/24", "10.20.0.11", "web-01", "Running", "BC:24:11:00:00:00", "10.20.0.12", "gone-01", "Next free", "10.20.0.2", "1 December 2026").Lacks("pve1")
			for _, act := range []string{"New network"} {
				if can := strings.Contains(list.Text, act); can != (who == portaltest.Admin) {
					s.Errorf("%s: %q is there: %t", who, act, can)
				}
			}
			for _, act := range []string{"Change", "Delete Front"} {
				if can := strings.Contains(one.Text, act); can != (who == portaltest.Admin) {
					s.Errorf("%s: %q is there: %t", who, act, can)
				}
			}
		}
		// Another tenant, and a role that does not reach the routes.
		s.As(portaltest.Neighbor).Open("/portal/networks").Is(200).Has("Hidden").Lacks("Front")
		for _, path := range []string{"", "/change", "/delete"} {
			s.As(portaltest.Neighbor).Open("/portal/networks/production/front" + path).Is(404)
			s.As(portaltest.Neighbor).Open("/portal/networks/beta/front" + path).Is(404)
		}
		one := s.As(portaltest.OneVDC)
		if slices.Contains(one.Open("/portal").Menu(), "Networks") {
			s.Error("the menu offers what the routes refuse")
		}
		one.Open("/portal/networks").Is(403).Has("Your role does not allow this")
		s.As(portaltest.Owner).Open("/portal/networks").At("/portal")
	})

	s.Run("a new one", func(s *portaltest.Stage) {
		page := s.As(portaltest.Admin).Open("/portal/networks").Follow("New network").Is(200).At("/portal/networks/production/new").Has("New network in Production").Lacks("VLAN", "Also in")
		page = page.Press("Make it", "displayName", "Web Shop", "cidr", "10.42.0.0/33", "gateway", "10.42.0.1").Is(400).Has("Use 1 to 20 small letters, digits and dashes, beginning with a letter.")
		if form := page.Form("Make it"); form.Get("displayName") != "Web Shop" || form.Get("cidr") != "10.42.0.0/33" {
			s.Errorf("the form forgot what was typed: %v", form)
		}
		page = page.Press("Make it", "displayName", "shop").Is(400).Has("This is no subnet.")
		page = page.Press("Make it", "cidr", "10.42.0.0/24", "gateway", "10.42.1.1").Is(400).Has("This is no address in the subnet that a machine can have.")
		page = page.Press("Make it", "gateway", "").Is(400).Has("A subnet needs a gateway too, and a gateway its subnet.")
		page = page.Press("Make it", "displayName", "Front", "gateway", "10.42.0.1").Is(400)
		if near.Changes() != nil {
			s.Error("a refused form changed the cluster")
		}
		page = page.Press("Make it", "displayName", "shop", "description", "The new shop", "dnsServers", "10.42.0.2, 1.1.1.1").Is(200).Has("The network shop is there.", "The new shop", "10.42.0.0/24", "10.42.0.2", "1.1.1.1", "0 of 253")
		if rows(s, "shop") != 1 || !made(near.Changes()) {
			s.Errorf("%d networks were made", rows(s, "shop"))
		}
		again := s.As(portaltest.Admin).Open("/portal/networks/production/new")
		again.Press("Make it", "displayName", "shop").Is(409).Has("There is a network of this name already.")
		s.Exec(`UPDATE vdc_quotas SET max_vnets = 2 WHERE vdc_id = 'production'`)
		again.Press("Make it", "displayName", "third").Is(409).Has("You have as many networks as you may have here.", "ask the provider for more")
		s.Exec(`UPDATE vdc_quotas SET max_vnets = 5 WHERE vdc_id = 'production'`)
		// Without a subnet it only connects.
		again.Press("Make it", "displayName", "bare").Is(200).Has("The network bare is there.", "None")
		if near.Changes(); rows(s, "third") != 0 {
			s.Error("a refused network is there")
		}
		// The page does not offer it to others, and the route refuses it.
		for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
			s.As(who).Open("/portal/networks/production/new").Is(403)
			s.As(who).Post("/portal/networks/production/new", "tenant", "acme", "displayName", "mine").Is(403).Has("sdn.vnet.create", "Nothing was changed.")
		}
		s.As(portaltest.Neighbor).Post("/portal/networks/production/new", "tenant", "beta", "displayName", "mine").Is(404)
		if rows(s, "mine") != 0 || near.Changes() != nil {
			s.Error("somebody made a network who may not")
		}
	})

	s.Run("a cluster that does not answer", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		near.refuse("GET /cluster/sdn/vnets", "pve1: no quorum")
		b.Open("/portal/networks/production/new").Press("Make it", "displayName", "later").Is(503).Has("Not possible at the moment, because a cluster does not answer.").Lacks("pve1", "Nobody knows")
		near.refuse("GET /cluster/sdn/vnets", "")
		near.refuse("POST /cluster/sdn/vnets", "pve1: no quorum")
		page := b.Open("/portal/networks/production/new").Press("Make it", "displayName", "later").Is(500).Has("Nobody knows whether this was done", "Look under “Networks” before you try again.").Lacks("pve1")
		near.refuse("POST /cluster/sdn/vnets", "")
		page.Follow("Networks").At("/portal/networks").Lacks("later")
		// The list is there without the cluster, and what is not known is not left out.
		near.refuse("GET /cluster/resources", "pve1: no quorum")
		near.refuse("GET /pools/production", "pve1: no quorum")
		page = b.Open("/portal/networks/production/front").Is(200).Has("web-01", "Next free address not known").Lacks("pve1", "Not in Production", "Running")
		if !strings.Contains(page.Text, "10.20.0.11 web-01 not known") {
			s.Errorf("the page says something about machines that nobody could read: %s", page.Text)
		}
		near.refuse("GET /cluster/resources", "")
		near.refuse("GET /pools/production", "")
		near.Changes()
	})

	s.Run("only a VLAN of the provider", func(s *portaltest.Stage) {
		// There is nothing to choose, so the refusal stands on top of the form and not at a
		// field that nobody sees.
		s.Exec(`UPDATE vdcs SET sdn_zone_name = NULL WHERE id = 'production'`, `INSERT INTO vdc_vlan_pools (id, vdc_id, bridge, range_start, range_end) VALUES ('tiny', 'production', 'vmbr9', 300, 300)`)
		form := s.As(portaltest.Admin).Open("/portal/networks/production/new")
		form.Press("Make it", "displayName", "lan").Is(200).Has("On a VLAN of the provider")
		page := form.Press("Make it", "displayName", "lan2").Is(409).Has("All VLANs of the provider are in use.").Lacks("kind:")
		if !strings.Contains(page.HTML, `role="alert"`) {
			s.Errorf("the refusal is not on top of the form: %s", page.HTML)
		}
		s.Exec(`UPDATE vdcs SET sdn_zone_name = 'zprod' WHERE id = 'production'`, `DELETE FROM vdc_vnets WHERE display_name = 'lan'`, `DELETE FROM vdc_vlan_pools WHERE id = 'tiny'`)
		near.Changes()
	})

	s.Run("a VLAN of the provider", func(s *portaltest.Stage) {
		s.Exec(`INSERT INTO vdc_vlan_pools (id, vdc_id, bridge, range_start, range_end) VALUES ('pool', 'production', 'vmbr1', 210, 211)`)
		page := s.As(portaltest.Admin).Open("/portal/networks/production/new").Has("On a VLAN of the provider", "210 to 211")
		page.Press("Make it", "displayName", "office", "kind", "vlan vmbr1").Is(200).Has("On a VLAN of the provider", "210")
		near.Changes()
	})

	s.Run("changing one", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		page := b.Open("/portal/networks/production/front").Follow("Change").At("/portal/networks/production/front/change")
		if form := page.Form("Change it"); form.Get("description") != "For <web> servers" {
			s.Errorf("the form does not have what is there: %v", form)
		}
		page.Press("Change it", "description", "Web", "dnsServers", "10.20.0.2").Is(200).At("/portal/networks/production/front").Has("Front is changed.", "Web", "10.20.0.2")
		b.Open("/portal/networks/production/front/change").Press("Change it", "description", "", "dnsServers", "").Has("Front is changed.", "None are set.").Lacks("For <web>")
		if n := s.Count(`SELECT count(*) FROM vdc_subnets WHERE id = 'front' AND dns_servers IS NULL`); n != 1 {
			s.Error("the name servers are still there")
		}
		for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
			s.As(who).Post("/portal/networks/production/front/change", "tenant", "acme", "description", "mine").Is(403)
		}
		s.As(portaltest.Neighbor).Post("/portal/networks/beta/front/change", "tenant", "beta", "description", "mine").Is(404)
		if s.Count(`SELECT count(*) FROM vdc_vnets WHERE description = 'mine'`) != 0 {
			s.Error("somebody changed a network who may not")
		}
	})

	s.Run("deleting one", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		near.Changes()
		page := b.Open("/portal/networks/production/front").Follow("Delete Front").At("/portal/networks/production/front/delete").Has("Delete Front?", "10.20.0.0/24", "Type Front to go on.")
		page.Press("Delete Front", "name", "front").Is(422).Has("This is another name. Nothing was changed.")
		for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
			s.As(who).Post("/portal/networks/production/front/delete", "tenant", "acme", "name", "Front").Is(403)
		}
		s.As(portaltest.Neighbor).Post("/portal/networks/beta/front/delete", "tenant", "beta", "name", "Front").Is(404)
		// Somebody else's machine still has a card on it.
		s.Lab.Change(100, func(g *lab.Guest) { g.Config["net0"] = "virtio=BC:24:11:00:00:00,bridge=front" })
		page.Press("Delete Front", "name", "Front").Is(409).Has("1 network card of a machine is still on it.")
		if rows(s, "Front") != 1 || near.Changes() != nil {
			s.Fatal("the network is gone")
		}
		s.Lab.Change(100, func(g *lab.Guest) { g.Config["net0"] = "virtio=BC:24:11:00:00:00,bridge=vmbr0" })
		page.Press("Delete Front", "name", "Front").Is(200).At("/portal/networks").Has("The network Front is deleted.")
		if rows(s, "Front") != 0 || !slices.Contains(near.Changes(), "DELETE /cluster/sdn/vnets/front") {
			s.Error("the network is still there")
		}
		b.Open("/portal/networks/production/front/delete").Is(404)
	})

	s.Run("shared by two virtual datacenters", func(s *portaltest.Stage) {
		s.Exec(`INSERT INTO sdn_evpn_zones (id, name, zone_name, vrf_vxlan, vni_start, vni_end) VALUES ('ez', 'Shared', 'evz', 7000, 7001, 7009)`,
			`UPDATE vdcs SET evpn_zone_id = 'ez' WHERE tenant_id = 'acme'`)
		for _, c := range []*lab.Cluster{s.Lab, s.Far} {
			c.Stage("zones", "evz", map[string]any{"type": "evpn", "controller": "evz", "vrf-vxlan": 7000})
			c.Settle()
		}
		b := s.As(portaltest.Admin)
		page := b.Open("/portal/networks/production/new").Has("Also in", "Staging")
		page = page.Press("Make it", "displayName", "across", "also", "staging", "cidr", "10.50.0.0/24", "gateway", "10.50.0.1").Is(200).Has("The network across is there.", "In Production and Staging")
		if rows(s, "across") != 2 {
			s.Errorf("%d networks", rows(s, "across"))
		}
		// Deleting it here leaves it in the other one, and says so.
		gone := page.Follow("Take across out of Production").Has("Take across out of Production?", "It stays in Staging")
		if rows(s, "across") != 2 {
			s.Error("the question already took it out")
		}
		gone.Press("Take it out", "name", "other").Is(422)
		// Out of one of them, and back.
		page = page.Follow("Choose where it is").Has("Production", "Staging")
		page = page.Press("Use these", "vdcIds", "production").Is(200).Has("It is only in Production now.")
		if rows(s, "across") != 1 {
			s.Errorf("%d networks", rows(s, "across"))
		}
		page.Follow("Choose where it is").Press("Use these", "vdcIds", "staging")
		b.Open("/portal/networks").Lacks("across")
		page = b.Open("/portal/networks").Press("Go", "vdc", portaltest.Staging).Has("across", "Back").Follow("across")
		page = page.Follow("Choose where it is").Press("Use these", "vdcIds", "beta").Is(404).Lacks("Secret plans")
		b.Post(page.Address, "tenant", "acme", "vdcIds", "production", "vdcIds", "staging").Has("It is in Production and Staging now.").
			Follow("Take across out of Staging").Press("Take it out", "name", "across").At("/portal/networks").Has("across is not in Staging any more.", "It stays in Production.")
		if rows(s, "across") != 1 {
			s.Errorf("%d networks", rows(s, "across"))
		}
	})

	s.Run("one that is also where nobody can look", func(s *portaltest.Stage) {
		// A virtual datacenter that is switched off is in no list. What is there stays
		// there, unless somebody says otherwise.
		b := s.As(portaltest.Admin)
		at := b.Open("/portal/networks").Press("Go", "vdc", portaltest.Production).Follow("across").Address
		b.Post(at+"/places", "tenant", "acme", "vdcIds", "production", "vdcIds", "staging").Is(200)
		if rows(s, "across") != 2 {
			s.Fatalf("%d networks", rows(s, "across"))
		}
		s.Exec(`UPDATE vdcs SET enabled = false WHERE id = 'staging'`)
		b.Open("/portal/networks").Has("In Production and one that is switched off").Lacks("Staging")
		page := b.Open(at).Has("In Production and one that is switched off", "Take across out of Production").Follow("Choose where it is").Has("It is also in a virtual datacenter that is switched off, and stays there.")
		page.Press("Use these").Is(200).At(at).Has("It is in Production and one that is switched off now.")
		if rows(s, "across") != 2 {
			s.Fatal("the form took the network out of where nobody could see it")
		}
		page = b.Open(at).Follow("Take across out of Production").Has("It stays in one that is switched off, with its subnet and its addresses.").Lacks("Its subnet goes too")
		page.Press("Take it out", "name", "across").Is(200).Has("across is not in Production any more.", "It stays in one that is switched off.").Lacks("is deleted")
		if rows(s, "across") != 1 || s.Count(`SELECT count(*) FROM tenant_networks WHERE name = 'across'`) != 1 {
			s.Error("the network is gone")
		}
		s.Exec(`UPDATE vdcs SET enabled = true WHERE id = 'staging'`)
		page = b.Open("/portal/networks").Press("Go", "vdc", portaltest.Staging).Follow("across").Has("Only in Staging")
		b.Post(page.Address+"/places", "tenant", "acme", "vdcIds", "production").Is(200)
		// Nothing gets into one that is switched off.
		s.Exec(`UPDATE vdcs SET enabled = false WHERE id = 'staging'`)
		b.Post(b.Open("/portal/networks").Follow("across").Address+"/places", "tenant", "acme", "vdcIds", "production", "vdcIds", "staging").Is(400)
		if rows(s, "across") != 1 {
			s.Errorf("%d networks", rows(s, "across"))
		}
		s.Exec(`UPDATE vdcs SET enabled = true WHERE id = 'staging'`)
	})

	s.Run("where it is cannot be read", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		at := b.Open("/portal/networks").Press("Go", "vdc", portaltest.Production).Follow("across").Address
		s.Exec(`ALTER TABLE tenant_networks RENAME COLUMN tenant_id TO gone`) // only the list of shared ones reads it
		list := b.Open("/portal/networks").Is(200).Has("across", "10.50.0.0/24", "of 253 not known", "On a VLAN of the provider")
		if strings.Count(list.Text, "not known") != 1 {
			s.Errorf("more is unknown than the shared one: %s", list.Text)
		}
		b.Open(at).Is(200).Has("10.50.0.0/24", "Where it is could not be read").Lacks("Take across", "Delete across", "Only in Production")
		b.Open(at + "/change").Is(200).Has("The name servers change everywhere it is.")
		for _, below := range []string{"/places", "/delete"} {
			b.Open(at + below).Is(500).Has("This could not be read")
			b.Post(at+below, "tenant", "acme", "vdcIds", "production", "name", "across").Is(500)
		}
		if rows(s, "across") != 1 {
			s.Error("the network was changed")
		}
		s.Exec(`ALTER TABLE tenant_networks RENAME COLUMN gone TO tenant_id`)
		b.Open(at).Has("Delete across")
	})

	s.Run("one of the provider", func(s *portaltest.Stage) {
		s.Exec(`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni) VALUES ('tn', 'acme', 'stretched', 'stretch', 9010)`,
			`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, zone_name) VALUES ('st', 'production', 'stretch', 'stretched', 9010, 'vxlan', 'zprod')`,
			`INSERT INTO tenant_network_members (id, tenant_network_id, vdc_id, vnet_id) VALUES ('tm', 'tn', 'production', 'st')`)
		b := s.As(portaltest.Admin)
		b.Open("/portal/networks/production/st").Is(200).Has("The provider made this network and takes care of it.").Lacks("Change", "Delete stretched")
		b.Open("/portal/networks/production/st/delete").Is(403).Lacks("Type stretched")
		b.Post("/portal/networks/production/st/delete", "tenant", "acme", "name", "stretched").Is(403)
	})

	s.Run("none at all", func(s *portaltest.Stage) {
		s.Exec(`DELETE FROM vdc_vnets WHERE vdc_id = 'production'`)
		s.As(portaltest.Admin).Open("/portal/networks/production/front").Is(404).Has("This is gone, or it is not yours")
		b := s.As(portaltest.Viewer)
		b.Open("/portal/networks").Has("There is no network yet").Lacks("New network")
	})
}

// TestNetworkThatWaits is about a cluster whose network somebody else is changing, see
// docs/network-guard.md. A change of a tenant is refused, or written down and used
// later. Nobody may read that it is there already.
func TestNetworkThatWaits(t *testing.T) {
	s := portaltest.New(t)
	near := furnish(s)
	foreign := func() { near.Stage("vnets", "foreign", map[string]any{"zone": "zprod", "tag": 999}) }
	b := s.As(portaltest.Admin)

	foreign()
	page := b.Open("/portal/networks/production/new").Press("Make it", "displayName", "shop").Is(409).Has("Not possible at the moment", "Network changes are paused", "Nothing was changed.").Lacks("foreign", "zprod")
	if s.Count(`SELECT count(*) FROM vdc_vnets WHERE display_name = 'shop'`) != 0 {
		t.Error("the network is there")
	}
	near.Settle()
	page.Press("Try again").Is(200).Has("The network shop is there.")

	between := func(call string) {
		s.Lab.Changed = func(done string) {
			if strings.HasPrefix(done, call) {
				foreign()
			}
		}
	}
	const waits = "This is written down, but the cluster does not use it yet."
	near.Stage("vnets", "foreign", nil)
	near.Settle()
	between("POST /cluster/sdn/vnets")
	b.Open("/portal/networks/production/new").Press("Make it", "displayName", "later").Is(200).Has(waits, "later").Lacks("is there.", "You can choose it", "foreign")
	near.Settle()
	near.Stage("vnets", "foreign", nil)
	near.Settle()
	between("DELETE /cluster/sdn/vnets/front")
	b.Open("/portal/networks/production/front/delete").Press("Delete Front", "name", "Front").Is(200).At("/portal/networks").Has(waits).Lacks("is deleted")
}
