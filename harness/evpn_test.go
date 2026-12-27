package harness

import (
	"strings"
	"sync"
	"testing"
)

func init() {
	scenarios["evpn-zones"] = csEVPNZones()
	scenarios["evpn-zone-writes"] = csEVPNWrites()
	scenarios["evpn-zone-changes"] = csEVPNChanges()
	scenarios["evpn-members"] = csEVPNMembers()
	scenarios["evpn-collisions"] = csEVPNCollisions()
	scenarios["evpn-access"] = csEVPNAccess()
	scenarios["evpn-tokens"], licensed["evpn-tokens"] = csEVPNTokens(), true
}

const csEVPN = "/api/v1/admin/evpn-zones"

// csTwo has the second cluster of each side.
var csTwo sync.Map

// csOnTwo changes what the second cluster does.
func csOnTwo(change func(*PVE)) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		p, ok := csTwo.Load(s)
		if !ok {
			t.Fatal("this side has no second cluster")
		}
		change(p.(*PVE))
	}
}

// csEVPNAnswers is a cluster that runs the EVPN zone evz with a network in it.
var csEVPNAnswers = map[string]any{
	"GET /cluster/sdn/controllers": list{
		obj{"controller": "ec1", "type": "evpn", "asn": 65000, "peers": "10.0.0.1, 10.0.0.2;10.0.0.3"}, obj{"controller": "bgp1", "type": "bgp", "asn": "65001"}, obj{"controller": "ec0", "type": "evpn"}},
	"GET /cluster/sdn/zones": list{
		obj{"zone": "evz", "type": "evpn", "controller": "ec1", "vrf-vxlan": 7000, "mtu": "1400"}, obj{"zone": "evy", "type": "evpn", "state": "new", "vrf-vxlan": "7900"},
		obj{"zone": "z1", "type": "simple"}, obj{"zone": "zvx", "type": "vxlan"}, obj{"zone": "zvl", "type": "vlan"}},
	"GET /cluster/sdn/vnets":                      list{obj{"vnet": "ev1", "zone": "evz", "tag": 7005}, obj{"vnet": "vx1", "zone": "zvx", "tag": 9001}, obj{"vnet": "lan", "zone": "zvl", "tag": 3000}, obj{"vnet": "notag", "zone": "zvx"}},
	"GET /nodes/pve1/apt/versions":                list{obj{"Package": "pve-manager", "CurrentState": "Installed"}, obj{"Package": "frr-pythontools", "CurrentState": "Installed"}},
	"GET /nodes/pve2/apt/versions":                list{obj{"Package": "pve-manager", "CurrentState": "Installed"}},
	"POST /cluster/sdn/controllers":               nil,
	"POST /cluster/sdn/zones":                     nil,
	"DELETE /cluster/sdn/controllers/ecnew":       nil,
	"DELETE /cluster/sdn/zones/evnew":             nil,
	"DELETE /cluster/sdn/zones/evmade":            nil,
	"PUT /cluster/sdn/vnets/aa000001":             nil,
	"PUT /cluster/sdn":                            csTask,
	"GET /nodes/pve1/tasks/" + csTask + "/status": obj{"status": "stopped", "exitstatus": "OK"},
}

// csClusters adds a second cluster, c-b, that answers as the first.
func csClusters(t testing.TB, s *Side) {
	p := newPVE(t)
	csTwo.Store(s, p)
	s.AddStandIn("pve two", p.URL, p.take)
	csAnswers(csEVPNAnswers)(t, s)
	for call, data := range csEVPNAnswers {
		p.Answer(call, data)
	}
	tnSQL(`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "createdAt", "updatedAt")
		SELECT 'c-b', 'backup', type, '{{pve two}}', "insecureTLS", "apiTokenEnc", now() AT TIME ZONE 'utc', now() FROM "Connection" WHERE id = '{{conn}}' RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, tnAcmeVDC[0], tnAcmeVDC[1], tnAcmeVDC[4], tnAcmeVDC[5])(t, s)
}

// csQuiet has nobody else's zone waiting on either cluster.
var csQuiet = ndDo(csClusters, ngSettled("GET /cluster/sdn/zones"), csOnTwo(func(p *PVE) { ngSettle(p, "GET /cluster/sdn/zones") }))

func csExisting(connection, controller string) obj {
	return obj{"connectionId": connection, "controller": obj{"mode": "existing", "name": controller}}
}

func csNew(connection, controller string, asn, peers any) obj {
	return obj{"connectionId": connection, "controller": obj{"mode": "create", "name": controller, "asn": asn, "peers": peers}}
}

// csZone is a zone to declare, with some fields changed.
func csZone(name, zone string, vrf, start, end any, members any, more ...any) obj {
	o := obj{"name": name, "zoneName": zone, "vrfVxlan": vrf, "vniStart": start, "vniEnd": end, "members": members}
	for i := 0; i < len(more); i += 2 {
		o[more[i].(string)] = more[i+1]
	}
	return o
}

// csDeclared are zones in the database: ez was found on both clusters, em was
// made on the first.
var csDeclared = tnSQL(
	`INSERT INTO sdn_evpn_zones (id, name, description, zone_name, vrf_vxlan, vni_start, vni_end, mtu, created_by) VALUES
		('ez', 'Shared', 'Both sites', 'evz', 7000, 7001, 7009, 1400, 'someone'), ('em', 'Made', NULL, 'evmade', 7100, 7101, 7109, NULL, NULL)`,
	`INSERT INTO sdn_evpn_zone_members (id, zone_id, connection_id, controller, controller_created, adopted, created_at) VALUES
		('m1', 'ez', '{{conn}}', 'ec1', false, true, '2026-01-01'), ('m2', 'ez', 'c-b', 'ec1', false, true, '2026-01-02'), ('m3', 'em', '{{conn}}', 'ec1', true, false, '2026-01-03')`)

func csPost(name string, body any, status int) Step {
	return tnSend(name, "admin", "POST", csEVPN, body, status)
}

func csEVPNZones() []Step {
	both := list{csExisting("{{conn}}", "ec1"), csExisting("c-b", "ec1")}
	one := list{csExisting("{{conn}}", "ec1")}
	bad := func(name string, body obj) Step { return csPost(name, body, 400) }
	member := func(controller any) list { return list{obj{"connectionId": "{{conn}}", "controller": controller}} }
	odd := func(name string, members any) Step {
		return bad(name, csZone("Odd", "odd1", 8000, 8001, 8009, members))
	}
	return append(tnStage(),
		tnGet("list none", "admin", csEVPN, 200).tnBefore(csClusters),
		tnGet("look at clusters", "admin", csEVPN+"/discover?connectionIds={{conn}},%20c-b%20,nope,", 200),
		tnGet("look at no cluster", "admin", csEVPN+"/discover", 200),
		tnGet("look at a cluster that is down", "admin", csEVPN+"/discover?connectionIds=c-b", 200).tnBefore(csOnTwo(func(p *PVE) { p.Break(Down) })).tnBut("pve two", tnRepeated),
		csPost("take over a zone", csZone(" Shared ", " evz ", "7000", 7001, "7009", both, "mtu", 1400, "description", " Both sites "), 201).tnBefore(csOnTwo(func(p *PVE) { p.Break(Healthy) })).tnSave("zone", "data.id"),
		tnGet("list", "admin", csEVPN, 200),
		tnGet("read", "admin", csEVPN+"/{{zone}}", 200),
		tnGet("read an unknown zone", "admin", csEVPN+"/nope", 404),
		bad("no name", csZone(" ", "odd1", 8000, 8001, 8009, one)),
		bad("a long name", csZone(strings.Repeat("n", 41), "odd1", 8000, 8001, 8009, one)),
		bad("a wrong zone", csZone("Odd", "Odd-1", 8000, 8001, 8009, one)),
		bad("no VRF VNI", csZone("Odd", "odd1", nil, 8001, 8009, one)),
		bad("a wrong VRF VNI", csZone("Odd", "odd1", 16777216, 8001, 8009, one)),
		bad("a wrong first VNI", csZone("Odd", "odd1", 8000, 1.5, 8009, one)),
		bad("a wrong last VNI", csZone("Odd", "odd1", 8000, 8001, "x", one)),
		bad("a range backwards", csZone("Odd", "odd1", 8000, 8009, 8001, one)),
		bad("a wrong MTU", csZone("Odd", "odd1", 8000, 8001, 8009, one, "mtu", 100)),
		odd("no cluster", list{}), odd("clusters that are no list", "{{conn}}"),
		odd("a cluster without an id", list{obj{"controller": obj{"mode": "existing", "name": "ec1"}}}),
		odd("a cluster twice", list{csExisting("{{conn}}", "ec1"), csExisting("{{conn}}", "ec1")}),
		odd("no controller", member(nil)),
		odd("a wrong controller", member(obj{"mode": "existing", "name": "E"})),
		odd("a controller without a mode", member(obj{"name": "ec1"})),
		odd("a wrong AS number", list{csNew("{{conn}}", "ecnew", 0, "10.0.0.1")}),
		odd("a wrong peer", list{csNew("{{conn}}", "ecnew", 65000, list{"10.0.0.1", "nope"})}),
		odd("no peers", list{csNew("{{conn}}", "ecnew", 65000, " , ")}),
		csPost("null", obj{}, 400),
		tnRaw("a null body", "admin", "POST", csEVPN, "null", 400),
		tnRaw("broken JSON", "admin", "POST", csEVPN, "{", 500).tnBut("body.error", tnHidden, "database.audit_logs", tnHidden),
		csPost("a name in use", csZone("Shared", "odd1", 8000, 8001, 8009, one), 409),
		csPost("a zone in use", csZone("Odd", "evz", 8000, 8001, 8009, one), 409),
		bad("a VRF inside the range", csZone("Odd", "odd1", 8005, 8001, 8009, one)),
		csPost("a range that overlaps a zone", csZone("Odd", "odd1", 8000, 7009, 7020, one), 409),
		csPost("the VRF of another zone", csZone("Odd", "odd1", 7000, 8001, 8009, one), 409),
		csPost("a VRF in the range of another zone", csZone("Odd", "odd1", 7005, 8001, 8009, one), 409),
		bad("a range with the VRF of another zone", csZone("Odd", "odd1", 8000, 6990, 7000, one)),
		csPost("a range that overlaps a vDC", csZone("Odd", "odd1", 8000, 8001, 8009, one), 409).tnBefore(tnSQL(`UPDATE vdcs SET vni_range_start = 8005, vni_range_end = 8020 WHERE id = 'v-acme'`)),
		bad("a VRF in the range of a vDC", csZone("Odd", "odd1", 8010, 8100, 8109, one)),
		csPost("a VRF in use on a cluster", csZone("Odd", "odd1", 9001, 8100, 8109, one), 409),
		csPost("a range with a VNI in use", csZone("Odd", "odd1", 8000, 9000, 9009, one), 409),
		csPost("a range with the VRF of a cluster", csZone("Odd", "odd1", 8000, 7899, 7901, one), 409),
		csPost("a range with a network of a tenant", csZone("Odd", "odd1", 8000, 9100, 9109, one), 409).tnBefore(tnSQL(`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni) VALUES ('tn1', 'acme', 'wide', 'aa000009', 9105)`)),
		csPost("a range with a network of a vDC", csZone("Odd", "odd1", 8000, 9200, 9209, one), 409).tnBefore(tnSQL(`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type) VALUES ('n1', 'v-acme', 'aa000001', 'front', 9205, 'vxlan')`)),
		tnGet("read while a cluster is down", "admin", csEVPN+"/{{zone}}", 200).tnBefore(csOnTwo(func(p *PVE) { p.Break(Down) })).tnBut("pve two", tnRepeated),
		csPost("declare while a cluster is down", csZone("Late", "evz2", 8000, 8100, 8109, list{csExisting("c-b", "ec1")}), 400).tnBut("status", secNoAnswer, "body", secFollows, "database", secFollows, "pve two", tnRepeated),
		tnLost("list without a database", "admin", csEVPN).tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
		tnLost("read without a database", "admin", csEVPN+"/{{zone}}").tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
	)
}

const csNoPlan = "Go asks nothing more once a cluster does not tell which VNIs it uses."

// csEVPNWrites makes zones, with everything that can go wrong on the way.
func csEVPNWrites() []Step {
	zone := func(name, id string, vrf int, members ...any) obj {
		return csZone(name, id, vrf, vrf+1, vrf+9, list(members))
	}
	frr := func(p *PVE) {
		p.Answer("GET /nodes/pve2/apt/versions", list{obj{"Package": "frr", "CurrentState": "Installed"}})
	}
	return append(tnStage(),
		csPost("without the packages", zone("First", "evnew", 8000, csNew("{{conn}}", "ecnew", "65010", "10.0.0.1"), csExisting("c-b", "ec1")), 400).tnBefore(ndDo(csQuiet, tnAnswer("GET /nodes/pve1/apt/versions", list{obj{"Package": "frr", "CurrentState": "NotInstalled"}}))),
		looked(csPost("make a zone", zone("First", "evnew", 8000, csNew("{{conn}}", "ecnew", "65010", list{"10.0.0.1", " FD00::1 ", "10.0.0.1"}), csExisting("c-b", "ec1")), 201).
			tnBefore(ndDo(func(_ testing.TB, s *Side) { frr(s.PVE) }, csOnTwo(frr), tnAnswer("GET /nodes/pve1/apt/versions", list{obj{"Package": "frr", "CurrentState": "Installed"}}))).tnSave("first", "data.id"), "proxmox", "pve two"),
		tnGet("read it before Proxmox shows it", "admin", csEVPN+"/{{first}}", 200),
		looked(csPost("a zone that cannot be applied on one cluster", csZone("Second", "evnew2", 8100, 8101, 8109, list{csExisting("{{conn}}", "ec1"), csExisting("c-b", "ec1")}, "mtu", "1400", "description", ""), 201).
			tnBefore(csOnTwo(func(p *PVE) { p.Answer("PUT /cluster/sdn", PVERefusal{500, "got lock request timeout"}) })), "proxmox", "pve two"),
		csPost("a zone one cluster refuses", csZone("Third", "evnew", 8200, 8201, 8209, list{csNew("{{conn}}", "ecnew", 65010, "10.0.0.1"), csExisting("c-b", "ec1")}), 409),
		looked(csPost("undo on the first cluster", zone("Third", "evmade", 8200, csNew("{{conn}}", "ecnew", 65010, "10.0.0.1"), csNew("c-b", "ecnew", 65010, "10.0.0.2")), 502).
			tnBefore(csOnTwo(func(p *PVE) { p.Answer("POST /cluster/sdn/zones", PVERefusal{500, "zone refused"}) })), "proxmox", "pve two"),
		looked(csPost("undo that fails", zone("Third", "evmade", 8200, csNew("{{conn}}", "ecnew", 65010, "10.0.0.1"), csNew("c-b", "ecnew", 65010, "10.0.0.2")), 502).
			tnBefore(ndDo(tnAnswer("DELETE /cluster/sdn/zones/evmade", PVERefusal{500, "locked"}), csOnTwo(func(p *PVE) { p.Answer("POST /cluster/sdn/controllers", PVERefusal{400, "controller refused"}) }))), "proxmox", "pve two"),
		csPost("an unknown cluster", zone("Third", "evmade", 8200, csExisting("nope", "ec1")), 400),
		csPost("an unknown controller", zone("Third", "evmade", 8200, csExisting("{{conn}}", "bgp1")), 400),
		csPost("a controller that exists", zone("Third", "evmade", 8200, csNew("{{conn}}", "ec1", 65010, "10.0.0.1")), 409),
		csPost("a zone of another type", zone("Third", "zvx", 8200, csExisting("{{conn}}", "ec1")), 409),
		csPost("take over with another VRF", zone("Third", "evz", 8200, csExisting("{{conn}}", "ec1")), 400),
		csPost("take over with another controller", csZone("Third", "evz", 7000, 7001, 7009, list{csExisting("{{conn}}", "ec0")}), 400),
		csPost("take over with another MTU", csZone("Third", "evz", 7000, 7001, 7009, list{csExisting("{{conn}}", "ec1")}), 400),
		csPost("Proxmox refuses the token", zone("Third", "evmade", 8200, csExisting("c-b", "ec1")), 400).tnBefore(csOnTwo(func(p *PVE) { p.Break(Unauthorized) })).
			tnBut("status", secNoAnswer, "body", secFollows, "database", secFollows, "pve two", csNoPlan),
		csPost("a cluster is down", zone("Third", "evmade", 8200, csExisting("{{conn}}", "ec1")), 201).tnBefore(csOnTwo(func(p *PVE) { p.Break(Down) })).
			tnBut("status", secNoAnswer, "body", secFollows, "database", secFollows, "proxmox", csNoPlan, "pve two", csNoPlan),
	)
}

func csEVPNChanges() []Step {
	put := func(name, id string, body any, status int) Step {
		return tnSend(name, "admin", "PUT", csEVPN+"/"+id, body, status)
	}
	remove := func(name, id string, status int) Step {
		return tnSend(name, "admin", "DELETE", csEVPN+"/"+id, nil, status)
	}
	sync := func(name, id, connection string, status int) Step {
		return tnSend(name, "admin", "PUT", csEVPN+"/"+id+"/members", obj{"connectionId": connection}, status)
	}
	zones := func(z ...obj) func(testing.TB, *Side) {
		rows := list{}
		for _, one := range z {
			rows = append(rows, one)
		}
		return tnAnswer("GET /cluster/sdn/zones", rows)
	}
	made := func(more ...any) obj {
		o := obj{"zone": "evmade", "type": "evpn", "controller": "ec1", "vrf-vxlan": 7100}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return o
	}
	read := tnGet("", "admin", csEVPN+"/em", 200)
	state := func(name string, before func(testing.TB, *Side)) Step {
		s := read
		s.Name = name
		return s.tnBefore(before)
	}
	return append(tnStage(),
		tnGet("list", "admin", csEVPN, 200).tnBefore(ndDo(csClusters, csDeclared)),
		put("change nothing", "ez", obj{}, 200),
		put("change the name", "ez", obj{"name": " Sites ", "description": " "}, 200),
		put("the same range", "ez", obj{"vniStart": 7001, "vniEnd": "7009"}, 200),
		put("another range", "ez", obj{"vniEnd": 7050, "description": "Wider"}, 200),
		put("a name in use", "ez", obj{"name": "Made"}, 409),
		put("no name", "ez", obj{"name": nil}, 400),
		put("a range backwards", "ez", obj{"vniStart": 8000}, 400),
		put("a range of another zone", "ez", obj{"vniEnd": 7105}, 409),
		put("a range with its VRF", "ez", obj{"vniStart": 6999}, 400),
		put("a range without a network of it", "ez", obj{"vniStart": 7010}, 409).tnBefore(tnSQL(`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni, evpn_zone_id) VALUES ('tn1', 'acme', 'wide', 'aa000009', 7008, 'ez')`)),
		put("an unknown zone", "nope", obj{"name": "x"}, 404),
		tnRaw("broken JSON", "admin", "PUT", csEVPN+"/ez", "{", 500).tnBut("body.error", tnHidden, "database.audit_logs", tnHidden),
		put("another range while a cluster is down", "em", obj{"vniEnd": 7110}, 200).tnBefore(csOnTwo(func(p *PVE) { p.Break(Down) })).tnBut("status", secNoAnswer, "body", secFollows, "database", secFollows, "pve two", tnRepeated),
		state("the zone is gone", ndDo(tnSQL(`UPDATE sdn_evpn_zones SET vni_end = 7109 WHERE id = 'em'`), csOnTwo(func(p *PVE) { p.Break(Healthy) }))),
		state("the zone will be deleted", zones(made("state", "deleted"))),
		state("the zone runs", zones(made())),
		state("the zone changes", zones(made("state", "changed"))),
		state("the zone differs", zones(made("vrf-vxlan", 7200, "controller", nil, "mtu", 1400))),
		state("the zone has no VRF", zones(made("vrf-vxlan", nil))),
		sync("sync a zone that differs", "em", "{{conn}}", 409),
		state("the controller is gone", ndDo(zones(made()), tnAnswer("GET /cluster/sdn/controllers", list{}))),
		sync("sync without the controller", "em", "{{conn}}", 400),
		sync("sync a zone that runs", "em", "{{conn}}", 200).tnBefore(csAnswers(csEVPNAnswersWith("GET /cluster/sdn/zones", list{made()}))),
		looked(sync("sync a zone that waits", "em", "{{conn}}", 200).tnBefore(zones(made("state", "new")))),
		looked(sync("sync a zone that is gone", "em", "{{conn}}", 200).tnBefore(zones())),
		looked(sync("sync that Proxmox refuses", "em", "{{conn}}", 502).tnBefore(tnAnswer("POST /cluster/sdn/zones", PVERefusal{500, "no"}))),
		sync("sync a cluster outside the zone", "em", "c-b", 400),
		sync("sync no cluster", "em", "", 400),
		sync("sync an unknown zone", "nope", "c-b", 404),
		sync("sync a cluster that is down", "ez", "c-b", 400).tnBefore(csOnTwo(func(p *PVE) { p.Break(Down) })),
		remove("delete an attached zone", "em", 409).tnBefore(tnSQL(`UPDATE vdcs SET evpn_zone_id = 'em'`)),
		remove("delete a zone with networks", "em", 409).tnBefore(ndDo(tnSQL(`UPDATE vdcs SET evpn_zone_id = NULL`), tnAnswer("GET /cluster/sdn/vnets", list{obj{"vnet": "a", "zone": "evmade"}, obj{"vnet": "b", "zone": "evz"}}))),
		looked(remove("delete a zone Proxmox keeps", "em", 502).tnBefore(ndDo(tnAnswer("GET /cluster/sdn/vnets", list{}), tnAnswer("DELETE /cluster/sdn/zones/evmade", PVERefusal{500, "zone is used"})))),
		looked(remove("delete a zone", "em", 200).tnBefore(ndDo(tnAnswer("DELETE /cluster/sdn/zones/evmade", nil), tnAnswer("PUT /cluster/sdn", PVERefusal{500, "locked"})))),
		remove("delete a zone that was found", "ez", 500).tnBut("status", csInUse, "body", csInUse, "database", csInUse),
		remove("delete it without its network", "ez", 200).tnBefore(tnSQL(`DELETE FROM tenant_networks`, `INSERT INTO sdn_evpn_zone_members (id, zone_id, connection_id, controller, adopted, created_at) VALUES ('m1', 'ez', '{{conn}}', 'ec1', true, '2026-01-01'), ('m2', 'ez', 'c-b', 'ec1', true, '2026-01-02') ON CONFLICT DO NOTHING`)),
		remove("delete an unknown zone", "nope", 404),
		tnLost("list without a database", "admin", csEVPN).tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
	)
}

const csInUse = "Node takes the zone from its clusters, then fails because a network still uses it. Go looks first and changes nothing."

// csEVPNAnswersWith is csEVPNAnswers with another answer to one call.
func csEVPNAnswersWith(call string, data any) map[string]any {
	out := map[string]any{call: data}
	for c, d := range csEVPNAnswers {
		if c != call {
			out[c] = d
		}
	}
	return out
}

func csEVPNMembers() []Step {
	add := func(name, id string, body any, status int) Step {
		return tnSend(name, "admin", "POST", csEVPN+"/"+id+"/members", body, status)
	}
	remove := func(name, id, connection string, status int) Step {
		return tnSend(name, "admin", "DELETE", csEVPN+"/"+id+"/members?connectionId="+connection, nil, status)
	}
	frr := list{obj{"Package": "frr", "CurrentState": "Installed"}}
	return append(tnStage(),
		add("add without the packages", "em", csExisting("c-b", "ec1"), 400).tnBefore(ndDo(csQuiet, csDeclared, csOnTwo(func(p *PVE) {
			p.Answer("GET /nodes/pve2/apt/versions", list{obj{"Package": "frr", "CurrentState": "Half"}})
		}))),
		looked(add("add a cluster", "em", csNew("c-b", "ecnew", 65010, "10.0.0.1"), 201).tnBefore(csOnTwo(func(p *PVE) { p.Answer("GET /nodes/pve2/apt/versions", frr) })), "pve two"),
		add("add it again", "em", csExisting("c-b", "ec1"), 409),
		add("add an unknown cluster", "em", csExisting("nope", "ec1"), 400),
		add("add no cluster", "em", obj{}, 400),
		add("add with a wrong controller", "em", obj{"connectionId": "c-b", "controller": obj{"mode": "other", "name": "ec1"}}, 400),
		add("add to an unknown zone", "nope", csExisting("c-b", "ec1"), 404),
		tnRaw("broken JSON", "admin", "POST", csEVPN+"/em/members", "{", 500).tnBut("body.error", tnHidden, "database.audit_logs", tnHidden),
		tnRaw("sync with a null body", "admin", "PUT", csEVPN+"/em/members", "null", 400),
		remove("remove an attached cluster", "ez", "{{conn}}", 409).tnBefore(tnSQL(`UPDATE vdcs SET evpn_zone_id = 'ez'`)),
		remove("remove a cluster that had the zone", "ez", "c-b", 200),
		remove("remove it again", "ez", "c-b", 400),
		remove("remove no cluster", "ez", "", 400),
		remove("remove from an unknown zone", "nope", "c-b", 404),
		looked(remove("remove a cluster", "em", "c-b", 200).tnBefore(csOnTwo(func(p *PVE) { p.Answer("DELETE /cluster/sdn/zones/evmade", nil) })), "pve two"),
		looked(add("add a cluster that is refused", "em", csNew("c-b", "ecnew", 65010, "10.0.0.1"), 502).tnBefore(csOnTwo(func(p *PVE) { p.Answer("POST /cluster/sdn/zones", PVERefusal{500, "no"}) })), "pve two"),
		add("add a cluster that is not applied", "ez", csExisting("c-b", "ec1"), 201),
		looked(add("add a cluster that is not applied now", "em", csExisting("c-b", "ec1"), 201).tnBefore(csOnTwo(func(p *PVE) {
			p.Answer("POST /cluster/sdn/zones", nil)
			p.Answer("PUT /cluster/sdn", PVERefusal{500, "locked"})
		})), "pve two"),
		looked(remove("remove a zone that is gone", "em", "c-b", 200).tnBefore(csOnTwo(func(p *PVE) { p.Answer("DELETE /cluster/sdn/zones/evmade", PVERefusal{404, "gone"}) })), "pve two"),
		add("add a cluster that is down", "em", csExisting("c-b", "ec1"), 400).tnBefore(csOnTwo(func(p *PVE) { p.Break(Down) })).tnBut("pve two", tnRepeated),
		remove("remove a cluster that is down", "em", "{{conn}}", 500).tnBefore(breakPVE(Down)),
	)
}

func csEVPNCollisions() []Step {
	const path = csEVPN + "/collisions"
	move := func(name, id string, status int) Step {
		return tnSend(name, "admin", "POST", path, obj{"vdcVnetId": id}, status)
	}
	stage := ndDo(csQuiet, tnSQL(
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-b', 'acme', 'c-b', 'Second', 'second', 'apps')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, zone_name) VALUES ('n1', 'v-acme', 'aa000001', 'front', 10000, 'vxlan', 'zvx'),
			('n2', 'v-acme', 'aa000002', NULL, 10010, 'vxlan', 'zvx'), ('n3', 'v-b', 'aa000002', NULL, 10010, 'vxlan', 'zvx'), ('n4', 'v-acme', 'aa000003', 'tagged', 5, 'vlan', 'zvl')`,
		`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni) VALUES ('tn1', 'acme', 'wide', 'aa000002', 10010)`,
		`INSERT INTO tenant_network_members (id, tenant_network_id, vdc_id, vnet_id) VALUES ('tm1', 'tn1', 'v-acme', 'n2'), ('tm2', 'tn1', 'v-b', 'n3')`),
		tnAnswer("GET /cluster/sdn/vnets", list{obj{"vnet": "aa000001", "zone": "zvx", "tag": 10000, "alias": "other"}, obj{"vnet": "aa000002", "zone": "zvx", "tag": 10010}, obj{"vnet": "ev1", "zone": "evz", "tag": "7001"},
			obj{"vnet": "lan", "zone": "zvl", "tag": 10000}, obj{"vnet": "man", "zone": "zvx", "tag": 7000, "alias": "by hand"}, obj{"vnet": "notag", "zone": "zvx"}, obj{"vnet": "alone", "zone": "zvx", "tag": 6000}, obj{"vnet": "nozone", "zone": "nope", "tag": 10000}}),
		csOnTwo(func(p *PVE) {
			p.Answer("GET /cluster/sdn/vnets", list{obj{"vnet": "theirs", "zone": "zvx", "tag": 10000}, obj{"vnet": "aa000002", "zone": "zvx", "tag": 10010}, obj{"vnet": "ev1", "zone": "evz", "tag": 7001}, obj{"vnet": "high", "zone": "zvx", "tag": 10020}})
		}))
	return append(tnStage(),
		tnGet("collisions", "admin", path, 200).tnBefore(stage),
		looked(move("move a network", "n1", 200)),
		looked(move("move into the range of the vDC", "n1", 200).tnBefore(tnSQL(`UPDATE vdcs SET vni_range_start = 10000, vni_range_end = 10001 WHERE id = 'v-acme'`))),
		move("no free number in the range", "n1", 409),
		move("move a VLAN network", "n4", 400),
		move("move a network of several clusters", "n2", 400),
		move("move an unknown network", "nope", 404),
		move("move nothing", "", 400),
		tnRaw("a null body", "admin", "POST", path, "null", 400),
		tnRaw("broken JSON", "admin", "POST", path, "{", 500).tnBut("body.error", tnHidden, "database.audit_logs", tnHidden),
		looked(move("Proxmox refuses", "n1", 502).tnBefore(ndDo(tnSQL(`UPDATE vdcs SET vni_range_end = 10005 WHERE id = 'v-acme'`), tnAnswer("PUT /cluster/sdn/vnets/aa000001", PVERefusal{500, "no"})))),
		looked(move("the change is not applied", "n1", 500).tnBefore(ndDo(tnAnswer("PUT /cluster/sdn/vnets/aa000001", nil), tnAnswer("PUT /cluster/sdn", PVERefusal{500, "locked"})))),
		tnGet("no controllers to be read", "admin", path, 200).tnBefore(tnSilent("GET /cluster/sdn/controllers")),
		tnGet("a cluster is down", "admin", path, 200).tnBefore(csOnTwo(func(p *PVE) { p.Break(Down) })).tnBut("pve two", tnRepeated),
		move("move while a cluster is down", "n1", 200).tnBefore(tnAnswer("PUT /cluster/sdn", csTask)).tnBut("status", secNoAnswer, "body", secFollows, "database", secFollows, "proxmox", csNoPlan, "pve two", tnRepeated),
		tnLost("collisions without a database", "admin", path).tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
	)
}

func csEVPNAccess() []Step {
	steps := tnStage("nobody", "elsewhere", "acme")
	first := len(steps)
	steps = append(steps, csAccess(csEVPN, []ndRoute{
		{"GET", "", nil}, {"POST", "", csZone("Odd", "odd1", 1, 2, 3, list{})}, {"GET", "/ez", nil}, {"PUT", "/ez", obj{"name": "x"}}, {"DELETE", "/ez", nil},
		{"POST", "/ez/members", csExisting("c-b", "ec1")}, {"PUT", "/ez/members", obj{"connectionId": "c-b"}}, {"DELETE", "/ez/members?connectionId=c-b", nil},
		{"GET", "/collisions", nil}, {"POST", "/collisions", obj{"vdcVnetId": "n1"}}, {"GET", "/discover?connectionIds=c-b", nil},
	}, 403)...)
	steps[first].Before = ndDo(csClusters, csDeclared)
	return steps
}

func csEVPNTokens() []Step {
	send := func(name, token, method, path string, body any, status int) Step {
		return tnSend(name, "", method, csEVPN+path, body, status).tnWith(token)
	}
	frr := list{obj{"Package": "frr", "CurrentState": "Installed"}}
	return append(tnStage(),
		send("list", "reader", "GET", "", nil, 200).tnBefore(ndDo(csQuiet, csDeclared, tnTokens("reader: vdcs:read", "writer: vdcs:write", "narrow: vdcs:write", "stranger: network:write"))),
		send("list what the token reaches", "narrow", "GET", "", nil, 200),
		send("list with a token for something else", "stranger", "GET", "", nil, 403),
		send("read", "reader", "GET", "/ez", nil, 200),
		send("read what the token reaches", "narrow", "GET", "/em", nil, 200),
		send("read what the token does not reach", "narrow", "GET", "/ez", nil, 404),
		send("read an unknown zone", "narrow", "GET", "/nope", nil, 404),
		send("collisions", "writer", "GET", "/collisions", nil, 401),
		send("look at a cluster", "writer", "GET", "/discover?connectionIds=c-b", nil, 401),
		looked(send("declare", "writer", "POST", "", csZone("Third", "evnew", 8200, 8201, 8209, list{csExisting("c-b", "ec1")}), 201).tnBefore(csOnTwo(func(p *PVE) { p.Answer("GET /nodes/pve2/apt/versions", frr) })), "pve two"),
		send("declare with a limited token", "narrow", "POST", "", csZone("Fourth", "evnew2", 8300, 8301, 8309, list{csExisting("{{conn}}", "ec1")}), 403),
		send("declare with a token that reads", "reader", "POST", "", obj{}, 403),
		send("change", "writer", "PUT", "/ez", obj{"name": "By a script"}, 200),
		send("change with a limited token", "narrow", "PUT", "/em", obj{"name": "x"}, 403),
		looked(send("add a cluster", "writer", "POST", "/em/members", csExisting("c-b", "ec1"), 201), "pve two"),
		send("sync a cluster", "writer", "PUT", "/em/members", obj{"connectionId": "c-b"}, 405),
		looked(send("remove a cluster", "writer", "DELETE", "/em/members?connectionId=c-b", nil, 200).tnBefore(csOnTwo(func(p *PVE) { p.Answer("GET /cluster/sdn/vnets", list{}) })), "pve two"),
		send("delete with a limited token", "narrow", "DELETE", "/em", nil, 403),
		looked(send("delete", "writer", "DELETE", "/em", nil, 200)),
	)
}
