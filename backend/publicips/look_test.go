package publicips

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// card makes a line such as Proxmox stores it.
func card(kind, mac, rest string) string {
	if kind == "lxc" {
		return "name=eth1,hwaddr=" + mac + "," + rest
	}
	return "virtio=" + mac + "," + rest
}

// row puts an address on a guest as an attachment would, without touching the guest.
func (s *stage) row(id, address, pool string, vmid int, mac, owner string) {
	s.Helper()
	s.exec(`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, owner_kind, owner_id, mac, taken_at, busy) VALUES ('`+id+`', '`+address+`', '`+pool+`', 'Main', 'v1', 'Shop', 'acme', 'Acme', '`+owner+`', '`+owner+`', '`+mac+`', now(), true)`,
		fmt.Sprintf(`INSERT INTO public_ip_cards (id, ip_id, connection_id, vmid, kind, identity, card, mac, state, way, owned, created_at, updated_at) VALUES ('%s', '%s', 'c1', %d, 'qemu', 'x', 'net1', '%s', 'attached', 'public', %t, now(), now())`, id, id, vmid, mac, owner != ""))
}

func TestLookFindsForeign(t *testing.T) {
	s := newStage(t)
	id := s.pool(nil)
	at := adminPools + "/" + id
	const on = "bridge=vmbr1,tag=200"
	mac := func(n int) string { return fmt.Sprintf("BC:24:11:00:00:%02X", n) }
	put := func(vmid int, kind string, config object) {
		s.lab.Put(vmid, lab.Guest{Kind: kind, Node: "pve2", Status: "running", Config: config})
	}
	put(100, "qemu", object{"name": "web", "net0": card("qemu", mac(1), "bridge=vmbr0"), "net1": card("qemu", mac(2), on), "ipconfig1": "ip=203.0.113.10/24,gw=203.0.113.1"})
	put(101, "lxc", object{"hostname": "db", "net1": card("lxc", mac(3), on+",ip=203.0.113.11/24")})
	put(102, "qemu", object{"name": "elsewhere", "net0": card("qemu", mac(4), "bridge=vmbr0"), "ipconfig0": "ip=203.0.113.12/24", "net1": card("qemu", mac(5), "bridge=vmbr1,tag=300"), "ipconfig1": "ip=203.0.113.13/24"})
	put(103, "qemu", object{"name": "balancer", "net1": card("qemu", mac(6), "bridge=pubnet")}) // of a server that is forgotten here
	s.lab.GuestSet(103, "ipfilter-net1", "[pc-wall]", "203.0.113.14", "203.0.113.16/30", "fd00::1")
	s.lab.GuestSet(103, "ipfilter-net0", "", "203.0.113.15")
	s.lab.GuestSet(103, "friends", "", "203.0.113.15")
	put(104, "qemu", object{"name": "ours", "net1": card("qemu", mac(7), on), "ipconfig1": "ip=203.0.113.18/24"})
	s.row("i104", "203.0.113.18", id, 104, mac(7), "")
	put(105, "qemu", object{"name": "ours too", "net1": card("qemu", mac(8), on)})
	s.lab.GuestSet(105, "ipfilter-net1", "[pc-wall]", "203.0.113.19")
	s.row("i105", "203.0.113.19", id, 105, mac(8), "balancer")
	put(106, "qemu", object{"name": "outside", "net1": card("qemu", mac(9), on), "ipconfig1": "ip=203.0.113.99/24"})
	s.lab.Wire("pve1", object{"iface": "vmbr1.200", "type": "vlan", "address": "203.0.113.20", "cidr": "203.0.113.20/24"})

	look := func() string {
		t.Helper()
		r := s.want(200, "root", "POST", at+"/look", nil)
		var out []string
		for _, v := range r.body["found"].([]any) {
			f := v.(object)
			out = append(out, strings.TrimSpace(fmt.Sprint(strings.TrimPrefix(f["address"].(string), "203.0.113."), " ", f["type"], " ", f["node"], " ", f["vmid"], " ", f["name"])))
		}
		if p := r.text("problem"); p != "" {
			out = append(out, "("+p+")")
		}
		return strings.Join(out, ", ")
	}
	const all = "10 qemu pve2 100 web, 11 lxc pve2 101 db, 14 qemu pve2 103 balancer, 20 node pve1 <nil> <nil>"
	if got := look(); got != all {
		t.Fatalf("the look found %s", got)
	}
	// .10 to .20 without the four, and without the two that are taken.
	if r := s.want(200, "root", "GET", at, nil); r.body["free"] != 5.0 {
		t.Errorf("%v are free", r.body["free"])
	}
	for ip, status := range map[string]int{"203.0.113.10": 409, "203.0.113.14": 409, "203.0.113.20": 409, "203.0.113.12": 201} {
		s.want(status, "ann", "POST", "/vdcs/v1/public-ips", object{"pool": id, "address": ip})
	}

	// The number of ours went to another guest with the same address.
	s.lab.Change(104, func(g *lab.Guest) { g.Config["net1"] = card("qemu", mac(20), on) })
	if got := look(); !strings.Contains(got, "18 qemu pve2 104 ours") {
		t.Errorf("another guest with an address of ours: %s", got)
	}
	s.lab.Change(104, func(g *lab.Guest) { g.Config["net1"] = card("qemu", mac(7), on) })
	look()

	t.Run("what cannot be read", func(t *testing.T) {
		s.lab.Drop(100) // what a look that fails sees does not count
		before := one[time.Time](s, `SELECT looked_at FROM public_ip_pools`)
		for path, names := range map[string]string{"/nodes/pve2/lxc/101/config": "101 db", "/nodes/pve2/qemu/103/firewall/ipset": "103 balancer", "/nodes/pve2/qemu/103/firewall/ipset/ipfilter-net1": "103 balancer",
			"/nodes/pve2/network": "pve2", "/cluster/resources": "gave no answer", "/cluster/sdn/zones": "gave no answer"} {
			for _, trouble := range []lab.Trouble{{Away: true}, {Status: 595, Message: "No route to host"}, {Status: 403, Message: "Permission check failed"}} {
				s.lab.Trouble = func(_, p string, _ url.Values) *lab.Trouble {
					if p == path {
						return &trouble
					}
					return nil
				}
				got := look()
				if !strings.HasPrefix(got, all+", (") || !trouble.Away && trouble.Status != 0 && names != "gave no answer" && !strings.Contains(got, names) {
					t.Errorf("%s with %+v: %s", path, trouble, got)
				}
				if strings.Contains(got, "{") {
					t.Errorf("%s with %+v is not in plain words: %s", path, trouble, got)
				}
				if at := one[time.Time](s, `SELECT looked_at FROM public_ip_pools`); !at.Equal(before) {
					t.Errorf("%s: a look that failed counts", path)
				}
			}
		}
		s.lab.Trouble = nil
		if got := look(); strings.Contains(got, "web") || strings.Contains(got, "(") {
			t.Errorf("after the trouble: %s", got)
		}
	})
	t.Run("a guest that goes or moves meanwhile", func(t *testing.T) {
		for _, tt := range []struct {
			name, want string
			change     func()
		}{
			{"moved", "11 lxc pve2 101 db, 14 qemu pve1 103 balancer, 20 node pve1 <nil> <nil>", func() { s.lab.Change(103, func(g *lab.Guest) { g.Node = "pve1" }) }},
			{"gone", "14 qemu pve1 103 balancer, 20 node pve1 <nil> <nil>", func() { s.lab.Drop(101) }},
		} {
			done := false
			s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
				if path == "/nodes/pve2/network" && !done {
					done = true
					tt.change()
				}
				return nil
			}
			if got := look(); got != tt.want {
				t.Errorf("%s: %s", tt.name, got)
			}
		}
		s.lab.Trouble = nil
	})
	t.Run("an address that waits for a restart", func(t *testing.T) {
		put(107, "qemu", object{"name": "waits", "net1": card("qemu", mac(10), on)})
		put(108, "qemu", object{"name": "off", "net1": card("qemu", mac(11), on)})
		s.lab.Change(108, func(g *lab.Guest) { g.Status = "stopped" })
		s.lab.Trouble = func(_, path string, form url.Values) *lab.Trouble {
			for vmid, name := range map[int]string{107: "qemu/107", 108: "qemu/108"} {
				if path == "/nodes/pve2/"+name+"/config" {
					ip := map[bool]string{true: "203.0.113.16", false: "203.0.113.17"}[form.Get("current") == "1"]
					s.lab.Change(vmid, func(g *lab.Guest) { g.Config["ipconfig1"] = "ip=" + ip + "/24" })
				}
			}
			return nil
		}
		if got := look(); !strings.Contains(got, "16 qemu pve2 107 waits, 17 qemu pve2 107 waits, 17 qemu pve2 108 off") || strings.Contains(got, "16 qemu pve2 108") {
			t.Errorf("a guest with two addresses: %s", got)
		}
		s.lab.Trouble = nil
		s.lab.Drop(107)
		s.lab.Drop(108)
	})
	t.Run("the network is not alone any more", func(t *testing.T) {
		s.exec(`INSERT INTO vdc_shared_bridges (id, vdc_id, bridge) VALUES ('x', 'v1', 'vmbr1')`)
		if got := look(); !strings.Contains(got, `shares "vmbr1"`) {
			t.Errorf("a tenant shares the bridge by now: %s", got)
		}
		s.exec(`DELETE FROM vdc_shared_bridges`)
		s.lab.Stage("vnets", "pubnet", object{"tag": 201})
		s.lab.Settle()
		look()
		if got := one[string](s, `SELECT vnets->>'pubnet' FROM public_ip_pools`); got != "201" {
			t.Errorf("the VNet has the VLAN %s now", got)
		}
	})
	t.Run("a slow look after a faster one", func(t *testing.T) {
		s.lab.Change(103, func(g *lab.Guest) { g.Config["net1"] = card("qemu", mac(6), on) })
		started := false
		s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
			if path == "/cluster/resources" && !started {
				started = true
				time.Sleep(2 * time.Millisecond) // the times have no more than three decimals
				if got := look(); !strings.Contains(got, "14 qemu") {
					t.Errorf("the faster one: %s", got)
				}
				s.lab.Change(103, func(g *lab.Guest) { g.Config["net1"] = card("qemu", mac(6), "bridge=vmbr0") })
			}
			return nil
		}
		if got := look(); !strings.Contains(got, "14 qemu") {
			t.Errorf("what the slow one saw replaced what is newer: %s", got)
		}
		s.lab.Trouble = nil
	})
	t.Run("the pool changes meanwhile", func(t *testing.T) {
		s.exec(`UPDATE public_ip_pools SET looked_at = NULL`)
		s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
			if path == "/cluster/sdn/zones" {
				s.exec(`UPDATE public_ip_pools SET updated_at = updated_at + interval '1 second'`)
			}
			return nil
		}
		look()
		s.lab.Trouble = nil
		if !one[bool](s, `SELECT looked_at IS NULL FROM public_ip_pools`) {
			t.Error("a look at the old pool counts for the new one")
		}
	})
}

// The job looks once an hour, and more often after a failure. Without a pool it does
// nothing at all.
func TestLooksEveryHour(t *testing.T) {
	s := newStage(t)
	pass := func() (looks int) {
		t.Helper()
		s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
			if path == "/cluster/resources" {
				looks++
			}
			return nil
		}
		defer func() { s.lab.Trouble = nil }()
		j := newJob(s.Kit)
		defer j.lease.Release()
		if err := j.pass(t.Context()); err != nil {
			t.Fatal(err)
		}
		return looks
	}
	if n := pass(); n != 0 || one[int](s, `SELECT count(*) FROM scheduler_leases WHERE name = 'public-addresses'`) != 0 {
		t.Error("the job works without a pool")
	}
	id := s.pool(nil)
	if n := pass(); n != 0 {
		t.Error("it looks again at once")
	}
	s.exec(`UPDATE public_ip_pools SET looked_at = now() AT TIME ZONE 'UTC' - interval '61 minutes'`)
	if n := pass(); n != 1 {
		t.Errorf("after an hour it looked %d times", n)
	}
	if n := pass(); n != 0 {
		t.Errorf("after that it looked %d times", n)
	}
	s.exec(`UPDATE public_ip_pools SET problem = 'x'`)
	if n := pass(); n != 1 || one[string](s, `SELECT problem FROM public_ip_pools`) != "" {
		t.Errorf("after a failure it looked %d times", n)
	}

	// It also ends rests, and forgets what is older than the usage history.
	s.exec(`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, taken_at, given_back_at, rest_until, busy) VALUES
		('rested', '203.0.113.10', '`+id+`', 'Main', 'v1', 'Shop', 'acme', 'Acme', 'x', now(), now(), now() AT TIME ZONE 'UTC' - interval '1 minute', true), ('rests', '203.0.113.11', '`+id+`', 'Main', 'v1', 'Shop', 'acme', 'Acme', 'x', now(), now(), now() AT TIME ZONE 'UTC' + interval '1 minute', true),
		('old', '203.0.113.12', '`+id+`', 'Main', 'v1', 'Shop', 'acme', 'Acme', 'x', now(), now() AT TIME ZONE 'UTC' - interval '31 days', now() - interval '30 days', false), ('taken', '203.0.113.13', '`+id+`', 'Main', 'v1', 'Shop', 'acme', 'Acme', 'x', now() - interval '900 days', NULL, NULL, true)`,
		`INSERT INTO settings (key, tenant_id, value) VALUES ('vdc.usageHistory', 'default', '{"retentionDays": 30}')`)
	pass()
	if got := one[string](s, `SELECT string_agg(id || ' ' || busy, ', ' ORDER BY id) FROM public_ips`); got != "rested false, rests true, taken true" {
		t.Errorf("the rows are %s", got)
	}
}
