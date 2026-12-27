package publicips

import (
	"fmt"
	"net/url"
	"slices"
	"testing"

	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestPoolRefusals(t *testing.T) {
	s := newStage(t)
	refused := func(name string, change object, status int, words string) {
		t.Helper()
		if r := s.ask("root", "POST", adminPools, with(change)); r.Code != status || !r.says(words) {
			t.Errorf("%s: %d %s, want %d and something about %q", name, r.Code, r.Body, status, words)
		}
		if n := one[int](s, `SELECT count(*) FROM public_ip_pools WHERE name = 'Main'`); n != 0 {
			t.Errorf("%s: a pool was stored", name)
			s.exec(`DELETE FROM public_ip_pools WHERE name = 'Main'`)
		}
	}
	// taken makes a pool and deletes it again, to show that it is refused for the one
	// reason alone.
	taken := func(name string, change object) {
		t.Helper()
		id := s.want(201, "root", "POST", adminPools, with(change)).text("id")
		if p := one[string](s, `SELECT problem FROM public_ip_pools WHERE id = $1`, id); p != "" {
			t.Errorf("%s: %s", name, p)
		}
		s.want(200, "root", "DELETE", adminPools+"/"+id, nil)
	}

	t.Run("settings", func(t *testing.T) {
		for name, change := range map[string]object{
			"no name": {"name": " "}, "no cluster": {"connectionId": ""}, "no network": {"network": ""}, "a network with options": {"network": "vmbr1,tag=5"},
			"VLAN 0": {"vlan": 0}, "a VLAN too high": {"vlan": 4095}, "no range": {"cidr": ""}, "a range with a host": {"cidr": "203.0.113.5/24"},
			"IPv6": {"cidr": "2001:db8::/64", "gateway": "2001:db8::1", "first": "2001:db8::10", "last": "2001:db8::20"}, "half the internet": {"cidr": "200.0.0.0/8"}, "one address": {"cidr": "203.0.113.0/31"},
			"loopback": {"cidr": "127.0.0.0/24", "gateway": "127.0.0.1", "first": "127.0.0.10", "last": "127.0.0.20"}, "multicast": {"cidr": "224.0.0.0/24", "gateway": "224.0.0.1", "first": "224.0.0.10", "last": "224.0.0.20"},
			"a gateway elsewhere": {"gateway": "203.0.114.1"}, "the network as gateway": {"gateway": "203.0.113.0"}, "the last one as gateway": {"gateway": "203.0.113.255"},
			"a first one elsewhere": {"first": "203.0.112.9"}, "a last one elsewhere": {"last": "203.0.114.9"}, "the wrong order": {"first": "203.0.113.21"},
			"reserved elsewhere": {"reserved": []string{"203.0.114.1"}}, "DNS that is a name": {"dns": []string{"dns.example.net"}}, "four DNS servers": {"dns": []string{"9.9.9.9", "9.9.9.10", "9.9.9.11", "9.9.9.12"}},
			"a rest in the past": {"restHours": -1}, "a rest without an end": {"restHours": 100000}, "what nobody knows": {"colour": "red"},
		} {
			if r := s.ask("root", "POST", adminPools, with(change)); r.Code != 400 || r.text("code") != "INVALID" {
				t.Errorf("%s: %d %s", name, r.Code, r.Body)
			}
		}
		refused("a cluster that does not exist", object{"connectionId": "none"}, 400, "cluster of the provider")
		s.want(400, "root", "POST", adminPools, `{"name":`)
	})

	t.Run("the network", func(t *testing.T) {
		refused("nowhere", object{"network": "vmbr7"}, 400, "no node has")
		s.lab.Stage("vnets", "later", object{"type": "vnet", "zone": "siz"})
		refused("a VNet that waits to be applied", object{"network": "later", "vlan": nil}, 400, "no node has")
		refused("EVPN", object{"network": "evnet", "vlan": nil}, 409, "EVPN")
		refused("VXLAN", object{"network": "vxnet", "vlan": nil}, 409, "VXLAN")
		refused("a VNet with a VLAN", object{"network": "pubnet"}, 400, "VLAN of its zone")
		refused("beside the nodes", object{"network": "vmbr0", "vlan": nil}, 409, "pve1 has an address")
		taken("a VLAN on the bridge of the nodes", object{"network": "vmbr0"})
		taken("a bridge without a VLAN", object{"vlan": nil})
		for vnet, behind := range map[string]string{"pubnet": "vmbr1 200", "inner": "vmbr1 500", "routed": "routed 0", "trunk": "vmbr1 0"} {
			id := s.want(201, "root", "POST", adminPools, with(object{"network": vnet, "vlan": nil})).text("id")
			if got := one[string](s, `SELECT bridge || ' ' || tag FROM public_ip_pools`); got != behind {
				t.Errorf("behind %s is %s, want %s", vnet, got, behind)
			}
			s.want(200, "root", "DELETE", adminPools+"/"+id, nil)
		}
		s.lab.Power("pve2", false)
		refused("a node that is off", nil, 503, "pve2")
		s.lab.Power("pve2", true)
		id := s.want(201, "root", "POST", adminPools, with(nil)).text("id")
		s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
			if path == "/nodes/pve2/network" {
				return &lab.Trouble{Status: 595, Message: "No route to host"}
			}
			return nil
		}
		const words = "The network of the node pve2 cannot be read: Proxmox says: No route to host, so nobody can tell who uses which address there. Try again later."
		for what, r := range map[string]reply{"a new pool": s.ask("root", "POST", adminPools, with(object{"name": "Next"})), "a moved one": s.saved(id, object{"vlan": 201})} {
			if r.Code != 503 || r.text("error") != words {
				t.Errorf("%s with a node that does not answer: %d %s", what, r.Code, r.Body)
			}
		}
		s.lab.Trouble = nil
		s.want(200, "root", "DELETE", adminPools+"/"+id, nil)
	})

	t.Run("what a tenant could reach", func(t *testing.T) {
		vnet := object{"network": "pubnet", "vlan": nil}
		bridge := object{"vlan": nil}
		for _, tt := range []struct {
			name, sql string
			pools     []object // refused
			words     string
			fine      []object
		}{
			{"a shared bridge", `INSERT INTO vdc_shared_bridges (id, vdc_id, bridge) VALUES ('x', 'v1', 'vmbr1')`, []object{nil, {"vlan": 300}, vnet, bridge}, `"Shop" shares "vmbr1"`, []object{{"network": "routed", "vlan": nil}}},
			{"a shared VNet of the same VLAN", `INSERT INTO vdc_shared_bridges (id, vdc_id, bridge) VALUES ('x', 'v1', 'pubnet')`, []object{nil, vnet, bridge}, "shares", []object{{"vlan": 201}}},
			{"a shared VNet of another VLAN", `INSERT INTO vdc_shared_bridges (id, vdc_id, bridge) VALUES ('x', 'v1', 'others')`, []object{bridge, {"vlan": 300}}, "shares", []object{nil, vnet}},
			{"a VLAN pool", `INSERT INTO vdc_vlan_pools (id, vdc_id, bridge, range_start, range_end) VALUES ('x', 'v2', 'vmbr1', 150, 250)`, []object{nil, vnet, bridge}, `"Two" may make networks`, []object{{"vlan": 251}, {"vlan": 149}}},
			{"a VLAN network", `INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, bridge) VALUES ('x', 'v2', 'vabc', 'web', 200, 'vlan', 'vmbr1')`, []object{nil, vnet, bridge}, `"web" of the virtual datacenter "Two"`, []object{{"vlan": 201}}},
			{"a network of a vDC", `INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type) VALUES ('x', 'v2', 'routed', 'web', 10, 'vxlan')`, []object{{"network": "routed", "vlan": nil}}, "is a network of", []object{nil}},
			{"on another cluster", `INSERT INTO vdc_shared_bridges (id, vdc_id, bridge) VALUES ('x', 'v3', 'vmbr1')`, nil, "", []object{nil, vnet, bridge}},
		} {
			s.exec(tt.sql)
			for _, change := range tt.pools {
				refused(fmt.Sprint(tt.name, " and ", change), change, 409, tt.words)
			}
			for _, change := range tt.fine {
				taken(fmt.Sprint(tt.name, " and ", change), change)
			}
			s.exec(`DELETE FROM vdc_shared_bridges`, `DELETE FROM vdc_vlan_pools`, `DELETE FROM vdc_vnets`)
		}
	})

	t.Run("an address is in one pool", func(t *testing.T) {
		s.exec(`INSERT INTO public_ip_pools (id, name, connection_id, network, bridge, tag, cidr, gateway, first, last, rest_hours, created_at, updated_at) VALUES ('far', 'Far', 'c2', 'vmbr9', 'vmbr9', 0, '203.0.113.0/24', '203.0.113.1', '203.0.113.20', '203.0.113.30', 24, now(), now())`)
		refused("the last address", nil, 409, `"Far"`)
		refused("around", object{"last": "203.0.113.200"}, 409, `"Far"`)
		refused("inside", object{"first": "203.0.113.25", "last": "203.0.113.26"}, 409, `"Far"`)
		taken("beside it", object{"last": "203.0.113.19"})
		taken("above it, as a number and not as a text", object{"first": "203.0.113.100", "last": "203.0.113.200"})
		s.exec(`DELETE FROM public_ip_pools`)
	})

	t.Run("a pool in use", func(t *testing.T) {
		id := s.pool(object{"restHours": 0})
		at := adminPools + "/" + id
		s.want(409, "root", "POST", adminPools, with(object{"first": "203.0.113.50", "last": "203.0.113.60"})) // the name
		if r := s.saved(id, object{"connectionId": "c2"}); r.Code != 400 {
			t.Errorf("another cluster: %d %s", r.Code, r.Body)
		}
		s.want(404, "root", "PUT", adminPools+"/none", with(object{"updatedAt": "2026-01-01T00:00:00Z"}))
		s.exec(`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, taken_at, busy) VALUES ('a', '203.0.113.15', '` + id + `', 'Main', 'v1', 'Shop', 'acme', 'Acme', 'BC:24:11:00:00:01', now(), true)`)
		for name, change := range map[string]object{"another bridge": {"network": "vmbr2"}, "another VLAN": {"vlan": 201}, "no VLAN": {"vlan": nil}, "a VNet for the same": {"network": "pubnet", "vlan": nil}, "another gateway": {"gateway": "203.0.113.2"},
			"another prefix": {"cidr": "203.0.112.0/23"}, "without the address": {"first": "203.0.113.16"}, "before the address": {"last": "203.0.113.14"}} {
			if r := s.saved(id, change); r.Code != 409 || r.text("code") != "IN_USE" || !r.says("203.0.113.15") {
				t.Errorf("%s: %d %s", name, r.Code, r.Body)
			}
		}
		if r := s.saved(id, object{"name": "Other", "first": "203.0.113.15", "last": "203.0.113.40", "reserved": []string{"203.0.113.15"}, "dns": []string{"9.9.9.9"}, "restHours": 48}); r.Code != 200 {
			t.Errorf("what guests survive: %d %s", r.Code, r.Body)
		}
		if r := s.want(409, "root", "DELETE", at, nil); !r.says("203.0.113.15") {
			t.Errorf("the deletion: %s", r.Body)
		}
		if r := s.want(409, "root", "DELETE", at+"/grants/v1", nil); !r.says("203.0.113.15") {
			t.Errorf("the grant: %s", r.Body)
		}
		s.want(200, "root", "PUT", at+"/grants/v1", object{"most": 0}) // takes nothing away
		s.want(200, "root", "DELETE", at+"/grants/v2", nil)
		s.want(404, "root", "DELETE", at+"/grants/v2", nil)
		s.want(404, "root", "PUT", at+"/grants/v3", object{"most": 1}) // on another cluster
		s.want(404, "root", "PUT", at+"/grants/none", object{"most": 1})
		s.want(400, "root", "PUT", at+"/grants/v1", object{"most": -1})
		s.want(400, "root", "PUT", at+"/grants/v1", object{})

		s.exec(`UPDATE public_ips SET given_back_at = now(), rest_until = now() + interval '1 hour'`)
		if r := s.saved(id, object{"name": "Other", "network": "pubnet", "vlan": nil, "first": "203.0.113.16"}); r.Code != 200 {
			t.Errorf("once nobody has an address: %d %s", r.Code, r.Body)
		}
		s.want(200, "root", "DELETE", at+"/grants/v1", nil)
		s.want(200, "root", "DELETE", at, nil)
		if n := one[int](s, `SELECT count(*) FROM public_ips WHERE busy`); n != 1 {
			t.Error("an address that rested went with its pool")
		}
	})
}

// Who may see and change pools, and what they have to say about them.
func TestPools(t *testing.T) {
	s := newStage(t)
	s.role("looks", "admin.settings.view")
	s.role("sets", "admin.settings.view", "admin.settings.vdcs")
	s.role("other", "connection.manage", "sdn.vnet.view", "publicip.view", "publicip.manage")
	for _, user := range []string{"looks", "sets", "other"} {
		s.user(user, "default", user, "global", "")
	}
	s.user("partly", "default", "sets", "connection", "c1")
	s.user("inacme", "acme", "sets", "global", "")
	id := s.pool(nil)
	at := adminPools + "/" + id
	for _, tt := range []struct {
		method, path string
		body         any
		may          []string
	}{
		{"GET", adminPools, nil, []string{"looks", "sets", "root"}},
		{"GET", at, nil, []string{"looks", "sets", "root"}},
		{"PUT", at, with(nil), []string{"sets", "root"}},
		{"PUT", at + "/grants/v1", object{"most": 3}, []string{"sets", "root"}},
		{"POST", adminPools, with(nil), nil}, // the name is taken
		{"DELETE", at + "/grants/none", nil, nil},
		{"DELETE", adminPools + "/none", nil, nil},
	} {
		for _, user := range []string{"looks", "sets", "other", "partly", "inacme", "ann", "bob", "root", ""} {
			want := []int{403}
			switch {
			case user == "":
				want = []int{401}
			case slices.Contains(tt.may, user):
				want = []int{200}
			case tt.may == nil && (user == "sets" || user == "root"):
				want = []int{404, 409}
			}
			if tt.method == "PUT" && tt.path == at {
				tt.body.(object)["updatedAt"] = s.want(200, "root", "GET", at, nil).body["updatedAt"]
			}
			if r := s.ask(user, tt.method, tt.path, tt.body); !slices.Contains(want, r.Code) {
				t.Errorf("%s %s by %q: %d %s, want %v", tt.method, tt.path, user, r.Code, r.Body, want)
			}
		}
	}

	t.Run("what it says", func(t *testing.T) {
		if r := s.saved(id, object{"reserved": []string{"203.0.113.12", "203.0.113.12", "203.0.113.200"}}); r.Code != 200 {
			t.Fatal(r.Body)
		}
		r := s.want(200, "looks", "GET", at, nil)
		// .10 to .20 without the reserved one
		if r.body["free"] != 10.0 || r.body["used"] != 0.0 || r.text("problem") != "" || r.text("lookedAt") == "" || r.body["restHours"] != 24.0 || r.body["vlan"] != 200.0 || fmt.Sprint(r.body["missingOn"]) != "[]" || fmt.Sprint(r.body["reserved"]) != "[203.0.113.12 203.0.113.200]" {
			t.Errorf("the pool is %s", r.Body)
		}
		if grants := fmt.Sprint(r.body["grants"]); grants != "[map[most:3 tenantId:acme tenantName:Acme used:0 vdcId:v1 vdcName:Shop] map[most:4 tenantId:beta tenantName:Beta used:0 vdcId:v2 vdcName:Two]]" {
			t.Errorf("the grants are %s", grants)
		}
		for network, missing := range map[string]string{"vmbr2": "[pve2]", "onone": "[pve1]"} {
			id := s.want(201, "root", "POST", adminPools, with(object{"name": network, "network": network, "vlan": nil, "first": "203.0.113.30", "last": "203.0.113.31"})).text("id")
			if got := fmt.Sprint(s.want(200, "root", "GET", adminPools+"/"+id, nil).body["missingOn"]); got != missing {
				t.Errorf("%s is missing on %s, want %s", network, got, missing)
			}
			s.want(200, "root", "DELETE", adminPools+"/"+id, nil)
		}
	})
	t.Run("a look that is too old", func(t *testing.T) {
		list := func() any {
			var all struct{ Data []object }
			decode(t, s.want(200, "looks", "GET", adminPools, nil), &all)
			return all.Data[0]["paused"]
		}
		if r := s.want(200, "looks", "GET", at, nil); r.body["paused"] != false || list() != false {
			t.Errorf("after a good look: %s", r.Body)
		}
		s.exec(`UPDATE public_ip_pools SET looked_at = looked_at - interval '2 days'`)
		if r := s.want(200, "looks", "GET", at, nil); r.body["paused"] != true || r.text("problem") != "" || list() != true {
			t.Errorf("two days after it: %s", r.Body)
		}
		if r := s.want(503, "ann", "POST", "/vdcs/v1/public-ips", object{"pool": id}); r.text("code") != "PUBLIC_IP_PAUSED" {
			t.Errorf("the tenant hears %s", r.Body)
		}
		s.want(200, "root", "POST", at+"/look", nil)
	})
	t.Run("the log", func(t *testing.T) {
		if got := one[string](s, `SELECT string_agg(action || ' ' || resource_name, ', ' ORDER BY timestamp, action) FROM audit_logs WHERE resource_type = 'public_ip_pool' AND resource_id = $1 AND status = 'success' AND action <> 'update'`, id); got != "create Main, grant Main, grant Main, grant Main, grant Main" {
			t.Errorf("the log says %s", got)
		}
	})
	t.Run("sent twice", func(t *testing.T) {
		body := with(object{"name": "Twice", "first": "203.0.113.40", "last": "203.0.113.41"})
		a := s.want(201, "root", "POST", adminPools, body, "Idempotency-Key", "k1")
		b := s.want(201, "root", "POST", adminPools, body, "Idempotency-Key", "k1")
		if a.text("id") != b.text("id") || b.Header().Get("Idempotency-Replayed") != "true" {
			t.Errorf("%s and %s", a.Body, b.Body)
		}
	})
	t.Run("two at once", func(t *testing.T) {
		body := with(object{"name": "At once", "first": "203.0.113.50", "last": "203.0.113.51"})
		codes := make(chan int, 2)
		for range 2 {
			go func() { codes <- s.ask("root", "POST", adminPools, body).Code }()
		}
		if got := []int{<-codes, <-codes}; !slices.Equal(slices.Sorted(slices.Values(got)), []int{201, 409}) {
			t.Errorf("two pools with the same addresses: %v", got)
		}
	})
	// Both ask in vdcnet.Alone, so one of them sees the other.
	t.Run("a pool and a shared bridge at once", func(t *testing.T) {
		s.exec(`DELETE FROM public_ip_pools`)
		for range 10 {
			pool := make(chan int)
			go func() { pool <- s.ask("root", "POST", adminPools, with(nil)).Code }()
			shared := s.ask("root", "PUT", "/admin/vdcs/v1/shared-bridges", object{"bridges": []object{{"bridge": "vmbr1"}}}).Code
			if made := <-pool; (made == 201) == (shared == 200) {
				t.Fatalf("the pool answers %d, and the bridge %d", made, shared)
			}
			s.exec(`DELETE FROM public_ip_pools`, `DELETE FROM vdc_shared_bridges`)
		}
	})
}

// Two people have a pool open. Who saves last must have seen what the other one did, or an
// address that was reserved meanwhile goes to a tenant.
func TestTwoChangeAPool(t *testing.T) {
	s := newStage(t)
	id := s.pool(nil)
	at := adminPools + "/" + id
	opened := s.want(200, "root", "GET", at, nil).body["updatedAt"]
	s.want(200, "root", "POST", at+"/look", nil) // is no change
	first := s.want(200, "root", "PUT", at, with(object{"reserved": []string{"203.0.113.10"}, "updatedAt": opened}))
	if r := s.want(409, "root", "PUT", at, with(object{"restHours": 48, "updatedAt": opened})); r.text("code") != "CHANGED" {
		t.Errorf("the second one hears %s", r.Body)
	}
	if r := s.want(400, "root", "PUT", at, with(object{"restHours": 48})); r.text("field") != "updatedAt" {
		t.Errorf("without a word about what was seen: %s", r.Body)
	}
	if r := s.want(201, "ann", "POST", "/vdcs/v1/public-ips", object{"pool": id}); r.text("address") != "203.0.113.11" {
		t.Errorf("the tenant got %s", r.Body)
	}
	s.want(200, "root", "PUT", at, with(object{"reserved": []string{"203.0.113.10"}, "restHours": 48, "updatedAt": first.body["updatedAt"]}))
}
