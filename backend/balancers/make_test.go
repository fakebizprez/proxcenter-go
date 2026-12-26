package balancers

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

const (
	mine    = "/vdcs/v1/balancers"
	outside = "198.51.100.9"
)

// opens is a stage where balancers can be made: a template on each node, a pool of public
// addresses that both vDCs may use, and the settings. It returns the id of the pool.
func (s *stage) opens(changes ...object) (pool string) {
	s.Helper()
	s.provides()
	s.lab.Pools("pxc-balancers")
	for i, node := range []string{"pve1", "pve2"} {
		vmid, uuid := 9000+i, fmt.Sprintf("00000000-0000-0000-0000-%012d", 9000+i)
		mark := marked.Mark{Kind: marked.Template, Plan: "t-" + node, Run: "earlier"}
		s.lab.Put(vmid, lab.Guest{Kind: "qemu", Node: node, Pool: "pxc-balancers", Inside: &lab.Inside{Sealed: true}, Config: object{"name": templateName + node, "description": mark.Notes("A template.", ""), "template": 1,
			"smbios1": "uuid=" + uuid, "agent": "enabled=1", "cores": 2, "memory": 2048, "scsi0": fmt.Sprintf("disks:base-%d-disk-0,size=8G", vmid), "ide2": fmt.Sprintf("disks:vm-%d-cloudinit,media=cdrom", vmid)}})
		s.exec(fmt.Sprintf(`INSERT INTO balancer_templates (id, connection_id, node, vmid, name, ours, run_id, uuid, state, versions, made_at, created_at) VALUES ('t-%[1]s', 'c1', '%[1]s', %[2]d, '%[3]s%[1]s', true, 'earlier', '%[4]s', 'ready', '{"haproxy": "2.8.30"}', now(), now())`, node, vmid, templateName, uuid))
	}
	s.want(200, "root", "PUT", platforms+"/c1", settings(changes...))
	pool = s.want(201, "root", "POST", "/admin/public-ip-pools", object{"name": "Main", "connectionId": "c1", "network": "vmbr1", "vlan": 200, "cidr": "203.0.113.0/24", "gateway": "203.0.113.1", "first": "203.0.113.10", "last": "203.0.113.20"}).text("id")
	for _, vdc := range []string{"v1", "v2"} {
		s.want(200, "root", "PUT", "/admin/public-ip-pools/"+pool+"/grants/"+vdc, object{"most": 4})
	}
	s.lab.Changes()
	return pool
}

// door is a listener for HTTP that sends everybody to the machine 105.
func door(changes ...object) object {
	out := object{"port": 80, "protocol": "http", "sources": []string{"0.0.0.0/0"}, "targets": []object{{"vmid": 105, "port": 8080}}}
	for _, c := range changes {
		maps.Copy(out, c)
	}
	return out
}

// asked is what a tenant sends for a balancer.
func asked(pool string, changes ...object) object {
	out := object{"name": "web", "networkId": "front", "publicPool": pool, "machines": 2, "size": "small", "listeners": []object{door()}}
	for _, c := range changes {
		maps.Copy(out, c)
	}
	for key, v := range out {
		if v == nil {
			delete(out, key)
		}
	}
	return out
}

// make asks for a balancer as ann, and waits for the end of the work.
func (s *stage) make(body object) reply {
	s.Helper()
	r := s.want(202, "ann", "POST", mine, body)
	k8sruns.Of(s.Kit).Wait()
	return s.want(200, "ann", "GET", mine+"/"+r.text("id"), nil)
}

// log is what the provider reads about the last work on a balancer.
func (s *stage) log(id string) string {
	s.Helper()
	var out string
	if err := s.DB.QueryRow(s.Context(), `SELECT coalesce(string_agg(l.level || ': ' || l.text, E'\n' ORDER BY l.number), '') FROM k8s_run_lines l JOIN balancers b ON b.run_id = l.run_id WHERE b.id = $1`, id).Scan(&out); err != nil {
		s.Fatal(err)
	}
	return out
}

// machines returns the numbers of the machines of a balancer, in the order of its two
// private addresses.
func (s *stage) machines(id string) []int {
	s.Helper()
	var out []int
	if err := s.DB.QueryRow(s.Context(), `SELECT coalesce(array_agg(vmid ORDER BY place), '{}') FROM balancer_machines WHERE balancer_id = $1`, id).Scan(&out); err != nil {
		s.Fatal(err)
	}
	return out
}

// comes says what the firewall does with something that comes in by a card, and goes
// whether something leaves by it.
func (s *stage) comes(vmid int, card, from, proto string, port int) string {
	verdict, _ := s.lab.Verdict(lab.Packet{VMID: vmid, Card: card, From: from, Proto: proto, Port: port})
	return verdict
}

func (s *stage) goes(vmid int, card, from, to, proto string, port int) lab.Firewalls {
	return s.lab.Leaves(lab.Packet{VMID: vmid, Card: card, From: from, To: to, Proto: proto, Port: port})
}

func (s *stage) equal(what string, got, want any) {
	s.Helper()
	if g, w := fmt.Sprint(got), fmt.Sprint(want); g != w {
		s.Errorf("%s: %s, want %s", what, g, w)
	}
}

func TestCreate(t *testing.T) {
	s := newStage(t)
	pool := s.opens()

	// A pair, with an address from the pool.
	first := s.want(202, "ann", "POST", mine, asked(pool, object{"note": "for the shop", "listeners": []object{door(), door(object{"port": 5432, "protocol": "tcp", "sources": []string{"198.51.100.0/24"}, "targets": []object{{"address": "10.0.0.12", "port": 5432}}})}}))
	id := first.text("id")
	if first.text("state") != "building" || first.body["version"] != 1.0 || first.body["work"].(object)["title"] != "Make the balancer" {
		t.Errorf("the answer is %s", first.Body)
	}
	k8sruns.Of(s.Kit).Wait()
	b := s.want(200, "ann", "GET", mine+"/"+id, nil)
	if b.text("state") != "serving" {
		t.Fatalf("it is %s\n%s", b.Body, s.log(id))
	}
	s.equal("the balancer", []any{b.body["name"], b.body["note"], b.body["size"], b.body["machines"], b.body["serving"], b.body["newer"], b.body["sameHost"], b.text("problem")}, "[web for the shop small 2 2 false false ]")
	s.equal("the public address", b.body["publicAddress"].(object)["address"], "203.0.113.10")
	s.equal("the network", b.body["network"], object{"id": "front", "name": "The front", "cidr": "10.0.0.0/24"})
	s.equal("the private addresses", b.body["privateAddresses"], "[10.0.0.2 10.0.0.3]")
	s.equal("the work", b.body["work"], object{"title": "Make the balancer", "status": "done", "canContinue": false, "steps": []object{{"title": "Addresses", "status": "done"}, {"title": "Machines", "status": "done"}, {"title": "Start", "status": "done"}, {"title": "Configuration", "status": "done"}}})
	target := b.body["listeners"].([]any)[0].(object)["targets"].([]any)[0].(object)
	s.equal("a target", []any{target["id"], target["vmid"], target["name"], target["address"], target["port"], target["weight"], target["state"]}, "[1 105 web-105 10.0.0.11 8080 1 up]")

	at := s.machines(id)
	s.equal("the numbers", at, "[9002 9003]")
	one, two := s.lab.Guest(at[0]), s.lab.Guest(at[1])
	if one.Node == two.Node {
		t.Errorf("both machines are on %s", one.Node)
	}
	private := map[int]string{at[0]: "10.0.0.2", at[1]: "10.0.0.3"}
	for vmid, own := range private {
		g := s.lab.Guest(vmid)
		if g.Status != "running" || g.Pool != "pxc-balancers" || g.Config["onboot"] != "1" || g.Config["cores"] != "1" || g.Config["memory"] != "1024" || g.Config["ipconfig0"] != "ip="+own+"/24" || g.Config["template"] != nil {
			t.Errorf("%d is %+v", vmid, g)
		}
		if notes := fmt.Sprint(g.Config["description"]); !strings.HasPrefix(notes, "proxcenter-balancer plan="+id+" run=") || strings.Contains(fmt.Sprint(g.Config["name"]), "web") {
			t.Errorf("%d has the notes %q", vmid, notes)
		}
		if card := fmt.Sprint(g.Config["net0"]); !strings.HasPrefix(card, "virtio=") || !strings.HasSuffix(card, ",bridge=front,firewall=1") {
			t.Errorf("the private card of %d is %s", vmid, card)
		}
		if card := fmt.Sprint(g.Config["net1"]); !strings.HasSuffix(card, ",bridge=vmbr1,tag=200,firewall=1") || g.Config["ipconfig1"] != nil {
			t.Errorf("the public card of %d is %s", vmid, card)
		}
		peer := private[at[0]+at[1]-vmid]
		if file := g.Inside.Files["/etc/keepalived/keepalived.conf"]; !strings.Contains(file, "unicast_src_ip "+own+"\n") || !strings.Contains(file, "        "+peer+"\n") || !strings.Contains(file, "203.0.113.10/24 dev ens19") || !strings.Contains(file, "interface ens18\n") || !strings.Contains(file, "via 203.0.113.1 dev ens19") {
			t.Errorf("keepalived of %d has\n%s", vmid, file)
		}
		if file := g.Inside.Loaded; !strings.Contains(file, "bind 203.0.113.10:80\n") || !strings.Contains(file, "server t1 10.0.0.11:8080 ") || !strings.Contains(file, "server t1 10.0.0.12:5432 ") || strings.Contains(file, "web") {
			t.Errorf("HAProxy of %d has\n%s", vmid, file)
		}

		// What the firewall lets in and out.
		for _, tt := range []struct {
			card, from, proto string
			port              int
			want              string
		}{
			{"net1", outside, "tcp", 80, "ACCEPT"}, {"net1", outside, "tcp", 5432, "ACCEPT"}, {"net1", outside, "tcp", 22, "DROP"}, {"net1", outside, "udp", 80, "DROP"}, {"net1", outside, "vrrp", 0, "DROP"},
			{"net0", "10.0.0.11", "tcp", 80, "DROP"}, {"net0", "10.0.0.11", "tcp", 22, "DROP"}, {"net0", peer, "vrrp", 0, "ACCEPT"}, {"net0", "10.0.0.11", "vrrp", 0, "DROP"}, {"net0", peer, "tcp", 22, "DROP"},
		} {
			if got := s.comes(vmid, tt.card, tt.from, tt.proto, tt.port); got != tt.want {
				t.Errorf("%d: %+v gets %s", vmid, tt, got)
			}
		}
		for _, tt := range []struct {
			card, from, to, proto string
			port                  int
			want                  lab.Firewalls
		}{
			{"net0", own, "10.0.0.11", "tcp", 8080, lab.All}, {"net0", own, peer, "vrrp", 0, lab.All}, {"net0", own, "10.0.0.11", "vrrp", 0, lab.None}, {"net0", own, "10.0.0.11", "udp", 53, lab.None},
			{"net0", own, "10.0.9.11", "tcp", 80, lab.None}, {"net0", own, "192.0.2.1", "tcp", 443, lab.None}, {"net1", "203.0.113.10", "192.0.2.1", "tcp", 443, lab.None}, {"net1", "203.0.113.10", "10.0.0.11", "tcp", 8080, lab.None},
		} {
			if got := s.goes(vmid, tt.card, tt.from, tt.to, tt.proto, tt.port); got != tt.want {
				t.Errorf("%d: %+v leaves through %s", vmid, tt, got)
			}
		}
		if got := s.lab.Leaves(lab.Packet{VMID: vmid, Card: "net1", From: "203.0.113.10", To: outside, Proto: "tcp", SourcePort: 80, Known: true}); got != lab.All {
			t.Errorf("an answer of %d leaves through %s", vmid, got)
		}
	}
	if got := s.lab.Holders("203.0.113.10"); len(got) != 1 {
		t.Errorf("%v have the public address", got)
	}
	if got := s.names(`SELECT ip || ' ' || coalesce(vmid::text, '-') || ' ' || hostname FROM vdc_ipam_allocations WHERE hostname IS NOT NULL`); !slices.Equal(got, []string{"10.0.0.2 - Load balancer web", "10.0.0.3 - Load balancer web"}) {
		t.Errorf("the addresses of the network: %q", got)
	}

	// One machine, with an address that the vDC holds already.
	held := s.want(201, "ann", "POST", "/vdcs/v1/public-ips", object{"pool": pool, "address": "203.0.113.15"}).text("id")
	b = s.make(asked("", object{"name": "mail", "publicPool": nil, "publicAddressId": held, "machines": 1, "size": "medium", "networkId": "back", "listeners": []object{}}))
	if b.text("state") != "serving" {
		t.Fatalf("it is %s\n%s", b.Body, s.log(b.text("id")))
	}
	s.equal("the second balancer", []any{b.body["publicAddress"].(object)["address"], b.body["privateAddresses"], b.body["serving"], b.body["machines"], b.body["listeners"]}, "[203.0.113.15 [10.0.9.2 10.0.9.3] 1 1 []]")
	at = s.machines(b.text("id"))
	if g := s.lab.Guest(at[0]); len(at) != 1 || g.Config["cores"] != "2" || g.Config["memory"] != "2048" || !slices.Equal(s.lab.Holders("203.0.113.15"), at) {
		t.Errorf("%v: %+v", at, g)
	}
	if got := s.comes(at[0], "net1", outside, "tcp", 80); got != "DROP" {
		t.Error("a balancer without a listener lets something in")
	}

	var all struct{ Data object }
	if err := json.Unmarshal(s.want(200, "ann", "GET", mine, nil).Body.Bytes(), &all); err != nil {
		t.Fatal(err)
	}
	s.equal("the list", []any{len(all.Data["balancers"].([]any)), all.Data["limit"], all.Data["offered"], all.Data["why"], len(all.Data["sizes"].([]any)), all.Data["networks"]},
		[]any{2, 3, true, "", 3, []object{{"id": "back", "name": "The back", "cidr": "10.0.9.0/24"}, {"id": "front", "name": "The front", "cidr": "10.0.0.0/24"}}})
	if left := s.names(`SELECT name FROM balancers WHERE holder <> ''`); len(left) != 0 {
		t.Errorf("somebody still works on %q", left)
	}
}

// What is wrong is said at once. Nothing is stored or taken then, and the cluster is as
// it was.
// The addresses that the network names as its name servers are for those.
func TestLeavesNameServers(t *testing.T) {
	s := newStage(t)
	pool := s.opens()
	s.exec(`UPDATE vdc_subnets SET dns_servers = '192.0.2.53, 10.0.0.2' WHERE id = 's-front'`)
	b := s.make(asked(pool, object{"machines": 1}))
	s.equal("the private addresses", b.body["privateAddresses"], "[10.0.0.3 10.0.0.4]")
	if b.text("state") != "serving" {
		t.Errorf("it is %s", b.Body)
	}
}

func TestCreateRefuses(t *testing.T) {
	s := newStage(t)
	pool := s.opens()
	s.network("tiny", "v1", "10.0.2.0/30", 7)
	s.network("wide", "v1", "203.0.0.0/16", 8)
	s.lab.Settle()
	listeners := func(changes object) object { return object{"listeners": []object{door(changes)}} }
	for name, tt := range map[string]struct {
		status      int
		code, field string
		change      object
	}{
		"no name":                          {400, "INVALID", "name", object{"name": " "}},
		"a name of two lines":              {400, "INVALID", "name", object{"name": "a\nb"}},
		"a long name":                      {400, "INVALID", "name", object{"name": strings.Repeat("a", 65)}},
		"a long note":                      {400, "INVALID", "note", object{"note": strings.Repeat("a", 1001)}},
		"three machines":                   {400, "INVALID", "machines", object{"machines": 3}},
		"no machine":                       {400, "INVALID", "machines", object{"machines": 0}},
		"a size that is not there":         {400, "INVALID", "size", object{"size": "huge"}},
		"no network":                       {400, "INVALID", "networkId", object{"networkId": nil}},
		"a network of somebody else":       {400, "INVALID", "networkId", object{"networkId": "theirs"}},
		"a small network":                  {400, "INVALID", "networkId", object{"networkId": "tiny", "listeners": []object{}}},
		"a network over the public one":    {400, "INVALID", "networkId", object{"networkId": "wide", "listeners": []object{}}},
		"no public address":                {400, "INVALID", "publicPool", object{"publicPool": nil}},
		"a pool and an address":            {400, "INVALID", "publicPool", object{"publicAddressId": "x"}},
		"a pool that is not there":         {404, "NOT_FOUND", "", object{"publicPool": "nothing"}},
		"an address that is not there":     {404, "NOT_FOUND", "", object{"publicPool": nil, "publicAddressId": "x"}},
		"a listener without networks":      {400, "INVALID", "listeners[0].sources", listeners(object{"sources": []string{}})},
		"a port twice":                     {400, "INVALID", "listeners", object{"listeners": []object{door(), door()}}},
		"a target of somebody else":        {400, "INVALID", "listeners[0].targets[0]", listeners(object{"targets": []object{{"vmid": 205, "port": 80}}})},
		"a target in another network":      {400, "INVALID", "listeners[0].targets[0]", listeners(object{"targets": []object{{"address": "10.0.9.11", "port": 80}}})},
		"a listener that is not there":     {400, "INVALID", "listeners[0].id", listeners(object{"id": firstExample})},
		"a certificate that is not there":  {400, "INVALID", "certificates", listeners(object{"protocol": "https", "certificates": []string{firstExample}})},
		"a field nobody knows":             {400, "INVALID", "", object{"node": "pve1"}},
		"a hardware address for a target":  {400, "INVALID", "", listeners(object{"targets": []object{{"vmid": 105, "port": 80, "mac": otherMAC}}})},
		"a number that a listener is next": {400, "INVALID", "", listeners(object{"next": 7})},
	} {
		r := s.ask("ann", "POST", mine, asked(pool, tt.change))
		if field, _ := r.body["field"].(string); r.Code != tt.status || r.text("code") != tt.code || field != tt.field || r.text("error") == "" {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}

	refused := func(name string, status int, code string) {
		t.Helper()
		if r := s.ask("ann", "POST", mine, asked(pool)); r.Code != status || r.text("code") != code || strings.Contains(r.Body.String(), "pve") {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	s.exec(`UPDATE balancer_platforms SET paused = true`)
	refused("while it rests", 409, "BALANCERS_PAUSED")
	s.exec(`UPDATE balancer_platforms SET paused = false, offered = false`)
	refused("where it is not offered", 409, "NOT_OFFERED")
	s.exec(`UPDATE balancer_platforms SET offered = true`, `UPDATE balancer_templates SET state = 'making' WHERE node = 'pve2'`)
	refused("without a template", 409, "NOT_READY")
	s.exec(`UPDATE balancer_templates SET state = 'ready'`)
	s.lab.Stage("zones", "z1", object{"nodes": "pve3"})
	s.lab.Settle()
	refused("where no node has the network", 409, "NOT_READY")
	s.lab.Stage("zones", "z1", object{"nodes": nil})
	s.lab.Settle()
	s.lab.Firewall(false)
	refused("with the firewall of the cluster off", 409, "CLUSTER_FIREWALL_OFF")
	s.lab.Firewall(true)

	if n := s.names(`SELECT 'a balancer' FROM balancers UNION ALL SELECT 'an address' FROM public_ips UNION ALL SELECT 'a run' FROM k8s_runs`); len(n) != 0 || len(s.lab.Changes()) != 0 {
		t.Errorf("a refusal left %q", n)
	}
	b := s.make(asked(pool))
	if r := s.ask("ann", "POST", mine, asked(pool)); r.Code != 409 || r.text("code") != "NAME_TAKEN" {
		t.Errorf("a name twice: %d %s", r.Code, r.Body)
	}
	if r := s.ask("ann", "POST", mine, asked("", object{"name": "two", "publicPool": nil, "publicAddressId": b.body["publicAddress"].(object)["id"]})); r.Code != 409 || r.text("code") != "PUBLIC_IP_OWNED" {
		t.Errorf("the address of another balancer: %d %s", r.Code, r.Body)
	}
	if n := s.names(`SELECT address FROM public_ips`); len(n) != 1 {
		t.Errorf("a refusal took an address: %q", n)
	}
}

// Two requests, and one place. And the same request sent twice makes one balancer.
func TestLastPlace(t *testing.T) {
	s := newStage(t)
	pool := s.opens(object{"most": 5})
	s.want(200, "root", "PUT", "/admin/balancer-limits/v1", object{"most": 1})
	codes := make([]string, 4)
	var all sync.WaitGroup
	for i := range codes {
		all.Go(func() {
			r := s.ask("ann", "POST", mine, asked(pool, object{"name": fmt.Sprint("n", i), "machines": 1}))
			codes[i] = fmt.Sprint(r.Code, r.text("code"))
		})
	}
	all.Wait()
	slices.Sort(codes)
	s.equal("the answers", codes, "[202 409BALANCER_LIMIT 409BALANCER_LIMIT 409BALANCER_LIMIT]")
	k8sruns.Of(s.Kit).Wait()
	if n := s.names(`SELECT address FROM public_ips`); len(n) != 1 {
		t.Errorf("they took %q", n)
	}
	s.want(200, "root", "PUT", "/admin/balancer-limits/v1", object{"most": 2})
	again := func(changes ...object) reply {
		return s.ask("ann", "POST", mine, asked(pool, append([]object{{"name": "once", "machines": 1}}, changes...)...), "Idempotency-Key", "k")
	}
	a, b := again(), again()
	if a.Code != 202 || b.Code != 202 || a.text("id") != b.text("id") || b.Header().Get("Idempotency-Replayed") != "true" {
		t.Errorf("the same request twice: %d %s and %d %s", a.Code, a.Body, b.Code, b.Body)
	}
	if r := again(object{"size": "large"}); r.Code != 422 {
		t.Errorf("another request with the same key: %d %s", r.Code, r.Body)
	}
	k8sruns.Of(s.Kit).Wait()
}

// Before anything of a machine can send or hear, it is held: by the firewall, and by the
// filter of each card. That is so too where a vDC has walls switched off. And a guest of
// the tenant with DHCP cannot pass for the other machine.
func TestCardsAreHeld(t *testing.T) {
	for _, on := range []bool{true, false} {
		t.Run(fmt.Sprint("walls ", on), func(t *testing.T) {
			s := newStage(t)
			pool := s.opens()
			s.exec(fmt.Sprintf(`INSERT INTO vdc_walls (vdc_id, automatic) VALUES ('v1', %t)`, on))
			if on {
				// A machine that asks for its address may use all that are free.
				s.lab.Put(110, lab.Guest{Kind: "qemu", Pool: "vdc-acme-shop", Status: "running", Config: object{"name": "lease", "smbios1": "uuid=00000000-0000-0000-0000-000000000110", "net0": "virtio=BC:24:11:00:01:10,bridge=front,firewall=1", "ipconfig0": "ip=dhcp"}})
				conn, err := s.Loader.PVE(t.Context(), proxmox.System(authz.DefaultTenant), "c1")
				if err != nil {
					t.Fatal(err)
				}
				if is, err := walls.Protect(t.Context(), s.Kit, walls.Guest{Conn: conn, Kind: "qemu", Node: "pve1", VMID: 110}); !is || err != nil {
					t.Fatalf("the guest has a wall: %t, %v", is, err)
				}
				if got := s.goes(110, "net0", "10.0.0.2", "10.0.0.11", "arp", 0); got != lab.All {
					t.Fatalf("a guest with DHCP sends from a free address through %s", got)
				}
			}
			checked := 0
			var mu sync.Mutex
			s.lab.Changed = func(call string) {
				mu.Lock()
				defer mu.Unlock()
				for _, vmid := range s.lab.Numbers() {
					g := s.lab.Guest(vmid)
					if vmid < 9002 || g.Status != "running" {
						continue
					}
					checked++
					for _, card := range []string{"net0", "net1"} {
						for _, from := range []string{"10.0.0.11", "10.0.0.1", "203.0.113.1", "203.0.113.11"} {
							if got := s.goes(vmid, card, from, "10.0.0.11", "arp", 0); got != lab.None {
								t.Errorf("after %s %d sends from %s by %s through %s", call, vmid, from, card, got)
							}
						}
						if got := s.comes(vmid, card, "10.0.0.11", "tcp", 22); got != "DROP" {
							t.Errorf("after %s port 22 of %d is open at %s", call, vmid, card)
						}
					}
				}
			}
			b := s.make(asked(pool))
			s.lab.Changed = nil
			if b.text("state") != "serving" || checked == 0 {
				t.Fatalf("it is %s\n%s", b.Body, s.log(b.text("id")))
			}
			at := s.machines(b.text("id"))
			for i, own := range []string{"10.0.0.2", "10.0.0.3"} {
				peer := []string{"10.0.0.3", "10.0.0.2"}[i]
				for _, tt := range []struct {
					card, from string
					want       lab.Firewalls
				}{{"net0", own, lab.All}, {"net0", peer, lab.None}, {"net0", "203.0.113.10", lab.None}, {"net1", "203.0.113.10", lab.All}, {"net1", own, lab.None}} {
					if got := s.goes(at[i], tt.card, tt.from, "10.0.0.11", "arp", 0); got != tt.want {
						t.Errorf("%d sends from %s by %s through %s", at[i], tt.from, tt.card, got)
					}
				}
				if on {
					if got := s.goes(110, "net0", own, "10.0.0.11", "arp", 0); got != lab.None {
						t.Errorf("a guest with DHCP passes for %s through %s", own, got)
					}
				}
			}
		})
	}
}

// Whatever answer is lost, a balancer has two machines and one address in the end, and
// nothing is there twice.
func TestCreateLostAnswer(t *testing.T) {
	s := newStage(t)
	if b := s.make(asked(s.opens())); b.text("state") != "serving" {
		t.Fatalf("it is %s\n%s", b.Body, s.log(b.text("id")))
	}
	all := s.lab.Changes()
	if len(all) < 40 {
		t.Fatalf("a balancer is made with %q", all)
	}
	for n := range all {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			t.Parallel()
			s := newStage(t)
			pool := s.opens()
			var mu sync.Mutex
			times, lost := 0, ""
			s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
				mu.Lock()
				defer mu.Unlock()
				if method == "GET" {
					return nil
				}
				if times++; times != n+1 {
					return nil
				}
				lost = method + " " + path
				return &lab.Trouble{Lost: true}
			}
			b := s.make(asked(pool))
			id := b.text("id")
			for tries := 0; b.text("state") == "failed" && tries < 2; tries++ {
				s.want(202, "ann", "POST", mine+"/"+id+"/continue", nil)
				k8sruns.Of(s.Kit).Wait()
				b = s.want(200, "ann", "GET", mine+"/"+id, nil)
			}
			if b.text("state") != "serving" || lost == "" {
				t.Fatalf("after %q was lost it is %s\n%s", lost, b.Body, s.log(id))
			}
			s.equal("the machines", s.lab.Numbers(), "[105 106 107 205 9000 9001 9002 9003]")
			for _, vmid := range s.machines(id) {
				s.equal("the rules", s.lab.Rules(vmid), s.rules(vmid))
			}
			s.equal("the addresses", s.names(`SELECT ip FROM vdc_ipam_allocations WHERE vmid IS NULL`), "[10.0.0.2 10.0.0.3]")
		})
	}
}

// rules are those that a machine of a balancer with a listener at port 80 has.
func (s *stage) rules(vmid int) []string {
	peer := map[int]string{9002: "10.0.0.3", 9003: "10.0.0.2"}[vmid]
	return []string{"in ACCEPT tcp 80 [pc-public]", "in DROP [pc-public] all else", "out ACCEPT 10.0.0.0/24 tcp [pc-balancer]", "out ACCEPT " + peer + " vrrp [pc-balancer]", "in ACCEPT " + peer + " vrrp [pc-balancer]"}
}

// A run that stopped anywhere goes on, also with a new server.
func TestCreateGoesOn(t *testing.T) {
	s := newStage(t)
	pool := s.opens()
	patience = 50 * time.Millisecond
	t.Cleanup(func() { patience = usualPatience })
	s.lab.Change(9001, func(g *lab.Guest) { g.Silent = true })
	b := s.make(asked(pool))
	id := b.text("id")
	work := b.body["work"].(object)
	if b.text("state") != "failed" || work["status"] != "failed" || work["canContinue"] != true || b.text("problem") == "" || strings.Contains(b.Body.String(), "900") || strings.Contains(b.Body.String(), "agent") {
		t.Fatalf("it is %s\n%s", b.Body, s.log(id))
	}
	s.equal("the steps", work["steps"], []object{{"title": "Addresses", "status": "done"}, {"title": "Machines", "status": "done"}, {"title": "Start", "status": "failed"}, {"title": "Configuration", "status": "waiting"}})
	if r := s.ask("olga", "POST", mine+"/"+id+"/continue", nil); r.Code != 403 {
		t.Errorf("who may not make one lets it go on: %d", r.Code)
	}
	s.exec(`UPDATE balancer_platforms SET paused = true`)
	if r := s.ask("ann", "POST", mine+"/"+id+"/continue", nil); r.text("code") != "BALANCERS_PAUSED" {
		t.Errorf("while it rests: %d %s", r.Code, r.Body)
	}
	s.exec(`UPDATE balancer_platforms SET paused = false`)

	// The agent of the second one is there now.
	at := s.machines(id)
	s.lab.Change(at[1], func(g *lab.Guest) { g.Silent = false })
	s.want(202, "ann", "POST", mine+"/"+id+"/continue", nil)
	if r := s.ask("ann", "POST", mine+"/"+id+"/continue", nil); r.Code != 409 {
		t.Errorf("twice at the same time: %d %s", r.Code, r.Body)
	}
	k8sruns.Of(s.Kit).Wait()
	if b = s.want(200, "ann", "GET", mine+"/"+id, nil); b.text("state") != "serving" || b.text("problem") != "" {
		t.Errorf("it is %s\n%s", b.Body, s.log(id))
	}
	s.equal("the machines", s.lab.Numbers(), "[105 106 107 205 9000 9001 9002 9003]")
	if r := s.ask("ann", "POST", mine+"/"+id+"/continue", nil); r.Code != 409 || r.text("code") != "NOTHING_TO_CONTINUE" {
		t.Errorf("when it is done: %d %s", r.Code, r.Body)
	}
}

// A template of the provider can have anything: cards, rules, and programs that nobody has
// tried. Nothing of that comes along, and it is not changed itself.
func TestCreateFromOwnTemplate(t *testing.T) {
	s := newStage(t)
	pool := s.opens()
	s.lab.Shared()
	own := lab.Guest{Kind: "qemu", Node: "pve2", Inside: &lab.Inside{}, Config: object{"name": "golden", "template": 1, "smbios1": "uuid=00000000-0000-0000-0000-000000009100", "agent": "1", "scsi0": "disks:base-9100-disk-0,size=4G",
		"net0": "virtio=BC:24:11:00:91:00,bridge=vmbr0", "net1": "virtio=BC:24:11:00:91:01,bridge=vmbr1", "ipconfig1": "ip=dhcp", "net5": "virtio=BC:24:11:00:91:05,bridge=vmbr0"}}
	s.lab.Put(9100, own)
	s.lab.Wall(9100, object{"enable": 1, "policy_in": "ACCEPT"}, object{"type": "in", "action": "ACCEPT", "enable": 1, "comment": "everybody"}, object{"type": "out", "action": "ACCEPT", "enable": 0})
	if r := s.ask("root", "PUT", platforms+"/c1", settings(object{"ownTemplates": []int{9100}})); r.Code != 400 || !strings.Contains(r.text("error"), "cloud-init") {
		t.Errorf("a template whose machines get no address: %d %s", r.Code, r.Body)
	}
	s.lab.Change(9100, func(g *lab.Guest) { g.Config["ide2"] = "disks:vm-9100-cloudinit,media=cdrom" })
	s.want(200, "root", "PUT", platforms+"/c1", settings(object{"ownTemplates": []int{9100}}))
	before := s.lab.Guest(9100)
	b := s.make(asked(pool))
	if b.text("state") != "serving" {
		t.Fatalf("it is %s\n%s", b.Body, s.log(b.text("id")))
	}
	nodes := map[string]bool{}
	for _, vmid := range s.machines(b.text("id")) {
		g := s.lab.Guest(vmid)
		nodes[g.Node] = true
		s.equal("the cards", marked.Cards(g.Config), "[net0 net1]")
		if !strings.Contains(fmt.Sprint(g.Config["net0"]), "bridge=front") || !strings.Contains(fmt.Sprint(g.Config["net1"]), "bridge=vmbr1,tag=200") || g.Config["ipconfig1"] != nil {
			t.Errorf("%d has %v", vmid, g.Config)
		}
		s.equal("the rules", s.lab.Rules(vmid), s.rules(vmid))
		if got := s.comes(vmid, "net1", outside, "tcp", 22); got != "DROP" {
			t.Errorf("port 22 of %d is open", vmid)
		}
		try, alive := -1, -1
		for i, command := range s.lab.Commands(vmid) {
			if strings.Contains(command, " pxc-try") {
				try = i
			}
			if strings.Contains(command, " pxc-alive") {
				alive = i
			}
		}
		if try < 0 || try > alive {
			t.Errorf("the programs of %d served before somebody tried them", vmid)
		}
	}
	if len(nodes) != 2 {
		t.Errorf("both machines are on one node: %v", nodes)
	}
	if after := s.lab.Guest(9100); fmt.Sprint(after.Config) != fmt.Sprint(before.Config) || len(s.lab.Rules(9100)) != 2 {
		t.Errorf("the template of the provider was changed: %v", after.Config)
	}

	// Another machine has the number of a template by now. It is not copied.
	s.lab.Change(9100, func(g *lab.Guest) { g.Config["smbios1"] = "uuid=00000000-0000-0000-0000-000000009199" })
	b = s.make(asked(pool, object{"name": "two", "networkId": "back", "listeners": nil}))
	if b.text("state") != "failed" || !strings.Contains(s.log(b.text("id")), "is not the one") || len(s.lab.Numbers()) != 9 {
		t.Errorf("it is %s, with the machines %v\n%s", b.Body, s.lab.Numbers(), s.log(b.text("id")))
	}
}
