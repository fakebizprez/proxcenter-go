package publicips

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

var front = Owner{"balancer", "b1"}

// machine makes one of a balancer. It is in a pool of the provider, and refuses all.
func (s *stage) machine(vmid int) Machine {
	s.lab.Pools("pxc-balancers")
	s.lab.Put(vmid, lab.Guest{Kind: "qemu", Node: "pve1", Pool: "pxc-balancers", Config: object{"name": fmt.Sprint("lb-", vmid), "smbios1": fmt.Sprint("uuid=LB-", vmid), "net0": fmt.Sprintf("virtio=BC:24:11:00:0A:%02X,bridge=front,firewall=1", vmid-900)}})
	s.lab.Wall(vmid, object{"enable": 1, "policy_in": "DROP", "policy_out": "DROP"})
	return Machine{Connection: "c1", Kind: "qemu", VMID: vmid, Identity: fmt.Sprint("lb-", vmid)}
}

// tx does something in a transaction, as who keeps balancers does.
func (s *stage) tx(do func(pgx.Tx) error) error {
	return pgx.BeginFunc(s.Context(), s.DB, do)
}

func (s *stage) has(w Wish, by Owner) (a Address, err error) {
	err = s.tx(func(tx pgx.Tx) (err error) { a, err = Take(s.Context(), tx, w, by); return err })
	return a, err
}

func (s *stage) release(id string, by Owner) error {
	return s.tx(func(tx pgx.Tx) error { return Release(s.Context(), tx, id, by) })
}

// code is that of a refusal.
func code(err error) string {
	var no *api.Refusal
	if errors.As(err, &no) {
		if body, ok := no.Body.(object); ok {
			return fmt.Sprint(body["code"])
		}
	}
	return fmt.Sprint(err)
}

// A balancer takes an address, puts it on a machine of the provider and gives it back.
// The tenant sees that it has it, and cannot touch it.
func TestOwner(t *testing.T) {
	s := newStage(t)
	pool := s.pool(nil)
	s.exec(`CREATE TABLE test_balancers (id text, name text)`, `INSERT INTO test_balancers VALUES ('b1', 'front door')`)
	Named("balancer", `SELECT name FROM test_balancers WHERE id = $1`)
	t.Cleanup(func() { delete(owners, "balancer") })
	to := s.machine(900)
	before := s.all(900)

	for name, w := range map[string]Wish{
		"PUBLIC_IP_NOT_FREE": {VDC: "v1", Pool: pool, IP: "203.0.113.99"}, "INVALID": {VDC: "v1", Pool: pool, IP: "front"}, "NOT_FOUND": {VDC: "v1", Pool: "nothing"},
	} {
		if _, err := s.has(w, front); code(err) != name {
			t.Errorf("%v: %v, want %s", w, err, name)
		}
	}
	a, err := s.has(Wish{VDC: "v1", Pool: pool, By: "ann"}, front)
	if err != nil || a.IP.String() != "203.0.113.10" || a.Pool != pool || a.VDC != "v1" {
		t.Fatalf("the address is %+v, %v", a, err)
	}
	if site, err := SiteOf(t.Context(), s.DB, a.ID); err != nil || fmt.Sprint(site) != "{203.0.113.10 v1 {balancer b1} 203.0.113.0/24 203.0.113.1 []}" {
		t.Errorf("it is used at %v, %v", site, err)
	}
	if _, err := SiteOf(t.Context(), s.DB, "nothing"); code(err) != "NOT_FOUND" {
		t.Errorf("an address that is not there: %v", err)
	}
	at := mine + "/" + a.ID
	seen := s.want(200, "ann", "GET", at, nil)
	same(t, "what the tenant sees", []any{seen.body["holder"], seen.body["state"], seen.body["guest"], seen.body["on"]}, "[front door held <nil> <nil>]")
	if r := s.want(200, "ann", "GET", mine, nil); r.body["pools"].([]any)[0].(object)["used"] != 1.0 {
		t.Errorf("it does not count: %s", r.Body)
	}
	if r := s.want(409, "ann", "DELETE", at, nil); r.text("code") != "PUBLIC_IP_OWNED" {
		t.Errorf("the tenant gives it back: %s", r.Body)
	}

	plug := Plug{Way: "public", Open: []Opening{{Proto: "tcp", Ports: "443"}}, Shared: true}
	other, elsewhere, unknown := to, to, to
	other.Identity, elsewhere.Connection, unknown.VMID = "lb-901", "c2", 950
	s.lab.Changes()
	for name, tt := range map[string]struct {
		by Owner
		to Machine
		p  Plug
	}{
		"another owner": {Owner{"balancer", "b2"}, to, plug}, "nobody": {Owner{}, to, plug}, "a machine with another identity": {front, other, plug}, "a machine without one": {front, Machine{"c1", "qemu", 900, ""}, plug},
		"another cluster": {front, elsewhere, plug}, "no machine": {front, unknown, plug}, "an opening that is none": {front, to, Plug{Shared: true, Open: []Opening{{Proto: "gre"}}}}, "no way": {front, to, Plug{Way: "both"}},
	} {
		if _, err := Attach(t.Context(), s.Kit, a.ID, tt.by, tt.to, tt.p); err == nil {
			t.Errorf("%s got the address", name)
		}
	}
	if did := s.lab.Changes(); len(did) != 0 || one[int](s, `SELECT count(*) FROM public_ip_cards`) != 0 {
		t.Errorf("a refusal changed %q", did)
	}

	card, err := Attach(t.Context(), s.Kit, a.ID, front, to, Plug{Way: "public", Open: plug.Open})
	if err != nil {
		t.Fatal(err)
	}
	same(t, "the card", []any{card.Name, card.Address, card.Gateway, card.DNS}, "[net1 203.0.113.10/24 203.0.113.1 []]")
	if got := s.config(900); !strings.Contains(fmt.Sprint(got["net1"]), card.MAC) || got["ipconfig1"] != "ip=203.0.113.10/24,gw=203.0.113.1" {
		t.Errorf("the machine has %v", got)
	}
	comes := func(port int) string {
		verdict, _ := s.lab.Verdict(lab.Packet{VMID: 900, Card: "net1", From: "198.51.100.9", Proto: "tcp", Port: port})
		return verdict
	}
	if comes(443) != "ACCEPT" || comes(22) != "DROP" {
		t.Error("the openings are not those of the balancer")
	}
	s.lab.Changes()
	again, err := Attach(t.Context(), s.Kit, a.ID, front, to, Plug{Way: "public", Open: []Opening{{Proto: "tcp", Ports: "80"}}})
	if did := s.calls(); err != nil || again.MAC != card.MAC || len(did) != 2 || strings.Contains(fmt.Sprint(did), "/config") || comes(443) != "DROP" || comes(80) != "ACCEPT" {
		t.Errorf("other openings: %+v, %v, %q", again, err, did)
	}
	if _, err := Attach(t.Context(), s.Kit, a.ID, front, s.machine(901), plug); err == nil {
		t.Error("an address that is not shared is on two machines")
	}

	// The tenant does not see the machine, and the job leaves it alone.
	seen = s.want(200, "ann", "GET", at, nil)
	if text := seen.Body.String(); seen.text("state") != "attached" || strings.Contains(text, "900") || strings.Contains(text, "lb-") {
		t.Errorf("the tenant sees %s", text)
	}
	s.exec(`UPDATE public_ip_cards SET state = 'detaching'`)
	s.lab.Changes()
	s.pass()
	if did := s.lab.Changes(); len(did) != 0 || one[string](s, `SELECT state FROM public_ip_cards`) != "detaching" {
		t.Errorf("the job changed %q", did)
	}
	s.exec(`UPDATE public_ip_cards SET state = 'attached'`)

	if err := s.release(a.ID, front); code(err) != "PUBLIC_IP_ON_GUEST" {
		t.Errorf("released while a machine has a card: %v", err)
	}
	for name, by := range map[string]Owner{"another owner": {"balancer", "b2"}, "nobody": {}} {
		if err := Detach(t.Context(), s.Kit, a.ID, by, to); err == nil {
			t.Errorf("%s took it off", name)
		}
	}
	if err := Detach(t.Context(), s.Kit, a.ID, front, other); err == nil {
		t.Error("it was taken off a machine with another identity")
	}
	for range 2 {
		if err := Detach(t.Context(), s.Kit, a.ID, front, to); err != nil {
			t.Fatal(err)
		}
	}
	same(t, "the machine afterwards", s.all(900), before)
	if err := s.release(a.ID, Owner{"balancer", "b2"}); code(err) != "PUBLIC_IP_OWNED" {
		t.Errorf("released by another owner: %v", err)
	}
	for range 2 {
		if err := s.release(a.ID, front); err != nil {
			t.Fatal(err)
		}
	}
	if r := s.want(200, "ann", "GET", at, nil); r.text("state") != "resting" || r.body["holder"] != nil {
		t.Errorf("one that was chosen is %s", r.Body)
	}
	if got := one[string](s, `SELECT string_agg(concat_ws(' ', action, tenant_id, status, details->>'owner', details->>'vmid'), ', ' ORDER BY timestamp, id) FROM audit_logs WHERE resource_id = $1`, a.ID); got != "take acme success balancer, delete acme failure, attach acme success balancer, attach acme success balancer, detach acme success balancer, give_back acme success balancer" {
		t.Errorf("the log has %s", got)
	}
}

// An address that the tenant has already is its own again afterwards, with its note and
// its openings.
func TestOwnerOfHeldAddress(t *testing.T) {
	s := newStage(t)
	s.guests()
	pool := s.pool(nil)
	id := s.take(pool, "203.0.113.12")
	s.want(200, "ann", "PUT", mine+"/"+id, object{"note": "shop", "open": opens("tcp|22")})
	s.on(id, 100, "public")
	if _, err := s.has(Wish{VDC: "v1", ID: id}, front); code(err) != "PUBLIC_IP_ON_GUEST" {
		t.Errorf("one on a guest: %v", err)
	}
	s.off(id)
	if _, err := s.has(Wish{VDC: "v2", ID: id}, front); code(err) != "NOT_FOUND" {
		t.Errorf("one of another vDC: %v", err)
	}
	a, err := s.has(Wish{VDC: "v1", ID: id}, front)
	if err != nil || a.ID != id || a.IP.String() != "203.0.113.12" {
		t.Fatalf("it has %+v, %v", a, err)
	}
	if again, err := s.has(Wish{VDC: "v1", ID: id}, front); err != nil || again != a {
		t.Errorf("the same once more: %+v, %v", again, err)
	}
	if _, err := s.has(Wish{VDC: "v1", ID: id}, Owner{"balancer", "b2"}); code(err) != "PUBLIC_IP_OWNED" {
		t.Errorf("one of another balancer: %v", err)
	}
	if r := s.want(200, "ann", "GET", mine+"/"+id, nil); r.text("holder") != "balancer" || fmt.Sprint(r.body["open"]) != "[]" {
		t.Errorf("the tenant sees %s", r.Body)
	}
	s.want(409, "ann", "POST", mine+"/"+id+"/attach", object{"type": "qemu", "vmid": 100, "way": "public"})
	to := s.machine(900)
	if _, err := Attach(t.Context(), s.Kit, id, front, to, Plug{Shared: true}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(s.lab.Rules(900), "; "); got != "in DROP [pc-public] all else" {
		t.Errorf("the machine has the rules %s, and not those of the tenant", got)
	}
	if err := Detach(t.Context(), s.Kit, id, front, to); err != nil {
		t.Fatal(err)
	}
	if err := s.release(id, front); err != nil {
		t.Fatal(err)
	}
	if r := s.want(200, "ann", "GET", mine+"/"+id, nil); r.text("state") != "held" || r.text("note") != "shop" || len(r.body["open"].([]any)) != 1 || r.body["holder"] != nil {
		t.Errorf("afterwards it is %s", r.Body)
	}
	s.want(200, "ann", "DELETE", mine+"/"+id, nil)
	if _, err := s.has(Wish{VDC: "v1", ID: id}, front); code(err) != "PUBLIC_IP_RESTS" {
		t.Errorf("one that rests: %v", err)
	}
}

// What was given back is over for its owner too, whenever it asks: otherwise its machine
// would have an address that somebody else gets after the rest.
func TestOwnerAfterRelease(t *testing.T) {
	s := newStage(t)
	pool := s.pool(nil)
	to := s.machine(900)
	before := s.all(900)
	a, err := s.has(Wish{VDC: "v1", Pool: pool, IP: "203.0.113.10"}, front)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(when string) {
		t.Helper()
		if _, err := Attach(t.Context(), s.Kit, a.ID, front, to, Plug{Way: "public"}); code(err) != "PUBLIC_IP_RESTS" {
			t.Errorf("%s it is put on a machine: %v", when, err)
		}
		if n := one[int](s, `SELECT count(*) FROM public_ip_cards`); n != 0 || s.all(900) != before {
			t.Errorf("%s there are %d cards, and the machine has %s", when, n, s.all(900))
		}
	}

	// It is given back while the machine is read.
	s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if strings.HasSuffix(path, "/qemu/900/config") {
			s.lab.Trouble = nil
			if err := s.release(a.ID, front); err != nil {
				t.Error(err)
			}
		}
		return nil
	}
	refused("while it was given back")
	refused("afterwards")
	if _, err := s.has(Wish{VDC: "v1", ID: a.ID}, front); code(err) != "PUBLIC_IP_RESTS" {
		t.Errorf("it is taken again: %v", err)
	}

	// Its rest is over, and it belongs to nobody.
	s.exec(`UPDATE public_ips SET rest_until = rest_until - interval '2 days'`)
	for name, do := range map[string]func() error{
		"taken":            func() error { _, err := s.has(Wish{VDC: "v1", ID: a.ID}, front); return err },
		"put on a machine": func() error { _, err := Attach(t.Context(), s.Kit, a.ID, front, to, Plug{}); return err },
	} {
		if err := do(); code(err) != "NOT_FOUND" {
			t.Errorf("after its rest it is %s: %v", name, err)
		}
	}

	// Should a card be left all the same, nobody else gets the address.
	s.exec(`INSERT INTO public_ip_cards (id, ip_id, connection_id, vmid, kind, identity, card, mac, state, way, owned, created_at, updated_at)
		VALUES ('left', '` + a.ID + `', 'c1', 900, 'qemu', 'lb-900', 'net1', 'BC:24:11:00:09:09', 'attached', 'public', true, now(), now())`)
	body := object{"pool": pool, "address": "203.0.113.10"}
	if r := s.want(409, "bob", "POST", "/vdcs/v2/public-ips", body); r.text("code") != "PUBLIC_IP_NOT_FREE" {
		t.Errorf("another tenant hears %s", r.Body)
	}
	if got := s.want(201, "bob", "POST", "/vdcs/v2/public-ips", object{"pool": pool}).text("address"); got != "203.0.113.11" {
		t.Errorf("another tenant is given %s", got)
	}
	s.exec(`DELETE FROM public_ip_cards`)
	s.want(201, "bob", "POST", "/vdcs/v2/public-ips", body)
}

// Two machines of one owner have the address, and their software says who uses it.
func TestShared(t *testing.T) {
	s := newStage(t)
	a, err := s.has(Wish{VDC: "v1", Pool: s.pool(nil)}, front)
	if err != nil {
		t.Fatal(err)
	}
	p := Plug{Way: "public", Open: []Opening{{Proto: "tcp", Ports: "443"}}, Shared: true}
	one1, two := s.machine(900), s.machine(901)
	s.lab.Changed = func(call string) {
		for _, vmid := range []int{900, 901} {
			for _, port := range []int{22, 8404} {
				if got, _ := s.lab.Verdict(lab.Packet{VMID: vmid, Card: "net1", From: "198.51.100.9", Proto: "tcp", Port: port}); s.lab.Guest(vmid) != nil && s.lab.Guest(vmid).Config["net1"] != nil && got != "DROP" {
					t.Errorf("after %s port %d of %d is open", call, port, vmid)
				}
			}
		}
	}
	cards := map[int]Card{}
	for _, to := range []Machine{one1, two} {
		if cards[to.VMID], err = Attach(t.Context(), s.Kit, a.ID, front, to, p); err != nil {
			t.Fatal(err)
		}
		config := s.config(to.VMID)
		if got := fmt.Sprint(config["net1"]); got != "virtio="+cards[to.VMID].MAC+",bridge=vmbr1,tag=200,firewall=1" || config["ipconfig1"] != nil || config["nameserver"] != nil {
			t.Errorf("%d has %v", to.VMID, config)
		}
		s.lab.Change(to.VMID, func(g *lab.Guest) { g.Status = "running" })
	}
	if cards[900].MAC == cards[901].MAC {
		t.Error("both machines have the same hardware address")
	}
	if _, err := Attach(t.Context(), s.Kit, a.ID, front, s.machine(902), p); err == nil {
		t.Error("a third machine got the address")
	}
	for _, vmid := range []int{900, 901} {
		for from, want := range map[string]lab.Firewalls{"203.0.113.10": lab.All, "203.0.113.11": lab.None, "203.0.113.1": lab.None} {
			if got := s.lab.Leaves(lab.Packet{VMID: vmid, Card: "net1", From: from, To: "203.0.113.1", Proto: "arp"}); got != want {
				t.Errorf("%d sends from %s through %s, want %s", vmid, from, got, want)
			}
		}
		if got, _ := s.lab.Verdict(lab.Packet{VMID: vmid, Card: "net1", From: "198.51.100.9", Proto: "tcp", Port: 443}); got != "ACCEPT" {
			t.Errorf("port 443 of %d is closed", vmid)
		}
	}
	// The look at the cluster takes neither for somebody else.
	if r := s.want(200, "root", "POST", adminPools+"/"+a.Pool+"/look", nil); fmt.Sprint(r.body["found"]) != "[]" || r.text("problem") != "" {
		t.Errorf("a look says %s", r.Body)
	}

	// One is deleted by hand. Its card is forgotten when that is certain, and the other
	// machine goes on.
	s.lab.Drop(900)
	if err := Detach(t.Context(), s.Kit, a.ID, front, one1); !errors.Is(err, ErrNotYet) {
		t.Errorf("a machine that is gone since a moment: %v", err)
	}
	s.exec(`UPDATE public_ip_cards SET missing_since = missing_since - interval '11 minutes'`)
	s.pass()
	if n := one[int](s, `SELECT count(*) FROM public_ip_cards`); n != 2 {
		t.Errorf("the job left %d cards, and they are for the owner to free", n)
	}
	if err := Detach(t.Context(), s.Kit, a.ID, front, one1); err != nil {
		t.Errorf("a machine that is certainly gone: %v", err)
	}
	if err := s.release(a.ID, front); code(err) != "PUBLIC_IP_ON_GUEST" {
		t.Errorf("released while the second machine has it: %v", err)
	}
	if got := s.lab.Leaves(lab.Packet{VMID: 901, Card: "net1", From: "203.0.113.10", To: "203.0.113.1", Proto: "arp"}); got != lab.All {
		t.Errorf("the second machine sends through %s", got)
	}
	// A new machine takes the place of the first.
	if _, err := Attach(t.Context(), s.Kit, a.ID, front, s.machine(903), p); err != nil {
		t.Errorf("the next machine: %v", err)
	}
}

// While a node is off nobody can look at the cluster, and after a day the last look counts for
// nothing. A machine that takes over from one on that node gets the address all the same: its
// owner has had it the whole time. The first machine of an owner does not.
func TestSharedWithoutALook(t *testing.T) {
	s := newStage(t)
	pool := s.pool(nil)
	a, err := s.has(Wish{VDC: "v1", Pool: pool}, front)
	if err != nil {
		t.Fatal(err)
	}
	p := Plug{Open: []Opening{{Proto: "tcp", Ports: "443"}}, Shared: true}
	stale := func() {
		s.exec(`UPDATE public_ip_pools SET looked_at = now() - interval '2 days'`)
		s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
			if method == "GET" && strings.HasSuffix(path, "/qemu/950/config") {
				return &lab.Trouble{Status: 595, Message: "No route to host"}
			}
			return nil
		}
	}
	s.machine(950) // a guest that nobody can read
	one, two := s.machine(900), s.machine(901)
	stale()
	if _, err := Attach(t.Context(), s.Kit, a.ID, front, one, p); code(err) != "PUBLIC_IP_PAUSED" {
		t.Errorf("the first machine without a look: %v", err)
	}
	s.lab.Trouble = nil
	s.want(200, "root", "POST", adminPools+"/"+pool+"/look", nil)
	if _, err := Attach(t.Context(), s.Kit, a.ID, front, one, p); err != nil {
		t.Fatal(err)
	}
	stale()
	if _, err := Attach(t.Context(), s.Kit, a.ID, front, two, p); err != nil {
		t.Errorf("the machine that takes over: %v", err)
	}
	s.exec(`UPDATE public_ip_pools SET found = '[{"address": "203.0.113.10", "type": "node", "node": "pve1"}]'`)
	if _, err := Attach(t.Context(), s.Kit, a.ID, front, two, p); code(err) != "PUBLIC_IP_ELSEWHERE" {
		t.Errorf("an address that somebody else uses: %v", err)
	}
}

// What a balancer cannot have it hears, and nothing is left. Its context may end.
func TestOwnerTrouble(t *testing.T) {
	s := newStage(t)
	a, err := s.has(Wish{VDC: "v1", Pool: s.pool(nil)}, front)
	if err != nil {
		t.Fatal(err)
	}
	to := s.machine(900)
	s.lab.Wall(900, object{}, object{"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "22", "enable": 1})
	before := s.all(900)
	if _, err := Attach(t.Context(), s.Kit, a.ID, front, to, Plug{Shared: true}); err == nil || !strings.Contains(err.Error(), "port 22") {
		t.Errorf("a rule that wakes up: %v", err)
	}
	if n := one[int](s, `SELECT count(*) FROM public_ip_cards`); n != 0 || s.all(900) != before {
		t.Errorf("%d cards are left, and the machine has %s", n, s.all(900))
	}
	to = s.machine(900)
	before = s.all(900)
	s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "PUT" && strings.HasSuffix(path, "/config") {
			return &lab.Trouble{Status: 500, Message: "no"}
		}
		return nil
	}
	if _, err := Attach(t.Context(), s.Kit, a.ID, front, to, Plug{Shared: true}); err == nil || !strings.Contains(err.Error(), "no") {
		t.Errorf("a machine that says no: %v", err)
	}
	s.lab.Trouble = nil
	if n := one[int](s, `SELECT count(*) FROM public_ip_cards`); n != 0 || s.all(900) != before {
		t.Errorf("%d cards are left, and the machine has %s", n, s.all(900))
	}
	if r := s.want(200, "ann", "GET", mine+"/"+a.ID, nil); fmt.Sprint(r.body["problems"]) != "[]" {
		t.Errorf("the tenant hears about it: %s", r.Body)
	}

	// The last look is too old, so there is a new one first, and that takes its time.
	// Meanwhile the machine is deleted, and somebody else's guest gets its number.
	for name, smbios := range map[string]any{"another guest": "uuid=BOB", "one that nobody can tell apart": nil} {
		s.exec(`UPDATE public_ip_pools SET looked_at = looked_at - interval '11 minutes'`)
		s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
			if path == "/cluster/sdn/zones" {
				s.lab.Trouble = nil
				s.lab.Drop(900)
				s.lab.Put(900, lab.Guest{Kind: "qemu", Node: "pve1", Pool: "vdc-beta-two", Config: object{"name": "theirs", "smbios1": smbios, "net0": "virtio=BC:24:11:00:0B:01,bridge=theirs"}})
				s.lab.Wall(900, object{"enable": 1}, object{"type": "in", "action": "ACCEPT", "enable": 1, "comment": "[pc-public] left behind"})
				before = s.all(900)
			}
			return nil
		}
		s.lab.Changes()
		if _, err := Attach(t.Context(), s.Kit, a.ID, front, to, Plug{Shared: true}); !errors.Is(err, errForeign) {
			t.Errorf("%s has the number by now: %v", name, err)
		}
		if n := one[int](s, `SELECT count(*) FROM public_ip_cards`); s.lab.Trouble != nil || n != 0 || s.all(900) != before {
			t.Errorf("%s: %d cards are left, and it has %s", name, n, s.all(900))
		}
		to = s.machine(900)
	}

	ctx, stop := context.WithCancel(t.Context())
	s.lab.Changed = func(call string) {
		if strings.Contains(call, "/config") {
			stop()
		}
	}
	if _, err := Attach(ctx, s.Kit, a.ID, front, to, Plug{Shared: true}); err == nil {
		t.Error("a server that stops says that it is done")
	}
	s.lab.Changed = nil
	if _, err := Attach(t.Context(), s.Kit, a.ID, front, to, Plug{Shared: true}); err != nil {
		t.Errorf("the next server does not go on: %v", err)
	}

	// Its rows go into the log of the server, and so on to syslog.
	var told []string
	s.Audit.Forward = func(r audit.Row) { told = append(told, r.Action) }
	s.Background(func(ctx context.Context) {
		err := pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
			_, err := Take(ctx, tx, Wish{VDC: "v1", Pool: a.Pool}, Owner{"balancer", "b3"})
			return err
		})
		if err != nil {
			t.Error(err)
		}
	})
	ctx, stop = context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	s.Kit.Run(ctx)
	s.Audit.Forward = nil
	if fmt.Sprint(told) != "[take]" {
		t.Errorf("syslog hears %q", told)
	}
}
