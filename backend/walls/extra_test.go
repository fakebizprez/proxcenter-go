package walls

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// extras asks for some extra addresses at net0 and nothing else.
func extras(addresses ...string) string {
	var all []string
	for _, a := range addresses {
		all = append(all, `{"card":"net0","address":"`+a+`","note":"shared"}`)
	}
	return `{"spoofing":{"extra":[` + strings.Join(all, ",") + `]}}`
}

func (s *stage) must(vmid int, body string) answer {
	s.Helper()
	r := s.put("root", vmid, body)
	if r.status != http.StatusOK {
		s.Fatalf("%s for %d: %d %s", body, vmid, r.status, r.text)
	}
	return r.Data
}

func (s *stage) extra(vmid int) string {
	s.Helper()
	return s.one(`SELECT string_agg(card || ' ' || address || ' ' || note, ', ' ORDER BY card, address) FROM guest_wall_addresses WHERE vmid = $1 AND who_kind = 'person'`, vmid)
}

// An address that two guests share, such as that of keepalived. Nobody else may
// have it, and nobody gets it any more.
func TestExtraAddress(t *testing.T) {
	s := standing(t)
	vdcnet.Register(s.k)
	s.person("admin", "acme", "role_tenant_admin", "global", "")
	s.lab.Put(103, lab.Guest{Kind: "qemu", Status: "running", Pool: "shop", Config: config{"name": "peer", "smbios1": "uuid=peer", "net0": "virtio=BC:24:11:00:01:03,bridge=front,firewall=1", "ipconfig0": "ip=10.0.0.2/28"}})
	for _, vmid := range []int{100, 101, 102, 103} {
		s.on(vmid)
	}
	apitest.Exec(t, s.k, gives("s", "c", "10.0.0.6", pairMAC, "NULL"), gives("s", "c", "10.0.0.7", "BC:24:11:00:00:07", "300"))
	if err := Refresh(t.Context(), s.k, s.guest(102)); err != nil {
		t.Fatal(err)
	}
	s.out("10.0.0.8", 100, lab.None)
	s.out("10.0.0.8", 102, lab.All) // it may use all that is free

	many := []string{"10.0.0.8"}
	for i := range 32 {
		many = append(many, fmt.Sprintf("2001:db8::%x", i+1))
	}
	before := s.get(100)
	for name, tt := range map[string]struct {
		body   string
		status int
		text   string
	}{
		"the gateway":                 {extras("10.0.0.1"), 400, "it is the gateway"},
		"the first of the network":    {extras("10.0.0.0"), 400, "not one for guests of this network"},
		"one of another network":      {extras("10.0.1.5"), 400, "not one for guests of this network"},
		"a link-local one":            {extras("fe80::1"), 400, "not one for guests of this network"},
		"one that was given out":      {extras("10.0.0.7"), 409, "ADDRESS_TAKEN"},
		"one of a balancer":           {extras("10.0.0.6"), 409, "ADDRESS_TAKEN"},
		"one of a container":          {extras("10.0.0.4"), 409, "ADDRESS_TAKEN"},
		"one of a machine":            {extras("10.0.0.2"), 409, "ADDRESS_TAKEN"},
		"a whole network":             {extras("10.0.0.8/30"), 400, "10.0.0.8/30 is no address"},
		"no address":                  {extras("web"), 400, "web is no address"},
		"an IPv4 address inside IPv6": {extras("::ffff:10.0.0.8"), 400, "is no address"},
		"more than 32":                {extras(many...), 400, "32"},
		"a card that is not there":    {`{"spoofing":{"extra":[{"card":"net7","address":"10.0.0.8"}]}}`, 400, "net7"},
		"a note with a line break":    {`{"spoofing":{"extra":[{"card":"net0","address":"10.0.0.8","note":"a\nb"}]}}`, 400, "note"},
		"a field nobody knows":        {`{"spoofing":{"extra":[{"card":"net0","address":"10.0.0.8","who":"me"}]}}`, 400, "body"},
		"something else than a list":  {`{"spoofing":{"extra":"10.0.0.8"}}`, 400, "body"},
	} {
		if r := s.put("admin", 100, tt.body); r.status != tt.status || !strings.Contains(r.text, tt.text) || strings.Contains(r.text, "300") {
			t.Errorf("%s: %d %s", name, r.status, r.text)
		}
	}
	if got := s.extra(100); got != "none" || fmt.Sprint(s.get(100)) != fmt.Sprint(before) {
		t.Errorf("the refusals left %q", got)
	}

	// Both get it, one after the other, and who may use what is free loses it.
	for _, vmid := range []int{100, 103} {
		r := s.put("admin", vmid, extras("10.0.0.8", "2001:db8::8"))
		if r.status != http.StatusOK || r.Data.State != held || fmt.Sprint(r.Data.Spoofing.Extra) != "[{net0 10.0.0.8 shared} {net0 2001:db8::8 shared}]" || !r.Data.Spoofing.On {
			t.Fatalf("an extra address: %d %s", r.status, r.text)
		}
		for _, ip := range []string{"10.0.0.8", "2001:db8::8"} {
			s.out(ip, vmid, lab.All)
		}
	}
	s.out("10.0.0.3", 100, lab.All)
	s.out("10.0.0.8", 101, lab.None)
	s.out("10.0.0.8", 102, lab.None)
	if a := s.on(100); fmt.Sprint(a.Spoofing.Extra) != "[{net0 10.0.0.8 shared} {net0 2001:db8::8 shared}]" {
		t.Errorf("another click changed them: %+v", a.Spoofing)
	}
	if changes := s.round(); len(changes) != 0 {
		t.Errorf("the job changed %q", changes)
	}

	// Nobody gets one that was allowed, or that of a container.
	w := s.ask("admin", "GET", "/api/v1/vdcs/v/vnets/front/ipam/next-free", "")
	if w.status != http.StatusOK || !strings.Contains(w.text, `"ip":"10.0.0.5"`) {
		t.Errorf("the next free address: %d %s", w.status, w.text)
	}
	conn := s.guest(100).Conn
	pool := ipam.Pool{DB: s.k.DB, Proxmox: s.k.Proxmox, Conn: conn, Room: Room(s.k, conn)}
	subnet, err := ipam.ByBridge(t.Context(), s.k.DB, "c", "front")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"10.0.0.4", "10.0.0.8"} {
		var taken *ipam.Taken
		if ip, _, err := pool.Reserve(t.Context(), subnet, ipam.Card{MAC: "BC:24:11:00:09:01", Want: want}); !errors.As(err, &taken) {
			t.Errorf("%s was given out: %q, %v", want, ip, err)
		}
	}
	for i, want := range []string{"10.0.0.5", "10.0.0.9"} {
		if ip, _, err := pool.Reserve(t.Context(), subnet, ipam.Card{MAC: fmt.Sprintf("BC:24:11:00:09:%02d", i)}); err != nil || ip != want {
			t.Errorf("the next address is %q, want %s: %v", ip, want, err)
		}
	}

	// What a person takes away stops at once, also while the guest runs. The guest
	// says that it uses it, so somebody has to look first.
	s.lab.Change(100, func(g *lab.Guest) { g.Speaks(webMAC, "10.0.0.3", "10.0.0.8") })
	r := s.put("admin", 100, extras())
	if r.status != http.StatusConflict || r.Code != "LOOK_FIRST" || len(r.Data.Wakes) != 1 || !strings.Contains(r.Data.Wakes[0], "10.0.0.8") {
		t.Fatalf("an address that is in use goes: %d %s", r.status, r.text)
	}
	s.out("10.0.0.8", 100, lab.All)
	if r = s.put("admin", 100, `{"spoofing":{"extra":[]},"seen":"`+r.Data.Seen+`"}`); r.status != http.StatusOK || len(r.Data.Spoofing.Extra) != 0 {
		t.Fatalf("after a look: %d %s", r.status, r.text)
	}
	s.out("10.0.0.8", 100, lab.None)
	s.out("10.0.0.3", 100, lab.All)
	s.out("10.0.0.8", 103, lab.All)
	s.round()
	s.out("10.0.0.8", 102, lab.None) // the other one still has it

	// One that goes to somebody else counts no more, and the page says so.
	apitest.Exec(t, s.k, gives("s", "c", "10.0.0.8", "BC:24:11:00:09:09", "300"))
	s.round()
	s.out("10.0.0.8", 103, lab.None)
	if a := s.get(103); !strings.Contains(fmt.Sprint(a.Problems), "10.0.0.8") || len(a.Spoofing.Extra) != 2 {
		t.Errorf("the page shows %+v", a)
	}
}

// Extra addresses belong to the protection they are an exception of.
func TestExtraNeedsTheWall(t *testing.T) {
	s := standing(t)
	if r := s.put("root", 100, extras("10.0.0.8")); r.status != http.StatusBadRequest || !strings.Contains(r.Error, "held to its own") {
		t.Errorf("without a wall: %d %s", r.status, r.text)
	}
	both := strings.Replace(extras("10.0.0.8"), `{"extra"`, `{"on":true,"extra"`, 1)
	if a := s.must(100, both); a.State != held || len(a.Spoofing.Extra) != 1 {
		t.Errorf("both at once: %+v", a)
	}
	s.out("10.0.0.8", 100, lab.All)
	// One that only this guest has goes at once as well, although the guest runs on.
	if a := s.must(100, extras("10.0.0.9")); fmt.Sprint(a.Cards[0].Uses) != "[{10.0.0.3 configuration} {10.0.0.9 person} {"+linkOf(t, webMAC)+" link-local}]" {
		t.Errorf("another extra address: %+v", a.Cards)
	}
	s.out("10.0.0.8", 100, lab.None)
	s.out("10.0.0.9", 100, lab.All)
	if r := s.put("root", 100, strings.Replace(both, "true", "false", 1)); r.status != http.StatusBadRequest {
		t.Errorf("an extra address without the wall: %d %s", r.status, r.text)
	}

	// It is an address of the network, so it is not one of a card elsewhere.
	s.second("bare", true)
	if r := s.put("root", 100, `{"spoofing":{"extra":[{"card":"net1","address":"10.0.2.5"}]}}`); r.status != http.StatusBadRequest || !strings.Contains(r.Error, "not managed") {
		t.Errorf("on a network that nobody manages: %d %s", r.status, r.text)
	}

	// A feature needs the row of the guest. What belongs to the wall still goes.
	if err := Allow(t.Context(), s.k, s.guest(100), "net1", public, ip("203.0.113.10")); err != nil {
		t.Fatal(err)
	}
	if a := s.must(100, `{"spoofing":{"on":false}}`); a.Spoofing.On || len(a.Spoofing.Extra) != 0 || s.extra(100) != "none" {
		t.Errorf("after it was switched off: %+v", a)
	}
	s.out("10.0.0.13", 100, lab.All)
}

// When an address cannot be taken out of the list of another guest, it is not
// given to this one, and nothing is left of the attempt.
func TestExtraNeedsRoom(t *testing.T) {
	for name, held1 := range map[string]bool{"with a wall": true, "both at once": false} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			s.on(102)
			body := extras("10.0.0.8")
			if held1 {
				s.on(100)
			} else {
				body = strings.Replace(body, `{"extra"`, `{"on":true,"extra"`, 1)
			}
			before, state := fmt.Sprint(s.lab.Sets(100), s.lab.WallOptions(100)), s.stored(100)
			s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
				if method != "GET" && strings.Contains(path, "/102/") {
					return &lab.Trouble{Status: 500, Message: "got no lock"}
				}
				return nil
			}
			r := s.put("root", 100, body)
			if r.status != http.StatusServiceUnavailable || r.Code != "ADDRESS_NOT_FREE" || strings.Contains(r.text, "102") {
				t.Errorf("%d %s", r.status, r.text)
			}
			s.lab.Trouble = nil
			if after := fmt.Sprint(s.lab.Sets(100), s.lab.WallOptions(100)); after != before || s.extra(100) != "none" || s.stored(100) != state {
				t.Errorf("it is %s with %s and %s, and was %s with %s", s.stored(100), after, s.extra(100), state, before)
			}
			s.must(100, body)
			s.out("10.0.0.8", 100, lab.All)
			s.out("10.0.0.8", 102, lab.None)
		})
	}
}

// Whoever shares an address of another guest must be the one who may change the wall of
// that guest too. Otherwise the right on one guest is enough to pass for any shared
// address of the network.
func TestWhoMayShare(t *testing.T) {
	s := standing(t)
	s.person("admin", "acme", "role_tenant_admin", "global", "")
	s.person("both", "acme", "role_vm_admin", "vm", "c:pve1:qemu:100")
	apitest.Exec(t, s.k, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('both2', 'both', 'role_vm_admin', 'vm', 'c:pve1:qemu:102', 'acme', now())`)
	s.person("one", "acme", "role_vm_admin", "vm", "c:pve1:qemu:102")
	s.person("looks", "acme", "role_vm_admin", "vm", "c:pve1:qemu:102")
	apitest.Exec(t, s.k, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('looks2', 'looks', 'role_viewer', 'vm', 'c:pve1:qemu:100', 'acme', now())`)
	token := func(tenant string) []string {
		return []string{"Authorization", s.token(tenant, principal.Connections{All: true}, "walls:write")}
	}
	for _, vmid := range []int{100, 102} {
		s.on(vmid)
	}
	s.must(100, extras("10.0.0.9"))
	refused := func(user string, headers ...string) {
		t.Helper()
		before := fmt.Sprint(s.lab.Sets(102))
		r := s.ask(user, "PUT", s.path(102), extras("10.0.0.9"), headers...)
		if r.status != http.StatusConflict || r.Code != "ADDRESS_TAKEN" || strings.Contains(r.text, "100") || strings.Contains(r.text, "web") {
			t.Errorf("%s: %d %s", user, r.status, r.text)
		}
		s.out("10.0.0.9", 102, lab.None)
		if now := fmt.Sprint(s.lab.Sets(102)); now != before || s.extra(102) != "none" {
			t.Errorf("%s: a refusal left %s and %s", user, now, s.extra(102))
		}
	}
	refused("one")
	refused("looks")
	for name, headers := range map[string][]string{"admin": nil, "both": nil, "root": nil, "": token("acme")} {
		if r := s.ask(name, "PUT", s.path(102), extras("10.0.0.9"), headers...); r.status != http.StatusOK {
			t.Errorf("%q may change both: %d %s", name, r.status, r.text)
		}
		s.out("10.0.0.9", 102, lab.All)
		s.out("10.0.0.9", 100, lab.All)
		// Who may change only one of them keeps what it has, and takes it away.
		if r := s.ask("one", "PUT", s.path(102), extras("10.0.0.9", "10.0.0.10")); r.status != http.StatusOK {
			t.Errorf("what the guest has already: %d %s", r.status, r.text)
		}
		if r := s.ask("one", "PUT", s.path(102), extras()); r.status != http.StatusOK {
			t.Errorf("taking it away: %d %s", r.status, r.text)
		}
		refused("one")
	}

	// One that nobody can find any more is no reason to give its address away.
	s.lab.Drop(100)
	refused("one")
	refused("root")
	apitest.Exec(t, s.k, `UPDATE guest_walls SET gone_at = now() WHERE vmid = 100`)
	if r := s.ask("one", "PUT", s.path(102), extras("10.0.0.9")); r.status != http.StatusOK {
		t.Errorf("after the other one was deleted: %d %s", r.status, r.text)
	}
}
