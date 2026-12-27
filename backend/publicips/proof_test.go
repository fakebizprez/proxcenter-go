package publicips

import (
	"cmp"
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// alerts are what people would hear now, each as the tenant and the text.
func (s *stage) alerts() (out []string) {
	s.Helper()
	all, err := findings(s.Kit)(s.Context())
	if err != nil {
		s.Fatal(err)
	}
	for tenant, some := range all {
		for _, f := range some {
			if f.Key == "" || f.ID == "" || f.Name == "" || f.Source != "c1" && f.Source != "c2" {
				s.Errorf("an alert says too little: %+v", f)
			}
			out = append(out, tenant+": "+f.Message)
		}
	}
	slices.Sort(out)
	return out
}

func answers(is func(path string) bool, status int, message string) func(*stage) {
	return func(s *stage) {
		s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
			if is(path) {
				return &lab.Trouble{Status: status, Message: message}
			}
			return nil
		}
	}
}

// The job frees an address only when it is certain that the card is gone. Everything else
// is left as it is, and is said on the page or to those who can do something.
func TestJobFreesOnlyWhatIsProven(t *testing.T) {
	drop := func(vmid int) func(*stage) { return func(s *stage) { s.lab.Drop(vmid) } }
	both := func(all ...func(*stage)) func(*stage) {
		return func(s *stage) {
			for _, f := range all {
				f(s)
			}
		}
	}
	change := func(vmid int, f func(object)) func(*stage) {
		return func(s *stage) { s.lab.Change(vmid, func(g *lab.Guest) { f(g.Config) }) }
	}
	another := func(config object) func(*stage) {
		return func(s *stage) {
			s.lab.Drop(100)
			s.lab.Put(100, lab.Guest{Kind: "qemu", Node: "pve2", Status: "running", Pool: "vdc-acme-shop", Config: config})
		}
	}
	box := func(config object) func(*stage) { // it has the number of the machine
		return func(s *stage) {
			s.lab.Drop(100)
			s.lab.Put(100, lab.Guest{Kind: "lxc", Node: "pve1", Pool: "vdc-beta-two", Config: config})
		}
	}
	const strange, taken = "virtio=BC:24:11:00:09:09,", "default: The number of the guest web (100)"
	config := func(path string) bool { return strings.Contains(path, "/100/config") }
	number := func(path string) bool { return path == "/cluster/nextid" }
	for name, tt := range map[string]struct {
		kind    string // qemu when empty
		happens func(*stage)
		state   string // attached when empty
		later   string // once ten minutes have gone by, the same when empty
		says    string // on the page then
		alert   string // to people, "" for none
		own     bool   // the address is that of a balancer
	}{
		"nothing": {happens: func(*stage) {}},

		// The number is free.
		"the guest was deleted":                    {happens: drop(100), later: "held", says: "does not list this guest"},
		"the container was deleted":                {kind: "lxc", happens: drop(101), later: "held", says: "does not list this guest"},
		"it is in no list, and has its number":     {happens: both(drop(100), answers(number, 400, "VM 100 already exists")), says: "does not list this guest"},
		"nobody gets its number any more":          {happens: both(drop(100), func(s *stage) { s.lab.GivesNumbers(lab.NextID{Enforce: true, Unique: true}) }), later: "held", says: "does not list this guest"},
		"its number is out of the range":           {happens: both(drop(100), func(s *stage) { s.lab.GivesNumbers(lab.NextID{Enforce: true, Lower: 500}) }), later: "held", says: "does not list this guest"},
		"it has its number, and is not in a list":  {happens: both(func(s *stage) { s.lab.GivesNumbers(lab.NextID{Enforce: true, Unique: true}) }, func(s *stage) { s.lab.Change(100, func(g *lab.Guest) { g.Hidden = true }) })},
		"an answer that nobody knows":              {happens: both(drop(100), answers(number, 400, "vmid 100 is outside the allowed range")), says: "does not list this guest"},
		"nobody may ask for the number":            {happens: both(drop(100), answers(number, 403, "Permission check failed")), says: "does not list this guest"},
		"the cluster is not whole":                 {happens: both(drop(100), func(s *stage) { s.lab.Quorum(false) }), says: "does not list this guest"},
		"a node is off":                            {happens: both(drop(100), func(s *stage) { s.lab.Power("pve2", false) }), says: "does not list this guest"},
		"the machine of a balancer was deleted":    {happens: drop(100), alert: "default: The guest web (100) does not have the card", own: true},
		"the machine of a balancer is another one": {happens: another(object{"name": "new", "smbios1": "uuid=new", "net0": strange + "bridge=front"}), alert: "default: The guest web (100) does not have the card", own: true},

		// The number belongs to another guest.
		"another machine has the number":           {happens: another(object{"name": "new", "smbios1": "uuid=new", "net0": strange + "bridge=front"}), state: "held"},
		"another one that is on the network too":   {happens: another(object{"name": "new", "smbios1": "uuid=new", "net3": strange + "bridge=pubnet"}), says: "Nobody can tell", alert: taken},
		"another one that nobody can tell apart":   {happens: another(object{"name": "new", "net0": strange + "bridge=front"}), says: "Nobody can tell", alert: taken},
		"a container instead of the machine":       {happens: box(object{"hostname": "new", "net0": "name=eth0,bridge=front,hwaddr=BC:24:11:00:09:09"}), state: "held"},
		"a container that nothing is known of":     {happens: box(object{"hostname": "new"}), state: "held"},
		"a container that is on the network too":   {happens: box(object{"hostname": "new", "net0": "name=eth0,bridge=pubnet,hwaddr=BC:24:11:00:09:09"}), says: "Another guest has the number", alert: taken},
		"a container that is still being made":     {happens: box(object{"hostname": "new", "lock": "create"}), says: "Another guest has the number", alert: taken},
		"a container that nobody may read":         {happens: both(box(object{"hostname": "new"}), answers(config, 403, "Permission check failed")), says: "Another guest has the number", alert: taken},
		"a machine of a balancer, and a container": {happens: box(object{"hostname": "new"}), alert: "default: The guest web (100) does not have the card", own: true},
		"a container with other cards has the number": {kind: "lxc", happens: func(s *stage) {
			s.lab.Drop(101)
			s.lab.Put(101, lab.Guest{Kind: "lxc", Node: "pve2", Pool: "vdc-acme-shop", Config: object{"hostname": "new", "net0": "name=eth0,bridge=front,hwaddr=BC:24:11:00:09:09"}})
		}, state: "held"},

		// The guest is there, whatever happened to it.
		"it lost its identifier":               {happens: change(100, func(c object) { delete(c, "smbios1") })},
		"it lost its identifier and the card":  {happens: change(100, func(c object) { delete(c, "smbios1"); delete(c, "net1") }), says: "Nobody can tell", alert: taken},
		"a container got another private card": {kind: "lxc", happens: change(101, func(c object) { c["net0"] = "name=eth0,bridge=front,hwaddr=BC:24:11:00:09:09,ip=10.0.0.4/24" })},
		"it is locked":                         {happens: change(100, func(c object) { c["lock"] = "backup"; delete(c, "net1") })},
		"nobody may read it":                   {happens: both(change(100, func(c object) { delete(c, "net1") }), answers(config, 403, "Permission check failed"))},
		"its node does not answer":             {happens: both(change(100, func(c object) { delete(c, "net1") }), answers(config, 595, "No route to host"))},
		"it went back to a snapshot": {happens: change(100, func(c object) {
			delete(c, "net1")
			delete(c, "ipconfig1")
			c["ipconfig0"] = "ip=10.0.0.3/24,gw=10.0.0.1"
		}), says: "does not have the card net1 any more", alert: "acme: The guest web (100) does not have the card"},
		"it left the virtual datacenter":         {happens: func(s *stage) { s.lab.Change(100, func(g *lab.Guest) { g.Pool = "" }) }, alert: "default: The guest web (100) has the public address 203.0.113.10 of the virtual datacenter Shop"},
		"the machine of a balancer is in no vDC": {happens: func(s *stage) { s.lab.Change(100, func(g *lab.Guest) { g.Pool = "" }) }, own: true},
		"the rule that closes the card is gone":  {happens: func(s *stage) { s.lab.Edit("guest/100", func([]map[string]any) []map[string]any { return nil }) }, says: "The rule that closes the card net1 is missing", alert: "acme: The firewall of the guest web (100)"},
		"an opening is gone": {happens: func(s *stage) {
			s.lab.Edit("guest/100", func(all []map[string]any) []map[string]any { return all[1:] })
		}, says: "does not have the openings", alert: "acme: The firewall of the guest web (100)"},
		"the firewall of the card is off":     {happens: change(100, func(c object) { c["net1"] = strings.Replace(c["net1"].(string), "firewall=1", "firewall=0", 1) }), says: "The firewall of net1 is off", alert: "acme: Nothing holds the guest web (100)"},
		"nobody knows its wall any more":      {happens: func(s *stage) { s.exec(`DELETE FROM guest_walls`) }, says: "The guest has no wall", alert: "acme: Nothing holds the guest web (100)"},
		"the wall of a balancer is not known": {happens: func(s *stage) { s.exec(`DELETE FROM guest_walls`) }, alert: "default: Nothing holds the guest web (100)", own: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newStage(t)
			s.guests()
			vmid := map[bool]int{true: 101, false: 100}[tt.kind == "lxc"]
			id := s.take(s.pool(nil), "203.0.113.10")
			s.want(200, "ann", "PUT", mine+"/"+id, object{"open": opens("tcp|443")})
			s.on(id, vmid, "public")
			if tt.own {
				s.exec(`UPDATE public_ips SET owner_kind = 'balancer', owner_id = 'b'`, `UPDATE public_ip_cards SET owned = true, way = 'shared'`)
			}
			s.pass()
			if got := s.alerts(); len(got) != 0 {
				t.Fatalf("before anything happened: %q", got)
			}
			tt.happens(s)
			s.lab.Changes()
			look := func(when, want string) {
				t.Helper()
				trouble := s.lab.Trouble
				_ = newJob(s.Kit).pass(t.Context()) // it fails where the cluster does
				s.lab.Trouble = nil
				state := one[string](s, `SELECT coalesce((SELECT state FROM public_ip_cards), 'held')`)
				if state != want || one[int](s, `SELECT count(*) FROM public_ip_cards WHERE holder <> ''`) != 0 {
					t.Errorf("%s it is %s, want %s", when, state, want)
				}
				if did := s.lab.Changes(); len(did) != 0 {
					t.Errorf("%s the job changed %q", when, did)
				}
				s.lab.Trouble = trouble
				s.exec(`DELETE FROM scheduler_leases`)
			}
			state := cmp.Or(tt.state, "attached")
			look("at once", state)
			if problem := one[string](s, `SELECT coalesce((SELECT problem FROM public_ip_cards), '')`); state != "held" && (!strings.Contains(problem, tt.says) || tt.says == "" && problem != "") {
				t.Errorf("it says %q", problem)
			}
			if got := s.alerts(); tt.alert == "" && len(got) != 0 || tt.alert != "" && (len(got) != 1 || !strings.HasPrefix(got[0], tt.alert)) {
				t.Errorf("people hear %q", got)
			}
			look("a moment later", state) // the first time proves nothing
			s.exec(`UPDATE public_ip_cards SET missing_since = missing_since - interval '11 minutes'`)
			look("ten minutes later", cmp.Or(tt.later, state))
			if known := one[string](s, `SELECT coalesce((SELECT identity FROM public_ip_cards), 'gone')`); known == "" || name == "a container got another private card" && !strings.Contains(known, "bc:24:11:00:09:09") {
				t.Errorf("the guest is known by %q", known)
			}
		})
	}
}

// A number is given again. Who gets it next hears nothing of the address that the guest
// before it had, and can have one of its own at once.
func TestNumberOfAnotherGuest(t *testing.T) {
	for _, was := range []string{"qemu", "lxc"} {
		for _, is := range []string{"qemu", "lxc"} {
			t.Run(was+", then "+is, func(t *testing.T) {
				t.Parallel()
				s := newStage(t)
				guests.Register(s.Kit)
				firewall.Register(s.Kit)
				s.guests()
				s.exec(`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n', 'v2', 'pve1')`)
				pool := s.pool(nil)
				id, vmid := s.take(pool, "203.0.113.10"), map[string]int{"qemu": 100, "lxc": 101}[was]
				s.on(id, vmid, "public")
				s.lab.Drop(vmid)
				s.lab.Put(vmid, lab.Guest{Kind: is, Node: "pve1", Pool: "vdc-beta-two", Config: map[string]object{
					"qemu": {"name": "theirs", "smbios1": "uuid=THEIRS", "net0": "virtio=BC:24:11:00:0B:01,bridge=theirs"},
					"lxc":  {"hostname": "theirs", "net0": "name=eth0,bridge=theirs,hwaddr=BC:24:11:00:0B:01,ip=10.7.0.4/24,gw=10.7.0.1"},
				}[is]})
				s.lab.Wall(vmid, object{}, object{"type": "in", "action": "ACCEPT", "comment": "[pc-public] left behind"})

				const theirs = "/vdcs/v2/public-ips"
				own := s.want(201, "bob", "POST", theirs, object{"pool": pool, "address": "203.0.113.11"}).text("id")
				silent := func(what string, r reply) {
					t.Helper()
					if text := r.Body.String(); strings.Contains(text, "203.0.113.10") || strings.Contains(text, "PUBLIC_ADDRESS") || strings.Contains(text, "MANAGED_RULE") {
						t.Errorf("%s: %d %s", what, r.Code, text)
					}
				}
				at := fmt.Sprintf("/connections/c1/guests/%s/pve1/%d", is, vmid)
				silent("a template", s.want(200, "bob", "POST", at+"/template", nil))
				s.lab.Change(vmid, func(g *lab.Guest) { delete(g.Config, "template") }) // it goes on as a guest
				silent("the rule", s.want(200, "root", "DELETE", fmt.Sprintf("/firewall/vms/c1/pve1/%s/%d/rules/0", is, vmid), nil))
				plan := s.want(200, "bob", "GET", fmt.Sprintf("%s/%s/plan?type=%s&vmid=%d&way=public", theirs, own, is, vmid), nil)
				if state := s.want(200, "ann", "GET", mine+"/"+id, nil).text("state"); state != "attached" {
					t.Errorf("a look changed the address of the other one to %s", state)
				}
				silent("putting an address there", s.want(202, "bob", "POST", theirs+"/"+own+"/attach", object{"type": is, "vmid": vmid, "way": "public", "seen": plan.text("seen")}))
				s.until(id, "held") // it was certain, so nobody had to wait for the job
				if a := s.want(200, "bob", "GET", theirs+"/"+own, nil); a.text("state") != "attached" || !strings.Contains(fmt.Sprint(s.config(vmid)), "203.0.113.11/24") {
					t.Errorf("the new guest has %v, and its address is %s", s.config(vmid), a.Body)
				}
				s.pass()
				if got := s.alerts(); len(got) != 0 {
					t.Errorf("people hear %q", got)
				}
			})
		}
	}
}

// Without a look at the other guest its deletion does not speak of the address either, and
// while nobody can tell whose number it is, its tenant hears only that it has to wait.
func TestNumberThatIsNotSettled(t *testing.T) {
	s := newStage(t)
	guests.Register(s.Kit)
	s.guests()
	s.exec(`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n', 'v2', 'pve1')`)
	pool := s.pool(nil)
	s.on(s.take(pool, "203.0.113.10"), 100, "public")
	s.lab.Drop(100)
	s.lab.Put(100, lab.Guest{Kind: "lxc", Node: "pve1", Pool: "vdc-beta-two", Config: object{"hostname": "theirs", "net0": "name=eth0,bridge=pubnet,hwaddr=BC:24:11:00:0B:01"}})
	const theirs = "/vdcs/v2/public-ips"
	own := s.want(201, "bob", "POST", theirs, object{"pool": pool}).text("id")
	plan := s.want(200, "bob", "GET", theirs+"/"+own+"/plan?type=lxc&vmid=100&way=own", nil)
	r := s.want(409, "bob", "POST", theirs+"/"+own+"/attach", object{"type": "lxc", "vmid": 100, "way": "own", "seen": plan.text("seen")})
	if r.text("code") != "PUBLIC_IP_GUEST" || !r.says("number") || r.says("203.0.113.10") {
		t.Errorf("its tenant hears %s", r.Body)
	}
	if got := s.alerts(); len(got) != 1 || !strings.HasPrefix(got[0], "default: The number of the guest web (100)") {
		t.Errorf("people hear %q", got)
	}
	gone := s.want(200, "bob", "DELETE", "/connections/c1/guests/lxc/pve1/100", nil)
	if text := gone.Body.String(); strings.Contains(text, "203.0.113.10") || strings.Contains(text, "publicAddress") {
		t.Errorf("the deletion says %s", text)
	}
	s.pass()
	if got := s.alerts(); len(got) != 0 {
		t.Errorf("once the number is free people hear %q", got)
	}
}

// A card that is missing waits for a person, and the alert ends with what that person does.
func TestAlertsEnd(t *testing.T) {
	s := newStage(t)
	s.guests()
	id := s.take(s.pool(nil), "203.0.113.10")
	lost := func() {
		s.on(id, 100, "public")
		s.lab.Change(100, func(g *lab.Guest) { delete(g.Config, "net1"); delete(g.Config, "ipconfig1") })
		s.pass()
		if got := s.alerts(); len(got) != 1 {
			t.Fatalf("people hear %q", got)
		}
	}
	lost()
	if a := s.on(id, 100, "public"); fmt.Sprint(a["problems"]) != "[]" {
		t.Errorf("put on again it says %v", a["problems"])
	}
	s.pass()
	if got := s.alerts(); len(got) != 0 {
		t.Errorf("after it was put on again: %q", got)
	}
	lost()
	s.off(id)
	if got := s.alerts(); len(got) != 0 {
		t.Errorf("after it was taken off: %q", got)
	}
}

// The look finds public cards that nobody got here, and addresses that two guests use. The
// provider hears of it. Its own router may be there.
func TestStrayCardsAreFound(t *testing.T) {
	s := newStage(t)
	s.guests()
	pool := s.pool(nil)
	id := s.take(pool, "203.0.113.10")
	s.on(id, 100, "public")
	const network = ",bridge=vmbr1,tag=200"
	s.lab.Put(300, lab.Guest{Kind: "qemu", Node: "pve1", Config: object{"name": "router", "smbios1": "uuid=router", "net0": "virtio=BC:24:11:00:09:00" + network, "ipconfig0": "ip=203.0.113.3/24"}})
	s.want(200, "root", "POST", adminPools+"/"+pool+"/look", nil)
	if got := s.alerts(); len(got) != 0 {
		t.Errorf("before anything is wrong: %q", got)
	}
	s.lab.Put(150, lab.Guest{Kind: "qemu", Node: "pve2", Pool: "vdc-beta-two", Config: object{"name": "sly", "smbios1": "uuid=sly", "net2": "virtio=BC:24:11:00:09:01" + network}})
	s.lab.Put(301, lab.Guest{Kind: "lxc", Node: "pve2", Config: object{"hostname": "double", "net0": "name=eth0,hwaddr=BC:24:11:00:09:02" + network + ",ip=203.0.113.10/24"}})
	r := s.want(200, "root", "POST", adminPools+"/"+pool+"/look", nil)
	if strays := fmt.Sprint(r.body["strays"]); !strings.Contains(strays, "vmid:150") || !strings.Contains(strays, "vmid:301") || strings.Contains(strays, "300") || strings.Contains(strays, "vmid:100") {
		t.Errorf("the pool shows %s", strays)
	}
	want := []string{"default: The guest double (301) has the card net0", "default: The guest double (301) uses the public address 203.0.113.10", "default: The guest sly (150) has the card net2"}
	got := s.alerts()
	if len(got) != len(want) {
		t.Fatalf("people hear %q", got)
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("people hear %q, want %q", got[i], want[i])
		}
	}
	s.lab.Drop(150)
	s.lab.Drop(301)
	s.want(200, "root", "POST", adminPools+"/"+pool+"/look", nil)
	if got := s.alerts(); len(got) != 0 {
		t.Errorf("afterwards: %q", got)
	}
}

// The job reads the guests of a cluster once, however many cards there are.
func TestJobReadsTheListOnce(t *testing.T) {
	s := newStage(t)
	s.guests()
	pool := s.pool(nil)
	s.on(s.take(pool, "203.0.113.10"), 100, "public")
	s.on(s.take(pool, "203.0.113.11"), 101, "public")
	s.pass()
	var lists atomic.Int32
	s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if path == "/cluster/resources" {
			lists.Add(1)
		}
		return nil
	}
	if err := newJob(s.Kit).attended(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := lists.Load(); n != 1 {
		t.Errorf("the list was read %d times", n)
	}
}

// A deletion frees nothing. The job only begins to count at once, and does not wait for its
// next round.
func TestDeletionIsHeard(t *testing.T) {
	defer func(d time.Duration) { deleting = d }(deleting)
	deleting = 10 * time.Millisecond
	s := newStage(t)
	guests.Register(s.Kit)
	s.guests()
	s.exec(`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n', 'v1', 'pve1')`)
	id := s.take(s.pool(nil), "203.0.113.10")
	s.on(id, 100, "public")
	s.lab.Change(100, func(g *lab.Guest) { g.Status = "stopped" })
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { newJob(s.Kit).run(ctx); close(done) }()
	defer func() { stop(); <-done }()
	s.want(200, "ann", "DELETE", "/connections/c1/guests/qemu/pve1/100", nil)
	for end := time.Now().Add(10 * time.Second); !one[bool](s, `SELECT missing_since IS NOT NULL FROM public_ip_cards`); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the job does not look")
		}
	}
	if state := one[string](s, `SELECT state FROM public_ip_cards`); state != "attached" {
		t.Errorf("it is %s", state)
	}
}

// Where nobody can prove anything, the provider says that an address is free. It types the
// address, and the log keeps what the cluster said.
func TestSettle(t *testing.T) {
	s := newStage(t)
	s.guests()
	pool := s.pool(nil)
	id := s.take(pool, "203.0.113.10")
	path := adminPools + "/" + pool + "/addresses/" + id + "/settle"
	typed := object{"address": "203.0.113.10"}
	s.role("looks", "admin.settings.view")
	s.user("lea", "default", "looks", "global", "")
	s.on(id, 100, "public")
	s.want(403, "ann", "POST", path, typed)
	s.want(403, "lea", "POST", path, typed)
	s.want(400, "root", "POST", path, object{"address": "203.0.113.11"})
	s.want(400, "root", "POST", path, object{})
	s.want(404, "root", "POST", adminPools+"/other/addresses/"+id+"/settle", typed)
	if r := s.want(409, "root", "POST", path, typed); r.text("code") != "PUBLIC_IP_ON_GUEST" || !r.says("web (100)") {
		t.Errorf("while the guest has the card: %s", r.Body)
	}

	// The node of the guest is lost, and nobody can ask it any more.
	s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if strings.Contains(path, "/100/") {
			return &lab.Trouble{Status: 595, Message: "No route to host"}
		}
		return nil
	}
	s.want(202, "ann", "POST", mine+"/"+id+"/detach", nil)
	s.until(id, "detaching")
	if a := s.want(200, "root", "POST", path, typed); a.text("state") != "held" {
		t.Errorf("afterwards it is %s", a.Body)
	}
	if log := one[string](s, `SELECT details::text FROM audit_logs WHERE action = 'settle'`); !strings.Contains(log, "cannot be read") || !strings.Contains(log, "100") {
		t.Errorf("the log says %s", log)
	}
	s.want(200, "root", "POST", path, typed) // once more changes nothing
	s.on(id, 101, "public")

	// It comes back after all. It can send nothing with an address that another one has.
	s.lab.Trouble = nil
	conn, err := connection(t.Context(), s.Kit, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if err := walls.Refresh(t.Context(), s.Kit, walls.Guest{Conn: conn, Kind: "qemu", Node: "pve1", VMID: 100}); err != nil {
		t.Fatal(err)
	}
	if got := s.lab.Leaves(lab.Packet{VMID: 100, Card: "net1", From: "203.0.113.10", To: "203.0.113.1", Proto: "arp"}); got != lab.None {
		t.Errorf("the guest that came back sends through %s", got)
	}
	s.pass()
	if n := one[int](s, `SELECT count(*) FROM guest_wall_addresses WHERE vmid = 100`); n != 1 {
		t.Errorf("its card is not stopped any more: %d", n)
	}
	// Once somebody has taken the card out, nothing of the address stays.
	s.lab.Change(100, func(g *lab.Guest) { delete(g.Config, "net1") })
	s.pass()
	if n := one[int](s, `SELECT count(*) FROM guest_wall_addresses WHERE vmid = 100`); n != 0 {
		t.Errorf("the next card would be stopped too: %d", n)
	}
}

// People hear about a copy or a restored guest until it is right or gone.
func TestNotes(t *testing.T) {
	s := newStage(t)
	s.guests()
	s.pool(nil)
	conn, err := connection(t.Context(), s.Kit, "c1")
	if err != nil {
		t.Fatal(err)
	}
	g := walls.Guest{Conn: conn, Kind: "lxc", Node: "pve2", VMID: 101}
	hears := func(when string, want ...string) {
		t.Helper()
		s.pass()
		got := s.alerts()
		if len(got) != len(want) {
			t.Fatalf("%s people hear %q, want %q", when, got, want)
		}
		for i := range want {
			if !strings.Contains(got[i], want[i]) {
				t.Errorf("%s people hear %q, want %q", when, got[i], want[i])
			}
		}
	}
	for _, about := range []string{aboutCard, aboutWay} {
		if err := note(t.Context(), s.Kit, g, "box", "vdc-acme-shop", about, "It is about "+about); err != nil {
			t.Fatal(err)
		}
	}
	s.lab.Change(101, func(g *lab.Guest) {
		g.Status = "stopped"
		g.Config["net0"] = "name=eth0,bridge=front,hwaddr=" + boxMAC + ",ip=10.0.0.4/24"
		g.Config["net1"] = "name=eth1,bridge=pubnet,hwaddr=BC:24:11:00:09:09"
	})
	NotStarted(t.Context(), s.Kit, g, fmt.Errorf("got no lock"))
	hears("while nothing is right", "acme: It is about card", "acme: It is about way", "acme: The restored guest box (101) was not started: got no lock")

	// Who sees the addresses of the virtual datacenter sees them there too, at once.
	type told struct {
		Type, Name, About, Message string
		VMID                       int
	}
	notes := func(user, vdc string) (out []told) {
		t.Helper()
		var answer struct{ Data struct{ Notes []told } }
		decode(t, s.want(200, user, "GET", "/vdcs/"+vdc+"/public-ips", nil), &answer)
		return answer.Data.Notes
	}
	if got := notes("vic", "v1"); len(got) != 3 || got[0] != (told{"lxc", "box", aboutCard, "It is about card", 101}) {
		t.Errorf("the tenant reads %v", got)
	}
	if theirs, elsewhere := notes("bob", "v2"), notes("ann", "v3"); len(theirs)+len(elsewhere) != 0 {
		t.Errorf("another tenant reads %v, and another virtual datacenter has %v", theirs, elsewhere)
	}
	s.lab.Change(101, func(g *lab.Guest) { delete(g.Config, "net1") })
	hears("without the card", "about way", "not started")
	s.lab.Change(101, func(g *lab.Guest) { g.Config["net0"] = g.Config["net0"].(string) + ",gw=10.0.0.1" })
	hears("with a gateway", "not started")
	s.lab.Change(101, func(g *lab.Guest) { g.Status = "running" })
	hears("once it runs")
	if err := note(t.Context(), s.Kit, g, "box", "", aboutStart, "It is about a guest that goes"); err != nil {
		t.Fatal(err)
	}
	s.lab.Change(101, func(g *lab.Guest) { g.Status = "stopped" })
	hears("outside of every virtual datacenter", "default: It is about a guest that goes")
	s.lab.Drop(101)
	hears("without the guest")
}

// The provider sees on which machines a balancer has an address, and what is wrong there.
// Settling one says what helps then.
func TestSettleOfBalancer(t *testing.T) {
	s := newStage(t)
	pool := s.pool(nil)
	path := adminPools + "/" + pool + "/addresses"
	const mac, other = "BC:24:11:00:00:01", "BC:24:11:00:00:02"
	s.lab.Put(200, lab.Guest{Kind: "qemu", Node: "pve1", Status: "running", Config: object{"name": "lb-1", "smbios1": "uuid=x", "net1": card("qemu", mac, "bridge=vmbr1,tag=200")}})
	s.row("b", "203.0.113.10", pool, 200, mac, "balancer")
	s.exec(`INSERT INTO public_ip_cards (id, ip_id, connection_id, vmid, kind, name, node, identity, card, mac, state, way, owned, alerts, problem, created_at, updated_at) VALUES ('b2', 'b', 'c1', 201, 'qemu', 'lb-2', 'pve2', 'y', 'net1', '`+other+`', 'attaching', 'shared', true, '{`+wallGone+`}', 'It stopped.', now() + interval '1 second', now())`,
		`UPDATE public_ip_cards SET way = 'shared', identity = 'x', name = 'lb-1', node = 'pve1' WHERE id = 'b'`)
	var all struct{ Data []object }
	decode(t, s.want(200, "root", "GET", path, nil), &all)
	if got := fmt.Sprint(all.Data[0]["cards"]); got != "[map[card:net1 name:lb-1 node:pve1 problems:[] state:attached type:qemu vmid:200] map[card:net1 name:lb-2 node:pve2 problems:[It stopped. Nothing holds the guest lb-2 (201) to its public address 203.0.113.10 any more. Renew the load balancer.] state:attaching type:qemu vmid:201]]" {
		t.Errorf("the machines are %s", got)
	}
	typed := object{"address": "203.0.113.10"}
	if r := s.want(409, "root", "POST", path+"/b/settle", typed); !r.says("lb-1 (200) still has the card") || !r.says("renew or delete the load balancer") || r.says("take the address off") {
		t.Errorf("while a machine has the card: %s", r.Body)
	}
	s.lab.Drop(200)
	if r := s.want(200, "root", "POST", path+"/b/settle", typed); r.text("holder") != "balancer" || one[int](s, `SELECT count(*) FROM public_ip_cards`) != 0 {
		t.Errorf("settled it is %s", r.Body)
	}
}
