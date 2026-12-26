package walls

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// round lets the job look once, and returns what it changed.
func (s *stage) round() []string {
	s.Helper()
	s.lab.Changes()
	if err := s.d.round(s.Context()); err != nil {
		s.Fatal(err)
	}
	return s.lab.Changes()
}

func (s *stage) one(sql string, args ...any) (text string) {
	s.Helper()
	if err := s.k.DB.QueryRow(s.Context(), `SELECT coalesce((`+sql+`)::text, 'none')`, args...).Scan(&text); err != nil {
		s.Fatalf("%s: %v", sql, err)
	}
	return text
}

func (s *stage) stored(vmid int) string {
	s.Helper()
	return s.one(`SELECT state FROM guest_walls WHERE connection_id = 'c' AND vmid = $1`, vmid)
}

func (s *stage) address(vmid int, ip string) {
	s.lab.Change(vmid, func(g *lab.Guest) {
		if g.Kind == "qemu" {
			g.Config["ipconfig0"] = "ip=" + ip + "/28"
			return
		}
		g.Config["net0"] = "name=eth0,bridge=front,firewall=1,hwaddr=" + boxMAC + ",ip=" + ip + "/28"
	})
}

// What somebody changes in Proxmox is followed, but only what is ours.
func TestJobTouchesOnlyOurs(t *testing.T) {
	s := standing(t)
	for _, vmid := range []int{100, 101, 102} {
		s.on(vmid)
	}
	mine := setting{"type": "in", "action": "ACCEPT", "enable": 1, "comment": "mine"}
	s.lab.Edit("guest/100", func([]setting) []setting { return []setting{mine} })
	s.lab.GuestSet(100, "friends", "", "10.0.0.13")
	if changes := s.round(); len(changes) != 0 {
		t.Fatalf("nothing is to be done, and this was: %q", changes)
	}

	// Another address. The old one stays while the guest runs, because it uses it.
	s.address(100, "10.0.0.5")
	s.address(101, "10.0.0.6")
	s.round()
	s.out("10.0.0.3", 100, lab.All)
	s.out("10.0.0.5", 100, lab.All)
	s.out("10.0.0.4", 101, lab.All)
	s.out("10.0.0.6", 101, lab.All)
	s.out("10.0.0.5", 102, lab.None)
	s.out("10.0.0.6", 102, lab.None)
	s.round() // what was given back is free for a guest whose address nobody knows
	if a := s.get(100); a.State != held || !strings.Contains(fmt.Sprint(a.Cards), "{10.0.0.3 "+untilRestart+"}") {
		t.Errorf("the page shows %+v", a)
	}
	if changes := s.round(); len(changes) != 0 {
		t.Errorf("a second look changed %q", changes)
	}
	s.lab.Change(100, func(g *lab.Guest) { g.Since = time.Now().Add(slack + 2*time.Second) }) // a start later on
	s.lab.Change(101, func(g *lab.Guest) { g.Status = "stopped" })
	s.round()
	s.out("10.0.0.3", 100, lab.None)
	s.out("10.0.0.5", 100, lab.All)
	if sets := fmt.Sprint(s.lab.Sets(101)); strings.Contains(sets, "10.0.0.4") || !strings.Contains(sets, "10.0.0.6") {
		t.Errorf("the lists of a container that is off are %s", sets)
	}
	if got := s.lab.Rules(100); !slices.Equal(got, []string{"in ACCEPT mine"}) || s.lab.Sets(100)["friends"] == nil {
		t.Errorf("what is not ours changed: %q, %q", got, s.lab.Sets(100))
	}

	// An entry that a person added stays, and is shown. So does what somebody
	// switched off.
	entries := append([]string{}, s.lab.Sets(100)["ipfilter-net0 "+Mark]...)
	s.lab.Entry(100, "ipfilter-net0", "10.0.0.12")
	if changes := s.round(); len(changes) != 0 {
		t.Errorf("after somebody added an address: %q", changes)
	}
	if a := s.get(100); a.State != "changed" || len(a.Changes) == 0 {
		t.Errorf("the page shows %+v", a)
	}
	for what, change := range map[string]func(){
		"the firewall":        func() { s.lab.Wall(100, setting{"enable": 0, "ipfilter": 1, "policy_in": "ACCEPT"}) },
		"the filter":          func() { s.lab.Wall(100, setting{"enable": 1, "policy_in": "ACCEPT"}) },
		"hardware addresses":  func() { s.lab.Wall(100, setting{"enable": 1, "ipfilter": 1, "policy_in": "ACCEPT", "macfilter": 0}) },
		"The firewall of net": func() { s.unfilter(100) },
	} {
		change()
		if changes := s.round(); len(changes) != 0 {
			t.Errorf("after somebody switched off %s: %q", what, changes)
		}
		if a := s.get(100); a.State != "changed" || !strings.Contains(fmt.Sprint(a.Problems), what) {
			t.Errorf("after somebody switched off %s the page shows %+v", what, a)
		}
		if a := s.on(100); a.State != held {
			t.Errorf("put right it is %+v", a)
		}
	}
	if got := s.lab.Sets(100)["ipfilter-net0 "+Mark]; len(got) != len(entries) {
		t.Errorf("put right the list is %q, and was %q", got, entries)
	}

	// A new card without a list would have no address at all.
	s.second("bare", true)
	s.round()
	if got := s.lab.Leaves(lab.Packet{VMID: 100, Card: "net1", From: "198.51.100.7", To: "192.0.2.1", Proto: "tcp", Port: 443}); got != lab.All {
		t.Errorf("a card on another network sends through %s", got)
	}
	s.lab.Change(100, func(g *lab.Guest) { delete(g.Config, "net1") })
	s.round()
	if sets := fmt.Sprint(s.lab.Sets(100)); strings.Contains(sets, "net1") {
		t.Errorf("the list of a card that is gone: %s", sets)
	}

	// Who takes everything away wanted that.
	s.lab.Wall(100, setting{})
	s.lab.NoSets(100)
	if changes := s.round(); len(changes) != 0 || s.get(100).State != "changed" {
		t.Errorf("a wall that somebody took away came back: %q", changes)
	}
}

func (s *stage) unfilter(vmid int) {
	s.lab.Change(vmid, func(g *lab.Guest) {
		g.Config["net0"] = strings.Replace(g.Config["net0"].(string), "firewall=1", "firewall=0", 1)
	})
}

// A network that is not managed for a while opens nothing, and a new gateway is
// followed.
func TestNetworkChanges(t *testing.T) {
	s := standing(t)
	s.on(100)
	s.on(102)
	for what, sql := range map[string][2]string{
		"the vDC is disabled":   {`UPDATE vdcs SET enabled = false WHERE id = 'v'`, `UPDATE vdcs SET enabled = true WHERE id = 'v'`},
		"nobody manages it now": {`UPDATE vdc_subnets SET ipam_enabled = false WHERE id = 's'`, `UPDATE vdc_subnets SET ipam_enabled = true WHERE id = 's'`},
	} {
		apitest.Exec(t, s.k, sql[0])
		for range 2 {
			if changes := s.round(); len(changes) != 0 {
				t.Errorf("%s: %q", what, changes)
			}
		}
		s.out("10.0.0.1", 100, lab.None)
		s.out("10.0.0.1", 102, lab.None)
		if a := s.get(100); strings.Contains(what, "manages") != strings.Contains(fmt.Sprint(a.Problems), "not managed any more") {
			t.Errorf("%s: the page shows %+v", what, a)
		}
		apitest.Exec(t, s.k, sql[1])
	}
	apitest.Exec(t, s.k, `UPDATE vdc_subnets SET gateway = '10.0.0.14' WHERE id = 's'`)
	s.round()
	s.out("10.0.0.14", 102, lab.None)
	s.out("10.0.0.1", 102, lab.All)
}

func TestNumberTakenOver(t *testing.T) {
	s := standing(t)
	s.on(100)
	s.on(101)
	fresh := func(vmid int, config config) {
		kind := map[int]string{100: "qemu", 101: "lxc"}[vmid]
		s.lab.Put(vmid, lab.Guest{Kind: kind, Status: "running", Pool: "shop", Config: config})
	}
	otherBox := config{"hostname": "other", "net0": "name=eth0,bridge=front,firewall=1,hwaddr=BC:24:11:00:07:07,ip=10.0.0.8/28"}

	// The cards of a container changed elsewhere. That is no proof.
	fresh(101, otherBox)
	s.round()
	if a := s.get(101); !a.Spoofing.On || a.State != held || !strings.Contains(fmt.Sprint(a.Problems), "cards") {
		t.Errorf("a container with other cards: %+v", a)
	}
	s.out("10.0.0.8", 101, lab.All)
	s.out("10.0.0.1", 101, lab.None)

	// A machine without an identifier proves nothing either.
	fresh(100, config{"name": "web", "net0": "virtio=" + webMAC + ",bridge=front,firewall=1", "ipconfig0": "ip=10.0.0.3/28"})
	if s.round(); s.stored(100) != held {
		t.Errorf("a machine without an identifier: %s", s.stored(100))
	}
	s.lab.Drop(100) // with its firewall
	fresh(100, config{"name": "new", "smbios1": "uuid=another", "net0": "virtio=BC:24:11:00:07:08,bridge=front"})
	if changes := s.round(); len(changes) != 0 || s.stored(100) != "none" || s.get(100).State != Open {
		t.Errorf("another machine is %s, after %q", s.stored(100), changes)
	}

	// A number that was seen free belongs to somebody else afterwards.
	s.lab.Drop(101)
	if s.round(); s.stored(101) != held || s.one(`SELECT gone_at IS NOT NULL FROM guest_walls WHERE vmid = 101`) != "true" {
		t.Errorf("a container that is gone is %s", s.stored(101))
	}
	fresh(101, config{"hostname": "third", "net0": "name=eth0,bridge=front,hwaddr=BC:24:11:00:07:09"})
	if s.round(); s.stored(101) != "none" {
		t.Errorf("another container is %s", s.stored(101))
	}

	// What is gone for two rounds is forgotten, and what is only not in sight is
	// not.
	s.on(102)
	s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if path == "/cluster/nextid" {
			return &lab.Trouble{Status: 400, Message: "VM 102 already exists"}
		}
		return nil
	}
	hidden := s.lab.Guest(102)
	s.lab.Drop(102)
	s.round()
	if s.round(); s.stored(102) != held || s.one(`SELECT gone_at IS NULL FROM guest_walls WHERE vmid = 102`) != "true" {
		t.Errorf("a guest that nobody shows is %s", s.stored(102))
	}
	s.lab.Trouble = nil
	s.round()
	s.lab.Put(102, *hidden) // a list that was wrong for a moment
	if s.round(); s.stored(102) != held || s.one(`SELECT gone_at IS NULL FROM guest_walls WHERE vmid = 102`) != "true" {
		t.Errorf("a guest that is there again is %s", s.stored(102))
	}
	s.lab.Drop(102)
	s.round()
	if s.round(); s.stored(102) != "none" {
		t.Errorf("a guest that is gone is %s", s.stored(102))
	}

	// The cluster gives a number to nobody twice. Then it is certain as well.
	s.lab.Put(102, *hidden)
	s.on(102)
	s.lab.GivesNumbers(lab.NextID{Enforce: true, Unique: true})
	s.lab.Drop(102)
	s.round()
	if s.round(); s.stored(102) != "none" {
		t.Errorf("a guest whose number is retired is %s", s.stored(102))
	}

	// A guest that never came goes after a day.
	apitest.Exec(t, s.k, `INSERT INTO guest_walls (connection_id, vmid, kind, spoofing, state, created_at, updated_at) VALUES ('c', 300, 'qemu', false, 'waiting', now() AT TIME ZONE 'UTC' - interval '25 hours', now()), ('c', 301, 'qemu', false, 'waiting', now() AT TIME ZONE 'UTC', now())`)
	s.round()
	if s.stored(300) != "none" || s.stored(301) != waiting {
		t.Errorf("guests that never came are %s and %s", s.stored(300), s.stored(301))
	}
}

// A deletion that fails takes no wall away.
func TestDeletion(t *testing.T) {
	s := standing(t)
	guests.Register(s.k)
	s.on(100)
	s.lab.Change(100, func(g *lab.Guest) { g.Status = "stopped" })
	path := strings.TrimSuffix(s.path(100), "/walls")
	s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "DELETE" && strings.HasSuffix(path, "/qemu/100") {
			return &lab.Trouble{Exit: "storage is away"}
		}
		return nil
	}
	if r := s.ask("root", "DELETE", path, ""); r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.text)
	}
	s.lab.Trouble = nil
	s.round()
	if s.stored(100) != held || s.one(`SELECT gone_at IS NULL FROM guest_walls WHERE vmid = 100`) != "true" {
		t.Errorf("after a deletion that failed the wall is %s", s.stored(100))
	}
	if r := s.ask("root", "DELETE", path, ""); r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.text)
	}
	if s.round(); s.stored(100) != "none" || s.one(`SELECT count(*) FROM guest_wall_addresses`) != "0" {
		t.Errorf("after the deletion the wall is %s", s.stored(100))
	}
}

// The address of a container that is being deleted can be used at once.
func TestAddressOfDeleted(t *testing.T) {
	s := standing(t)
	s.on(101)
	if err := CheckBox(t.Context(), s.k, s.guest(102), nil, s.lab.Guest(101).Config); err == nil {
		t.Error("a second container may have the address")
	}
	apitest.Exec(t, s.k, `UPDATE guest_walls SET gone_at = now()`)
	if err := CheckBox(t.Context(), s.k, s.guest(102), nil, s.lab.Guest(101).Config); err != nil {
		t.Error(err)
	}
	s.lab.Put(103, lab.Guest{Kind: "lxc", Pool: "shop", Config: config{"net0": "name=eth0,bridge=front,firewall=1,hwaddr=BC:24:11:00:01:03,ip=10.0.0.4/28"}})
	s.on(103)
	s.out("10.0.0.4", 103, lab.All)
	if got := s.one(`SELECT string_agg(vmid || ' ' || address, ', ') FROM guest_wall_addresses`); got != "103 10.0.0.4/32" {
		t.Errorf("the address is stored for %s", got)
	}
}

// After an import nothing is written until a person has looked. What a person does
// to one guest still runs.
func TestImportWritesNothing(t *testing.T) {
	s := standing(t)
	s.on(100)
	s.on(102)
	apitest.Exec(t, s.k, `UPDATE guest_walls SET state = 'paused'`, `UPDATE vdc_subnets SET gateway = '10.0.0.14' WHERE id = 's'`)
	s.address(100, "10.0.0.5")
	if changes := s.round(); len(changes) != 0 {
		t.Errorf("the job changed %q", changes)
	}
	a := s.get(100)
	if a.State != paused || !strings.Contains(fmt.Sprint(a.Changes), "10.0.0.5") || !strings.Contains(fmt.Sprint(a.Problems), "imported") {
		t.Errorf("the page shows %+v", a)
	}
	if a = s.on(100); a.State != held {
		t.Errorf("after a click it is %+v", a)
	}
	s.out("10.0.0.5", 100, lab.All)
	if s.stored(102) != paused {
		t.Errorf("the other one is %s", s.stored(102))
	}
}

// A guest on a node that is off waits, and goes on when it is there again.
func TestNodeIsOff(t *testing.T) {
	s := standing(t)
	s.on(100)
	s.lab.Change(100, func(g *lab.Guest) { g.Node = "pve2" })
	s.address(100, "10.0.0.5")
	s.lab.Power("pve2", false)
	if changes := s.round(); len(changes) != 0 || s.stored(100) != held {
		t.Errorf("while its node is off it is %s, after %q", s.stored(100), changes)
	}
	if a := s.get(100); a.State != waiting || len(a.Problems) != 1 || !strings.Contains(a.Problems[0], "node") || fmt.Sprint(a.Cards) == "[]" {
		t.Errorf("the page shows %+v", a)
	}
	// A right on that node shows its guests, and no others that somebody names there.
	s.person("watcher", "acme", "role_viewer", "node", "c:pve2")
	if r := s.ask("watcher", "GET", s.path(100), ""); r.status != http.StatusOK {
		t.Errorf("who may see the node: %d %s", r.status, r.text)
	}
	if r := s.ask("watcher", "GET", "/api/v1/connections/c/guests/qemu/pve2/102/walls", ""); r.status != http.StatusForbidden {
		t.Errorf("a guest of another node: %d %s", r.status, r.text)
	}
	s.lab.Power("pve2", true)
	s.round()
	s.out("10.0.0.5", 100, lab.All)
}

// A card that cannot change while its machine runs has its filter after the next
// start.
func TestCardWaitsForStart(t *testing.T) {
	s := standing(t)
	s.lab.Change(100, func(g *lab.Guest) {
		g.Config["net0"], g.Fixed = "virtio="+webMAC+",bridge=front", true
	})
	if a := s.on(100); a.State != waiting || !strings.Contains(fmt.Sprint(a.Problems), "started") {
		t.Errorf("a card that waits: %+v", a)
	}
	s.lab.Change(100, func(g *lab.Guest) { g.Fixed = false })
	s.lab.Restart(100)
	if a := s.get(100); a.State != held {
		t.Errorf("after the start: %+v", a)
	}
}

// Work that was cut off is finished, with what a person agreed to and nothing else.
func TestJobFinishes(t *testing.T) {
	for name, more := range map[string]bool{"as it was": false, "with another rule": true} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			sleeping := setting{"type": "in", "action": "ACCEPT", "enable": 1, "source": "10.9.0.0/16"}
			s.lab.Wall(100, setting{}, sleeping)
			s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
				if method == "PUT" && strings.HasSuffix(path, "/options") {
					return &lab.Trouble{Status: 500, Message: "got no lock"}
				}
				return nil
			}
			seen := s.get(100).Seen
			if r := s.put("root", 100, `{"spoofing":{"on":true},"seen":"`+seen+`"}`); r.status == http.StatusOK || !strings.Contains(r.text, "got no lock") {
				t.Fatalf("%d %s", r.status, r.text)
			}
			if a := s.get(100); a.State != waiting || !strings.Contains(fmt.Sprint(a.Problems), "got no lock") {
				t.Errorf("half a wall: %+v", a)
			}
			s.lab.Trouble = nil
			if more {
				s.lab.Wall(100, setting{}, sleeping, setting{"type": "in", "action": "DROP", "enable": 1})
			}
			s.round()
			if a := s.get(100); more && (a.State != waiting || len(s.lab.WallOptions(100)) != 0) || !more && a.State != held {
				t.Errorf("after the job: %+v with %v", a, s.lab.WallOptions(100))
			}
		})
	}
}

// A guest that goes to another cluster takes its wall along, also with other
// networks. What does not belong there stays behind.
func TestMoveTakesTheWall(t *testing.T) {
	for name, tt := range map[string]struct {
		stays bool
		vdc   string
	}{"moved": {false, "far"}, "copied": {true, "far"}, "to the provider": {false, ""}} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			away := lab.New(t, "far1", nil)
			away.Firewall(true)
			apitest.Connect(t, s.k, "d", away.URL, lab.Token)
			apitest.Exec(t, s.k, `INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('far', 'acme', 'd', 'Far', 'far', 'far', 'x')`,
				`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('fn', 'far', 'land', 'Land', 1)`,
				`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('fs', 'fn', '10.0.7.0/28', '10.0.7.1')`,
				// Another guest had the number there.
				`INSERT INTO guest_walls (connection_id, vmid, kind, identity, spoofing, state, created_at, updated_at) VALUES ('d', 500, 'qemu', 'old', true, 'held', now(), now())`)
			s.on(100)
			apitest.Exec(t, s.k, `INSERT INTO guest_wall_addresses (id, connection_id, vmid, card, address, subnet_id, who_kind, created_at) VALUES ('x', 'c', 100, 'net0', '10.0.0.7/32', 's', 'person', now())`)
			g := s.lab.Guest(100)
			g.Node, g.Config["net0"], g.Config["ipconfig0"] = "far1", "virtio="+webMAC+",bridge=land,firewall=1", "ip=10.0.7.5/28"
			away.Put(500, *g)
			away.Wall(500, s.lab.WallOptions(100))
			away.GuestSet(500, "ipfilter-net0", Mark, "10.0.0.3", linkOf(t, webMAC))
			if err := guests.MoveWall(t.Context(), s.k.DB, "c", "100", "d", "500", tt.vdc, tt.stays); err != nil {
				t.Fatal(err)
			}
			conn, err := s.d.connection(t.Context(), "d")
			if err != nil {
				t.Fatal(err)
			}
			if err := Refresh(t.Context(), s.k, Guest{conn, "qemu", "far1", 500}); err != nil {
				t.Fatal(err)
			}
			if got := s.one(`SELECT string_agg(connection_id || ' ' || vmid || ' ' || identity || ' ' || state, ', ' ORDER BY connection_id) FROM guest_walls`); got != map[bool]string{true: "c 100 web held, ", false: ""}[tt.stays]+"d 500 web held" {
				t.Errorf("the rows are %q", got)
			}
			for ip, want := range map[string]lab.Firewalls{"10.0.7.5": lab.All, "10.0.0.7": lab.None, "10.0.7.1": lab.None, "10.0.7.6": lab.None} {
				if got := away.Leaves(lab.Packet{VMID: 500, From: ip, To: "10.0.7.1", Proto: "tcp", Port: 443}); got != want {
					t.Errorf("%s leaves through %s, want %s", ip, got, want)
				}
			}
			if left := s.one(`SELECT count(*) FROM guest_wall_addresses WHERE connection_id = 'c' AND who_kind = 'person'`); left != map[bool]string{true: "1", false: "0"}[tt.stays] {
				t.Errorf("%s extra addresses are left", left)
			}
		})
	}
}

// Who asks for a free address does not hear that of a container.
func TestNextFree(t *testing.T) {
	s := standing(t)
	vdcnet.Register(s.k)
	s.person("admin", "acme", "role_tenant_admin", "global", "")
	next := func() string {
		w := s.ask("admin", "GET", "/api/v1/vdcs/v/vnets/front/ipam/next-free", "")
		if w.status != http.StatusOK {
			t.Fatalf("%d %s", w.status, w.text)
		}
		_, after, _ := strings.Cut(w.text, `"ip":"`)
		ip, _, _ := strings.Cut(after, `"`)
		return ip
	}
	s.address(101, "10.0.0.2")
	if ip := next(); ip != "10.0.0.2" {
		t.Errorf("the address of a container that nobody holds: %s", ip)
	}
	s.on(101)
	if ip := next(); ip != "10.0.0.4" { // 10.0.0.3 is in the configuration of web
		t.Errorf("the next free address is %s", ip)
	}
	apitest.Exec(t, s.k, `UPDATE vdc_subnets SET dns_servers = '1.1.1.1, 10.0.0.4'`)
	if ip := next(); ip != "10.0.0.5" {
		t.Errorf("the next free address of a network with the name server 10.0.0.4 is %s", ip)
	}
}

// The job stops when another server has its lease.
func TestJobHasOneOwner(t *testing.T) {
	s := standing(t)
	s.on(100)
	s.address(100, "10.0.0.5")
	first, every := First, Every
	First, Every = time.Millisecond, 5*time.Millisecond
	defer func() { First, Every = first, every }()
	apitest.Exec(t, s.k, `INSERT INTO scheduler_leases (name, holder, expires_at) VALUES ('walls', 'somebody', now() + interval '1 day')`)
	look := func(until func() bool) {
		ctx, stop := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer stop()
		done := make(chan struct{})
		go func() { s.d.watch(ctx); close(done) }()
		for ctx.Err() == nil && !until() {
			time.Sleep(5 * time.Millisecond)
		}
		stop()
		<-done
	}
	s.lab.Changes()
	look(func() bool { return false })
	if changes := s.lab.Changes(); len(changes) != 0 {
		t.Errorf("without the lease the job changed %q", changes)
	}
	apitest.Exec(t, s.k, `DELETE FROM scheduler_leases`)
	look(func() bool { return strings.Contains(fmt.Sprint(s.lab.Sets(100)), "10.0.0.5") })
	s.out("10.0.0.5", 100, lab.All)
}

// A machine without an identifier has a wall like any other, and follows a change
// that is made here.
func TestWithoutIdentifier(t *testing.T) {
	s := standing(t)
	s.lab.Change(100, func(g *lab.Guest) { delete(g.Config, "smbios1") })
	s.on(100)
	g := s.guest(100)
	if is, err := Has(t.Context(), s.k, g); err != nil || !is {
		t.Fatalf("it has a wall: %v, %v", is, err)
	}
	next := s.lab.Guest(100).Config
	next["ipconfig0"] = "ip=10.0.0.5/28"
	c, err := Begin(t.Context(), s.k, g, next)
	if err != nil {
		t.Fatal(err)
	}
	s.out("10.0.0.5", 100, lab.All)
	s.address(100, "10.0.0.5")
	c.End(t.Context(), false, nil)
	if changes := s.round(); len(changes) != 0 || s.stored(100) != held {
		t.Errorf("the job did %q, and it is %s", changes, s.stored(100))
	}
	s.lab.Drop(100)
	s.round()
	if s.stored(100) != held {
		t.Error("it was forgotten although its number was seen free only once")
	}
	s.round()
	if s.stored(100) != "none" {
		t.Errorf("after two looks it is %s", s.stored(100))
	}
}

// A guest may have the lists of a wall that nobody here knows about, such as one that a
// recovery made on this cluster. The page says so, and a person takes them over or away.
func TestListsNobodyKnows(t *testing.T) {
	for name, body := range map[string]string{"taken over": switchOn, "taken away": `{"spoofing":{"on":false},"outbound":{"blocked":false}}`} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			s.must(100, `{"spoofing":{"on":true},"outbound":{"blocked":true,"dns":["192.0.2.53"]}}`)
			apitest.Exec(t, s.k, `DELETE FROM guest_walls`)
			s.address(100, "10.0.0.5")
			if changes := s.round(); len(changes) != 0 {
				t.Errorf("the job did %q", changes)
			}
			if a := s.get(100); a.State != "changed" || !strings.Contains(fmt.Sprint(a.Problems), "does not know") || a.Spoofing.On || !a.Outbound.Blocked || fmt.Sprint(a.Outbound.DNS) != "[192.0.2.53]" {
				t.Errorf("the page shows %+v", a)
			}
			a := s.must(100, body)
			if on := body == switchOn; on {
				s.out("10.0.0.3", 100, lab.None)
				s.asks(100, "10.0.0.5", "192.0.2.53")
				if a.State != held {
					t.Errorf("it is %+v", a)
				}
				return
			}
			s.out("10.0.0.5", 100, lab.All)
			s.out("10.0.0.13", 100, lab.All)
			if a.State != Open || len(a.Problems) != 0 || len(s.lab.Sets(100)) != 0 || len(s.lab.Rules(100)) != 0 || s.stored(100) != "none" {
				t.Errorf("it is %+v, with %q and %q", a, s.lab.Sets(100), s.lab.Rules(100))
			}
		})
	}
}

// A rollback brings back an older configuration, and leaves the firewall as it is. The
// next round of the job follows it, but not to an address that somebody else has now.
func TestOlderConfiguration(t *testing.T) {
	for name, tt := range map[string]struct {
		given bool // its older address went to another guest
		wide  bool
	}{"its address is free": {}, "its address is somebody else's": {given: true, wide: true}} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			s.on(100)
			older := s.lab.Guest(100).Config
			next := s.lab.Guest(100).Config
			next["ipconfig0"] = "ip=10.0.0.5/28"
			c, err := Begin(t.Context(), s.k, s.guest(100), next)
			if err != nil {
				t.Fatal(err)
			}
			s.lab.Change(100, func(g *lab.Guest) { g.Config, g.Status = next, "stopped" })
			c.End(t.Context(), false, nil)
			s.out("10.0.0.3", 100, lab.None)
			if tt.given {
				s.give("10.0.0.3")
			}
			s.lab.Change(100, func(g *lab.Guest) { g.Config, g.Status, g.Since = older, "running", time.Now() })
			s.out("10.0.0.3", 100, lab.None) // until the job has looked
			s.round()
			s.out("10.0.0.3", 100, map[bool]lab.Firewalls{false: lab.All, true: lab.None}[tt.given])
			s.out("10.0.0.1", 100, lab.None)
			if a := s.get(100); (a.State == Wide) != tt.wide || strings.Contains(fmt.Sprint(a.Problems), "10.0.0.3") != tt.given {
				t.Errorf("the page shows %+v", a)
			}
		})
	}
}
