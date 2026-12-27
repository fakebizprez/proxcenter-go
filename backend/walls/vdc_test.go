package walls

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

const (
	ofTenant   = "/api/v1/vdcs/v/walls"
	ofProvider = "/api/v1/admin/vdcs/v/walls"
)

// lists asks for the list of a vDC, or changes it.
func (s *stage) lists(user, method, path, body string, headers ...string) (status int, text string, l list1) {
	s.Helper()
	w := apitest.Ask(s.T, s.k, user, method, path, body, headers...)
	var out struct{ Data list1 }
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, w.Body.String(), out.Data
}

type list1 = listing

func (l list1) of(vmid int) guestView {
	for _, g := range l.Guests {
		if g.VMID == vmid {
			return g
		}
	}
	return guestView{}
}

func (l list1) states() string {
	var out []string
	for _, g := range l.Guests {
		out = append(out, fmt.Sprint(g.VMID, " ", g.State))
	}
	return strings.Join(out, ", ")
}

// A list shows the guests that somebody may see, and asks Proxmox only once.
func TestListOfVDC(t *testing.T) {
	s := standing(t)
	s.lab.NameServers("192.0.2.53")
	s.on(100)
	s.on(102)
	s.must(100, block)
	s.round()
	s.person("admin", "acme", "role_tenant_admin", "global", "")
	s.person("poolviewer", "acme", "role_tenant_viewer", "pool", "shop")
	s.person("otherpool", "acme", "role_tenant_viewer", "pool", "other")
	s.person("oneguest", "acme", "role_viewer", "vm", "c:pve1:lxc:101")
	s.person("vmadmin", "acme", "role_vm_admin", "vm", "c:pve1:qemu:100")
	s.person("nothing", "acme", "role_k8s_viewer", "global", "")
	s.person("neighbor", "beta", "role_tenant_admin", "global", "")
	s.person("watcher", "default", "role_viewer", "global", "")
	s.person("operator", "default", "role_operator", "global", "")
	everywhere := principal.Connections{All: true}
	const all = "100 held, 101 open, 102 wide"
	const yes, no, none = http.StatusOK, http.StatusForbidden, http.StatusNotFound
	for name, tt := range map[string]struct {
		user, token string
		tenant      int    // the answer to the list of the tenant
		sees        string // in it
		provider    int    // and to that of the provider
	}{
		"a tenant administrator":   {user: "admin", tenant: yes, sees: all, provider: no},
		"a role for the pool":      {user: "poolviewer", tenant: yes, sees: all, provider: no},
		"a role for another pool":  {user: "otherpool", tenant: no, provider: no},
		"a right on one guest":     {user: "oneguest", tenant: yes, sees: "101 open", provider: no},
		"who runs one guest":       {user: "vmadmin", tenant: yes, sees: "100 held", provider: no},
		"no right at all":          {user: "nothing", tenant: no, provider: no},
		"another tenant":           {user: "neighbor", tenant: none, provider: no},
		"a viewer of the provider": {user: "watcher", tenant: none, provider: no},
		"an operator there":        {user: "operator", tenant: none, provider: no},
		"a super admin":            {user: "root", tenant: none, provider: yes},
		"nobody":                   {tenant: http.StatusUnauthorized, provider: http.StatusUnauthorized},
		"a token":                  {token: s.token("acme", everywhere, "walls:write"), tenant: http.StatusUnauthorized, provider: http.StatusUnauthorized},
		"a token of the provider":  {token: s.token("default", everywhere, "walls:write", "admin:read"), tenant: http.StatusUnauthorized, provider: http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			var headers []string
			if tt.token != "" {
				headers = []string{"Authorization", tt.token}
			}
			var asked []string
			s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
				asked = append(asked, method+" "+path)
				return nil
			}
			status, text, l := s.lists(tt.user, "GET", ofTenant, "", headers...)
			s.lab.Trouble = nil
			if status != tt.tenant || l.states() != tt.sees {
				t.Errorf("the list is %d %q, want %d %q: %s", status, l.states(), tt.tenant, tt.sees, text)
			}
			if status == yes && fmt.Sprint(asked) != "[GET /cluster/resources]" {
				t.Errorf("Proxmox was asked %q", asked)
			}
			if status == yes && (!l.Automatic || l.Seen != "") {
				t.Errorf("a tenant sees %+v", l)
			}
			if status, text, l = s.lists(tt.user, "GET", ofProvider, "", headers...); status != tt.provider || status == yes && l.states() != all {
				t.Errorf("the list of the provider is %d %q: %s", status, l.states(), text)
			}
			for _, body := range []string{`{"automatic":true}`, `{"resume":true}`} {
				if status, text, _ = s.lists(tt.user, "PUT", ofProvider, body, headers...); status != tt.provider {
					t.Errorf("%s: %d %s", body, status, text)
				}
			}
		})
	}
	_, foreign, _ := s.lists("neighbor", "GET", ofTenant, "")
	if _, text, _ := s.lists("neighbor", "GET", "/api/v1/vdcs/x/walls", ""); text != foreign {
		t.Errorf("a vDC of somebody else is %s, and one that does not exist %s", foreign, text)
	}
	for _, trouble := range []lab.Trouble{{Away: true}, {Status: 500, Message: "hostname lookup 'pve2' failed"}} {
		s.lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &trouble }
		if status, text, _ := s.lists("admin", "GET", ofTenant, ""); status != http.StatusServiceUnavailable || !strings.Contains(text, "CLUSTER_AWAY") {
			t.Errorf("without the cluster a tenant reads %d %s", status, text)
		}
	}
	s.lab.Trouble = nil
	_, _, l := s.lists("admin", "GET", ofTenant, "")
	if web, box := l.of(100), l.of(101); web.Name != "web" || web.Type != "qemu" || web.Node != "pve1" || web.Status != "running" || !web.Spoofing || !web.Blocked || !web.MayChange || box.Spoofing || box.Blocked {
		t.Errorf("the guests are %+v", l.Guests)
	}
	if _, _, l = s.lists("poolviewer", "GET", ofTenant, ""); l.of(100).MayChange {
		t.Error("a viewer may change the wall")
	}

	// What the job finds is in the list, with the reason.
	s.lab.Wall(100, setting{"enable": 0})
	s.lab.Change(102, func(g *lab.Guest) { g.Node = "pve2" })
	s.round()
	s.lab.Power("pve2", false)
	apitest.Exec(t, s.k, `INSERT INTO guest_walls (connection_id, vmid, kind, identity, spoofing, state, problem, created_at, updated_at) VALUES ('c', 101, 'lxc', 'x', false, 'listed', 'Somebody has to look.', now(), now())`)
	_, _, l = s.lists("root", "GET", ofProvider, "")
	if l.states() != "100 changed, 101 open, 102 waiting" || !strings.Contains(fmt.Sprint(l.of(100).Problems), "switched off the firewall") || fmt.Sprint(l.of(101).Problems) != "[Somebody has to look.]" || !strings.Contains(fmt.Sprint(l.of(102).Problems), "node") {
		t.Errorf("the list is %+v", l.Guests)
	}
	s.lab.Power("pve2", true)
	if s.must(100, `{"spoofing":{"on":true}}`); true {
		if _, _, l = s.lists("root", "GET", ofProvider, ""); l.of(100).State != held || len(l.of(100).Problems) != 0 {
			t.Errorf("put right it is %+v", l.of(100))
		}
	}

	// The guests of a disabled vDC are the business of the provider.
	apitest.Exec(t, s.k, `UPDATE vdcs SET enabled = false WHERE id = 'v'`)
	if status, _, l := s.lists("admin", "GET", ofTenant, ""); status != yes || len(l.Guests) != 0 {
		t.Errorf("a disabled vDC: %d %+v", status, l.Guests)
	}
	if status, _, l := s.lists("root", "GET", ofProvider, ""); status != yes || len(l.Guests) != 3 {
		t.Errorf("a disabled vDC for the provider: %d %+v", status, l.Guests)
	}
	for _, path := range []string{"/api/v1/vdcs/x/walls", "/api/v1/admin/vdcs/x/walls"} {
		if status, text, _ := s.lists("root", "GET", path, ""); status != http.StatusNotFound {
			t.Errorf("%s: %d %s", path, status, text)
		}
	}
}

// The switch of a vDC is about new guests, and changes nothing for others.
func TestAutomaticOff(t *testing.T) {
	s := standing(t)
	s.on(100)
	s.lab.Changes()
	for _, body := range []string{`{}`, `{"automatic":null}`, `{"automatic":"no"}`, `{"automatic":false,"else":1}`, `x`} {
		if status, text, _ := s.lists("root", "PUT", ofProvider, body); status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, status, text)
		}
	}
	status, text, l := s.lists("root", "PUT", ofProvider, `{"automatic":false}`)
	if status != http.StatusOK || l.Automatic || l.of(100).State != held || len(s.lab.Changes()) != 0 {
		t.Fatalf("%d %s", status, text)
	}
	if is, err := Protect(t.Context(), s.k, s.guest(102)); err != nil || is || s.stored(102) != "none" {
		t.Errorf("a new guest is held: %v, %v", is, err)
	}
	s.twin(110)
	if is, err := Protect(t.Context(), s.k, s.guest(110)); err != nil || !is {
		t.Errorf("a copy of a held guest is held: %v, %v", is, err)
	}
	s.address(100, "10.0.0.5")
	s.round()
	s.out("10.0.0.5", 100, lab.All)
	if status, _, l := s.lists("root", "PUT", ofProvider, `{"automatic":true}`); status != http.StatusOK || !l.Automatic {
		t.Errorf("on again: %d %+v", status, l)
	}
	if is, err := Protect(t.Context(), s.k, s.guest(102)); err != nil || !is {
		t.Errorf("a new guest is held: %v, %v", is, err)
	}
	if got := s.one(`SELECT string_agg(concat_ws(' ', action, status, resource_type, resource_id, details->>'automatic'), ', ' ORDER BY timestamp, id) FROM audit_logs WHERE action = 'walls.automatic' AND status = 'success'`); got != "walls.automatic success vdc v false, walls.automatic success vdc v true" {
		t.Errorf("the audit log has %q", got)
	}
}

// After an import the job only reads. The provider sees in the list what would
// change, and lets exactly that go on.
func TestResume(t *testing.T) {
	s := standing(t)
	s.lab.NameServers("192.0.2.53")
	s.on(100)
	s.on(102)
	s.must(101, block)
	apitest.Exec(t, s.k, `UPDATE vdcs SET sdn_zone_name = 'y' WHERE id = 'w'`)
	s.on(200)
	// A machine of a balancer is in no vDC, but has an address of its network.
	s.lab.Put(120, lab.Guest{Kind: "qemu", Status: "running", Config: config{"smbios1": "uuid=pair", "net0": "virtio=BC:24:11:00:04:01,bridge=front,firewall=1"}})
	apitest.Exec(t, s.k, gives("s", "c", "10.0.0.6", pairMAC, "NULL"))
	if err := Allow(t.Context(), s.k, s.guest(120), "net0", balancer, ip("10.0.0.6")); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, s.k,
		`INSERT INTO guest_walls (connection_id, vmid, kind, identity, spoofing, state, problem, created_at, updated_at) VALUES ('c', 103, 'qemu', 'x', false, 'listed', 'Somebody has to look.', now(), now()), ('c', 104, 'qemu', '', false, 'waiting', '', now() AT TIME ZONE 'UTC', now())`,
		`UPDATE guest_walls SET state = 'paused', shown = NULL`, // as configbackup does it
		`UPDATE vdc_subnets SET gateway = '10.0.0.14' WHERE id = 's'`)
	s.lab.Put(103, lab.Guest{Kind: "qemu", Pool: "shop", Config: config{"smbios1": "uuid=x", "net0": "virtio=BC:24:11:00:01:03,bridge=front"}})
	s.address(100, "10.0.0.5")
	states := func() string {
		return s.one(`SELECT string_agg(vmid || ' ' || state, ', ' ORDER BY vmid) FROM guest_walls`)
	}
	rest := states()

	// Nobody can agree to what nobody has looked at.
	status, text, l := s.lists("root", "GET", ofProvider, "")
	if status != http.StatusOK || l.states() != "100 paused, 101 paused, 102 paused, 103 open, 120 paused" || l.Seen == "" || !strings.Contains(fmt.Sprint(l.of(100).Problems), "not looked") {
		t.Fatalf("right after the import: %d %q %s", status, l.states(), text)
	}
	if !l.of(100).Unseen || !l.of(120).Unseen || l.of(103).Unseen {
		t.Errorf("whom nobody has looked at yet: %+v", l.Guests)
	}
	if status, text, _ = s.lists("root", "PUT", ofProvider, `{"resume":true,"seen":"`+l.Seen+`"}`); status != http.StatusConflict || !strings.Contains(text, "NOT_LOOKED_YET") || states() != rest {
		t.Errorf("before the job has looked: %d %s, now %s", status, text, states())
	}

	if changes := s.round(); len(changes) != 0 || states() != rest {
		t.Fatalf("the job did %q, and the rows are %s", changes, states())
	}
	_, _, l = s.lists("root", "GET", ofProvider, "")
	if web, app, box := l.of(100), l.of(102), l.of(101); !strings.Contains(fmt.Sprint(web.Changes), "10.0.0.5") || !strings.Contains(fmt.Sprint(app.Changes), "may not send from 10.0.0.8/29") || len(box.Changes) != 0 || web.State != paused || !box.Blocked || web.Unseen || box.Unseen {
		t.Errorf("the list shows %+v", l.Guests)
	}
	if _, text, l := s.lists("root", "GET", "/api/v1/admin/vdcs/w/walls", ""); l.states() != "200 paused" {
		t.Errorf("the other vDC shows %s", text)
	}

	// Something else changes after the look.
	s.address(100, "10.0.0.7")
	s.round()
	for name, body := range map[string]string{"an old look": `{"resume":true,"seen":"` + l.Seen + `"}`, "no look": `{"resume":true}`} {
		status, text, again := s.lists("root", "PUT", ofProvider, body)
		if status != http.StatusConflict || !strings.Contains(text, "LOOK_FIRST") || again.Seen == l.Seen || !strings.Contains(fmt.Sprint(again.of(100).Changes), "10.0.0.7") || states() != rest {
			t.Errorf("%s: %d %s, now %s", name, status, text, states())
		}
	}
	s.person("admin", "acme", "role_tenant_admin", "global", "")
	_, _, l = s.lists("root", "GET", ofProvider, "")
	if status, _, _ = s.lists("admin", "PUT", ofProvider, `{"resume":true,"seen":"`+l.Seen+`"}`); status != http.StatusForbidden || states() != rest {
		t.Errorf("a tenant: %d, now %s", status, states())
	}

	if status, text, l = s.lists("root", "PUT", ofProvider, `{"resume":true,"seen":"`+l.Seen+`"}`); status != http.StatusOK {
		t.Fatalf("%d %s", status, text)
	}
	if got := states(); got != "100 held, 101 held, 102 held, 103 listed, 104 paused, 120 held, 200 paused" {
		t.Errorf("afterwards the rows are %s", got)
	}
	if len(s.lab.Changes()) != 0 {
		t.Error("the request itself changed something in Proxmox")
	}
	s.round()
	s.out("10.0.0.7", 100, lab.All)
	s.out("10.0.0.14", 102, lab.None)
	s.out("10.0.0.6", 120, lab.All)
	if got := s.one(`SELECT string_agg(concat_ws(' ', action, status, resource_id, jsonb_array_length(details->'guests')), ', ') FROM audit_logs WHERE action = 'walls.resume' AND status = 'success'`); got != "walls.resume success v 5" {
		t.Errorf("the audit log has %q", got)
	}
}

// While walls rest somebody may still make a guest. Then a guest that may use all
// that is free loses its address, and nothing else.
func TestPausedMakesRoom(t *testing.T) {
	s := standing(t)
	s.on(102)
	apitest.Exec(t, s.k, `UPDATE guest_walls SET state = 'paused', shown = NULL`, `UPDATE vdc_subnets SET gateway = '10.0.0.14' WHERE id = 's'`, gives("s", "c", "10.0.0.8", "BC:24:11:00:09:01", "NULL"))
	if err := Room(s.k, s.guest(102).Conn)(t.Context(), "s", "10.0.0.8", ipam.Card{MAC: "BC:24:11:00:09:01"}); err != nil {
		t.Fatal(err)
	}
	s.out("10.0.0.8", 102, lab.None)
	for _, from := range []string{"10.0.0.9", "10.0.0.7", "10.0.0.14"} {
		s.out(from, 102, lab.All) // also the gateway of now, which nobody has agreed to yet
	}
	s.out("10.0.0.1", 102, lab.None)
	if s.stored(102) != paused {
		t.Errorf("it is %s", s.stored(102))
	}
}
