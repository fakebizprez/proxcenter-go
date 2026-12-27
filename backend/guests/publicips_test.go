package guests

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held/heldtest"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// street is a server with a cluster and a pool of public addresses. The machine web (100)
// and the container box (101) are in the vDC shop of acme, where ann is an administrator.
// web has the address 203.0.113.10. router (300) is the provider's own, and stands on the
// public network by itself.
type street struct {
	*testing.T
	*api.Kit
	lab *lab.Cluster

	mu    sync.Mutex
	asked []string
}

const (
	oldCard  = "virtio=BC:24:11:0A:00:77,bridge=vmbr1,tag=200,firewall=1"
	ownCard  = "virtio=BC:24:11:0A:00:99,bridge=vmbr1,tag=200"
	webCard  = "virtio=BC:24:11:00:01:00,bridge=front,firewall=1"
	onlyTook = `{"gateways": [{"card": "net0", "bridge": "front", "ip": "10.0.0.3/24", "gateway": "10.0.0.1"}]}`
)

func newStreet(t *testing.T) *street {
	s := &street{T: t, Kit: apitest.New(t), lab: lab.New(t, "pve1", nil)}
	if err := seed.Run(t.Context(), s.DB); err != nil {
		t.Fatal(err)
	}
	s.lab.AddNode("bare")
	s.lab.Pools("shop", "own")
	s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.asked = append(s.asked, method+" "+path)
		return nil
	}
	apitest.Connect(t, s.Kit, "c", s.lab.URL, lab.Token)
	apitest.Connect(t, s.Kit, "d", lab.New(t, "far1", nil).URL, lab.Token)
	apitest.Exec(t, s.Kit, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v', 'acme', 'c', 'Shop', 'shop', 'shop', 'z')`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n', 'v', 'pve1')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('vn', 'v', 'front', 'Front', 1)`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 'acme', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('ann', 'ann', 'role_tenant_admin', 'global', 'acme', now())`)
	Register(s.Kit)
	s.lab.Put(100, lab.Guest{Kind: "qemu", Status: "stopped", Pool: "shop", Config: object{"name": "web", "smbios1": "uuid=web", "net0": webCard, "ipconfig0": "ip=10.0.0.3/24", "net1": heldtest.Card, "ipconfig1": heldtest.Cloud}})
	s.lab.Put(101, lab.Guest{Kind: "lxc", Status: "stopped", Pool: "shop", Config: object{"hostname": "box", "net0": "name=eth0,bridge=front,firewall=1,hwaddr=BC:24:11:00:01:01,ip=10.0.0.4/24,gw=10.0.0.1"}})
	s.lab.Put(300, lab.Guest{Kind: "qemu", Status: "stopped", Pool: "own", Config: object{"name": "router", "smbios1": "uuid=router", "net0": ownCard, "ipconfig0": "ip=203.0.113.3/24"}})
	return s
}

// address makes the pool, and gives web its address.
func (s *street) address() {
	s.Helper()
	heldtest.Pool(s.T, s.Kit, "c")
	heldtest.Give(s.T, s.Kit, "c", "v", "qemu", 100, "web", onlyTook)
}

type said struct {
	status int
	text   string
	body   object
}

func (s *street) ask(user, method, path string, body any) said {
	s.Helper()
	raw, _ := json.Marshal(body)
	if body == nil {
		raw = nil
	}
	w := apitest.Ask(s.T, s.Kit, user, method, "/api/v1"+path, string(raw))
	out := said{status: w.Code, text: w.Body.String()}
	_ = json.Unmarshal(w.Body.Bytes(), &out.body)
	return out
}

// calls returns what the cluster was asked since the last time.
func (s *street) calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.asked
	s.asked = nil
	return out
}

func one(vmid int) string {
	return fmt.Sprintf("/connections/c/guests/%s/pve1/%d", map[bool]string{true: "lxc", false: "qemu"}[vmid == 101], vmid)
}

// A snapshot brings back the cards of its time. The public one passes only when the guest
// has exactly this card now, for the provider too.
func TestRollbackWithAddress(t *testing.T) {
	for name, tt := range map[string]struct {
		vmid    int    // web when 0
		then    object // the cards in the snapshot
		before  func(*street)
		refused string // a part of the refusal, "" when it passes
		tenant  bool   // only the tenant is refused, because of the networks it may use
	}{
		"the card it has":                    {then: object{"net0": webCard, "net1": heldtest.Card, "ipconfig1": heldtest.Cloud}},
		"from before it had one":             {then: object{"net0": webCard}},
		"the card of another time":           {then: object{"net0": webCard, "net1": oldCard, "ipconfig1": "ip=203.0.113.12/24"}, refused: "203.0.113.12"},
		"its card on another place":          {then: object{"net0": webCard, "net2": heldtest.Card, "ipconfig2": heldtest.Cloud}, refused: "203.0.113.10"},
		"a card without an address":          {then: object{"net0": webCard, "net1": oldCard}, refused: "net1"},
		"one that was taken off since":       {then: object{"net0": webCard, "net1": heldtest.Card, "ipconfig1": heldtest.Cloud}, before: func(s *street) { s.off() }, refused: "203.0.113.10"},
		"the address of a container":         {vmid: 101, then: object{"net0": "name=eth0,bridge=front,firewall=1,ip=10.0.0.4/24", "net1": heldtest.Box}, refused: "203.0.113.10"},
		"another network under its name":     {then: object{"net0": webCard, "net1": "virtio=BC:24:11:0A:00:55,bridge=secret,tag=7,firewall=1"}, refused: "net1", tenant: true},
		"another network for its card":       {then: object{"net0": webCard, "net1": "virtio=" + heldtest.MAC + ",bridge=secret,tag=7,firewall=1"}, refused: "net1", tenant: true},
		"its card without a firewall":        {then: object{"net0": webCard, "net1": strings.Replace(heldtest.Card, "firewall=1", "firewall=0", 1), "ipconfig1": heldtest.Cloud}, refused: "nothing holds net1"},
		"the router of the provider":         {vmid: 300, then: object{"net0": ownCard, "ipconfig0": "ip=203.0.113.4/24"}},
		"the router, with one that is taken": {vmid: 300, then: object{"net0": ownCard, "ipconfig0": "ip=203.0.113.10/24"}, refused: "203.0.113.10"},
		"the router, with a card from here":  {vmid: 300, then: object{"net0": heldtest.Card}, before: func(s *street) { s.off() }, refused: "net0"},
	} {
		for _, user := range []string{"ann", "root"} {
			if tt.vmid == 300 && user == "ann" {
				continue // it is not hers
			}
			t.Run(name+", "+user, func(t *testing.T) {
				s := newStreet(t)
				s.address()
				if tt.vmid == 0 {
					tt.vmid = 100
				}
				now := s.lab.Guest(tt.vmid).Config
				s.lab.Change(tt.vmid, func(g *lab.Guest) {
					then := object{"name": "then", "smbios1": now["smbios1"], "description": "snap"}
					for key, v := range tt.then {
						then[key] = v
					}
					g.Snapshots = append(g.Snapshots, lab.Snapshot{Name: "old", Config: then})
				})
				if tt.before != nil {
					tt.before(s)
				}
				s.lab.Changes()
				key := fmt.Sprintf("c:%s:pve1:%d", s.lab.Guest(tt.vmid).Kind, tt.vmid)
				r := s.ask(user, "POST", "/guests/"+url.PathEscape(key)+"/snapshots/old", nil)
				if tt.refused == "" || tt.tenant && user == "root" {
					if r.status != 200 || len(s.lab.Changes()) != 1 {
						t.Errorf("%d %s", r.status, r.text)
					}
					return
				}
				if tt.tenant {
					if r.status != 403 || !strings.Contains(r.text, tt.refused) || len(s.lab.Changes()) != 0 {
						t.Errorf("%d %s, want a refusal that names %s", r.status, r.text, tt.refused)
					}
					return
				}
				if r.status != 409 || r.body["code"] != "PUBLIC_ADDRESS" || !strings.Contains(r.text, tt.refused) || len(s.lab.Changes()) != 0 {
					t.Errorf("%d %s, want a refusal that names %s", r.status, r.text, tt.refused)
				}
			})
		}
	}
}

// off ends that web has the address, and leaves the card at it.
func (s *street) off() { apitest.Exec(s.T, s.Kit, `DELETE FROM public_ip_cards`) }

// A guest of a vDC with a public card that has no row here does not start, whoever asks.
// Everything else goes on as before, and without a pool nothing more is asked.
func TestStartWithForeignCard(t *testing.T) {
	stray := func(vmid int) func(*street) {
		return func(s *street) {
			s.address()
			s.lab.Change(vmid, func(g *lab.Guest) { g.Config["net3"] = oldCard })
		}
	}
	for name, tt := range map[string]struct {
		vmid    int
		before  func(*street)
		refused bool
	}{
		"its own card":                {100, (*street).address, false},
		"no public card":              {101, (*street).address, false},
		"a card without a row":        {101, stray(101), true},
		"one more than its own":       {100, stray(100), true},
		"one that was taken off here": {100, func(s *street) { s.address(); s.off() }, true},
		"the router of the provider":  {300, (*street).address, false},
	} {
		for _, user := range []string{"ann", "root"} {
			if tt.vmid == 300 && user == "ann" {
				continue
			}
			t.Run(name+", "+user, func(t *testing.T) {
				s := newStreet(t)
				tt.before(s)
				s.lab.Changes()
				for _, action := range []string{"start", "reboot", "resume"} {
					r := s.ask(user, "POST", one(tt.vmid)+"/"+action, nil)
					if tt.refused && (r.status != 409 || r.body["code"] != "PUBLIC_ADDRESS" || len(s.lab.Changes()) != 0) || !tt.refused && r.status != 200 {
						t.Errorf("%s: %d %s", action, r.status, r.text)
					}
				}
				if r := s.ask(user, "POST", one(tt.vmid)+"/stop", nil); r.status != 200 {
					t.Errorf("stop: %d %s", r.status, r.text)
				}
			})
		}
	}
	s := newStreet(t)
	s.lab.Change(100, func(g *lab.Guest) { g.Config["net3"] = oldCard })
	s.calls()
	if r := s.ask("root", "POST", one(100)+"/start", nil); r.status != 200 || fmt.Sprint(s.calls()) != "[POST /nodes/pve1/qemu/100/status/start]" {
		t.Errorf("without a pool: %d %s, after %q", r.status, r.text, s.calls())
	}
}

// Who has an address cannot become a template, because every copy would have it too.
func TestTemplateWithAddress(t *testing.T) {
	s := newStreet(t)
	s.address()
	for _, user := range []string{"ann", "root"} {
		s.lab.Changes()
		if r := s.ask(user, "POST", one(100)+"/template", nil); r.status != 409 || r.body["code"] != "PUBLIC_ADDRESS" || !strings.Contains(r.text, heldtest.Address) || len(s.lab.Changes()) != 0 {
			t.Errorf("%s: %d %s", user, r.status, r.text)
		}
	}
	s.calls()
	s.ask("root", "POST", one(300)+"/template", nil)
	if got := fmt.Sprint(s.calls()); got != "[POST /nodes/pve1/qemu/300/template]" { // which the stand-in does not know
		t.Errorf("for a guest without an address the cluster gets %s", got)
	}
}

// Deleting a guest gives nothing back, and says so.
func TestDeletionSaysWhatStillCosts(t *testing.T) {
	s := newStreet(t)
	s.address()
	r := s.ask("ann", "DELETE", one(100), nil)
	if r.status != 200 || r.body["publicAddress"] != heldtest.Address || !strings.Contains(fmt.Sprint(r.body["notice"]), "still costs") {
		t.Errorf("%d %s", r.status, r.text)
	}
	if n := s.count(`SELECT count(*) FROM public_ip_cards`); n != 1 {
		t.Errorf("the deletion took the card away: %d", n)
	}
	heard := func() bool {
		select {
		case <-held.Deleted(s.Kit):
			return true
		default:
			return false
		}
	}
	if !heard() {
		t.Error("the job of the addresses does not hear of it")
	}
	r = s.ask("ann", "DELETE", one(101), nil)
	if heard() {
		t.Error("the job hears of a guest without an address")
	}
	if _, there := r.body["publicAddress"]; r.status != 200 || there {
		t.Errorf("a guest without an address: %d %s", r.status, r.text)
	}
}

func (s *street) count(sql string) (n int) {
	s.Helper()
	if err := s.DB.QueryRow(s.Context(), sql).Scan(&n); err != nil {
		s.Fatal(err)
	}
	return n
}

// The card goes along to another node of the cluster, but only where its network is.
func TestMigrateWithAddress(t *testing.T) {
	s := newStreet(t)
	s.lab.AddNode("pve2")
	s.address()
	check := func(vmid int, target string) string {
		r := s.ask("root", "GET", one(vmid)+"/migrate/storage-check?target="+target, nil)
		if r.status != http.StatusOK {
			t.Fatalf("%d %s", r.status, r.text)
		}
		data := r.body["data"].(object)
		return fmt.Sprint(data["kind"], " ", data["reason"])
	}
	if got := check(100, "pve2"); got != "direct <nil>" {
		t.Errorf("a node with the network: %s", got)
	}
	if got := check(100, "bare"); got != "blocked public-network" {
		t.Errorf("a node without it: %s", got)
	}
	if got := check(300, "bare"); got != "direct <nil>" {
		t.Errorf("a guest without an address: %s", got)
	}
	s.lab.Changes()
	if r := s.ask("root", "POST", one(100)+"/migrate", object{"target": "bare"}); r.status != 409 || !strings.Contains(r.text, heldtest.Address) || !strings.Contains(r.text, "bare") || len(s.lab.Changes()) != 0 {
		t.Errorf("to a node without it: %d %s", r.status, r.text)
	}
	whole := s.lab.Trouble
	s.lab.Trouble = func(method, path string, form url.Values) *lab.Trouble {
		if method == "GET" && path == "/nodes/pve1/qemu/100/config" {
			return &lab.Trouble{Status: 500, Message: "no"}
		}
		return whole(method, path, form)
	}
	s.calls()
	if r := s.ask("root", "POST", one(100)+"/migrate", object{"target": "bare"}); r.status < 500 || strings.Contains(fmt.Sprint(s.calls()), "POST ") {
		t.Errorf("when nobody can say whether it may go there: %d %s", r.status, r.text)
	}
	s.lab.Trouble = whole
	s.calls()
	r := s.ask("root", "POST", one(100)+"/migrate", object{"target": "pve2"})
	if !strings.Contains(fmt.Sprint(s.calls()), "POST /nodes/pve1/qemu/100/migrate") { // which the stand-in does not know
		t.Errorf("to a node with it: %d %s", r.status, r.text)
	}
}

// An address belongs to one cluster, so nobody takes it to another one.
func TestLeavingWithAddress(t *testing.T) {
	s := newStreet(t)
	s.address()
	apitest.Exec(t, s.Kit, `UPDATE "Connection" SET "sshEnabled" = true, "sshKeyEnc" = 'x'`)
	body := object{"targetConnectionId": "d", "targetNode": "far1", "targetStorage": "disks", "targetBridge": "vmbr0"}
	r := s.ask("root", "POST", one(100)+"/remote-migrate/check", body)
	if issues := fmt.Sprint(r.body["issues"]); r.status != 200 || r.body["valid"] != false || !strings.Contains(issues, "PUBLIC_ADDRESS") || !strings.Contains(issues, heldtest.Address) {
		t.Errorf("the check says %d %s", r.status, r.text)
	}
	if r := s.ask("root", "POST", one(101)+"/remote-migrate/check", body); strings.Contains(r.text, "PUBLIC_ADDRESS") {
		t.Errorf("a guest without an address: %s", r.text)
	}
	s.lab.Changes()
	r = s.ask("root", "POST", one(100)+"/remote-migrate/handover", body)
	if r.status != 409 || r.body["code"] != "PUBLIC_ADDRESS" || !strings.Contains(r.text, heldtest.Address) || len(s.lab.Changes()) != 0 {
		t.Errorf("a move without a copy: %d %s", r.status, r.text)
	}
	r = s.ask("root", "POST", one(100)+"/remote-migrate/shared-storage", body)
	if r.status != 200 || r.body["eligible"] != false || !strings.Contains(fmt.Sprint(r.body["reasons"]), "PUBLIC_ADDRESS") {
		t.Errorf("the look before it: %d %s", r.status, r.text)
	}
}
