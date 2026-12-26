package walls

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestMain(m *testing.M) {
	settling = time.Millisecond
	os.Exit(m.Run())
}

const (
	webMAC = "BC:24:11:00:01:00"
	boxMAC = "BC:24:11:00:01:01"
	appMAC = "BC:24:11:00:01:02"
)

// stage is a server with one cluster of two nodes. The tenant acme has the vDC
// shop with the network front, 10.0.0.0/28, and beta has the vDC other with back,
// 10.0.1.0/28. Of acme are the machine web (100) with an address in its
// configuration, the container box (101), and the machine app (102) that asks
// for a lease. 200 is a machine of beta.
type stage struct {
	*testing.T
	k   *api.Kit
	d   *desk
	lab *lab.Cluster
}

func standing(t *testing.T) *stage {
	t.Helper()
	k := apitest.New(t)
	if err := seed.Run(t.Context(), k.DB); err != nil {
		t.Fatal(err)
	}
	s := &stage{T: t, k: k, d: deskOf(k), lab: lab.New(t, "pve1", map[string]*lab.Vault{"vault": {}})}
	s.lab.AddNode("pve2")
	s.lab.Pools("shop", "other")
	s.lab.Firewall(true)
	apitest.Connect(t, k, "c", s.lab.URL, lab.Token)
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('beta', 'beta', 'Beta', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v', 'acme', 'c', 'Shop', 'shop', 'shop', 'z'), ('w', 'beta', 'c', 'Other', 'other', 'other', 'y')`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n1', 'v', 'pve1'), ('n2', 'v', 'pve2'), ('n3', 'w', 'pve1')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('n', 'v', 'front', 'Front', 1), ('m', 'w', 'back', 'Back', 2), ('o', 'v', 'bare', 'Bare', 3)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s', 'n', '10.0.0.0/28', '10.0.0.1'), ('r', 'm', '10.0.1.0/28', '10.0.1.1')`)
	s.lab.Put(100, lab.Guest{Kind: "qemu", Status: "running", Pool: "shop", Config: config{"name": "web", "smbios1": "uuid=web", "agent": "1", "net0": "virtio=" + webMAC + ",bridge=front,firewall=1", "ipconfig0": "ip=10.0.0.3/28,gw=10.0.0.1"}})
	s.lab.Put(101, lab.Guest{Kind: "lxc", Status: "running", Pool: "shop", Config: config{"hostname": "box", "net0": "name=eth0,bridge=front,firewall=1,hwaddr=" + boxMAC + ",ip=10.0.0.4/28,gw=10.0.0.1"}})
	s.lab.Put(102, lab.Guest{Kind: "qemu", Status: "running", Pool: "shop", Config: config{"name": "app", "smbios1": "uuid=app", "net0": "virtio=" + appMAC + ",bridge=front,firewall=1", "ipconfig0": "ip=dhcp"}})
	s.lab.Put(200, lab.Guest{Kind: "qemu", Status: "running", Pool: "other", Config: config{"name": "foreign", "smbios1": "uuid=foreign", "net0": "virtio=BC:24:11:00:02:00,bridge=back,firewall=1"}})
	Register(k)
	return s
}

// person makes a user with a role in a tenant, on one kind of place.
func (s *stage) person(user, tenant, role, scope, target string) {
	s.Helper()
	apitest.Exec(s.T, s.k,
		fmt.Sprintf(`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('%[1]s', '%[1]s@example.test', 'user', now(), now())`, user),
		fmt.Sprintf(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('%s', '%s', true, now())`, user, tenant),
		fmt.Sprintf(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('%[1]s', '%[1]s', '%[2]s', '%[3]s', nullif('%[4]s', ''), '%[5]s', now())`, user, role, scope, target, tenant))
}

func (s *stage) token(tenant string, connections principal.Connections, scopes ...string) string {
	s.Helper()
	_, secret, err := s.k.Tokens.Create(s.Context(), tenant, apitoken.Request{Name: strings.Join(scopes, " "), Scopes: scopes, Connections: connections, RateLimit: 100, WriteRateLimit: 100}, "root", "")
	if err != nil {
		s.Fatal(err)
	}
	return "Bearer " + secret
}

func (s *stage) path(vmid int) string {
	g := s.lab.Guest(vmid)
	return fmt.Sprintf("/api/v1/connections/c/guests/%s/%s/%d/walls", g.Kind, g.Node, vmid)
}

// reply is what a route answers.
type reply struct {
	status int
	text   string
	Data   answer
	Error  string
	Code   string
}

func (s *stage) ask(user, method, path, body string, headers ...string) (r reply) {
	s.Helper()
	w := apitest.Ask(s.T, s.k, user, method, path, body, headers...)
	r.status, r.text = w.Code, w.Body.String()
	_ = json.Unmarshal(w.Body.Bytes(), &r)
	return r
}

func (s *stage) get(vmid int) answer {
	s.Helper()
	r := s.ask("root", "GET", s.path(vmid), "")
	if r.status != http.StatusOK {
		s.Fatalf("the wall of %d: %d %s", vmid, r.status, r.text)
	}
	return r.Data
}

// who is somebody who asks.
type who struct {
	user, token string
	get, put    int    // for the machine web of acme
	text        string // in the answer, for a refusal
}

func TestWhoSeesWalls(t *testing.T) {
	s := standing(t)
	s.person("admin", "acme", "role_tenant_admin", "global", "")
	s.person("operator", "acme", "role_tenant_operator", "global", "")
	s.person("viewer", "acme", "role_tenant_viewer", "global", "")
	s.person("poolviewer", "acme", "role_tenant_viewer", "pool", "shop")
	s.person("otherpool", "acme", "role_tenant_viewer", "pool", "other")
	s.person("oneguest", "acme", "role_viewer", "vm", "c:pve1:qemu:100")
	s.person("anotherguest", "acme", "role_viewer", "vm", "c:pve1:lxc:101")
	s.person("nothing", "acme", "role_k8s_viewer", "global", "")
	s.person("neighbor", "beta", "role_tenant_admin", "global", "")
	s.person("provider", "default", "role_viewer", "global", "")
	s.person("vmadmin", "acme", "role_vm_admin", "vm", "c:pve1:qemu:100")
	everywhere := principal.Connections{All: true}
	const yes, no, none = http.StatusOK, http.StatusForbidden, http.StatusNotFound
	for name, tt := range map[string]who{
		"a tenant administrator":           {user: "admin", get: yes, put: yes},
		"an operator of the tenant":        {user: "operator", get: yes, put: no},
		"a viewer of the tenant":           {user: "viewer", get: yes, put: no},
		"a role for the pool of the vDC":   {user: "poolviewer", get: yes, put: no},
		"a role for another pool":          {user: "otherpool", get: no, put: no, text: "Permission denied: vm.view"},
		"a right on this guest":            {user: "oneguest", get: yes, put: no},
		"a right on another guest":         {user: "anotherguest", get: no, put: no, text: "Permission denied: vm.view"},
		"no right at all":                  {user: "nothing", get: no, put: no, text: "Permission denied: vm.view"},
		"another tenant":                   {user: "neighbor", get: none, put: none, text: "Guest not found"},
		"who runs this guest":              {user: "vmadmin", get: yes, put: yes},
		"a viewer of the provider":         {user: "provider", get: yes, put: no},
		"a super admin":                    {user: "root", get: yes, put: yes},
		"nobody":                           {get: http.StatusUnauthorized, put: http.StatusUnauthorized},
		"a token for walls":                {token: s.token("acme", everywhere, "walls:write"), get: yes, put: yes},
		"a token that reads guests":        {token: s.token("acme", everywhere, "vms:read"), get: yes, put: no},
		"a token for something else":       {token: s.token("acme", everywhere, "alerts:read"), get: no, put: no},
		"a token of another tenant":        {token: s.token("beta", everywhere, "walls:write"), get: none, put: none, text: "Guest not found"},
		"a token for another connection":   {token: s.token("default", principal.Connections{IDs: []string{"d"}}, "walls:write"), get: no, put: no},
		"a token of the provider for this": {token: s.token("default", principal.Connections{IDs: []string{"c"}}, "walls:write"), get: yes, put: yes},
	} {
		t.Run(name, func(t *testing.T) {
			var headers []string
			if tt.token != "" {
				headers = []string{"Authorization", tt.token}
			}
			r := s.ask(tt.user, "GET", s.path(100), "", headers...)
			if r.status != tt.get || !strings.Contains(r.text, tt.text) {
				t.Errorf("reading: %d %s, want %d %s", r.status, r.text, tt.get, tt.text)
			}
			if changes := s.lab.Changes(); len(changes) != 0 {
				t.Errorf("somebody who only looked changed something: %q", changes)
			}
			if r = s.ask(tt.user, "PUT", s.path(100), switchOn, headers...); r.status != tt.put {
				t.Errorf("changing: %d %s, want %d", r.status, r.text, tt.put)
			}
			if changes := s.lab.Changes(); (len(changes) != 0) != (tt.put == yes) {
				t.Errorf("this was changed: %q", changes)
			}
			if tt.put == yes {
				if r = s.put("root", 100, `{"spoofing":{"on":false}}`); r.status != yes {
					t.Fatalf("it does not go away: %d %s", r.status, r.text)
				}
				s.lab.Changes()
			}
		})
	}
}

// What the page shows of a guest without a wall is what a click would do.
func TestShow(t *testing.T) {
	s := standing(t)
	s.person("admin", "acme", "role_tenant_admin", "global", "")
	s.person("viewer", "acme", "role_tenant_viewer", "global", "")
	first := s.get(100)
	want := []string{"net0 may send only from 10.0.0.3.", "The firewall of the guest goes on. What comes in stays as open as it is.", "The filter for addresses goes on."}
	if fmt.Sprint(first.Changes) != fmt.Sprint(want) || len(first.Wakes) != 0 || len(first.Problems) != 0 || len(first.Seen) != 64 {
		t.Errorf("a click would do %+v, want %q", first, want)
	}
	if c := first.Cards; len(c) != 1 || c[0].Card != "net0" || c[0].Network != "front" || c[0].How != Open || !c[0].Filtered {
		t.Errorf("the cards are %+v", c)
	}
	if !first.MayChange || !first.MayOpen {
		t.Error("the provider may not change it")
	}
	for user, may := range map[string]bool{"admin": true, "viewer": false} {
		if a := s.ask(user, "GET", s.path(100), "").Data; a.MayChange != may || a.MayOpen {
			t.Errorf("%s may change it: %v, and open it: %v", user, a.MayChange, a.MayOpen)
		}
	}
	if s.get(100).Seen != first.Seen {
		t.Error("two looks at the same guest differ")
	}
	s.lab.Change(100, func(g *lab.Guest) { g.Config["ipconfig0"] = "ip=10.0.0.1/28" })
	second := s.get(100)
	if second.Seen == first.Seen || second.Changes[0] != "net0 may send only from the free addresses of 10.0.0.0/28." || !strings.Contains(fmt.Sprint(second.Problems), "10.0.0.1") {
		t.Errorf("with the address of the gateway: %+v", second)
	}
	s.lab.GuestSet(100, "ipfilter-net0", "by hand", "10.0.0.3")
	if a := s.get(100); !strings.Contains(fmt.Sprint(a.Problems), "ipfilter-net0") {
		t.Errorf("a list of somebody else: %+v", a)
	}

	// It may be on another node than the caller thinks.
	path := s.path(100)
	s.lab.Change(100, func(g *lab.Guest) { g.Node = "pve2" })
	if r := s.ask("root", "GET", path, ""); r.status != http.StatusOK || r.Data.Moved == nil || *r.Data.Moved != "pve2" {
		t.Errorf("on another node: %d %s", r.status, r.text)
	}
	s.lab.Drop(100)
	if r := s.ask("root", "GET", path, ""); r.status != http.StatusNotFound {
		t.Errorf("a guest that is gone: %d %s", r.status, r.text)
	}
}
