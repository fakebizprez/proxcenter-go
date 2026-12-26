package balancers

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// stage is a provider with the cluster c1 and two tenants. The vDC v1 belongs to acme
// and v2 to beta. ann, olga and vic have the roles of a tenant in acme, bob is the
// administrator of beta, and root is the provider.
//
// v1 has the network front, 10.0.0.0/24, where the machine 105 and the container 106
// are, and the network back, 10.0.9.0/24, where 107 is. v2 has theirs, also
// 10.0.0.0/24, with the machine 205. All of them are on the nodes pve1 and pve2, and
// vmbr1 is for public addresses.
type stage struct {
	*testing.T
	*api.Kit
	lab *lab.Cluster
}

const (
	webMAC   = "BC:24:11:00:01:05"
	backMAC  = "BC:24:11:00:01:07"
	otherMAC = "BC:24:11:00:02:05"
)

func newStage(t *testing.T) *stage {
	t.Helper()
	k := apitest.New(t)
	s := &stage{T: t, Kit: k, lab: lab.New(t, "pve1", nil)}
	Register(k)
	firewall.Register(k)
	publicips.Register(k)
	walls.Register(k)
	if err := seed.Run(t.Context(), k.DB); err != nil {
		t.Fatal(err)
	}
	s.lab.AddNode("pve2")
	s.lab.Firewall(true)
	for _, node := range []string{"pve1", "pve2"} {
		s.lab.Wire(node, object{"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2", "bridge_vlan_aware": 1}, object{"iface": "eno2", "type": "eth"})
	}
	s.lab.Stage("zones", "z1", object{"type": "vxlan"})
	s.lab.Stage("zones", "z2", object{"type": "vxlan"})
	apitest.Connect(t, k, "c1", s.lab.URL, lab.Token)
	s.exec(`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('beta', 'beta', 'Beta', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v1', 'acme', 'c1', 'Shop', 'shop', 'vdc-acme-shop', 'z1'), ('v2', 'beta', 'c1', 'Two', 'two', 'vdc-beta-two', 'z2')`)
	s.network("front", "v1", "10.0.0.0/24", 1)
	s.network("back", "v1", "10.0.9.0/24", 2)
	s.network("theirs", "v2", "10.0.0.0/24", 3)
	s.lab.Settle()
	s.lab.Pools("vdc-acme-shop", "vdc-beta-two")
	s.machine(105, "vdc-acme-shop", "front", webMAC)
	s.gives("front", "v1", "10.0.0.11", webMAC, 105)
	s.lab.Put(106, lab.Guest{Kind: "lxc", Pool: "vdc-acme-shop", Config: object{"hostname": "ct", "net0": "name=eth0,bridge=front,hwaddr=BC:24:11:00:01:06,ip=10.0.0.12/24"}})
	s.machine(107, "vdc-acme-shop", "back", backMAC)
	s.gives("back", "v1", "10.0.9.11", backMAC, 107)
	s.machine(205, "vdc-beta-two", "theirs", otherMAC)
	s.gives("theirs", "v2", "10.0.0.11", otherMAC, 205)
	s.user("ann", "acme", "role_tenant_admin", "global", "")
	s.user("olga", "acme", "role_tenant_operator", "global", "")
	s.user("vic", "acme", "role_tenant_viewer", "global", "")
	s.user("bob", "beta", "role_tenant_admin", "global", "")
	return s
}

func (s *stage) exec(statements ...string) { s.Helper(); apitest.Exec(s.T, s.Kit, statements...) }

// network makes a network whose addresses are managed. Its bridge has the same name.
func (s *stage) network(name, vdc, cidr string, tag int) {
	s.Helper()
	s.lab.Stage("vnets", name, object{"type": "vnet", "zone": map[string]string{"v1": "z1", "v2": "z2", "v3": "z3"}[vdc], "tag": tag})
	s.exec(fmt.Sprintf(`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('%s', '%s', '%[1]s', 'The %[1]s', %[3]d)`, name, vdc, tag),
		fmt.Sprintf(`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s-%s', '%[1]s', '%s', '%s')`, name, cidr, netip.MustParsePrefix(cidr).Addr().Next()))
}

// machine puts a machine with one card on a network.
func (s *stage) machine(vmid int, pool, bridge, mac string) {
	s.lab.Put(vmid, lab.Guest{Kind: "qemu", Pool: pool, Status: "running", Config: object{"name": fmt.Sprint("web-", vmid), "smbios1": fmt.Sprintf("uuid=00000000-0000-0000-0000-%012d", vmid), "net0": "virtio=" + mac + ",bridge=" + bridge + ",firewall=1"}})
}

// gives stores an address that ProxCenter gave out. The number 0 stands for no guest.
func (s *stage) gives(network, vdc, address, mac string, vmid int) {
	s.Helper()
	b := netip.MustParseAddr(address).As4()
	s.exec(fmt.Sprintf(`INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid) VALUES ('%s-%s', '%s', 's-%[1]s', '%[1]s', 'c1', '%[2]s', %[4]d, '%[5]s', nullif(%[6]d, 0))`,
		network, address, vdc, binary.BigEndian.Uint32(b[:]), mac, vmid))
}

// user makes somebody with one role, on everything of a tenant or on one part.
func (s *stage) user(id, tenant, role, scope, target string) {
	s.Helper()
	s.exec(`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('`+id+`', '`+id+`@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('`+id+`', '`+tenant+`', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('`+id+`', '`+id+`', '`+role+`', '`+scope+`', nullif('`+target+`', ''), '`+tenant+`', now())`)
}

// role makes a role with some permissions.
func (s *stage) role(id string, permissions ...string) {
	s.Helper()
	s.exec(`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('` + id + `', '` + id + `', false, now(), now())`)
	for _, p := range permissions {
		s.exec(`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('` + id + `', '` + p + `')`)
	}
}

// call is a request by a user, for a function that no route calls yet.
func (s *stage) call(user, tenant string) *api.Call {
	return &api.Call{Kit: s.Kit, W: httptest.NewRecorder(), R: httptest.NewRequestWithContext(s.Context(), "POST", "/", nil),
		Caller: principal.Principal{Kind: principal.Session, UserID: user, Tenant: tenant, Connections: principal.Connections{All: true}}}
}

// names returns the texts of a query, in order.
func (s *stage) names(sql string) (out []string) {
	s.Helper()
	rows, err := s.DB.Query(s.Context(), sql+" ORDER BY 1")
	if err == nil {
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
	}
	if err != nil {
		s.Fatalf("%s: %v", sql, err)
	}
	return out
}

type reply struct {
	*httptest.ResponseRecorder
	body object // the data of an answer, or the whole refusal
}

func (r reply) text(key string) string { t, _ := r.body[key].(string); return t }

func (s *stage) ask(user, method, path string, body any, headers ...string) reply {
	s.Helper()
	text, ok := body.(string)
	if !ok && body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			s.Fatal(err)
		}
		text = string(raw)
	}
	r := reply{apitest.Ask(s.T, s.Kit, user, method, "/api/v1"+path, text, headers...), nil}
	_ = json.Unmarshal(r.Body.Bytes(), &r.body)
	if inner, ok := r.body["data"].(object); ok {
		r.body = inner
	}
	return r
}

// want is ask for an answer that must have a status.
func (s *stage) want(status int, user, method, path string, body any, headers ...string) reply {
	s.Helper()
	r := s.ask(user, method, path, body, headers...)
	if r.Code != status {
		s.Fatalf("%s %s %s: %d %s, want %d", user, method, path, r.Code, r.Body, status)
	}
	return r
}

// trouble goes wrong with each call of a method whose path ends in something.
func trouble(method, end string, what *lab.Trouble) func(string, string, url.Values) *lab.Trouble {
	return func(m, path string, _ url.Values) *lab.Trouble {
		if m == method && strings.HasSuffix(path, end) {
			return what
		}
		return nil
	}
}

// sweep lets the next server start, which ends the runs of the one before.
func (s *stage) sweep() {
	s.Helper()
	k := apitest.Restart(s.T, s.Kit)
	Register(k)
	ctx, cancel := context.WithTimeout(s.Context(), 200*time.Millisecond)
	defer cancel()
	k8sruns.Of(k).Work(ctx)
}
