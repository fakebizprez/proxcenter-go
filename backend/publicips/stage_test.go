package publicips

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/backend/vdcadmin"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// stage is a provider with two clusters and two tenants. v1 and v3 belong to acme, v2
// to beta. ann, olga and vic have the roles of a tenant in acme, bob is the
// administrator of beta, and root is the provider.
//
// On c1, the nodes pve1 and pve2 have their own address on vmbr0. vmbr1 is for the
// public network, with the VNet pubnet for the VLAN 200. vmbr2 is only on pve1.
type stage struct {
	*testing.T
	*api.Kit
	lab *lab.Cluster
}

func newStage(t *testing.T) *stage {
	t.Helper()
	k := apitest.New(t)
	s := &stage{T: t, Kit: k, lab: lab.New(t, "pve1", nil)}
	Register(k)
	vdcadmin.Register(k)
	if err := seed.Run(t.Context(), k.DB); err != nil {
		t.Fatal(err)
	}
	s.lab.AddNode("pve2")
	s.lab.Firewall(true)
	for _, node := range []string{"pve1", "pve2"} {
		s.lab.Wire(node, object{"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2", "bridge_vlan_aware": 1}, object{"iface": "eno2", "type": "eth"})
	}
	s.lab.Wire("pve1", object{"iface": "vmbr2", "type": "bridge", "bridge_ports": "eno3"})
	s.zone("vlz", object{"type": "vlan", "bridge": "vmbr1"}, object{"pubnet": 200, "others": 300, "trunk": nil})
	s.zone("qiz", object{"type": "qinq", "bridge": "vmbr1", "tag": 500}, object{"inner": 7})
	s.zone("siz", object{"type": "simple"}, object{"routed": nil})
	s.zone("evz", object{"type": "evpn"}, object{"evnet": 10000})
	s.zone("vxz", object{"type": "vxlan"}, object{"vxnet": 10001})
	s.zone("onz", object{"type": "vlan", "bridge": "vmbr1", "nodes": "pve2"}, object{"onone": 900})
	s.lab.Settle()
	apitest.Connect(t, k, "c1", s.lab.URL, lab.Token)
	apitest.Connect(t, k, "c2", lab.New(t, "far1", nil).URL, lab.Token)
	s.exec(`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('beta', 'beta', 'Beta', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v1', 'acme', 'c1', 'Shop', 'shop', 'vdc-acme-shop'), ('v2', 'beta', 'c1', 'Two', 'two', 'vdc-beta-two'), ('v3', 'acme', 'c2', 'Lab', 'lab', 'vdc-acme-lab')`)
	s.lab.Pools("vdc-acme-shop", "vdc-beta-two")
	s.user("ann", "acme", "role_tenant_admin", "global", "")
	s.user("olga", "acme", "role_tenant_operator", "global", "")
	s.user("vic", "acme", "role_tenant_viewer", "global", "")
	s.user("bob", "beta", "role_tenant_admin", "global", "")
	return s
}

// zone puts a zone and its VNets aside, by name with the VLAN of each.
func (s *stage) zone(name string, fields, vnets object) {
	s.lab.Stage("zones", name, fields)
	for vnet, tag := range vnets {
		s.lab.Stage("vnets", vnet, object{"type": "vnet", "zone": name, "tag": tag})
	}
}

func (s *stage) exec(statements ...string) { s.Helper(); apitest.Exec(s.T, s.Kit, statements...) }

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

type reply struct {
	*httptest.ResponseRecorder
	body object // the data of an answer, or the whole refusal
}

func (r reply) text(key string) string { s, _ := r.body[key].(string); return s }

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
	if inner, ok := r.body["data"].(object); ok && r.Code < 400 {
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

const adminPools = "/admin/public-ip-pools"

// with is the settings of a pool that works, with some of them changed. One that is nil
// is left out.
func with(change object) object {
	out := object{"name": "Main", "connectionId": "c1", "network": "vmbr1", "vlan": 200, "cidr": "203.0.113.0/24", "gateway": "203.0.113.1", "first": "203.0.113.10", "last": "203.0.113.20"}
	for key, v := range change {
		if out[key] = v; v == nil {
			delete(out, key)
		}
	}
	return out
}

// pool makes one and lets v1 and v2 have some of its addresses.
func (s *stage) pool(change object) string {
	s.Helper()
	id := s.want(201, "root", "POST", adminPools, with(change)).text("id")
	for _, vdc := range []string{"v1", "v2"} {
		s.want(200, "root", "PUT", adminPools+"/"+id+"/grants/"+vdc, object{"most": 4})
	}
	return id
}

// saved changes a pool as somebody who has just read it.
func (s *stage) saved(id string, change object) reply {
	s.Helper()
	next := with(change)
	next["updatedAt"] = s.want(200, "root", "GET", adminPools+"/"+id, nil).body["updatedAt"]
	return s.ask("root", "PUT", adminPools+"/"+id, next)
}

func one[T any](s *stage, sql string, args ...any) T {
	s.Helper()
	var v T
	if err := s.DB.QueryRow(s.Context(), sql, args...).Scan(&v); err != nil {
		s.Fatalf("%s: %v", sql, err)
	}
	return v
}

// says reports whether a refusal has some words.
func (r reply) says(words string) bool {
	return words != "" && strings.Contains(strings.ToLower(r.text("error")), strings.ToLower(words))
}

func decode(t *testing.T, r reply, to any) {
	t.Helper()
	if err := json.Unmarshal(r.Body.Bytes(), to); err != nil {
		t.Fatal(err)
	}
}
