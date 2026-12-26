package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

type object = map[string]any

// border is a provider with two tenants on one cluster. v1 belongs to acme and v2 to beta,
// and each has one of everything that a virtual datacenter can have. v3 is acme's on
// another cluster.
type border struct {
	*testing.T
	k       *api.Kit
	cluster *lab.Cluster
	tokens  map[string]string
	ip      map[string]string // of each vDC
	zone    map[string]string
	pool    string
	dns     string
}

// ask sends a request as a user, as the token with that name, or as nobody.
func (s *border) ask(who, method, path string, body any) *httptest.ResponseRecorder {
	s.Helper()
	text := ""
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			s.Fatal(err)
		}
		text = string(raw)
	}
	if secret, is := s.tokens[who]; is {
		return apitest.Ask(s.T, s.k, "", method, "/api/v1"+path, text, "Authorization", "Bearer "+secret)
	}
	return apitest.Ask(s.T, s.k, who, method, "/api/v1"+path, text)
}

func (s *border) want(status int, who, method, path string, body any) object {
	s.Helper()
	w := s.ask(who, method, path, body)
	if w.Code != status {
		s.Fatalf("%s %s %s: %d %s", who, method, path, w.Code, w.Body)
	}
	var out object
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if inner, ok := out["data"].(object); ok {
		return inner
	}
	return out
}

// said is a whole answer, to compare two.
func said(w *httptest.ResponseRecorder) string {
	return fmt.Sprintf("%d %s", w.Code, strings.TrimSpace(w.Body.String()))
}

func newBorder(t *testing.T) *border {
	marked.Every, publicips.Taking = time.Millisecond, time.Millisecond
	env := map[string]string{"APP_SECRET": "unit-secret", "NEXTAUTH_SECRET": "unit-secret", "PROXCENTER_DATA_DIR": t.TempDir(), "NEXTAUTH_URL": "https://panel.provider.com"}
	db := pgtest.New(t)
	server, err := New(Config{Getenv: func(k string) string { return env[k] }}, db, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Run(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	k := server.Kit()
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	c := lab.New(t, "pvesecret1", nil)
	s := &border{T: t, k: k, cluster: c, tokens: map[string]string{}, ip: map[string]string{}, zone: map[string]string{}}
	c.AddNode("pvesecret2")
	c.Firewall(true)
	for i, net := range []string{"front", "back"} {
		c.Wire(fmt.Sprint("pvesecret", i+1), object{"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2", "bridge_vlan_aware": 1})
		c.Stage("zones", fmt.Sprint("z", i+1), object{"type": "vxlan"})
		c.Stage("vnets", net, object{"type": "vnet", "zone": fmt.Sprint("z", i+1), "tag": i + 1})
	}
	c.Settle()
	c.Pools("p-acme", "p-beta", "p-lab", "pxc-balancers")
	c.Storage("local", object{"type": "dir", "path": "/var/lib/vz", "content": "import,snippets"})
	for vmid, g := range map[int][3]string{105: {"p-acme", "acmesecret-web", "front"}, 107: {"p-acme", "acmeother-web", "front"}, 106: {"p-beta", "beta-web", "back"}} {
		c.Put(vmid, lab.Guest{Kind: "qemu", Node: "pvesecret1", Pool: g[0], Status: "running", Config: object{"name": g[1], "smbios1": fmt.Sprintf("uuid=00000000-0000-4000-8000-000000000%d", vmid), "cores": 1, "memory": 512,
			"net0": fmt.Sprintf("virtio=BC:24:11:00:01:%02d,bridge=%s,firewall=1", vmid-100, g[2]), "scsi0": fmt.Sprintf("disks:vm-%d-disk-0,size=4G", vmid)}})
	}
	apitest.Connect(t, k, "c1", c.URL, lab.Token)
	apitest.Connect(t, k, "c2", lab.New(t, "far", nil).URL, lab.Token)
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'AcmeSecretCorp', 'iaas', now(), now()), ('beta', 'beta', 'Beta', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name, updated_at) VALUES ('v1', 'acme', 'c1', 'AcmeSecretShop', 'shop', 'p-acme', 'z1', now()), ('v2', 'beta', 'c1', 'Two', 'two', 'p-beta', 'z2', now()), ('v3', 'acme', 'c2', 'Lab', 'lab', 'p-lab', 'z3', now())`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) SELECT v.id || n, v.id, n FROM vdcs v, unnest(ARRAY['pvesecret1', 'pvesecret2']) n`,
		`INSERT INTO vdc_storages (id, vdc_id, storage_id) SELECT v.id || 's', v.id, 'disks' FROM vdcs v`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('front', 'v1', 'front', 'AcmeSecretNet', 1), ('back', 'v2', 'back', 'Back', 2)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s-front', 'front', '10.77.0.0/24', '10.77.0.1'), ('s-back', 'back', '10.88.0.0/24', '10.88.0.1')`,
		`INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid) VALUES ('i', 'v1', 's-front', 'front', 'c1', '10.77.0.11', 1, 'BC:24:11:00:01:05', 105), ('j', 'v2', 's-back', 'back', 'c1', '10.88.0.11', 2, 'BC:24:11:00:01:06', 106)`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('clerk', 'clerk', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('clerk', 'vm.view'), ('clerk', 'connection.view')`)
	// super is a super administrator who is in beta at the moment, and clerk works for the
	// provider with hardly a right.
	for id, u := range map[string][4]string{
		"root": {"default", "role_super_admin", "global", ""}, "clerk": {"default", "clerk", "global", ""}, "super": {"beta", "role_super_admin", "global", ""},
		"ann": {"acme", "role_tenant_admin", "global", ""}, "vic": {"acme", "role_tenant_viewer", "global", ""}, "lab": {"acme", "role_tenant_admin", "pool", "p-lab"}, "one": {"acme", "role_tenant_admin", "vm", "c1:pvesecret1:qemu:107"},
		"bob": {"beta", "role_tenant_admin", "global", ""},
	} {
		in := u[0]
		if id == "super" {
			in = "default"
		}
		apitest.Exec(t, k, fmt.Sprintf(`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('%s', '%[1]s@example.test', 'user', now(), now())`, id),
			fmt.Sprintf(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('%s', '%s', true, now())`, id, u[0]),
			fmt.Sprintf(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('%s', '%[1]s', '%s', '%s', nullif('%s', ''), '%s', now())`, id, u[1], u[2], u[3], in))
	}
	apitest.Exec(t, k, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('super', 'default', false, now())`)
	for i, node := range []string{"pvesecret1", "pvesecret2"} {
		vmid := 9000 + i
		c.Put(vmid, lab.Guest{Kind: "qemu", Node: node, Pool: "pxc-balancers", Inside: &lab.Inside{Sealed: true}, Config: object{"name": "pxc-balancer-template", "template": 1, "smbios1": fmt.Sprint("uuid=t", vmid), "agent": "enabled=1", "scsi0": "disks:base-0-disk-0,size=8G", "ide2": "disks:vm-0-cloudinit,media=cdrom"}})
		apitest.Exec(t, k, fmt.Sprintf(`INSERT INTO balancer_templates (id, connection_id, node, vmid, name, ours, uuid, state, made_at, created_at) VALUES ('%s', 'c1', '%[1]s', %d, 'x', true, 't%[2]d', 'ready', now(), now())`, node, vmid))
	}
	s.want(200, "root", "PUT", "/admin/balancer-platforms/c1", object{"offered": true, "nodes": []string{"pvesecret1", "pvesecret2"}, "storage": "disks", "images": "local", "snippets": "local", "pool": "pxc-balancers", "firstNumber": 9000, "most": 3, "network": object{"bridge": "vmbr0"}})
	s.pool, _ = s.want(201, "root", "POST", "/admin/public-ip-pools", object{"name": "Main", "connectionId": "c1", "network": "vmbr1", "vlan": 200, "cidr": "203.0.113.0/24", "gateway": "203.0.113.1", "first": "203.0.113.10", "last": "203.0.113.20"})["id"].(string)
	names := dnstest.New(t)
	s.dns, _ = s.want(201, "root", "POST", "/admin/dns-servers", object{"name": "Main", "apiUrl": names.URL, "apiKey": names.Key, "nameServers": []string{"ns1.provider.com"}, "soa": object{"contact": "hostmaster@provider.com"}, "parents": []string{"cust.net"}, "reverseZones": []string{"113.0.203.in-addr.arpa"}})["id"].(string)
	names.Put("113.0.203.in-addr.arpa", "")
	k8stest.New(t).Register(t, k, "k1")
	apitest.Exec(t, k,
		`INSERT INTO backup_targets (id, tenant_id, name, endpoint, bucket, access_key, secret_key_enc, updated_at) VALUES ('store', 'default', 'store', '127.0.0.1:9', 'bucketsecret', 'key', 'x', now())`,
		`INSERT INTO database_platforms (id, cluster_id, name, storage_class, target_id, versions, instances, days, keep_days, lets_addresses, lets_networks, nat_addresses, created_at, updated_at) VALUES ('p', 'k1', 'Main', 'classsecret', 'store', '{17,18}', '{1,3}', 7, 14, true, true, '{192.0.2.10}', now(), now())`,
		`INSERT INTO database_sizes VALUES ('p', 'small', 1, 2048)`,
		`INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, updated_by, updated_at) VALUES ('d', 'default', 'k1', 'databases', 'installed', '{"range": "10.0.0.64/28"}', 'root', now())`,
		`INSERT INTO tenant_cost_settings (tenant_id, shown, since, updated_at, updated_by) VALUES ('acme', true, '2020-01', now(), 'root'), ('beta', true, '2020-01', now(), 'root')`)
	for _, v := range []struct{ id, tenant, user, net string }{{"v1", "acme", "ann", "front"}, {"v2", "beta", "bob", "back"}} {
		word := wordOf[v.id]
		s.want(200, "root", "PUT", "/admin/public-ip-pools/"+s.pool+"/grants/"+v.id, object{"most": 4})
		s.ip[v.id], _ = s.want(201, v.user, "POST", "/vdcs/"+v.id+"/public-ips", object{"pool": s.pool, "note": word + "-note"})["id"].(string)
		s.want(200, "root", "PUT", "/admin/dns-servers/"+s.dns+"/grants/"+v.id, object{"most": 5, "parents": []string{"cust.net"}})
		s.zone[v.id], _ = s.want(201, v.user, "POST", "/vdcs/"+v.id+"/dns/zones", object{"name": word + ".cust.net"})["id"].(string)
		with := strings.NewReplacer("$vdc", v.id, "$tenant", v.tenant, "$word", word, "$net", v.net, "$last", v.id[1:])
		for _, sql := range []string{
			`INSERT INTO balancer_certificates (id, vdc_id, name, chain, key_enc, names, ends_at, created_at, updated_at) VALUES ('cert-$vdc', '$vdc', '$word-cert', 'x', 'x', '{$word.example}', now() + interval '90 days', now(), now())`,
			`INSERT INTO balancers (id, vdc_id, network_id, public_ip_id, name, note, size, machines, listeners, state, served_at, checked_at, created_at, updated_at) VALUES ('bal-$vdc', '$vdc', '$net', 'pip-$vdc', '$word-lb', '', 'small', 1, '[]', 'serving', now(), now(), now(), now())`,
			`INSERT INTO database_grants VALUES ('p', '$vdc', 5, 40, 100000, 1000)`,
			`INSERT INTO databases (id, vdc_id, tenant_id, platform_id, cluster_id, namespace, name, object, image, size, vcpus, memory_mb, storage_gb, storage_class, instances, address, created_at, ready_at) VALUES ('db-$vdc', '$vdc', '$tenant', 'p', 'k1', 'pxc-db-$vdc', '$word-db', 'dbo-$vdc', 'x', 'small', 1, 2048, 20, 'classsecret', 1, '10.0.0.7$last', now(), now())`,
			`INSERT INTO vdc_budgets (vdc_id, amount, currency, updated_at) VALUES ('$vdc', 10, 'EUR', now())`,
		} {
			apitest.Exec(t, k, with.Replace(sql))
		}
	}
	every := []string{"costs:read", "publicips:read", "publicips:write", "balancers:read", "balancers:write", "dns:read", "dns:write", "databases:read", "databases:write", "walls:write", "vms:read", "vms:write"}
	token := func(name, tenant, maker string, connections []string, scopes ...string) {
		_, secret, err := k.Tokens.Create(t.Context(), tenant, apitoken.Request{Name: name, Scopes: scopes, Connections: principal.Connections{All: connections == nil, IDs: connections}, RateLimit: 100000, WriteRateLimit: 100000}, maker, "")
		if err != nil {
			t.Fatal(name, err)
		}
		s.tokens[name] = secret
	}
	token("token of beta", "beta", "bob", nil, every...)
	token("token of acme", "acme", "ann", nil, every...)
	token("token of acme for c2", "acme", "ann", []string{"c2"}, every...)
	token("token of the provider", "default", "root", nil, every...)
	for _, scope := range every {
		token(scope, "acme", "ann", nil, scope)
	}
	return s
}

// wordOf is what the things of a vDC are called.
var wordOf = map[string]string{"v1": "acmesecret", "v2": "beta"}

// addressOf is the public address of a vDC. The first who asks gets the lowest one.
var addressOf = map[string]string{"v1": "203.0.113.10", "v2": "203.0.113.11"}

// request is one that a tenant can send. scope is the part of the scopes of tokens that lets
// one send it, or empty where none does.
type request struct {
	method, path string
	body         any
	scope        string
}

// requests are all that go to a vDC, with the ids of the things of one. Of “none” no thing
// exists. A route that is new belongs in here.
func (s *border) requests(vdc, of string) []request {
	at := "/vdcs/" + vdc
	vmid, net, ip, zone := 999, "none", "none", "none"
	switch of {
	case "v1":
		vmid, net, ip, zone = 105, "front", s.ip[of], s.zone[of]
	case "v2":
		vmid, net, ip, zone = 106, "back", s.ip[of], s.zone[of]
	}
	name, reverse := wordOf[of], at+"/dns/reverse/"+cmp.Or(addressOf[of], "203.0.113.19")
	address, balancer, certificate, zoneAt, database := at+"/public-ips/"+ip, at+"/balancers/bal-"+of, at+"/balancer-certificates/cert-"+of, at+"/dns/zones/"+zone, at+"/databases/db-"+of
	fresh := object{"platform": "p", "name": "fresh", "version": "18", "size": "small", "storageGb": 20, "instances": 1, "allowed": object{"addresses": []string{ip}, "networks": []string{net}}}
	again := object{"platform": "p", "name": "again", "version": "18", "size": "small", "storageGb": 20, "instances": 1, "from": object{"database": "db-" + of}}
	return []request{
		{"GET", at + "/public-ips", nil, "publicips"},
		{"POST", at + "/public-ips", object{"pool": "none"}, "publicips"},
		{"GET", address, nil, "publicips"},
		{"PUT", address, object{"note": "x"}, "publicips"},
		{"DELETE", address, nil, "publicips"},
		{"GET", address + "/plan?type=qemu&way=public&vmid=" + fmt.Sprint(vmid), nil, "publicips"},
		{"POST", address + "/attach", object{"type": "qemu", "vmid": vmid, "way": "public"}, "publicips"},
		{"POST", address + "/detach", nil, "publicips"},
		{"GET", at + "/balancers", nil, "balancers"},
		{"POST", at + "/balancers", object{"name": "n", "networkId": net, "publicAddressId": ip, "machines": 1, "size": "small", "listeners": []object{}}, "balancers"},
		{"GET", balancer, nil, "balancers"},
		{"GET", balancer + "/health", nil, "balancers"},
		{"PUT", balancer, object{"version": 1, "note": "changed"}, "balancers"},
		{"DELETE", balancer + "?name=" + name + "-lb", nil, "balancers"},
		{"POST", balancer + "/continue", nil, "balancers"},
		{"POST", balancer + "/renew", object{}, "balancers"},
		{"GET", at + "/balancer-certificates", nil, "balancers"},
		{"POST", at + "/balancer-certificates", object{"name": "n", "certificate": "x", "privateKey": "x"}, "balancers"},
		{"PUT", certificate, object{"name": "changed"}, "balancers"},
		{"DELETE", certificate, nil, "balancers"},
		{"GET", at + "/dns/zones", nil, "dns"},
		{"POST", at + "/dns/zones", object{"name": "example.org"}, "dns"},
		{"GET", zoneAt, nil, "dns"},
		{"POST", zoneAt + "/look", nil, "dns"},
		{"POST", zoneAt + "/prove", nil, "dns"},
		{"GET", zoneAt + "/file", nil, "dns"},
		{"GET", zoneAt + "/records", nil, "dns"},
		{"GET", zoneAt + "/records/A/www", nil, "dns"},
		{"PUT", zoneAt + "/records/A/www", object{"records": []string{"50.0.0.1"}, "seen": "x"}, "dns"},
		{"DELETE", zoneAt + "/records/A/www?seen=x", nil, "dns"},
		{"DELETE", zoneAt + "?name=" + name + ".cust.net", nil, "dns"},
		{"GET", reverse, nil, "dns"},
		{"PUT", reverse, object{"name": "www.example.org", "seen": "x"}, "dns"},
		{"DELETE", reverse + "?seen=x", nil, "dns"},
		{"GET", at + "/databases", nil, "databases"},
		{"POST", at + "/databases", fresh, "databases"},
		{"POST", at + "/databases", again, "databases"},
		{"GET", database, nil, "databases"},
		{"GET", database + "?storageGb=30", nil, "databases"},
		{"PATCH", database, object{"allowed": object{"addresses": []string{}, "networks": []string{net}}}, "databases"},
		{"POST", database + "/continue", nil, "databases"},
		{"GET", database + "/backups", nil, "databases"},
		{"POST", database + "/backups", nil, "databases"},
		{"DELETE", database + "/backups?name=" + name + "-db", nil, "databases"},
		{"POST", database + "/password/show", nil, "databases"},
		{"POST", database + "/password/reset", nil, "databases"},
		{"DELETE", database + "?name=" + name + "-db", nil, "databases"},
		{"GET", at + "/costs", nil, "costs"},
		{"GET", at + "/costs/export", nil, "costs"},
		{"PUT", at + "/costs/budget", object{"amount": 5}, ""},
		{"GET", at + "/walls", nil, ""},
	}
}

var param = regexp.MustCompile(`\{[^}]+\}`)

// matches reports whether a request goes to a route.
func (r request) matches(route string) bool {
	method, path, _ := strings.Cut(route, " ")
	sent, _, _ := strings.Cut(r.path, "?")
	parts := strings.Split(strings.TrimPrefix(path, "/api/v1"), "/")
	given := strings.Split(sent, "/")
	if r.method != method || len(parts) != len(given) {
		return false
	}
	for i, part := range parts {
		if !param.MatchString(part) && given[i] != part {
			return false
		}
	}
	return true
}

// TestBorders asks every route that a virtual datacenter has got since the rewrite, and
// every one of the provider, as everybody who may not. What somebody else has gets the
// answer of what does not exist.
func TestBorders(t *testing.T) {
	s := newBorder(t)
	word := regexp.MustCompile(`(?i)acmesecret|acmeother|classsecret|bucketsecret|10\.77\.0|p-acme|vm-105|pxc-balancer`)

	t.Run("no route is left out", func(t *testing.T) {
		all := s.requests("v1", "v1")
		for _, route := range s.k.Routes() {
			if _, path, _ := strings.Cut(route, " "); !strings.HasPrefix(path, "/api/v1/vdcs/{id}") || recorded.MatchString(path) {
				continue
			}
			if !slices.ContainsFunc(all, func(r request) bool { return r.matches(route) }) {
				t.Errorf("%s is not asked here. Add it to requests", route)
			}
		}
	})

	t.Run("a vDC of somebody else", func(t *testing.T) {
		none := s.requests("none", "v1")
		for i, r := range s.requests("v1", "v1") {
			for _, who := range []string{"", "bob", "super", "clerk", "lab", "one", "vic", "token of beta", "token of acme for c2"} {
				if who == "vic" && (r.method == "GET" || strings.HasSuffix(r.path, "/look")) || who == "one" && strings.HasSuffix(r.path, "/walls") {
					continue // they may read it
				}
				w := s.ask(who, r.method, r.path, r.body)
				if w.Code != 401 && w.Code != 403 && w.Code != 404 || who != "vic" && word.MatchString(w.Body.String()) {
					t.Errorf("%s: %s %s: %.300s", who, r.method, r.path, said(w))
				}
				if who == "bob" || who == "super" || who == "token of beta" {
					if n := s.ask(who, none[i].method, none[i].path, none[i].body); said(n) != said(w) {
						t.Errorf("%s: %s %s: %.200s, and where there is none: %.200s", who, r.method, r.path, said(w), said(n))
					}
				}
			}
			for name := range s.tokens {
				scope, mode, one := strings.Cut(name, ":")
				if !one || scope == r.scope && (mode == "write" || r.method == "GET") {
					continue
				}
				if w := s.ask(name, r.method, r.path, r.body); w.Code != 401 && w.Code != 403 {
					t.Errorf("a token with %s: %s %s: %.200s", name, r.method, r.path, said(w))
				}
			}
		}
	})

	t.Run("things of somebody else below one's own", func(t *testing.T) {
		mine, none := s.requests("v2", "v2"), s.requests("v2", "none")
		for i, r := range s.requests("v2", "v1") {
			if r.path == mine[i].path && fmt.Sprint(r.body) == fmt.Sprint(mine[i].body) {
				continue // it names nothing
			}
			for _, who := range []string{"bob", "super", "token of beta", "root"} {
				w, n := s.ask(who, r.method, r.path, r.body), s.ask(who, none[i].method, none[i].path, none[i].body)
				if w.Code < 400 || said(w) != said(n) {
					t.Errorf("%s: %s %s: %.250s, and where there is none: %.250s", who, r.method, r.path, said(w), said(n))
				}
			}
		}
	})

	t.Run("routes of the provider", func(t *testing.T) {
		values := strings.NewReplacer("{id}", "v2", "{connection}", "c1", "{vdcId}", "v2", "{vdc}", "v2", "{balancer}", "bal-v1", "{database}", "db-v1", "{ipId}", s.ip["v1"], "{tenantId}", "beta", "{month}", "2026-01")
		asked := 0
		for _, route := range s.k.Routes() {
			method, path, _ := strings.Cut(route, " ")
			if !strings.HasPrefix(path, "/api/v1/admin/") || strings.HasPrefix(path, "/api/v1/admin/sessions") || strings.HasPrefix(path, "/api/v1/admin/users") {
				continue // those of Node about people are also for administrators of a tenant
			}
			var body any
			if method != "GET" && method != "DELETE" {
				body = object{}
			}
			path = param.ReplaceAllString(values.Replace(strings.TrimPrefix(path, "/api/v1")), "x")
			for _, who := range []string{"", "ann", "bob", "vic", "clerk", "super", "token of acme"} {
				asked++
				if w := s.ask(who, method, path, body); w.Code != 401 && w.Code != 403 && w.Code != 405 || word.MatchString(w.Body.String()) {
					t.Errorf("%s: %s %s: %.300s", who, method, path, said(w))
				}
			}
		}
		if asked < 300 {
			t.Errorf("only %d were asked", asked)
		}
	})

	t.Run("nothing in all that can be read", func(t *testing.T) {
		values := map[string]string{"{id}": "c1 v1 v2", "{node}": "pvesecret1", "{type}": "qemu", "{vmid}": "105", "{connectionId}": "c1", "{vmType}": "qemu", "{vnet}": "front", "{storage}": "disks",
			"{balancer}": "bal-v1", "{ipId}": s.ip["v1"], "{database}": "db-v1", "{zoneId}": s.zone["v1"], "{address}": addressOf["v1"]}
		read := 0
		for _, route := range s.k.ReadRoutes() {
			if strings.HasSuffix(route, "/stream") || strings.HasSuffix(route, "/live") {
				continue
			}
			paths := []string{route}
			for _, name := range param.FindAllString(route, -1) {
				var next []string
				for _, path := range paths {
					for _, value := range strings.Fields(cmp.Or(values[name], "x")) {
						next = append(next, strings.Replace(path, name, value, 1))
					}
				}
				paths = next
			}
			for _, path := range paths {
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second) // some answers go on for ever
				r := httptest.NewRequestWithContext(ctx, "GET", path+"?connectionId=c1&type=vm", nil)
				r.AddCookie(apitest.SignIn(t, s.k, "bob"))
				w := httptest.NewRecorder()
				s.k.Answer(w, r)
				cancel()
				if w.Code == http.StatusOK {
					read++
				}
				if found := word.FindString(w.Body.String()); found != "" {
					t.Errorf("another tenant reads %q at %s: %.250s", found, path, said(w))
				}
			}
		}
		if read < 60 {
			t.Errorf("only %d could be read", read)
		}
	})

	t.Run("what the provider does", func(t *testing.T) {
		zone := "/vdcs/v1/dns/zones/" + s.zone["v1"]
		seen := s.want(200, "root", "GET", zone+"/records/A/www", nil)["seen"]
		for _, r := range []request{
			{"POST", "/vdcs/v1/public-ips", object{"pool": s.pool}, ""},
			{"PUT", "/vdcs/v1/public-ips/" + s.ip["v1"], object{"note": "by the provider"}, ""},
			{"DELETE", "/vdcs/v1/public-ips/" + s.ip["v1"], nil, ""},
			{"PUT", zone + "/records/A/www", object{"records": []string{"50.0.0.1"}, "ttl": 300, "seen": seen}, ""},
			{"DELETE", zone + "?name=acmesecret.cust.net", nil, ""},
			{"PUT", "/vdcs/v1/balancers/bal-v1", object{"version": 1, "note": "by the provider"}, ""},
			{"PUT", "/vdcs/v1/balancer-certificates/cert-v1", object{"name": "renamed"}, ""},
			{"DELETE", "/vdcs/v1/balancer-certificates/cert-v1", nil, ""},
		} {
			apitest.Exec(t, s.k, `DELETE FROM audit_logs`)
			if w := s.ask("root", r.method, r.path, r.body); w.Code >= 400 {
				t.Errorf("%s %s: %s", r.method, r.path, said(w))
			}
			var logs string
			if err := s.k.DB.QueryRow(t.Context(), `SELECT coalesce(string_agg(tenant_id || ' ' || status, ', ' ORDER BY tenant_id), '') FROM audit_logs`).Scan(&logs); err != nil || logs != "acme success, default success" {
				t.Errorf("%s %s is in the logs %q, %v", r.method, r.path, logs, err)
			}
		}
	})

	// Last, because the cluster stays away.
	t.Run("a cluster in trouble", func(t *testing.T) {
		host := regexp.MustCompile(`pvesecret|127\.0\.0\.1`)
		listeners := []object{{"port": 80, "protocol": "http", "sources": []string{"0.0.0.0/0"}, "targets": []object{{"vmid": 106, "port": 80}}}}
		wall := "/connections/c1/guests/qemu/pvesecret1/106/walls"
		all := append(s.requests("v2", "v2"),
			request{"POST", "/vdcs/v2/balancers", object{"name": "n", "networkId": "back", "publicAddressId": s.ip["v2"], "machines": 1, "size": "small", "listeners": listeners}, ""},
			request{"PUT", "/vdcs/v2/balancers/bal-v2", object{"version": 1, "listeners": listeners}, ""},
			request{"GET", wall, nil, ""}, request{"PUT", wall, object{"spoofing": object{"on": true}}, ""})
		all = slices.DeleteFunc(all, func(r request) bool { return r.method == "DELETE" })
		look := func(what string) {
			for _, r := range all {
				if w := s.ask("bob", r.method, r.path, r.body); w.Code >= 400 && host.MatchString(w.Body.String()) {
					t.Errorf("%s: %s %s: %.260s", what, r.method, r.path, said(w))
				}
			}
		}
		for what, trouble := range map[string]lab.Trouble{"an error": {Status: 500, Message: "hostname lookup 'pvesecret2' failed"}, "no route": {Status: 595, Message: "No route to host pvesecret1"}} {
			for _, only := range []string{"/cluster/resources", "/nodes/pvesecret1"} {
				s.cluster.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
					if strings.HasPrefix(path, only) {
						return &trouble
					}
					return nil
				}
				look(what + " at " + only)
			}
		}
		s.cluster.Trouble = nil
		apitest.Exec(t, s.k, `UPDATE "Connection" SET "baseUrl" = 'https://127.0.0.1:1' WHERE id = 'c1'`)
		look("away")
		var text string
		if err := s.k.DB.QueryRow(t.Context(), `SELECT coalesce(string_agg(concat_ws(' ', action, resource_type, error_message), ', '), '') FROM audit_logs WHERE tenant_id = 'beta' AND error_message ~ 'pvesecret|127\.0\.0\.1'`).Scan(&text); err != nil || text != "" {
			t.Errorf("the log of the tenant has %s, %v", text, err)
		}
	})
}

// recorded are the routes of Node below a vDC, whose answers are those of the recordings.
var recorded = regexp.MustCompile(`^/api/v1/vdcs/\{id\}/(vnets|datacenters|evpn-networks|gpu|green|usage)(/|$)`)
