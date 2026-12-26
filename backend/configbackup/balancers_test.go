package configbackup

import (
	"net/http/httptest"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// Balancers come along with their certificates, and every cluster rests until somebody
// has compared them with the machines: a file may be old, and this server a test copy. So
// it is also with a file from before there were balancers, because that replaces the
// virtual datacenters they belong to.
func TestBalancersRest(t *testing.T) {
	k := apitest.New(t)
	apitest.Connect(t, k, "a", "https://a.example.test:8006", "x")
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	key, err := k.Keys.Encrypt("the private key")
	if err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v', 't', 'a', 'v', 'v', 'p')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, vxlan_tag) VALUES ('n', 'v', 'front', 1)`,
		`INSERT INTO balancer_platforms (connection_id, offered, nodes, storage, images, snippets, pool, first_number, most, network, created_at, updated_at) VALUES ('a', true, '{pve1}', 'disks', 'local', 'local', 'pxc-balancers', 9000, 3, '{"bridge": "vmbr0"}', now(), now())`,
		`INSERT INTO balancer_limits (vdc_id, most, updated_at) VALUES ('v', 5, now())`,
		`INSERT INTO balancer_templates (id, connection_id, node, vmid, name, ours, uuid, state, versions, created_at) VALUES ('tp', 'a', 'pve1', 9000, 'x', true, 'aa', 'ready', '{"haproxy": "2.8.30"}', now())`,
		`INSERT INTO balancers (id, vdc_id, network_id, public_ip_id, name, size, machines, listeners, state, created_at, updated_at) VALUES ('b', 'v', 'n', 'ip', 'web', 'small', 2, '[{"port": 443}]', 'serving', now(), now())`,
		`INSERT INTO balancer_machines (id, balancer_id, place, connection_id, node, vmid, name, run_id, uuid, template_id, state, created_at) VALUES ('m', 'b', 'a', 'a', 'pve1', 9001, 'y', 'r', 'bb', 'tp', 'serving', now())`,
		`INSERT INTO balancer_certificates (id, vdc_id, name, chain, key_enc, names, ends_at, created_at, updated_at) VALUES ('c', 'v', 'www', 'chain', '`+key+`', '{www.example.test}', now(), now(), now())`)
	const all = `SELECT coalesce((SELECT concat_ws(' ', p.paused, p.nodes[1], p.network->>'bridge', l.most, t.versions->>'haproxy', b.listeners->0->>'port', m.uuid, c.names[1])
		FROM balancer_platforms p, balancer_limits l, balancer_templates t, balancers b, balancer_machines m, balancer_certificates c), 'something is gone')`
	const want = "t pve1 vmbr0 5 2.8.30 443 bb www.example.test"
	if got := one[string](t, k, all); got != "f"+want[1:] {
		t.Fatalf("before: %q", got)
	}
	c := apitest.Call(t, k, `{"passphrase": "`+pass+`"}`)
	if err := export(c); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, `DELETE FROM balancer_platforms`, `DELETE FROM balancer_templates`, `DELETE FROM balancers`, `DELETE FROM balancer_certificates`, `DELETE FROM balancer_limits`)
	if err := restore(send(t, k, c.W.(*httptest.ResponseRecorder).Body.Bytes())); err != nil {
		t.Fatal(err)
	}
	if got := one[string](t, k, all); got != want {
		t.Errorf("after the import: %q", got)
	}
	if plain, err := k.Keys.Decrypt(one[string](t, k, `SELECT key_enc FROM balancer_certificates`)); err != nil || plain != "the private key" {
		t.Errorf("the key: %q, %v", plain, err)
	}

	apitest.Exec(t, k, `UPDATE balancer_platforms SET paused = false`)
	if err := restore(send(t, k, sealed(t, map[string]any{"settings": []any{}}))); err != nil {
		t.Fatal(err)
	}
	if one[bool](t, k, `SELECT paused FROM balancer_platforms`) {
		t.Error("a file that has nothing to do with balancers pauses them")
	}
	for _, name := range []string{"vdc_ipam_allocations", "balancer_certificates"} {
		apitest.Exec(t, k, `UPDATE balancer_platforms SET paused = false`)
		if err := restore(send(t, k, sealed(t, map[string]any{name: []any{}}))); err != nil {
			t.Fatal(err)
		}
		if !one[bool](t, k, `SELECT paused FROM balancer_platforms`) {
			t.Errorf("a file with only %s does not pause", name)
		}
	}
	// From before balancers: the virtual datacenter comes again, and with it what it has.
	apitest.Exec(t, k, `UPDATE balancer_platforms SET paused = false`)
	file := map[string]any{"vdcs": []any{map[string]any{"id": "v", "tenant_id": "t", "connection_id": "a", "name": "v", "slug": "v", "pve_pool_name": "p"}},
		"vdc_vnets": []any{map[string]any{"id": "n", "vdc_id": "v", "pve_name": "front", "vxlan_tag": 1}}}
	if err := restore(send(t, k, sealed(t, file))); err != nil {
		t.Fatal(err)
	}
	if got := one[string](t, k, `SELECT concat_ws(' ', (SELECT paused FROM balancer_platforms), (SELECT name FROM balancers), (SELECT uuid FROM balancer_machines), (SELECT most FROM balancer_limits))`); got != "t web bb 5" {
		t.Errorf("after a file from before balancers: %q", got)
	}
	// The file does not even have the virtual datacenter. The machine is still there, and
	// what is known of it proves later that it is ours.
	if err := restore(send(t, k, sealed(t, map[string]any{"vdcs": []any{}, "vdc_vnets": []any{}}))); err != nil {
		t.Fatal(err)
	}
	if got := one[string](t, k, `SELECT concat_ws(' ', (SELECT count(*) FROM balancers), (SELECT uuid FROM balancer_machines), (SELECT paused FROM balancer_platforms))`); got != "0 bb t" {
		t.Errorf("after a file without the virtual datacenter: %q", got)
	}
}
