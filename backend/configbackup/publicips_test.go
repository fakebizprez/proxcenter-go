package configbackup

import (
	"net/http/httptest"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// Public addresses come along, but for those that are only history. The file may be old,
// so nothing is given out before a new look at the cluster.
func TestRoundTripOfPublicAddresses(t *testing.T) {
	k := apitest.New(t)
	apitest.Connect(t, k, "a", "https://a.example.test:8006", "x")
	const ip = `INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, open, taken_at, given_back_at, rest_until, busy) VALUES `
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v', 't', 'a', 'v', 'v', 'p')`,
		`INSERT INTO public_ip_pools (id, name, connection_id, network, vlan, bridge, tag, vnets, cidr, gateway, first, last, reserved, rest_hours, looked_at, found, created_at, updated_at)
			VALUES ('p', 'Main', 'a', 'vmbr1', 200, 'vmbr1', 200, '{"same": 200}', '203.0.113.0/24', '203.0.113.1', '203.0.113.8', '203.0.113.20', '{203.0.113.9}', 24, now(), '[{"address": "203.0.113.12", "type": "qemu", "node": "n", "vmid": 7}]', now(), now())`,
		`INSERT INTO public_ip_grants (pool_id, vdc_id, most, created_at, updated_at) VALUES ('p', 'v', 3, now(), now())`,
		ip+`('taken', '203.0.113.10', 'p', 'Main', 'v', 'v', 't', 'T', 'BC:24:11:00:00:01', '[{"proto": "tcp"}]', now(), NULL, NULL, true), ('rests', '203.0.113.11', 'p', 'Main', 'v', 'v', 't', 'T', 'x', '[]', now(), now(), now() + interval '1 day', true),
			('over', '203.0.113.13', 'p', 'Main', 'v', 'v', 't', 'T', 'x', '[]', now() - interval '9 days', now() - interval '8 days', now() - interval '7 days', false)`,
		`INSERT INTO public_ip_cards (id, ip_id, connection_id, vmid, kind, identity, card, mac, state, way, took, created_at, updated_at) VALUES ('c', 'taken', 'a', 100, 'qemu', 'aa', 'net1', 'BC:24:11:00:00:01', 'attached', 'public', '{"net0": "gw"}', now(), now())`)
	c := apitest.Call(t, k, `{"passphrase": "`+pass+`"}`)
	if err := export(c); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, `DELETE FROM public_ip_cards`, `UPDATE public_ips SET busy = false, given_back_at = now(), rest_until = now() WHERE id = 'taken'`, `DELETE FROM public_ip_grants`,
		ip+`('later', '203.0.113.14', 'p', 'Main', 'v', 'v', 't', 'T', 'x', '[]', now(), NULL, NULL, true)`)
	if err := restore(send(t, k, c.W.(*httptest.ResponseRecorder).Body.Bytes())); err != nil {
		t.Fatal(err)
	}
	if got := one[string](t, k, `SELECT string_agg(id || ' ' || busy || ' ' || (given_back_at IS NULL), ', ' ORDER BY id) FROM public_ips`); got != "over false false, rests true false, taken true true" {
		t.Errorf("the addresses are %s", got)
	}
	if got := one[string](t, k, `SELECT concat_ws(' ', p.name, p.tag, p.vnets->>'same', p.reserved[1], p.found->0->>'address', p.looked_at IS NULL, g.most, c.vmid, c.state, c.took->>'net0', i.open->0->>'proto') FROM public_ip_pools p JOIN public_ip_grants g ON g.pool_id = p.id, public_ip_cards c JOIN public_ips i ON i.id = c.ip_id`); got != "Main 200 200 203.0.113.9 203.0.113.12 t 3 100 attached gw tcp" {
		t.Errorf("the pool and the card are %s", got)
	}
}
