package connections

import (
	"fmt"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// A cluster stays while somebody has a public address there. A pool alone, and an
// address that rests, go with it.
func TestUsedByPools(t *testing.T) {
	k := apitest.New(t)
	for _, id := range []string{"a", "b"} {
		apitest.Connect(t, k, id, "https://"+id+".example.test:8006", "x")
	}
	apitest.Exec(t, k, `INSERT INTO public_ip_pools (id, name, connection_id, network, bridge, tag, cidr, gateway, first, last, rest_hours, created_at, updated_at) VALUES
			('pa', 'A', 'a', 'vmbr1', 'vmbr1', 0, '203.0.113.0/24', '203.0.113.1', '203.0.113.8', '203.0.113.20', 24, now(), now()),
			('pb', 'B', 'b', 'vmbr1', 'vmbr1', 0, '198.51.100.0/24', '198.51.100.1', '198.51.100.8', '198.51.100.20', 24, now(), now())`,
		`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, owner_kind, taken_at, given_back_at, rest_until, busy) VALUES
			('1', '203.0.113.10', 'pa', 'A', 'v', 'V', 't', 'T', 'x', '', now(), NULL, NULL, true), ('2', '203.0.113.9', 'pa', 'A', 'v', 'V', 't', 'T', 'x', 'balancer', now(), NULL, NULL, true),
			('3', '203.0.113.11', 'pa', 'A', 'v', 'V', 't', 'T', 'x', '', now(), now(), now() + interval '1 day', true), ('4', '198.51.100.9', 'pb', 'B', 'v', 'V', 't', 'T', 'x', '', now(), now(), now() + interval '1 day', true)`)
	for id, want := range map[string]string{"a": "map[publicIps:[203.0.113.9 203.0.113.10]]", "b": "map[]"} {
		used, err := usedBy(t.Context(), k.DB, row{ID: id, Type: "pve", Tenant: "default"}, "default")
		if got := fmt.Sprint(used.Blocking); err != nil || got != want {
			t.Errorf("%s is used by %s, not %s (%v)", id, got, want, err)
		}
	}
	apitest.Exec(t, k, `DELETE FROM "Connection" WHERE id = 'b'`)
	var pools, history int
	if err := k.DB.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM public_ip_pools), (SELECT count(*) FROM public_ips)`).Scan(&pools, &history); err != nil || pools != 1 || history != 4 {
		t.Errorf("after the deletion of a cluster there are %d pools and %d addresses, %v", pools, history, err)
	}
}
