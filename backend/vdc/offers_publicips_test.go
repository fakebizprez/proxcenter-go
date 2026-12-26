package vdc

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// The portal has public addresses in its menu only where the provider has opened them, or
// where some are left.
func TestOffersPublicIPs(t *testing.T) {
	k := places(t)
	expect := func(when, id, want string) {
		t.Helper()
		all, err := List(t.Context(), k.DB, `v.id = $1`, id)
		if err != nil || len(all) != 1 {
			t.Fatalf("%s: %v, %v", id, all, err)
		}
		raw, err := json.Marshal(all[0])
		if err != nil {
			t.Fatal(err)
		}
		// Without anything it has no such field, as in Node.
		if text := string(raw); !strings.Contains(text, want) || want == "" && strings.Contains(text, "offers") {
			t.Errorf("%s, %s: %s, want %q", when, id, text, want)
		}
	}
	const has = `"offers":["public-ips"]`
	expect("before", "v1", "")
	apitest.Exec(t, k, `INSERT INTO provider_connections (connection_id) SELECT 'c1' ON CONFLICT DO NOTHING`,
		`INSERT INTO public_ip_pools (id, name, connection_id, network, bridge, tag, cidr, gateway, first, last, rest_hours, created_at, updated_at) VALUES ('p', 'Main', 'c1', 'vmbr1', 'vmbr1', 0, '203.0.113.0/24', '203.0.113.1', '203.0.113.10', '203.0.113.20', 24, now(), now())`,
		`INSERT INTO public_ip_grants (pool_id, vdc_id, most, created_at, updated_at) VALUES ('p', 'v1', 4, now(), now())`)
	expect("with a pool", "v1", has)
	expect("without one", "v2", "")

	apitest.Exec(t, k, `DELETE FROM public_ip_grants`, `INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, taken_at, given_back_at, busy) VALUES
		('a', '203.0.113.10', 'p', 'Main', 'v2', 'Two', 'beta', 'Beta', 'BC:24:11:00:0A:01', now(), NULL, true), ('b', '203.0.113.11', 'p', 'Main', 'v1', 'Shop', 'acme', 'Acme', 'BC:24:11:00:0A:02', now(), now(), false)`)
	expect("with an address alone", "v2", has)
	expect("with one that is over", "v1", "")
}
