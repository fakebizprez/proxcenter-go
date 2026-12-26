package vdcadmin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// A virtual datacenter stays while it has a DNS zone, or the zone would be left on
// the server without an owner.
func TestKeptByZones(t *testing.T) {
	k, s := stage(t)
	apitest.Exec(t, k, theVDC,
		`INSERT INTO dns_servers (id, name, api_url, api_key_enc, server_id, name_servers, kind, soa, ttl, hold_days, created_at, updated_at) VALUES ('d', 'Main', 'http://10.0.0.1', 'x', 'localhost', '{ns1.example.net}', 'Native', '{}', '{}', 90, now(), now())`,
		`INSERT INTO dns_grants (vdc_id, server_id, most, created_at, updated_at) VALUES ('v1', 'd', 3, now(), now())`,
		`INSERT INTO dns_zones (id, server_id, vdc_id, name, mark, state, basis, until, created_at) VALUES ('a', 'd', 'v1', 'shop.org', 'pxc-a', 'active', 'proof', now(), now()), ('b', 'd', 'v1', 'wait.org', 'pxc-b', 'waiting', 'proof', now(), now())`,
		`INSERT INTO dns_freed (name, server_id, tenant_id, vdc_id, until, created_at) VALUES ('held.example.net', 'd', 'acme', 'v1', now() + interval '1 day', now())`)
	// A guest that is gone would be taken out of the pool.
	s.answer("GET /pools/p1", map[string]any{"members": []any{map[string]any{"type": "qemu", "vmid": 100}}})
	try := func() error { return remove(apitest.Call(t, k, "", "id", "v1")) }
	for _, state := range []string{"active", "making", "removing"} {
		apitest.Exec(t, k, `UPDATE dns_zones SET state = '`+state+`' WHERE id = 'a'`)
		var r *api.Refusal
		if err := try(); !errors.As(err, &r) || r.Status != http.StatusConflict {
			t.Fatalf("%s: %v", state, err)
		}
		if raw, _ := json.Marshal(r.Body); !strings.Contains(string(raw), `"uses":{"dnsZones":["shop.org"]}`) {
			t.Errorf("%s: %s", state, raw)
		}
		expect(t, state, s)
	}
	apitest.Exec(t, k, `DELETE FROM dns_zones WHERE id = 'a'`)
	if err := try(); err != nil || count(t, k, "vdcs") != 0 || count(t, k, "dns_zones") != 0 || count(t, k, "dns_grants") != 0 {
		t.Errorf("only an attempt and a held name are left: %v", err)
	}
	if count(t, k, "dns_freed") != 1 {
		t.Error("the name is not held any more")
	}
}
