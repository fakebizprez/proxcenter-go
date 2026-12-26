package vdc

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestOffers(t *testing.T) {
	k := places(t)
	apitest.Exec(t, k, `INSERT INTO dns_servers (id, name, api_url, api_key_enc, server_id, name_servers, kind, soa, ttl, hold_days, created_at, updated_at) VALUES ('d', 'Main', '', '', '', '{}', 'Native', '{}', '{}', 90, now(), now())`,
		`INSERT INTO dns_grants (vdc_id, server_id, most, created_at, updated_at) VALUES ('v1', 'd', 5, now(), now())`)
	for id, want := range map[string]string{"v1": `"offers":["dns"]`, "v2": ""} {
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
			t.Errorf("%s: %s, want %q", id, text, want)
		}
	}
}
