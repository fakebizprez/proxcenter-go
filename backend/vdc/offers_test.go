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
	expect("with DNS", "v1", `"offers":["dns"]`)
	expect("with nothing", "v2", "")

	apitest.Exec(t, k, `INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at) VALUES ('c', 'default', 'c', 'https://x', 'x', 'token', now())`,
		`INSERT INTO backup_targets (id, tenant_id, name, endpoint, bucket, access_key, secret_key_enc, updated_at) VALUES ('t', 'default', 't', 'x', 'x', 'x', 'x', now())`,
		`INSERT INTO database_platforms (id, cluster_id, name, storage_class, target_id, versions, instances, days, keep_days, created_at, updated_at) VALUES ('p', 'c', 'Main', '', 't', '{18}', '{1}', 7, 14, now(), now())`,
		`INSERT INTO database_grants VALUES ('p', 'v1', 5, 40, 100000, 1000)`)
	expect("with databases", "v1", `"offers":["dns","databases"]`)
	// An import can take the limits away and leave the databases. Their tenant still sees them.
	apitest.Exec(t, k, `DELETE FROM database_grants`, `INSERT INTO databases (id, vdc_id, tenant_id, platform_id, cluster_id, namespace, name, object, image, size, vcpus, memory_mb, storage_gb, storage_class, instances, created_at) VALUES ('d', 'v2', 'x', 'p', 'c', 'n', 'shop', 'o', '', '', 1, 1, 1, '', 1, now())`)
	expect("without limits any more", "v1", `"offers":["dns"]`)
	expect("with a database alone", "v2", `"offers":["databases"]`)
}
