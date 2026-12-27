package vdc

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// The portal has load balancers in its menu where the provider offers them on the cluster,
// and where some are left.
func TestOffersBalancers(t *testing.T) {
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
	const has = `"offers":["balancers"]`
	expect("before", "v1", "")
	apitest.Exec(t, k, `INSERT INTO balancer_platforms (connection_id, offered, nodes, storage, images, snippets, pool, first_number, most, network, created_at, updated_at) VALUES ('c1', true, '{}', '', '', '', 'p', 9000, 3, '{}', now(), now())`)
	expect("where they are offered", "v1", has)
	expect("on another cluster", "v2", "")
	apitest.Exec(t, k, `UPDATE balancer_platforms SET offered = false`)
	expect("where they are not offered any more", "v1", "")
	apitest.Exec(t, k, `INSERT INTO balancer_certificates (id, vdc_id, name, chain, key_enc, names, ends_at, created_at, updated_at) VALUES ('c', 'v1', 'shop', '', '', '{}', now(), now(), now())`)
	expect("with a certificate alone", "v1", has)
}
