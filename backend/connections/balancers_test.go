package connections

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// A cluster stays while a balancer or one of our templates is there. Settings alone, and
// a template of the provider, go with it, and so does one of which nothing was made.
func TestUsedByBalancers(t *testing.T) {
	k := apitest.New(t)
	for _, id := range []string{"a", "b", "c"} {
		apitest.Connect(t, k, id, "https://"+id+".example.test:8006", "x")
	}
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v', 't', 'a', 'Shop', 'v', 'p')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, vxlan_tag) VALUES ('n', 'v', 'front', 1)`,
		`INSERT INTO balancer_platforms (connection_id, offered, nodes, storage, images, snippets, pool, first_number, most, network, created_at, updated_at) SELECT id, true, '{n}', 's', 's', 's', 'p', 9000, 3, '{}', now(), now() FROM "Connection"`,
		`INSERT INTO balancer_templates (id, connection_id, node, vmid, name, ours, state, created_at) VALUES ('1', 'b', 'n', 9000, 'x', true, 'making', now()), ('2', 'c', 'n', 9100, 'x', false, 'ready', now()), ('3', 'c', 'n', 0, 'x', true, 'making', now())`,
		`INSERT INTO balancers (id, vdc_id, network_id, public_ip_id, name, size, machines, listeners, state, created_at, updated_at) VALUES ('b', 'v', 'n', 'ip', 'web', 'small', 1, '[]', 'failed', now(), now())`,
		// The second one is from a balancer that a restored configuration did not have.
		`INSERT INTO balancer_machines (id, balancer_id, place, connection_id, node, vmid, name, template_id, state, created_at) VALUES ('m1', 'b', 'a', 'a', 'n', 9001, 'x', '1', 'serving', now()), ('m2', 'gone', 'a', 'b', 'n', 9002, 'x', '1', 'serving', now())`)
	for id, want := range map[string]string{
		"a": "map[balancers:[web (Acme)] vdcs:[Shop (Acme)]]",
		"b": "map[balancerMachines:[9002 on n] balancerTemplates:[9000 on n]]",
		"c": "map[]",
	} {
		used, err := usedBy(t.Context(), k.DB, row{ID: id, Type: "pve", Tenant: "default"}, "default")
		if got := fmt.Sprint(used.Blocking); err != nil || got != want {
			t.Errorf("%s is used by %s, not %s (%v)", id, got, want, err)
		}
	}
	for _, id := range []string{"a", "b"} {
		var r *api.Refusal
		if err := remove(apitest.Call(t, k, "", "id", id)); !errors.As(err, &r) || r.Status != http.StatusConflict {
			t.Errorf("%s is deleted: %v", id, err)
		}
	}
	apitest.Exec(t, k, `DELETE FROM "Connection" WHERE id = 'c'`)
}
