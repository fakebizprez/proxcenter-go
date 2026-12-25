package connections

import (
	"fmt"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// A cluster that plans, drills or applied zones use cannot be deleted.
func TestUsedByPlans(t *testing.T) {
	k := apitest.New(t)
	for _, id := range []string{"a", "b", "c"} {
		apitest.Connect(t, k, id, "https://"+id+".example.test:8006", "x")
	}
	apitest.Exec(t, k,
		`INSERT INTO replication_plans (id, tenant_id, name, source_id, source_storage, target_id, target_node, target_storage, fetch_storage, first_number, limit_minutes, schedule, created_at, updated_at)
			VALUES ('rp', 'default', 'copies', 'a', 's', 'b', 'n', 's', 's', 900, 60, '{}', now(), now())`,
		`INSERT INTO site_plans (id, tenant_id, name, source_id, target_id, groups, networks, settle, shutdown, created_at, updated_at) VALUES ('sp', 'default', 'site', 'a', 'b', '[]', '[]', 60, 60, now(), now())`,
		`INSERT INTO drill_plans (id, name, connection_id, storage, node, target_storage, first_number, settle, schedule, created_at, updated_at) VALUES ('dp', 'proof', 'b', 's', 'n', 's', 900, 60, '{}', now(), now())`,
		`INSERT INTO drills (id, connection_id, vmid, storage, node, target_storage, first_number, settle, status, machine_state, created_at) VALUES ('d1', 'b', 7, 's', 'n', 's', 900, 60, 'done', 'there', now()), ('d2', 'c', 8, 's', 'n', 's', 900, 60, 'done', 'gone', now())`)
	apitest.Exec(t, k, `INSERT INTO zones (id, connection_id, tag, name, mode, made, created_at, updated_at) VALUES ('z1', 'c', 'pcz-web-1', 'Web', 'off', true, now(), now()), ('z2', 'a', 'pcz-web-2', 'Draft', 'off', false, now(), now())`)
	for id, want := range map[string]string{
		"a": "map[recoveryPlans:[site] replicationPlans:[copies]]",
		"b": "map[drillPlans:[proof] drills:[7] recoveryPlans:[site] replicationPlans:[copies]]",
		"c": "map[zones:[Web]]",
	} {
		used, err := usedBy(t.Context(), k.DB, row{ID: id, Type: "pve", Tenant: "default"}, "default")
		if got := fmt.Sprint(used.Blocking); err != nil || got != want {
			t.Errorf("%s is used by %s, not %s (%v)", id, got, want, err)
		}
	}
}
