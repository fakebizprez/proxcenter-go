package storagepolicy

import (
	"errors"
	"net/http"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// A policy that a vDC is just getting cannot be deleted.
func TestRemoveWhileAssigned(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c1', 'c1', 'pve', 'https://127.0.0.1:1', '', now()) RETURNING id) INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v1', 'acme', 'c1', 'A', 'a', 'p1')`,
		`INSERT INTO storage_policies (id, connection_id, name, storage_id) VALUES ('p', 'c1', 'Gold', 'ceph')`)
	err := apitest.Behind(t, k, []string{`INSERT INTO vdc_storage_policies (id, vdc_id, policy_id) VALUES ('a', 'v1', 'p')`}, func() error {
		return remove(apitest.Call(t, k, "", "id", "c1", "policyId", "p"))
	})
	var r *api.Refusal
	if !errors.As(err, &r) || r.Status != http.StatusConflict {
		t.Errorf("deleted: %v", err)
	}
	if err := remove(apitest.Call(t, k, "", "id", "other", "policyId", "p")); !errors.As(err, &r) || r.Status != http.StatusNotFound {
		t.Errorf("deleted through another cluster: %v", err)
	}
}
