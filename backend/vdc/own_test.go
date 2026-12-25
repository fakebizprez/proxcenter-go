package vdc

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
)

// places has the vDCs v1 of acme and v2 of beta on two clusters, and the usage of
// v1 and of v0, which was deleted.
func places(t *testing.T) *api.Kit {
	t.Helper()
	k := apitest.New(t)
	apitest.Connect(t, k, "c1", "https://192.0.2.1:8006", "root@pam!t=x")
	apitest.Connect(t, k, "c2", "https://192.0.2.2:8006", "root@pam!t=x")
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('beta', 'beta', 'Beta', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v1', 'acme', 'c1', 'Shop', 'shop', 'vdc-acme-shop'), ('v2', 'beta', 'c2', 'Two', 'two', 'vdc-beta-two')`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n', 'v1', 'pve1')`,
		`INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at) VALUES
			('a', 'v1', 'Old name', 'acme', 'Acme', 'c1', 'x', now()),
			('b', 'v0', 'First', 'beta', 'Beta', 'c2', 'y', now() - interval '2 days'), ('c', 'v0', 'Last', 'acme', 'Acme', 'c1', 'vdc-acme-last', now() - interval '1 day')`)
	return k
}

func status(err error) int {
	var own *api.Refusal
	var token *apitoken.Refusal
	switch {
	case err == nil:
		return http.StatusOK
	case errors.As(err, &own):
		return own.Status
	case errors.As(err, &token):
		return token.Status
	}
	return http.StatusInternalServerError
}

func TestByID(t *testing.T) {
	k := places(t)
	for id, want := range map[string]Place{
		"v1": {ID: "v1", Name: "Shop", Tenant: "acme", Connection: "c1", Pool: "vdc-acme-shop", Nodes: []string{"pve1"}},
		"v0": {ID: "v0", Name: "Last", Tenant: "acme", Connection: "c1", Pool: "vdc-acme-last", Gone: true},
	} {
		got, err := ByID(t.Context(), k.DB, id)
		if err != nil || got.ID != want.ID || got.Name != want.Name || got.Tenant != want.Tenant || got.Connection != want.Connection || got.Pool != want.Pool ||
			strings.Join(got.Nodes, " ") != strings.Join(want.Nodes, " ") || got.Gone != want.Gone {
			t.Errorf("%s: %+v, %v", id, got, err)
		}
	}
	if got, err := ByID(t.Context(), k.DB, "v9"); status(err) != http.StatusNotFound {
		t.Errorf("one that never was: %+v, %v", got, err)
	}

	// The provider reads the history of a deleted one. Whoever works on a vDC does
	// not find it.
	for id, want := range map[string]int{"v1": 200, "v0": 200, "v9": 404} {
		c := apitest.Call(t, k, "", "id", id)
		err := AnyHistory(c)
		if status(err) != want || err == nil && strings.Contains(c.W.(*httptest.ResponseRecorder).Body.String(), `"deleted":true`) != (id == "v0") {
			t.Errorf("the history of %s: %v", id, err)
		}
	}
	apitest.Exec(t, k, `INSERT INTO user_tenants (user_id, tenant_id, joined_at) VALUES ('root', 'acme', now())`)
	for id, want := range map[string]int{"v1": 200, "v0": 404, "v9": 404, "v2": 403} {
		c := apitest.Call(t, k, "", "id", id)
		c.Caller.Tenant = "acme"
		if _, err := Own(c); status(err) != want {
			t.Errorf("working on %s: %v", id, err)
		}
	}

	k.DB.Close()
	if _, err := ByID(t.Context(), k.DB, "v1"); err == nil || status(err) == http.StatusNotFound {
		t.Errorf("a lookup that fails says: %v", err)
	}
}
