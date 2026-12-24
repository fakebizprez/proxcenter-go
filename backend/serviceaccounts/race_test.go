package serviceaccounts

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// A new name must not enable an account that someone disables meanwhile.
func TestRenameWhileDisabled(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k, `INSERT INTO users (id, tenant_id, email, name, role, service_account, enabled, created_at, updated_at)
		VALUES ('hal', 'default', 'hal@service-account.invalid', 'Hal', 'viewer', true, true, now(), now())`)
	err := apitest.Behind(t, k, []string{`UPDATE users SET enabled = false WHERE id = 'hal'`},
		func() error { return change(apitest.Call(t, k, `{"name": "Nine"}`, "id", "hal")) })
	if err != nil {
		t.Fatal(err)
	}
	var name string
	var enabled bool
	if err := k.DB.QueryRow(t.Context(), `SELECT name, enabled FROM users WHERE id = 'hal'`).Scan(&name, &enabled); err != nil || name != "Nine" || enabled {
		t.Errorf("name %s, enabled %v, %v", name, enabled, err)
	}
}
