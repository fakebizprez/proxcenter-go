package vdc

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func texts(t *testing.T, k *api.Kit, sql string) (out []string) {
	t.Helper()
	if err := k.DB.QueryRow(t.Context(), `SELECT coalesce(array_agg(x::text ORDER BY x), '{}') FROM (`+sql+`) q(x)`).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSampler(t *testing.T) {
	k := apitest.New(t)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	broken := false
	var changes []string
	pve := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			changes = append(changes, r.Method+" "+r.URL.Path)
		}
		answer := map[string]string{
			"/api2/json/pools/apps":              `{"members": [{"type": "qemu", "vmid": 100, "node": "n", "maxcpu": 2, "maxmem": 1073741824, "maxdisk": 2147483648}, {"type": "qemu", "vmid": 666, "node": "n", "maxcpu": 9}]}`,
			"/api2/json/cluster/resources":       `[{"type": "qemu", "vmid": 100}]`,
			"/api2/json/nodes/n/qemu/100/config": `{}`, "/api2/json/nodes/n/qemu/100/snapshot": `[{"name": "a"}, {"name": "current"}]`,
		}[r.URL.Path]
		if broken || answer == "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `{"data": `+answer+`}`)
	}))
	defer pve.Close()
	sealed, err := k.Keys.Encrypt("root@pam!t=secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', $1, true, $2, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, pve.URL, sealed); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('beta', 'beta', 'Beta', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v1', 'acme', 'c', 'One', 'one', 'apps'), ('v2', 'beta', 'c', 'Two', 'two', 'gone')`,
		`INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at) VALUES
			('old', 'v0', 'Zero', 'acme', 'Acme', 'c', 'x', now() - interval '401 days'), ('young', 'v0', 'Zero', 'acme', 'Acme', 'c', 'x', now() - interval '399 days')`)
	mine := true
	s := &sampler{kit: k, take: func(context.Context) (bool, error) { return mine, nil }}
	pass := func() []string {
		t.Helper()
		if err := s.pass(t.Context()); err != nil {
			t.Fatal(err)
		}
		return texts(t, k, `SELECT concat_ws(' ', vdc_id, vdc_name, tenant_name, pve_pool_name, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_snapshots, used_backups, coalesce(used_storage_by_storage::text, 'none'), interval_minutes) FROM vdc_usage_history WHERE vdc_id <> 'v0'`)
	}
	if mine = false; len(pass()) != 0 {
		t.Error("a sample without the lease")
	}
	mine = true
	first := "v1 One Acme apps 2 1024 2048 1 1 0 none 15"
	if got := pass(); !slices.Equal(got, []string{first}) { // the pool of the other cannot be read
		t.Errorf("%q", got)
	}
	if got := texts(t, k, `SELECT id FROM vdc_usage_history WHERE vdc_id = 'v0'`); !slices.Equal(got, []string{"young"}) {
		t.Errorf("old samples: %v", got)
	}
	if got := texts(t, k, `SELECT concat_ws(' ', history, (now() AT TIME ZONE 'UTC') - until BETWEEN interval '400 days' AND interval '400 days 1 minute') FROM history_deleted`); !slices.Equal(got, []string{"vdc_usage_history t"}) {
		t.Errorf("until when samples were deleted: %v", got)
	}
	if got := texts(t, k, `SELECT vdc_id FROM vdc_usage_history h JOIN vdc_usage_cache c USING (vdc_id) WHERE h.sampled_at = c.last_synced_at`); !slices.Equal(got, []string{"v1"}) {
		t.Errorf("the time of the sample is not that of the count: %v", got)
	}
	if got := pass(); len(got) != 1 {
		t.Errorf("another sample too early: %q", got)
	}
	apitest.Exec(t, k, `UPDATE vdc_usage_history SET sampled_at = sampled_at - interval '14 minutes 40 seconds' WHERE vdc_id = 'v1'`)
	broken = true
	if got := pass(); len(got) != 1 {
		t.Errorf("a cluster that is away used nothing: %q", got)
	}
	broken = false
	if got := pass(); len(got) != 2 {
		t.Errorf("no sample when it is due: %q", got)
	}
	apitest.Exec(t, k, `DELETE FROM vdc_usage_history`, `INSERT INTO settings (key, tenant_id, value) VALUES ('vdc.usageHistory', 'default', '{"enabled": false}')`)
	if got := pass(); len(got) != 0 {
		t.Errorf("turned off: %q", got)
	}
	if changes != nil {
		t.Errorf("the sampler changes the cluster: %v", changes)
	}
}
