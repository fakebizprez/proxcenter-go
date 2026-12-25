package sla

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/uptime"
)

// measured is a cluster with two guests. "web" was down for six hours of the
// last ten days, and "db" for three, of which two were planned.
func measured(t *testing.T) *api.Kit {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', 'https://pve', '', now()), ('d', 'other', 'pve', 'https://d', '', now()) RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO uptime_objects (connection_id, kind, object, state, name, type, node, pool, tags) VALUES
			('c', 'cluster', '', 'up', 'lab', '', '', '', '{}'), ('c', 'node', 'pve1', 'up', 'pve1', '', '', '', '{}'), ('d', 'node', 'far', 'up', 'far', '', '', '', '{}'),
			('c', 'guest', '100', 'up', 'web', 'qemu', 'pve1', 'front', '{gold}'), ('c', 'guest', '101', 'up', 'db', 'qemu', 'pve1', '', '{gold,sql}'), ('d', 'guest', '7', 'up', 'far', 'lxc', 'far', '', '{gold}')`,
		`INSERT INTO uptime_states (connection_id, kind, object, since, state, node) SELECT v.c, v.kind, v.object, date_trunc('second', now() AT TIME ZONE 'UTC') - v.ago::interval, v.state, 'pve1' FROM (VALUES
			('c', 'cluster', '', '10 days', 'up'), ('c', 'node', 'pve1', '10 days', 'up'), ('d', 'node', 'far', '10 days', 'up'), ('d', 'guest', '7', '10 days', 'up'),
			('c', 'guest', '100', '10 days', 'up'), ('c', 'guest', '100', '5 days', 'down'), ('c', 'guest', '100', '114 hours', 'up'),
			('c', 'guest', '101', '10 days', 'up'), ('c', 'guest', '101', '2 days', 'down'), ('c', 'guest', '101', '45 hours', 'up')) v(c, kind, object, ago, state)`,
		`INSERT INTO uptime_seen (connection_id, from_at, to_at) SELECT c, now() AT TIME ZONE 'UTC' - interval '20 days', now() AT TIME ZONE 'UTC' FROM unnest(ARRAY['c', 'd']) c`,
		`INSERT INTO sla_policies (id, name, target, guests, tags, pools, created_by, updated_at) VALUES
			('gold', 'Gold', 99, '[]', '{gold}', '{}', 'x', now()), ('one', 'One', 99.5, '[{"connectionId":"c","vmid":101},{"connectionId":"c","vmid":999}]', '{}', '{front}', 'x', now())`,
		`INSERT INTO sla_maintenance_windows (id, scope, connection_id, vmid, policy_id, starts_at, ends_at, reason, created_by) VALUES
			('w', 'guest', 'c', 101, NULL, now() AT TIME ZONE 'UTC' - interval '47 hours', now() AT TIME ZONE 'UTC' - interval '44 hours', 'x', 'x'),
			('p', 'policy', NULL, NULL, 'one', now() AT TIME ZONE 'UTC' - interval '5 days', now() AT TIME ZONE 'UTC' - interval '4 days', 'x', 'x')`)
	return k
}

func ask(t *testing.T, k *api.Kit, do func(*api.Call) error, query string, out any, params ...string) {
	t.Helper()
	c := apitest.Call(t, k, "", params...)
	c.R.URL.RawQuery = query
	if err := do(c); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), out); err != nil {
		t.Fatal(err)
	}
}

func near(got int64, hours float64) bool {
	return got > int64(hours*3600)-60 && got < int64(hours*3600)+60
}

func TestPolicyFigures(t *testing.T) {
	k := measured(t)
	var list struct {
		Data []struct {
			policy
			Figures figures
		}
		DefaultTarget float64
	}
	ask(t, k, listPolicies, "period=30d", &list)
	if len(list.Data) != 2 || list.DefaultTarget != 99.9 {
		t.Fatalf("%+v", list)
	}
	// All three guests have the tag: 6 hours down for web, 1 that was not planned for db.
	if f := list.Data[0].Figures; f.Guests != 3 || !near(f.Down, 7) || !near(f.Maintenance, 3) || !near(f.Unmeasured, 0) || f.Below != 1 || !near(f.Budget.Allowed, 7.17) || !near(f.Budget.Left, 0.17) || f.Outages != 2 {
		t.Errorf("gold %+v", f)
	}
	// The window of the policy hides the outage of web. A guest nobody has seen is left out.
	var one struct {
		Figures     figures
		Results     []uptime.Result
		Connections map[string]string
	}
	ask(t, k, readPolicy, "period=30d", &one, "id", "one")
	if f := one.Figures; f.Guests != 2 || !near(f.Down, 1) || f.Below != 0 || one.Connections["c"] != "lab" {
		t.Errorf("one %+v", one)
	}
	if len(one.Results) != 2 || one.Results[0].Name != "db" || len(one.Results[0].Spans) == 0 {
		t.Errorf("the worst does not come first: %+v", one.Results)
	}
	ask(t, k, readPolicy, "period=24h", &one, "id", "one")
	if one.Figures.Down != 0 || *one.Figures.Availability != 100 {
		t.Errorf("the last day %+v", one.Figures)
	}

	var over struct {
		Data []struct {
			ID      string
			Cluster *uptime.Result
			Nodes   []uptime.Result
		}
		CanConfigure bool
	}
	ask(t, k, overview, "period=7d", &over)
	if len(over.Data) != 2 || over.Data[0].ID != "c" || over.Data[0].Cluster == nil || *over.Data[0].Cluster.Availability != 100 || len(over.Data[0].Nodes) != 1 || !over.CanConfigure {
		t.Errorf("the overview %+v", over)
	}
	for _, query := range []string{"period=2d", "period=custom", "period=custom&from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z", "period=custom&from=2020-01-02T00:00:00Z&to=2026-01-01T00:00:00Z"} {
		c := apitest.Call(t, k, "")
		c.R.URL.RawQuery = query
		if no := (*api.Refusal)(nil); !errors.As(overview(c), &no) || no.Status != http.StatusBadRequest {
			t.Errorf("%s is taken", query)
		}
	}
}

func TestWhoSeesFigures(t *testing.T) {
	k := measured(t)
	apitest.Exec(t, k,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('connection.view', 'connection.view', 'x') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('look', 'Look', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('look', 'connection.view')`,
		`INSERT INTO users (id, email, role, created_at, updated_at) SELECT u, u || '@example.test', 'user', now(), now() FROM unnest(ARRAY['cluster', 'node', 'none']) u`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT u, 'default', true, now() FROM unnest(ARRAY['cluster', 'node', 'none']) u`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('1', 'cluster', 'look', 'connection', 'd', 'default', now()), ('2', 'node', 'look', 'node', 'c:pve1', 'default', now())`)
	as := func(user string, do func(*api.Call) error, out any, params ...string) error {
		c := apitest.Call(t, k, "", params...)
		c.Caller.UserID = user
		if err := do(c); err != nil {
			return err
		}
		return json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), out)
	}
	type answer struct {
		Data []struct {
			ID      string
			Cluster *uptime.Result
			Nodes   []uptime.Result
		}
		CanConfigure bool
		Results      []uptime.Result
	}
	var got answer
	if err := as("cluster", overview, &got); err != nil || len(got.Data) != 1 || got.Data[0].ID != "d" || got.Data[0].Cluster != nil && got.Data[0].Cluster.Connection != "d" || got.CanConfigure {
		t.Errorf("somebody with one cluster sees %+v %v", got, err)
	}
	if err := as("cluster", readPolicy, &got, "id", "gold"); err != nil || len(got.Results) != 1 || got.Results[0].Connection != "d" {
		t.Errorf("and of the policy %+v %v", got.Results, err)
	}
	got = answer{}
	if err := as("node", overview, &got); err != nil || len(got.Data) != 1 || got.Data[0].Cluster != nil || len(got.Data[0].Nodes) != 1 {
		t.Errorf("somebody with one node sees %+v %v", got, err)
	}
	if err := as("node", readPolicy, &got, "id", "gold"); err != nil || len(got.Results) != 0 {
		t.Errorf("and guests %+v %v", got.Results, err)
	}
	for _, do := range []func(*api.Call) error{overview, listPolicies, showSettings, saveSettings} {
		if err := as("none", do, &got); err == nil {
			t.Error("somebody without a right sees figures")
		}
	}
	if err := as("cluster", showSettings, &got); err == nil {
		t.Error("the settings show without the right")
	}
}

func TestSettings(t *testing.T) {
	k := apitest.New(t)
	var got struct {
		RetentionDays int
		DefaultTarget float64
	}
	ask(t, k, showSettings, "", &got)
	if got.RetentionDays != 400 || got.DefaultTarget != 99.9 {
		t.Errorf("%+v", got)
	}
	if err := saveSettings(apitest.Call(t, k, `{"retentionDays":90,"defaultTarget":99.5}`)); err != nil {
		t.Fatal(err)
	}
	ask(t, k, showSettings, "", &got)
	if got.RetentionDays != 90 || got.DefaultTarget != 99.5 {
		t.Errorf("%+v", got)
	}
	for _, body := range []string{`{}`, `{"retentionDays":29}`, `{"retentionDays":1826}`, `{"retentionDays":40.5}`, `{"defaultTarget":100}`, `{"defaultTarget":"99"}`, `[]`} {
		if no := (*api.Refusal)(nil); !errors.As(saveSettings(apitest.Call(t, k, body)), &no) || no.Status != http.StatusBadRequest {
			t.Errorf("%s is taken", body)
		}
	}
}
