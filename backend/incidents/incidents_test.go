package incidents

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

func stage(t *testing.T) *api.Kit {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'msp', now(), now())`,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('alerts.view', 'alerts.view', 'x'), ('alerts.manage', 'alerts.manage', 'x'), ('admin.settings', 'admin.settings', 'x'), ('admin.audit', 'admin.audit', 'x'), ('connection.view', 'connection.view', 'x') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('looker', 'looker', false, now(), now()), ('worker', 'worker', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('looker', 'alerts.view'), ('worker', 'alerts.view'), ('worker', 'alerts.manage'), ('worker', 'connection.view')`,
		`INSERT INTO users (id, email, name, role, created_at, updated_at) SELECT v, v || '@example.test', upper(v), 'user', now(), now() FROM unnest(ARRAY['look', 'work', 'part', 'none']) v`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT v, 'default', true, now() FROM unnest(ARRAY['look', 'work', 'part', 'none']) v`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('look', 'look', 'looker', 'global', NULL, 'default', now()), ('work', 'work', 'worker', 'global', NULL, 'default', now()), ('part', 'part', 'worker', 'connection', 'c', 'default', now())`,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', 'https://pve', '', now()), ('d', 'other', 'pve', 'https://d', '', now()) RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO frontend_alerts (id, tenant_id, fingerprint, severity, message, source, first_seen_at, last_seen_at, updated_at) VALUES
			('a1', 'default', 'rule:r:c:node:pve1', 'crit', 'pve1 is away', 'lab', now() AT TIME ZONE 'UTC' - interval '3 hours', now() AT TIME ZONE 'UTC' - interval '1 hour', now()),
			('a2', 'default', 'rule:r:c:guest:100', 'warn', 'web is busy', 'lab', now() AT TIME ZONE 'UTC' - interval '4 hours', now() AT TIME ZONE 'UTC', now()),
			('x1', 'acme', 'rule:q:c:guest:100', 'crit', 'of acme', 'lab', now(), now(), now())`)
	return k
}

type told struct {
	Data struct {
		ID       string
		Incident incident
		Alerts   []alert
		Entries  []entry
		Outages  []outage
		Changes  []deed
		Hidden   bool `json:"changesHidden"`
	}
}

// as makes a call by a user, and returns the status of a refusal or 0.
func as(t *testing.T, k *api.Kit, user string, do func(*api.Call) error, body string, params ...string) (out told, status int) {
	t.Helper()
	c := apitest.Call(t, k, body, params...)
	c.Caller.UserID, c.Caller.Email = user, user+"@example.test"
	err := do(c)
	var refused *api.Refusal
	if errors.As(err, &refused) {
		return out, refused.Status
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out, 0
}

func TestRegister(t *testing.T) {
	k := stage(t)
	made, _ := as(t, k, "work", add, `{"title":" pve1 went away ","alerts":["a1","a2"]}`)
	id := made.Data.ID
	got, _ := as(t, k, "look", read, "", "id", id)
	i := got.Data.Incident
	if i.Title != "pve1 went away" || i.Severity != "crit" || i.By != "WORK" || i.Ended != nil || time.Since(i.Started.Time).Round(time.Minute) != 4*time.Hour || len(got.Data.Alerts) != 2 || got.Data.Alerts[1].Status != "active" {
		t.Errorf("%+v", got)
	}
	note, _ := as(t, k, "work", write, `{"kind":"note","text":"the power was off"}`, "id", id)
	task, _ := as(t, k, "root", write, `{"kind":"task","text":"buy a battery"}`, "id", id)
	as(t, k, "work", rewrite, `{"done":true}`, "id", id, "entry", task.Data.ID)
	as(t, k, "work", rewrite, `{"text":"the power was off for an hour"}`, "id", id, "entry", note.Data.ID)
	as(t, k, "work", change, `{"cause":"no power","open":false}`, "id", id)
	apitest.Exec(t, k, `DELETE FROM frontend_alerts WHERE id = 'a2'`)
	as(t, k, "work", dropAlert, "", "id", id, "alert", "a1")
	got, _ = as(t, k, "look", read, "", "id", id)
	if i := got.Data.Incident; i.Ended == nil || i.Cause != "no power" || i.Tasks != 0 || len(got.Data.Alerts) != 1 || got.Data.Alerts[0].Status != "deleted" || got.Data.Alerts[0].Message != "web is busy" {
		t.Errorf("%+v", got)
	}
	var texts []string
	for _, e := range got.Data.Entries {
		texts = append(texts, e.Kind+": "+e.Text+" "+e.DoneBy)
	}
	want := []string{"event: The incident was opened. ", "note: the power was off for an hour ", "task: buy a battery WORK", "event: The incident was solved. ", "event: An alert was taken out: pve1 is away "}
	if len(texts) != len(want) {
		t.Fatalf("%q", texts)
	}
	for n := range want {
		if texts[n] != want[n] {
			t.Errorf("%q, not %q", texts[n], want[n])
		}
	}
	as(t, k, "work", change, `{"open":true}`, "id", id)
	if got, _ = as(t, k, "look", read, "", "id", id); got.Data.Incident.Ended != nil {
		t.Error("it is not open again")
	}
	as(t, k, "root", drop, "", "id", id)
	var left int
	if err := k.DB.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM incident_entries) + (SELECT count(*) FROM incident_alerts)`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d rows are left, %v", left, err)
	}
}

func TestWhoMay(t *testing.T) {
	k := stage(t)
	made, _ := as(t, k, "root", add, `{"title":"x","alerts":["a1"]}`)
	note, _ := as(t, k, "root", write, `{"kind":"note","text":"mine"}`, "id", made.Data.ID)
	task, _ := as(t, k, "root", write, `{"kind":"task","text":"do it"}`, "id", made.Data.ID)
	var event string
	if err := k.DB.QueryRow(t.Context(), `SELECT id FROM incident_entries WHERE kind = 'event'`).Scan(&event); err != nil {
		t.Fatal(err)
	}
	id := []string{"id", made.Data.ID}
	on := func(entry string) []string { return append([]string{"entry", entry}, id...) }
	for _, tc := range []struct {
		name, user string
		do         func(*api.Call) error
		body       string
		params     []string
		want       int
	}{
		{"nobody lists", "none", list, "", nil, 403},
		{"a part of the tenant is not enough to list", "part", list, "", nil, 403},
		{"a part is not enough to read", "part", read, "", id, 403},
		{"a part is not enough to add", "part", add, `{"title":"x"}`, nil, 403},
		{"looking around", "look", around, "", id, 0},
		{"nobody looks around", "none", around, "", id, 403},
		{"nobody gets a report", "none", report, "", id, 403},
		{"a part gets no report", "part", report, "", id, 403},
		{"looking is not adding", "look", add, `{"title":"x"}`, nil, 403},
		{"looking is not changing", "look", change, `{"title":"y"}`, id, 403},
		{"looking is not writing", "look", write, `{"kind":"note","text":"x"}`, id, 403},
		{"looking is not adding alerts", "look", addAlerts, `{"alerts":["a2"]}`, id, 403},
		{"looking is not removing alerts", "look", dropAlert, "", append([]string{"alert", "a1"}, id...), 403},
		{"somebody else's note", "work", rewrite, `{"text":"theirs"}`, on(note.Data.ID), 403},
		{"somebody else's task", "work", rewrite, `{"text":"do it now","done":true}`, on(task.Data.ID), 0},
		{"deleting somebody else's note", "work", erase, "", on(note.Data.ID), 403},
		{"what the server noted", "root", rewrite, `{"text":"no"}`, on(event), 403},
		{"deleting what the server noted", "root", erase, "", on(event), 403},
		{"a note is not done", "root", rewrite, `{"done":true}`, on(note.Data.ID), 400},
		{"managing is not deleting", "work", drop, "", id, 403},
		{"an alert of another tenant", "root", add, `{"title":"x","alerts":["x1"]}`, nil, 404},
		{"another alert of another tenant", "root", addAlerts, `{"alerts":["a2","x1"]}`, id, 404},
		{"no title", "root", add, `{"title":" "}`, nil, 400},
		{"a severity that is none", "root", change, `{"severity":"bad"}`, id, 400},
		{"an end before the beginning", "root", change, `{"ended":"2020-01-01T00:00:00Z"}`, id, 400},
		{"a beginning in the future", "root", change, `{"started":"2999-01-01T00:00:00Z"}`, id, 400},
		{"an incident that is not there", "root", read, "", []string{"id", "no"}, 404},
		{"the author deletes it", "root", erase, "", on(note.Data.ID), 0},
	} {
		if _, got := as(t, k, tc.user, tc.do, tc.body, tc.params...); got != tc.want {
			t.Errorf("%s: %d, not %d", tc.name, got, tc.want)
		}
	}
	// A super admin who works in another tenant sees nothing of this one.
	c := apitest.Call(t, k, "", "id", made.Data.ID)
	c.Caller.Tenant = "acme"
	var refused *api.Refusal
	if err := read(c); !errors.As(err, &refused) || refused.Status != 404 && refused.Status != 403 {
		t.Errorf("the other tenant gets %v", err)
	}
}

func TestAround(t *testing.T) {
	k := stage(t)
	apitest.Exec(t, k,
		`INSERT INTO uptime_objects (connection_id, kind, object, state, name, type, node, tags) VALUES ('c', 'node', 'pve1', 'down', 'pve1', '', '', '{}'), ('c', 'node', 'pve2', 'down', 'pve2', '', '', '{}'), ('d', 'node', 'far', 'down', 'far', '', '', '{}')`,
		`INSERT INTO uptime_states (connection_id, kind, object, since, state, node) SELECT v.c, 'node', v.n, now() AT TIME ZONE 'UTC' - v.ago::interval, v.state, '' FROM (VALUES
			('c', 'pve1', '9 days', 'up'), ('c', 'pve1', '3 hours', 'down'), ('c', 'pve2', '9 days', 'down'), ('d', 'far', '9 days', 'up'), ('d', 'far', '3 hours', 'down')) v(c, n, ago, state)`,
		`INSERT INTO uptime_seen (connection_id, from_at, to_at) SELECT v, now() AT TIME ZONE 'UTC' - interval '9 days', now() AT TIME ZONE 'UTC' FROM unnest(ARRAY['c', 'd']) v`,
		`INSERT INTO audit_logs (id, tenant_id, timestamp, user_email, action, category, resource_type, resource_name, status) VALUES
			('1', 'default', now() AT TIME ZONE 'UTC' - interval '4 hours', 'x@example.test', 'node.reboot', 'nodes', 'node', 'pve1', 'success'),
			('2', 'default', now() AT TIME ZONE 'UTC' - interval '9 hours', 'x@example.test', 'old', 'nodes', 'node', 'pve1', 'success'),
			('3', 'default', now() AT TIME ZONE 'UTC' - interval '4 hours', 'x@example.test', 'login', 'auth', '', '', 'success'),
			('4', 'acme', now() AT TIME ZONE 'UTC' - interval '4 hours', 'x@example.test', 'theirs', 'nodes', 'node', 'pve1', 'success')`)
	made, _ := as(t, k, "root", add, `{"title":"x","alerts":["a1"]}`)
	got, _ := as(t, k, "root", around, "", "id", made.Data.ID)
	if d := got.Data; len(d.Outages) != 1 || d.Outages[0].Name != "pve1" || d.Outages[0].Cluster != "lab" || !d.Outages[0].Still || len(d.Changes) != 1 || d.Changes[0].Action != "node.reboot" || d.Hidden {
		t.Errorf("%+v", d)
	}
	if got, _ = as(t, k, "work", around, "", "id", made.Data.ID); len(got.Data.Outages) != 1 || len(got.Data.Changes) != 0 || !got.Data.Hidden {
		t.Errorf("without the right to the audit log: %+v", got.Data)
	}
	if got, _ = as(t, k, "look", around, "", "id", made.Data.ID); len(got.Data.Outages) != 0 {
		t.Errorf("without the right to see clusters: %+v", got.Data)
	}
	// Nothing says what an incident without alerts is about.
	made, _ = as(t, k, "root", add, `{"title":"x","started":"`+time.Now().Add(-4*time.Hour).UTC().Format(time.RFC3339)+`"}`)
	if got, _ = as(t, k, "root", around, "", "id", made.Data.ID); len(got.Data.Outages) != 2 {
		t.Errorf("%+v", got.Data.Outages)
	}
}

func TestReport(t *testing.T) {
	at := func(hour int) web.Time { return web.Time{Time: time.Date(2026, 12, 24, hour, 0, 0, 0, time.UTC)} }
	end := at(12)
	page := sheet(incident{Title: "a <b>", Severity: "crit", Started: at(9), Ended: &end, Cause: "no power", By: "Ada"}, []alert{{Severity: "warn", Message: "web is busy", First: at(8), Last: at(9)}},
		[]entry{{Kind: "event", Text: "The incident was opened.", At: at(9), Author: "Ada"}, {Kind: "task", Text: "buy a battery", Done: &end, DoneBy: "Bob"}}, at(20).Time).HTML()
	for _, want := range []string{"a &lt;b&gt;", "Critical", "Solved", "3 h 0 min", "no power", "Nothing is written down yet.", "web is busy", "2026-12-24 08:00", "The incident was opened.", "Done by Bob, 2026-12-24 12:00"} {
		if !strings.Contains(page, want) {
			t.Errorf("%q is not in the report", want)
		}
	}
}
