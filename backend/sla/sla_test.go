package sla

import (
	"errors"
	"net/http"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

func status(err error) int {
	var r *api.Refusal
	switch {
	case err == nil:
		return http.StatusOK
	case errors.As(err, &r):
		return r.Status
	}
	return http.StatusInternalServerError
}

// A grant on one connection reaches only the policies and windows of that one.
func TestGrantOnOneConnection(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('b1', 'one', 'pbs', 'https://x', 'x', now())`,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c1', 'one', 'pve', 'https://x', 'x', now()), ('c2', 'two', 'pve', 'https://x', 'x', now()) RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('one', 'one@example.test', 'viewer', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('one', 'default', true, now())`,
		`INSERT INTO rbac_permissions (id, name, category, description) VALUES ('pv', 'connection.view', 'connection', ''), ('pm', 'alerts.manage', 'alerts', '') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r_one', 'one', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_one', id FROM rbac_permissions WHERE name IN ('connection.view', 'alerts.manage')`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g_one', 'one', 'r_one', 'connection', 'c1', 'default', now())`,
		`INSERT INTO sla_policies (id, name, target, guests, tags, created_by, updated_at) VALUES
			('mine', 'mine', 99, '[{"connectionId": "c1", "vmid": 5}]', '{}', 'x', now()), ('both', 'both', 99, '[{"connectionId": "c1", "vmid": 5}, {"connectionId": "c2", "vmid": 5}]', '{}', 'x', now()),
			('tags', 'tags', 99, '[]', '{a}', 'x', now()), ('empty', 'empty', 99, '[]', '{}', 'x', now())`,
		`INSERT INTO sla_maintenance_windows (id, scope, connection_id, policy_id, starts_at, ends_at, reason, created_by) VALUES
			('w1', 'connection', 'c1', NULL, now(), now(), 'x', 'x'), ('w2', 'connection', 'c2', NULL, now(), now(), 'x', 'x'), ('w3', 'policy', NULL, 'both', now(), now(), 'x', 'x')`)
	call := func(body string, params ...string) *api.Call {
		c := apitest.Call(t, k, body, params...)
		c.Caller.UserID, c.Caller.Email = "one", "one@example.test"
		return c
	}
	for id, want := range map[string]int{"w1": 200, "w2": 404, "w3": 403} {
		if got := status(removeWindow(call("", "id", id))); got != want {
			t.Errorf("remove window %s: %d, want %d", id, got, want)
		}
	}
	const rename = `{"name": "new", "target": 99, "guests": [{"connectionId": "c1", "vmid": 5}]}`
	for id, want := range map[string]int{"mine": 200, "both": 403, "tags": 403, "empty": 403} {
		if got := status(changePolicy(call(rename, "id", id))); got != want {
			t.Errorf("change policy %s: %d, want %d", id, got, want)
		}
		if got := status(removePolicy(call("", "id", id))); got != want {
			t.Errorf("remove policy %s: %d, want %d", id, got, want)
		}
	}
	for body, want := range map[string]int{
		`{"scope": "connection", "connectionId": "c1", "startsAt": "2027-01-01T00:00Z", "endsAt": "2027-01-02T00:00Z", "reason": "x"}`: 200,
		`{"scope": "connection", "connectionId": "c2", "startsAt": "2027-01-01T00:00Z", "endsAt": "2027-01-02T00:00Z", "reason": "x"}`: 400,
		`{"scope": "connection", "connectionId": "b1", "startsAt": "2027-01-01T00:00Z", "endsAt": "2027-01-02T00:00Z", "reason": "x"}`: 400,
		`{"scope": "policy", "policyId": "tags", "startsAt": "2027-01-01T00:00Z", "endsAt": "2027-01-02T00:00Z", "reason": "x"}`:       403,
	} {
		if got := status(addWindow(call(body))); got != want {
			t.Errorf("add %s: %d, want %d", body, got, want)
		}
	}
}

func TestReadWindow(t *testing.T) {
	good := func() loose.Object {
		return loose.Object{"scope": "guest", "connectionId": "c", "vmid": 7.0, "startsAt": "2027-01-01T00:00:00+02:00", "endsAt": "2027-02-01T00:00:00+02:00", "reason": " r "}
	}
	w, err := readWindow(good())
	if err != nil || *w.VMID != 7 || w.Reason != "r" || w.Starts.UTC().Hour() != 22 {
		t.Errorf("got %+v, %v", w, err)
	}
	for key, bad := range map[string]any{"scope": "x", "connectionId": "a/b", "vmid": 0.0, "startsAt": "2027-01-01", "endsAt": "2027-02-01T00:00:01+02:00", "reason": ""} {
		o := good()
		o[key] = bad
		if _, err := readWindow(o); err == nil {
			t.Errorf("accepted %s %v", key, bad)
		}
	}
}

// Only one of two who delete the same thing is told that it is deleted.
func TestDeletedMeanwhile(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`INSERT INTO sla_policies (id, name, target, guests, tags, created_by, updated_at) VALUES ('p', 'p', 99, '[]', '{a}', 'x', now())`,
		`INSERT INTO sla_maintenance_windows (id, scope, policy_id, starts_at, ends_at, reason, created_by) VALUES ('w', 'policy', 'p', now(), now(), 'x', 'x')`)
	remove := func(id, statement string, do func(*api.Call) error) {
		t.Helper()
		c := apitest.Call(t, k, "", "id", id)
		if got := status(apitest.Behind(t, k, []string{statement}, func() error { return do(c) })); got != http.StatusNotFound {
			t.Errorf("remove %s: got %d", id, got)
		}
	}
	remove("w", `DELETE FROM sla_maintenance_windows WHERE id = 'w'`, removeWindow)
	remove("p", `DELETE FROM sla_policies WHERE id = 'p'`, removePolicy)
}
