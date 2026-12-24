package alerts

import (
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func TestLimit(t *testing.T) {
	for text, want := range map[string]int{"": 100, "2": 2, " 3x": 3, "-4": -4, "+5.9": 5, "99999999999999999999": 500, "-99999999999999999999": -2147483648} {
		if n, ok := limit(text); n != want || !ok {
			t.Errorf("limit(%q) = %d, %t", text, n, ok)
		}
	}
	if _, ok := limit("x1"); ok {
		t.Error("x1 is a number")
	}
}

func TestShows(t *testing.T) {
	seen := []tenant.Row{{"id": "c1", "name": "Lab", "nodes": []tenant.Row{{"node": "pve1", "guests": []tenant.Row{{"type": "lxc", "vmid": "100", "name": ""}}}}}}
	text := func(s string) *string { return &s }
	for _, tc := range []struct {
		kind, id, name, source string
		want                   bool
	}{
		{"node", "PVE1", "", "lab", true}, {"NODE", "", "pve1", "", true}, {"node", "pve1", "", "other", false}, {"node", "", "", "lab", false},
		{"cluster", "c1", "", "x", true}, {"cluster", "C1", "", "", false}, {"cluster", "", "LAB", "", true},
		{"ct", "100", "", "lab", true}, {"guest", "", "lxc/100", "lab", true}, {"vm", "101", "", "lab", false}, {"vm", "100", "", "other", false},
		{"server", "c1", "Lab", "lab", false}, {"", "", "", "", false},
	} {
		if got := shows(seen, alert{EntityType: text(tc.kind), EntityID: text(tc.id), EntityName: text(tc.name), Source: tc.source}); got != tc.want {
			t.Errorf("%+v: %t", tc, got)
		}
	}
	if shows(seen, alert{}) {
		t.Error("an alert about nothing is shown")
	}
}

// Reports of one problem that arrive together count as one alert.
func TestSynchronizeTogether(t *testing.T) {
	k := apitest.New(t)
	const body = `{"alerts": [{"severity": "crit", "message": "m", "source": "lab", "entityId": "a"}, {"severity": "crit", "message": "m", "source": "lab", "entityId": "b"}]}`
	done := make(chan error)
	for range 4 {
		c := apitest.Call(t, k, body)
		go func() { done <- synchronize(c) }()
	}
	for range 4 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	var rows, seen int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*), sum(occurrences) FROM frontend_alerts`).Scan(&rows, &seen); err != nil || rows != 2 || seen != 8 {
		t.Errorf("%d alerts seen %d times, %v", rows, seen, err)
	}
}

func TestTheSilenceOfALimitedUser(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('p1', 'alerts.manage', 'alerts') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r1', 'R', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r1', id FROM rbac_permissions WHERE name = 'alerts.manage'`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('u1', 'u1@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('u1', 'default', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g1', 'u1', 'r1', 'vm', 'c1:pve1:qemu:100', 'default', now())`,
		`INSERT INTO alert_silences (id, fingerprint, silenced_by) VALUES ('s1', 'f1', 'user')`)
	try := func(user string) error {
		c := apitest.Call(t, k, "")
		c.R = httptest.NewRequest("DELETE", "/?fingerprint=f1", nil).WithContext(t.Context())
		c.Caller.UserID = user
		return lift(c)
	}
	var refused *api.Refusal
	if err := try("u1"); !errors.As(err, &refused) || refused.Status != 404 {
		t.Errorf("a limited user got %v", err)
	}
	var there int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM alert_silences`).Scan(&there); err != nil || there != 1 {
		t.Errorf("%d silences left, %v", there, err)
	}
	if err := try("root"); err != nil {
		t.Error(err)
	}
}
