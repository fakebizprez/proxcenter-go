package gpu

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

func TestParseLoad(t *testing.T) {
	all, err := parseLoad("00000000:82:00.0, 5, 0, 16384, 31, 11.30, 250.00\n00000000:03:00.0, 87, 12288, 24564, 71, 301.55, [N/A]\n")
	if err != nil || len(all) != 2 || all[0].Card != "0000:03:00" || *all[0].Load != 0.87 || *all[0].Memory != 12<<30 || *all[0].Temperature != 71 || all[0].PowerLimit != nil || all[1].Card != "0000:82:00" {
		t.Errorf("%+v %v", all, err)
	}
	for _, bad := range []string{"", "\n", "NVIDIA-SMI has failed because it couldn't communicate with the NVIDIA driver.", "a, b, c, d, e, f, g", "00000000:82:00.0, 5"} {
		if all, err := parseLoad(bad); err == nil {
			t.Errorf("%q gives %+v", bad, all)
		}
	}
}

const (
	oneCard   = `"00000000:00:10.0, 50, 1024, 2048, 60, 100, 200\n"`
	guestPID  = `{"pid": 5}`
	guestDone = `{"exited": 1, "exitcode": 0, "out-data": ` + oneCard + `}`
)

func TestLoadOfCards(t *testing.T) {
	agent := map[string]string{"/nodes/a/qemu/7/agent/exec": guestPID, "/nodes/a/qemu/7/agent/exec-status": guestDone}
	c, _ := stand(t, agent)
	said := "00000000:02:00.0, 10, 1024, 4096, 40, 20, 200\n"
	m := &meter{Kit: c.Kit, shell: func(_ context.Context, _ proxmox.Connection, node string) (string, error) {
		if said == "" {
			return "", errors.New("no route")
		}
		return said, nil
	}}
	apitest.Exec(t, c.Kit, `INSERT INTO card_places (connection_id, kind, name) VALUES ('c', 'node', 'a'), ('c', 'guest', '7'), ('c', 'guest', '8'), ('c', 'guest', '9')`,
		`INSERT INTO card_readings (connection_id, card, vmid, at) VALUES ('c', 'old', 0, '2020-01-01')`)
	check := func(places, readings string) {
		t.Helper()
		var a, b string
		if err := c.DB.QueryRow(t.Context(), `SELECT (SELECT string_agg(name || ': ' || problem, ', ' ORDER BY name) FROM card_places), (SELECT string_agg(concat_ws(' ', card, vmid, load), ', ' ORDER BY at, vmid) FROM card_readings)`).Scan(&a, &b); err != nil || a != places || b != readings {
			t.Errorf("got %q and %q, not %q and %q (%v)", a, b, places, readings, err)
		}
	}
	now := time.Now().UTC().Add(-5 * time.Minute)
	if err := m.pass(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	const first = "c:a:0000:02:00 0 0.1, c:a:0000:01:00 7 0.5"
	check("7: , 8: The guest is off, 9: The guest has no graphics card any more, a: ", first)
	said = ""
	apitest.Exec(t, c.Kit, `DELETE FROM card_places WHERE kind = 'guest'`)
	if err := m.pass(t.Context(), now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	check("a: The node cannot be asked: no route", first)
}

func TestGuestThatFails(t *testing.T) {
	two := strings.TrimSuffix(oneCard, `"`) + strings.TrimPrefix(oneCard, `"`)
	for name, tt := range map[string]struct{ done, want string }{
		"the driver is missing": {`{"exited": 1, "exitcode": 127, "err-data": "not found"}`, "not found"},
		"another program":       {`{"exited": 1, "exitcode": 0, "out-data": "hello"}`, "is not understood"},
		"more cards":            {`{"exited": 1, "exitcode": 0, "out-data": ` + two + `}`, "more cards"},
	} {
		c, conn := stand(t, map[string]string{"/nodes/a/qemu/7/agent/exec": guestPID, "/nodes/a/qemu/7/agent/exec-status": tt.done})
		m := &meter{Kit: c.Kit}
		if _, err := m.ask(t.Context(), conn, Read(t.Context(), c.Kit, conn), place{"c", "guest", "7"}); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestWhoSeesLoad(t *testing.T) {
	c, _ := stand(t, map[string]string{"/nodes/a/qemu/7/agent/exec": guestPID, "/nodes/a/qemu/7/agent/exec-status": guestDone})
	k := c.Kit
	m := &meter{Kit: k, shell: func(context.Context, proxmox.Connection, string) (string, error) { return "", errors.New("no route") }}
	apitest.Exec(t, k,
		`INSERT INTO rbac_permissions (id, name, category) SELECT v, v, 'x' FROM unnest(ARRAY['node.view', 'vm.view', 'admin.settings']) v ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) SELECT v, v, false, now(), now() FROM unnest(ARRAY['node', 'guest']) v`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('node', 'node.view'), ('guest', 'vm.view')`,
		`INSERT INTO users (id, email, role, created_at, updated_at) SELECT v, v || '@example.test', 'user', now(), now() FROM unnest(ARRAY['node', 'guest', 'other', 'none']) v`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT v, 'default', true, now() FROM unnest(ARRAY['node', 'guest', 'other', 'none']) v`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('1', 'node', 'node', 'global', NULL, 'default', now()), ('2', 'guest', 'guest', 'vm', 'c:a:qemu:7', 'default', now()), ('3', 'other', 'guest', 'vm', 'c:a:qemu:8', 'default', now())`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO card_readings (connection_id, card, vmid, at, load, memory, memory_size, temperature) SELECT 'c', card, vmid, (now() AT TIME ZONE 'UTC') - n * interval '1 minute', n / 10.0, 1, 2, 50 + n
			FROM (VALUES ('c:a:0000:02:00', 0), ('c:a:0000:01:00', 7), ('c:a:0000:01:00', 66)) v(card, vmid), generate_series(1, 2) n`)
	call := func(user, tenant string, do func(*api.Call) error, query, body string) string {
		t.Helper()
		one := apitest.Call(t, k, body)
		one.Caller.UserID, one.Caller.Tenant, one.R.URL.RawQuery = user, tenant, query
		var refused *api.Refusal
		if err := do(one); errors.As(err, &refused) {
			return fmt.Sprint(refused.Status)
		} else if err != nil {
			return "403"
		}
		var out struct {
			Data []struct {
				VMID *int
				Name string
				On   bool
			}
			Problem *string
		}
		if err := json.Unmarshal(one.W.(*httptest.ResponseRecorder).Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		text := ""
		for _, v := range out.Data {
			switch {
			case v.VMID != nil:
				text += fmt.Sprint(*v.VMID, " ")
			case v.Name != "":
				text += fmt.Sprint(v.Name, v.On, " ")
			default:
				text += "point "
			}
		}
		if out.Problem != nil {
			text = "problem " + *out.Problem
		}
		return strings.TrimSpace(text)
	}
	const ofGuest, ofNode = "hours=720&vmid=7&card=c:a:0000:01:00", "hours=720&card=c:a:0000:02:00"
	const on = `{"connection": "c", "kind": "guest", "name": "7", "on": true}`
	for _, tc := range []struct {
		name, user, tenant string
		do                 func(*api.Call) error
		query, body, want  string
	}{
		{"an administrator", "root", "default", m.show, "", "", "7 0"},
		{"who sees nodes", "node", "default", m.show, "", "", "0"},
		{"who sees the guest", "guest", "default", m.show, "", "", "7"},
		{"who sees another guest", "other", "default", m.show, "", "", ""},
		{"nobody", "none", "default", m.show, "", "", "403"},
		{"a tenant with virtual datacenters", "root", "acme", m.show, "", "", "404"},
		{"the past of a guest", "guest", "default", m.history, ofGuest, "", "point"},
		{"the past of a node", "node", "default", m.history, ofNode, "", "point"},
		{"the past of a hidden guest", "node", "default", m.history, ofGuest, "", "404"},
		{"the past of a node without its right", "guest", "default", m.history, ofNode, "", "404"},
		{"a guest that had the card before", "root", "default", m.history, "hours=24&vmid=66&card=c:a:0000:01:00", "", "404"},
		{"another time", "root", "default", m.history, "hours=2&card=c:a:0000:02:00", "", "400"},
		{"places without the right", "node", "default", m.places, "", "", "403"},
		{"places of another tenant", "root", "acme", m.places, "", "", "403"},
		{"choosing without the right", "node", "default", m.choose, "", on, "403"},
		{"choosing", "root", "default", m.choose, "", on, "problem"},
		{"choosing a node that is silent", "root", "default", m.choose, "", `{"connection": "c", "kind": "node", "name": "a", "on": true}`, "problem The node cannot be asked: no route"},
		{"choosing a guest without a card", "root", "default", m.choose, "", strings.Replace(on, "7", "9", 1), "404"},
		{"choosing nothing", "root", "default", m.choose, "", `{"on": true}`, "404"},
		{"places", "root", "default", m.places, "", "", "atrue 7true 8false"},
		{"no longer", "root", "default", m.choose, "", strings.Replace(on, "true", "false", 1), "problem"},
		{"places after that", "root", "default", m.places, "", "", "atrue 7false 8false"},
	} {
		if got := call(tc.user, tc.tenant, tc.do, tc.query, tc.body); got != tc.want {
			t.Errorf("%s: %q, not %q", tc.name, got, tc.want)
		}
	}
}
