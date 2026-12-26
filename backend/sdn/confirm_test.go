package sdn

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/netguard"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// person adds a user with a role on a connection.
func person(t *testing.T, k *api.Kit, name, tenant, connection string, permissions ...string) {
	t.Helper()
	apitest.Exec(t, k,
		`INSERT INTO rbac_permissions (id, name, category) SELECT p, p, 'x' FROM unnest(ARRAY['connection.view', 'connection.manage']) p ON CONFLICT DO NOTHING`,
		fmt.Sprintf(`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('%[1]s', '%[1]s@example.test', 'user', now(), now())`, name),
		fmt.Sprintf(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('%s', '%s', true, now())`, name, tenant),
		fmt.Sprintf(`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('%[1]s', '%[1]s', now(), now())`, name),
		fmt.Sprintf(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('%[1]s', '%[1]s', '%[1]s', 'connection', '%[2]s', '%[3]s', now())`, name, connection, tenant))
	for _, p := range permissions {
		apitest.Exec(t, k, fmt.Sprintf(`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('%s', '%s')`, name, p))
	}
}

// refused returns the status and the body of an answer that an error makes.
func refused(t *testing.T, err error) (int, map[string]any) {
	t.Helper()
	var no *api.Refusal
	if !errors.As(err, &no) {
		t.Fatalf("not refused: %v", err)
	}
	raw, err := json.Marshal(no.Body)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	return no.Status, body
}

func TestConfirm(t *testing.T) {
	k, c := apitest.New(t), lab.New(t, "pve1", nil)
	c.Stage("zones", "lab", Row{"type": "vxlan", "peers": "10.0.0.1"})
	c.Stage("vnets", "web", Row{"type": "vnet", "zone": "lab", "tag": 10})
	c.Settle()
	apitest.Connect(t, k, "c1", c.URL, lab.Token)
	apitest.Connect(t, k, "own", c.URL, lab.Token)
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('msp', 'msp', 'MSP', 'msp', now(), now())`,
		`DO $$ BEGIN DELETE FROM provider_connections WHERE connection_id = 'own'; UPDATE "Connection" SET tenant_id = 'msp' WHERE id = 'own'; END $$`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v1', 'acme', 'c1', 'A', 'a', 'p1', 'lab')`)
	person(t, k, "viewer", "default", "c1", "connection.view")
	person(t, k, "manager", "default", "c1", "connection.view", "connection.manage")
	person(t, k, "elsewhere", "default", "own", "connection.view", "connection.manage")
	person(t, k, "tenant", "acme", "c1", "connection.view", "connection.manage")
	person(t, k, "owner", "msp", "own", "connection.view", "connection.manage")

	call := func(who, body string) *api.Call {
		id := "c1"
		if who == "owner" {
			id = "own"
		}
		call := apitest.Call(t, k, body, "id", id)
		call.Caller.UserID = who
		call.Caller.Tenant = map[string]string{"tenant": "acme", "owner": "msp"}[who]
		if call.Caller.Tenant == "" {
			call.Caller.Tenant = "default"
		}
		return call
	}
	list := func(who string) (string, error) {
		c := call(who, "")
		err := writer(waiting)(c)
		return c.W.(*httptest.ResponseRecorder).Body.String(), err
	}
	calls := func(what string, want ...string) {
		t.Helper()
		if got := c.Changes(); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	const put = "PUT /cluster/sdn"

	quiet, err := list("manager")
	if err != nil || strings.TrimSpace(quiet) != `{"data":{"waiting":[],"ours":[],"unread":[],"digest":"","pausedSince":null}}` {
		t.Errorf("nothing waits: %s, %v", quiet, err)
	}
	if err := apply(call("manager", "")); err != nil {
		t.Errorf("applied without a body: %v", err)
	}
	calls("nothing waits", put)

	c.Stage("zones", "lab", Row{"mtu": 1400})
	c.Cards("pve1", "+auto vmbr7")
	for _, who := range []string{"viewer", "elsewhere", "tenant"} {
		if text, err := list(who); err == nil || text != "" {
			t.Errorf("%s sees the list: %s", who, text)
		} else if status, body := refused(t, err); status != http.StatusForbidden || body["waiting"] != nil {
			t.Errorf("%s: %d %v", who, status, body)
		}
		err := apply(call(who, ""))
		if status, body := refused(t, err); status != http.StatusForbidden || body["waiting"] != nil || strings.Contains(fmt.Sprint(body), "pve1") {
			t.Errorf("%s applies: %d %v", who, status, body)
		}
	}
	for _, who := range []string{"manager", "owner"} {
		text, err := list(who)
		if err != nil || !strings.Contains(text, `"kind":"zone","id":"lab","in":null,"state":"changed"`) || !strings.Contains(text, `"fields":[{"name":"mtu","from":null,"to":"1400"}]`) ||
			!strings.Contains(text, `"kind":"node","id":"pve1"`) || !strings.Contains(text, "+auto vmbr7") || strings.Contains(text, `"owner":{"kind":"vdc","name":"A"}`) != (who == "manager") {
			t.Errorf("%s: %s, %v", who, text, err)
		}
	}
	var rows int
	count := func(where string) int {
		t.Helper()
		if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_logs WHERE action = 'sdn.apply' AND `+where).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	before := count("true")

	digest := ""
	for _, body := range []string{"", "{", `null`, `{}`, `{"digest": 5}`, `{"digest": "old"}`} {
		status, answer := refused(t, apply(call("manager", body)))
		digest, _ = answer["digest"].(string)
		text, _ := answer["error"].(string)
		if status != http.StatusConflict || answer["code"] != "SDN_CONFIRM" || len(digest) != 64 || len(answer["waiting"].([]any)) != 2 || len(answer["unread"].([]any)) != 0 ||
			!strings.Contains(text, "zone lab") || !strings.Contains(text, "node pve1") {
			t.Errorf("%q: %d %v", body, status, answer)
		}
	}
	calls("not confirmed")
	if count("true") != before {
		t.Error("a refused apply looks like an apply in the audit log")
	}
	c.Stage("zones", "lab", Row{"mtu": 1500})
	if status, answer := refused(t, apply(call("manager", `{"digest": "`+digest+`"}`))); status != http.StatusConflict || answer["digest"] == digest {
		t.Errorf("the list has changed since: %d %v", status, answer)
	} else {
		digest = answer["digest"].(string)
	}
	calls("an old digest")

	confirmed := call("manager", `{"digest": "`+digest+`"}`)
	if err := apply(confirmed); err != nil {
		t.Fatal(err)
	}
	calls("confirmed", put)
	if text := confirmed.W.(*httptest.ResponseRecorder).Body.String(); !strings.HasPrefix(text, `{"data":{"upid":"UPID:pve1:`) {
		t.Errorf("the answer: %s", text)
	}
	var details map[string]any
	if err := k.DB.QueryRow(t.Context(), `SELECT details FROM audit_logs WHERE action = 'sdn.apply' AND status = 'success' ORDER BY timestamp DESC LIMIT 1`).Scan(&details); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(details["confirmed"], []any{"zone lab", "node pve1"}) || details["digest"] != digest || details["upid"] == "" {
		t.Errorf("the audit row: %v", details)
	}
	if n := count(`details::jsonb ? 'confirmed'`); n != 1 {
		t.Errorf("%d rows say that somebody confirmed", n)
	}

	// Proxmox may have applied it although the answer got lost, so the row still says
	// who confirmed what.
	for what, trouble := range map[string]lab.Trouble{"lost": {Lost: true}, "refused": {Status: 500, Message: "got lock request timeout"}} {
		c.Stage("zones", "lab", Row{"mtu": 1600 + len(what)})
		_, answer := refused(t, apply(call("manager", "")))
		c.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
			if method == "PUT" {
				return &trouble
			}
			return nil
		}
		if status, body := refused(t, apply(call("manager", fmt.Sprintf(`{"digest": "%s"}`, answer["digest"])))); status != http.StatusBadGateway {
			t.Errorf("%s: %d %v", what, status, body)
		}
		c.Trouble = nil
		details = nil
		if err := k.DB.QueryRow(t.Context(), `SELECT details FROM audit_logs WHERE action = 'sdn.apply' AND status = 'failure' ORDER BY timestamp DESC LIMIT 1`).Scan(&details); err != nil {
			t.Fatal(err)
		}
		if want := (map[string]any{"confirmed": []any{"zone lab"}, "digest": answer["digest"]}); !reflect.DeepEqual(details, want) {
			t.Errorf("the audit row of an apply that is %s: %v", what, details)
		}
	}
	c.Settle()
	c.Changes()
	failed := count(`status = 'failure'`)

	// Changes of tenants are not on the list, but are shown.
	conn, err := call("manager", "").PVE("c1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := netguard.Of(k).Send(t.Context(), conn, "POST", "/cluster/sdn/vnets", [][2]string{{"vnet", "v1"}, {"zone", "lab"}, {"tag", "3"}, {"type", "vnet"}}); err != nil {
		t.Fatal(err)
	}
	c.Changes()
	if text, err := list("manager"); err != nil || !strings.Contains(text, `"waiting":[],"ours":[{"kind":"vnet","id":"v1"`) || !strings.Contains(text, `"digest":""`) {
		t.Errorf("ours: %s, %v", text, err)
	}
	if err := apply(call("manager", "")); err != nil {
		t.Errorf("only ours waits: %v", err)
	}
	calls("only ours", put)

	// A cluster that does not say what waits gets no apply.
	c.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if path == "/cluster/sdn/zones" {
			return &lab.Trouble{Status: 500, Message: "got timeout"}
		}
		return nil
	}
	if status, answer := refused(t, apply(call("manager", ""))); status != http.StatusBadGateway || !strings.Contains(fmt.Sprint(answer["error"]), "got timeout") {
		t.Errorf("in doubt: %d %v", status, answer)
	}
	calls("in doubt")
	if n := count(`status = 'failure'`); n != failed+1 {
		t.Errorf("%d more rows of an apply that failed", n-failed)
	}
	if n := count(`status = 'failure' AND details IS NULL`); n != 1 {
		t.Error("an apply that nobody confirmed has details")
	}
}

func TestPausedSince(t *testing.T) {
	k, c := apitest.New(t), lab.New(t, "pve1", nil)
	apitest.Connect(t, k, "c1", c.URL, lab.Token)
	call := apitest.Call(t, k, "", "id", "c1")
	conn, err := call.PVE("c1")
	if err != nil {
		t.Fatal(err)
	}
	c.Cards("pve1", "+auto vmbr7")
	if err := netguard.Of(k).Clear(t.Context(), conn); err == nil {
		t.Fatal("not paused")
	}
	if err := writer(waiting)(call); err != nil {
		t.Fatal(err)
	}
	if text := call.W.(*httptest.ResponseRecorder).Body.String(); !strings.Contains(text, `"pausedSince":"20`) {
		t.Error(text)
	}
}
