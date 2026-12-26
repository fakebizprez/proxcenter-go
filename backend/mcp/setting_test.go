package mcp

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/configbackup"
)

type shownSetting struct {
	Data struct {
		Changes bool
		Ask     string
		Tools   []struct {
			Name, About   string
			Changes, Asks bool
		}
	}
}

const settingsPath = "/api/v1/settings/api-tokens/"

func TestSetting(t *testing.T) {
	w := newWorld(t)
	w.member("olga", "acme", "role_tenant_operator")
	w.member("vera", "acme", "role_tenant_viewer")
	w.member("zoe", "default", "role_viewer")
	apitest.Exec(t, w.Kit, `INSERT INTO tenants (id, slug, name, operating_model, api_self_service, created_at, updated_at) VALUES ('other', 'other', 'Other', 'msp', true, now(), now())`,
		`UPDATE tenants SET api_self_service = true WHERE id = 'acme'`,
		// paul works for the provider and may manage tokens, and nothing else.
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('tokens', 'Tokens', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'tokens', id FROM rbac_permissions WHERE name IN ('admin.apitokens', 'admin.apitokens.view')`)
	w.member("paul", "default", "tokens")
	w.member("otto", "other", "role_tenant_admin")
	mine, secret := w.token("acme", "ann", nil, "vms:read", "vms:power", "vms:write")
	protected, _ := w.token("acme", "root", nil, "vms:read")

	do := func(user, method, id, body string, status int) shownSetting {
		t.Helper()
		r := apitest.Ask(t, w.Kit, user, method, settingsPath+id+"/mcp", body)
		if r.Code != status {
			t.Errorf("%s %s by %s: %d %s, want %d", method, body, user, r.Code, r.Body, status)
		}
		var s shownSetting
		_ = json.Unmarshal(r.Body.Bytes(), &s)
		return s
	}
	is := func(s shownSetting, changes bool, ask string) {
		t.Helper()
		if s.Data.Changes != changes || s.Data.Ask != ask {
			t.Errorf("changes %v, ask %q, want %v and %q", s.Data.Changes, s.Data.Ask, changes, ask)
		}
	}
	const on, off = `{"changes":true,"ask":"dangerous"}`, `{"changes":false,"ask":"dangerous"}`

	// It is off until somebody turns it on.
	first := do("ann", "GET", mine, "", 200)
	is(first, false, "dangerous")
	found := map[string][2]bool{}
	for _, tool := range first.Data.Tools {
		if tool.About == "" {
			t.Errorf("%s says nothing", tool.Name)
		}
		found[tool.Name] = [2]bool{tool.Changes, tool.Asks}
	}
	for name, want := range map[string][2]bool{"list_guests": {false, false}, "start_guest": {true, false}, "stop_guest": {true, true}, "change_guest": {true, false}} {
		if got, ok := found[name]; !ok || got != want {
			t.Errorf("%s: %v, %v", name, got, ok)
		}
	}
	for _, name := range []string{"delete_guest", "list_storage"} {
		if _, ok := found[name]; ok {
			t.Errorf("%s is shown, and the token cannot use it", name)
		}
	}
	if n := w.count(`SELECT count(*) FROM api_token_mcp`); n != 0 {
		t.Errorf("looking stored %d rows", n)
	}

	is(do("ann", "PUT", mine, on, 200), true, "dangerous")
	every := do("ann", "PUT", mine, `{"changes":true,"ask":"every"}`, 200)
	is(every, true, "every")
	if i := slices.IndexFunc(every.Data.Tools, func(r struct {
		Name, About   string
		Changes, Asks bool
	}) bool {
		return r.Name == "start_guest"
	}); i < 0 || !every.Data.Tools[i].Asks {
		t.Errorf("start_guest does not ask: %+v", every.Data.Tools)
	}
	is(do("ann", "GET", mine, "", 200), true, "every")
	if n := w.count(`SELECT count(*) FROM audit_logs WHERE action = 'apitoken.mcp' AND category = 'api_tokens' AND resource_id = $1 AND resource_name = 'agent' AND user_id = 'ann' AND tenant_id = 'acme' AND status = 'success'`, mine); n != 2 {
		t.Errorf("%d rows of the changes", n)
	}
	if n := w.count(`SELECT count(*) FROM audit_logs WHERE action = 'apitoken.mcp' AND details->'before' = '{"changes":true,"ask":"dangerous"}' AND details->'after' = '{"changes":true,"ask":"every"}'`); n != 1 {
		t.Error("no row has the old and the new values")
	}

	// Who may, and who may not.
	for _, user := range []string{"olga", "vera", "zoe"} {
		do(user, "GET", mine, "", 403)
		do(user, "PUT", mine, on, 403)
	}
	do("", "GET", mine, "", 401)
	do("", "PUT", mine, on, 401)
	do("otto", "GET", mine, "", 404)
	do("otto", "PUT", mine, off, 404)
	do("root", "GET", mine, "", 200)
	do("ann", "GET", protected, "", 404)
	do("ann", "PUT", protected, on, 404)
	do("root", "PUT", protected, on, 200)
	do("ann", "GET", "nothing", "", 404)
	do("paul", "GET", mine, "", 200)
	do("paul", "PUT", mine, off, 200) // closing is for everybody who may delete it
	do("paul", "PUT", mine, on, 403)
	apitest.Exec(t, w.Kit, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('paul', 'acme', false, now())`)
	do("paul", "PUT", mine, on, 403) // he could not make such a token
	is(do("ann", "GET", mine, "", 200), false, "dangerous")
	apitest.Exec(t, w.Kit, `UPDATE tenants SET api_self_service = false WHERE id = 'acme'`)
	do("ann", "GET", mine, "", 403)
	do("ann", "PUT", mine, on, 403)
	apitest.Exec(t, w.Kit, `UPDATE tenants SET api_self_service = true WHERE id = 'acme'`)

	// No token turns it on, not even its own.
	_, strong := w.token("default", "root", nil, "identity:write")
	for _, s := range []string{secret, strong} {
		for _, method := range []string{"GET", "PUT"} {
			if status, body := w.direct(s, method, settingsPath+mine+"/mcp"); status != 401 {
				t.Errorf("%s with a token: %d %s", method, status, body)
			}
		}
	}

	for _, body := range []string{``, `{`, `[]`, `{}`, `{"changes":true}`, `{"changes":"yes","ask":"dangerous"}`, `{"changes":true,"ask":"never"}`, `{"changes":true,"ask":"dangerous","more":1}`} {
		do("ann", "PUT", mine, body, http.StatusBadRequest)
	}

	// It stays with a new secret, and goes with the token.
	do("ann", "PUT", mine, on, 200)
	if _, _, err := w.Tokens.Rotate(t.Context(), mine, "ann"); err != nil {
		t.Fatal(err)
	}
	is(do("ann", "GET", mine, "", 200), true, "dangerous")
	if err := w.Tokens.Delete(t.Context(), mine); err != nil {
		t.Fatal(err)
	}
	if n := w.count(`SELECT count(*) FROM api_token_mcp WHERE token_id = $1`, mine); n != 0 {
		t.Error("the setting outlives its token")
	}
	if !slices.Contains(configbackup.Tables(), "api_token_mcp") {
		t.Error("it is not in the backup of the configuration")
	}
}
