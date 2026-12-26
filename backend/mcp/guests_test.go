package mcp

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// knows gives the cluster c1 answers to what the lab has no answer for. The lab
// still keeps what it was told.
func (w *world) knows(answers map[string]any) {
	w.Helper()
	front := httptest.NewTLSServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		answer := httptest.NewRecorder()
		w.one.ServeHTTP(answer, r)
		if v, known := answers[r.Method+" "+strings.TrimPrefix(r.URL.Path, "/api2/json")]; known && answer.Code == http.StatusNotImplemented {
			_ = json.NewEncoder(out).Encode(map[string]any{"data": v})
			return
		}
		maps.Copy(out.Header(), answer.Header())
		out.WriteHeader(answer.Code)
		_, _ = out.Write(answer.Body.Bytes())
	}))
	w.Cleanup(front.Close)
	apitest.Exec(w.T, w.Kit, `UPDATE "Connection" SET "baseUrl" = '`+front.URL+`' WHERE id = 'c1'`)
}

// Roles can be given for a tag. So who sets one hands out rights, and that is
// never done without a question.
func TestTagsAreRights(t *testing.T) {
	w := newWorld(t)
	w.knows(map[string]any{"GET /cluster/options": map[string]any{}})
	apitest.Exec(t, w.Kit, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('tom', 'tom@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('tom', 'default', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('tom', 'tom', 'role_vm_admin', 'tag', 'team-b', 'default', now())`)
	toms := func() int {
		return apitest.Ask(t, w.Kit, "tom", "GET", "/api/v1/connections/c1/guests/qemu/a/101/config", "").Code
	}
	id, secret := w.token("default", "root", nil, "vms:read", "vms:write")
	w.open(id, askDangerous)
	a := w.agent(secret)
	db := "c1:qemu:a:101"

	if r := w.use(a, "change_guest", map[string]any{"guest": db, "tags": "team-b"}); !r.IsError || !strings.HasPrefix(textOf(r), `There is no argument "tags"`) {
		t.Errorf("change_guest takes tags: %s", textOf(r))
	}
	args := map[string]any{"guest": db, "tags": "team-b"}
	q := question(t, w.use(a, "set_guest_tags", args))
	if want := `Change the tags of "db" (c1:qemu:a:101) from "none" to "team-b". A role can belong to a tag, so this can decide who sees, changes and deletes the guest.`; q.Will != want {
		t.Errorf("asks %s\nwant %s", q.Will, want)
	}
	if status := toms(); w.one.Changes() != nil || status != http.StatusForbidden {
		t.Fatalf("a question gave tom the guest: %d", status)
	}
	args["confirm"] = q.Confirm
	if r := w.use(a, "set_guest_tags", args); r.IsError || w.one.Guest(101).Config["tags"] != "team-b" || toms() != http.StatusOK {
		t.Errorf("with the confirmation: %s", textOf(r))
	}

	// It names the tags that go, and an empty text takes all away.
	args = map[string]any{"guest": db, "tags": ""}
	q = question(t, w.use(a, "set_guest_tags", args))
	if want := `from "team-b" to "none".`; !strings.Contains(q.Will, want) {
		t.Errorf("asks %s\nwant %s", q.Will, want)
	}
	w.one.Changes()
	args["confirm"] = q.Confirm
	if r := w.use(a, "set_guest_tags", args); r.IsError || w.one.Guest(101).Config["tags"] != nil || toms() != http.StatusForbidden {
		t.Errorf("taking them away: %s, %v", textOf(r), w.one.Guest(101).Config)
	}
	if calls := w.one.Changes(); !slices.Equal(calls, []string{"POST /nodes/a/qemu/101/config background_delay=3&delete=tags&digest=d101"}) {
		t.Errorf("Proxmox was told %v", calls)
	}
}
