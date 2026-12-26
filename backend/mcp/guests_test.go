package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// knows gives the cluster c1 answers to what the lab has no answer for. The lab
// still keeps what it was told.
func (w *world) knows(answers map[string]func(url.Values) any) {
	w.Helper()
	front := httptest.NewTLSServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		answer := httptest.NewRecorder()
		w.one.ServeHTTP(answer, r)
		if do := answers[r.Method+" "+strings.TrimPrefix(r.URL.Path, "/api2/json")]; do != nil && answer.Code == http.StatusNotImplemented {
			form, _ := url.ParseQuery(string(body))
			_ = json.NewEncoder(out).Encode(map[string]any{"data": do(form)})
			return
		}
		maps.Copy(out.Header(), answer.Header())
		out.WriteHeader(answer.Code)
		_, _ = out.Write(answer.Body.Bytes())
	}))
	w.Cleanup(front.Close)
	apitest.Exec(w.T, w.Kit, `UPDATE "Connection" SET "baseUrl" = '`+front.URL+`' WHERE id = 'c1'`)
}

func gives(v any) func(url.Values) any { return func(url.Values) any { return v } }

// Roles can be given for a tag. So who sets one hands out rights, and that is
// never done without a question.
func TestTagsAreRights(t *testing.T) {
	w := newWorld(t)
	w.knows(map[string]func(url.Values) any{"GET /cluster/options": gives(map[string]any{})})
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

// A disk cannot be made smaller again. So a call that is sent again after a lost
// answer must not make it larger a second time.
func TestADiskGrowsOnce(t *testing.T) {
	w := newWorld(t)
	size := 4
	w.knows(map[string]func(url.Values) any{"PUT /nodes/a/qemu/101/resize": func(form url.Values) any {
		// As Proxmox reads it: what to add with a plus, and the new size without.
		more, adds := strings.CutPrefix(form.Get("size"), "+")
		n, _ := strconv.Atoi(strings.TrimSuffix(more, "G"))
		if adds {
			n += size
		}
		size = n
		return nil
	}})
	id, secret := w.token("default", "root", nil, "vms:read", "vms:write")
	w.open(id, askDangerous)
	args := map[string]any{"guest": "c1:qemu:a:101", "disk": "scsi0", "to": "14G"}
	w.lost(secret, "grow_disk", args)
	a := w.agent(secret)
	r := w.use(a, "grow_disk", args)
	if told := "PUT /nodes/a/qemu/101/resize disk=scsi0&size=14G"; r.IsError || size != 14 || !slices.Equal(w.one.Changes(), []string{told, told}) {
		t.Errorf("sent twice: %s, and the disk has %d GB", textOf(r), size)
	}
	if strings.Contains(textOf(r), "resized by") {
		t.Errorf("the answer takes the new size for the difference: %s", textOf(r))
	}
	for _, to := range []string{"+10G", "10", "", "-1G", "0G", "10G ", "1e3G", "10GB", "10g"} {
		args["to"] = to
		if r := w.use(a, "grow_disk", args); !r.IsError || textOf(r) != `The argument "to" must be a size with its unit, such as 50G.` || w.one.Changes() != nil {
			t.Errorf("%q: %s", to, textOf(r))
		}
	}
}

// A person agrees to the question and does not see what the agent was told. So
// it says of each kind of guest what stops.
func TestQuestionsSayWhatStops(t *testing.T) {
	w := newWorld(t)
	id, secret := w.token("default", "root", nil, "vms:read", "vms:migrate", "vms:snapshot")
	w.open(id, askDangerous)
	a := w.agent(secret)
	for _, tt := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"migrate_guest", map[string]any{"guest": box, "node": "b"}, `Move "box" (c1:lxc:a:102) to the node "b", also if it runs: yes. During the move a virtual machine goes on running, and a container is stopped and started again. Storage there: the same.`},
		{"migrate_guest", map[string]any{"guest": "c1:qemu:a:100", "node": "b", "live": false, "storage": "fast"}, `Move "web" (c1:qemu:a:100) to the node "b", also if it runs: no. During the move a virtual machine goes on running, and a container is stopped and started again. Storage there: fast.`},
		{"roll_back_snapshot", map[string]any{"guest": "c1:qemu:a:100", "snapshot": "one"}, `Put "web" (c1:qemu:a:100) back into the state of the snapshot "one". What changed since then is lost. If it runs, it is switched off, and starts again by itself only when the snapshot has its memory.`},
	} {
		if q := question(t, w.use(a, tt.tool, tt.args)); q.Will != tt.want {
			t.Errorf("%s asks %s\nwant %s", tt.tool, q.Will, tt.want)
		}
	}
}
