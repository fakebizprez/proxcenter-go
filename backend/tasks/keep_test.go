package tasks

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestCopyOfTasks(t *testing.T) {
	k, now := apitest.New(t), time.Now().Unix()
	row := func(node, id, kind, object, status string, start, end int64) map[string]any {
		out := map[string]any{"upid": "UPID:" + node + ":" + id + ":", "node": node, "type": kind, "id": object, "user": "root@pam", "starttime": start}
		if status != "" {
			out["status"], out["endtime"] = status, end
		}
		return out
	}
	tasks := map[string][]map[string]any{
		"pve1": {row("pve1", "3", "vzdump", "", "", now-50, 0), row("pve1", "2", "qmstart", "100", "OK", now-3600, now-3590), row("pve1", "1", "qmigrate", "100", "no quorum", now-20*day, now-20*day+5)},
		"pve2": {row("pve2", "9", "qmstop", "200", "OK", now-7200, now-7100)},
	}
	nodes := []map[string]any{{"node": "pve1", "status": "online"}, {"node": "pve2", "status": "online"}}
	down := false
	var mu sync.Mutex
	var since []string
	pve := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		path, q := strings.TrimPrefix(r.URL.Path, "/api2/json"), r.URL.Query()
		reply := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": v}) }
		node, isTasks := strings.CutSuffix(strings.TrimPrefix(path, "/nodes/"), "/tasks")
		switch {
		case down:
			http.Error(w, "", http.StatusBadGateway)
		case path == "/nodes":
			reply(nodes)
		case path == "/cluster/resources":
			reply([]any{map[string]any{"type": "qemu", "vmid": 100, "name": "web", "node": "pve1", "status": "running"}})
		case isTasks:
			from, _ := strconv.ParseInt(q.Get("since"), 10, 64)
			if q.Get("source") == "archive" {
				since = append(since, node+" "+fmt.Sprint((now-from)/day))
			}
			reply(slices.DeleteFunc(slices.Clone(tasks[node]), func(t map[string]any) bool { return t["starttime"].(int64) < from }))
		default:
			t.Errorf("nobody answers %s", path)
		}
	}))
	t.Cleanup(pve.Close)
	apitest.Connect(t, k, "c", pve.URL, "root@pam!t=s")
	r := &keeper{kit: k}
	pass := func() string {
		since = nil
		if err := r.pass(t.Context(), time.Unix(now, 0)); err != nil {
			t.Fatal(err)
		}
		slices.Sort(since)
		return strings.Join(since, ", ")
	}
	if got := pass(); got != "pve1 90, pve2 90" {
		t.Errorf("the first time it asked for %s days", got)
	}
	if got := pass(); got != "pve1 3, pve2 3" {
		t.Errorf("the next time it asked for %s days", got)
	}
	list := func(user, query string) string {
		c := apitest.Call(t, k, "")
		c.Caller.UserID, c.R.URL.RawQuery = user, fmt.Sprintf("since=%d&%s", now-60*day, query)
		if err := archive(c); err != nil {
			t.Fatal(err)
		}
		var out struct {
			Data []struct{ ID, Node, Status string }
		}
		if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, d := range out.Data {
			ids = append(ids, strings.Split(d.ID, ":")[2])
		}
		return strings.Join(ids, " ")
	}
	if got := list("root", ""); got != "3 2 9 1" {
		t.Errorf("each task once: %s", got)
	}
	// One node forgets, and the other goes away.
	tasks["pve1"], nodes = tasks["pve1"][:1], nodes[:1]
	// The stand-in gives its tasks whatever number is asked for, so 3 always comes.
	for query, want := range map[string]string{"": "3 2 9 1", "node=pve2": "9", "vmid=200": "3 9", "families=migration": "1", "status=error": "1", "q=qmstop": "9"} {
		if got := list("root", query); got != want {
			t.Errorf("%q gives %s, not %s", query, got, want)
		}
	}
	// Someone with one node sees only its tasks in the copy.
	apitest.Exec(t, k,
		`INSERT INTO rbac_permissions (id, name, category) SELECT p, p, 'x' FROM unnest(ARRAY['`+view+`']) p ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('see', 'see', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'see', id FROM rbac_permissions WHERE name = '`+view+`'`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('bob', 'bob@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('bob', 'default', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('b', 'bob', 'see', 'node', 'c:pve2', 'default', now())`)
	if got := list("bob", ""); got != "9" {
		t.Errorf("someone with the node pve2 sees %s", got)
	}
	down = true
	if got := list("root", ""); got != "2 9 1" {
		t.Errorf("without the cluster: %s", got)
	}
	down = false

	for body, ok := range map[string]bool{`{"days":10}`: true, `{"days":3}`: false, `{"days":99999}`: false, `nonsense`: false} {
		if err := setKeeping(apitest.Call(t, k, body)); (err == nil) != ok {
			t.Errorf("%s: %v", body, err)
		}
	}
	stranger := func() *api.Call {
		c := apitest.Call(t, k, `{"days":30}`)
		c.Caller.UserID = "bob"
		return c
	}
	if setKeeping(stranger()) == nil || showKeeping(stranger()) == nil {
		t.Error("someone without the right sets how long tasks are kept")
	}
	r.cleaned = time.Time{}
	pass()
	var left int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM task_log`).Scan(&left); err != nil || left != 2 {
		t.Errorf("%d tasks are left after ten days, %v", left, err)
	}
}
