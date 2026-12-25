package provision

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/once"
)

// again is an answer to a request with a key.
type again struct {
	status   int
	replayed string
	text     string
	Code     string     `json:"code"`
	Look     once.Thing `json:"look"`
}

func askOnce(t *testing.T, k *api.Kit, user, path, body, key string) again {
	t.Helper()
	w := apitest.Ask(t, k, user, "POST", path, body, once.Header, key)
	a := again{status: w.Code, replayed: w.Header().Get(once.Replayed), text: w.Body.String()}
	_ = json.Unmarshal(w.Body.Bytes(), &a)
	return a
}

func number(t *testing.T, k *api.Kit, sql string) (n int) {
	t.Helper()
	if err := k.DB.QueryRow(t.Context(), sql).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Whatever becomes of the answer, a creation that is sent again makes no second
// guest, and one that was surely refused can be corrected with the same key.
func TestCreateOnce(t *testing.T) {
	const path = "/api/v1/connections/c/guests/qemu/a"
	for name, tt := range map[string]struct {
		proxy int
		drop  bool
		post  string // what Proxmox answers
		free  bool
	}{
		"done":                         {post: `"UPID:a:00000001:00000001:00000001:qmcreate:1:root@pam:"`},
		"refused":                      {free: true},
		"no answer":                    {drop: true},
		"a proxy without an answer":    {proxy: 596},
		"not from Proxmox":             {proxy: 200},
		"a proxy without a connection": {proxy: 595, free: true},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStand(t)
			Register(s.kit)
			apitest.Exec(t, s.kit, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'user', now(), now())`,
				`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 't', true, now())`,
				`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('ann', 'ann', 'role_super_admin', 'global', 't', now())`)
			create := func(vmid int) again {
				t.Helper()
				return askOnce(t, s.kit, "ann", path, `{"vmid":`+strconv.Itoa(vmid)+`,"name":"web-1","net0":"virtio,bridge=net"}`, "one")
			}
			want := once.Thing{Kind: "guest", ID: "100", Name: "web-1", Connection: "c", Node: "a"}

			s.drop, s.proxy, s.answers["POST"] = tt.drop, tt.proxy, tt.post
			first := create(100)
			s.mu.Lock()
			s.drop, s.proxy, s.answers["POST"] = false, 0, `"UPID:a:00000002:00000001:00000001:qmcreate:1:root@pam:"`
			s.mu.Unlock()
			if first.replayed != "false" || (first.status == 200) != (tt.post != "") {
				t.Errorf("the first answer is %+v", first)
			}
			addresses := `SELECT count(*) FROM vdc_ipam_allocations`
			if tt.free {
				if first.Code != "" || number(t, s.kit, addresses) != 0 || number(t, s.kit, `SELECT count(*) FROM once_requests`) != 0 {
					t.Errorf("a refusal left something: %+v", first)
				}
				if fresh := create(101); fresh.status != 200 || fresh.replayed != "false" {
					t.Errorf("a fresh number with the same key: %+v", fresh)
				}
				if s.created() != 2 {
					t.Errorf("asked %d times", s.created())
				}
				return
			}
			for range 2 {
				next := create(100)
				if tt.post != "" {
					if next.status != 200 || next.replayed != "true" || next.text != first.text {
						t.Errorf("the next answer is %+v, want %s", next, first.text)
					}
				} else if first.Code != "ONCE_UNKNOWN" || first.Look != want || next.status != http.StatusConflict || next.Code != "ONCE_UNKNOWN" || next.Look != want {
					t.Errorf("the first answer is %+v and the next %+v", first, next)
				}
				// The number the client is told now is another one, because 100 is taken
				// by the guest it does not know about.
				if fresh := create(101); fresh.status != http.StatusUnprocessableEntity || fresh.Code != "ONCE_OTHER_REQUEST" || fresh.Look != want {
					t.Errorf("a fresh number: %+v", fresh)
				}
			}
			if s.created() != 1 || number(t, s.kit, addresses) != 1 {
				t.Errorf("asked %d times, and %d addresses are taken", s.created(), number(t, s.kit, addresses))
			}
		})
	}
}
