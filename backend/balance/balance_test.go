package balance

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func yes(guest, string) (answer, error) { return answer{}, nil }

func nodes(shares ...[2]float64) (out []node) {
	for i, s := range shares {
		out = append(out, node{name: string(rune('a' + i)), size: [2]float64{10, 100}, used: [2]float64{s[0] * 10, s[1] * 100}, open: true})
	}
	return out
}

func vm(id, on string, cores, memory float64) guest {
	return guest{kind: "qemu", vmid: id, name: "vm" + id, node: on, used: [2]float64{cores, memory}}
}

func text(moves []move) string {
	var out []string
	for _, m := range moves {
		out = append(out, m.VMID+m.From+m.To+" "+m.For)
	}
	return strings.Join(out, ", ")
}

func TestRecommend(t *testing.T) {
	container := vm("1", "a", 0, 20)
	container.kind = "lxc"
	closed := nodes([2]float64{0.1, 0.7}, [2]float64{0.1, 0.1}, [2]float64{0.1, 0.3})
	closed[1].open = false
	for name, tc := range map[string]struct {
		nodes  []node
		guests []guest
		ask    asker
		want   string
	}{
		"even":                      {nodes([2]float64{0.5, 0.6}, [2]float64{0.5, 0.5}), []guest{vm("1", "a", 1, 5)}, yes, ""},
		"uneven but idle":           {nodes([2]float64{0.1, 0.3}, [2]float64{0.1, 0.05}), []guest{vm("1", "a", 0, 10)}, yes, ""},
		"memory":                    {nodes([2]float64{0.1, 0.7}, [2]float64{0.1, 0.3}), []guest{vm("1", "a", 0, 5), vm("2", "a", 0, 20)}, yes, "2ab memory"},
		"processor":                 {nodes([2]float64{0.9, 0.3}, [2]float64{0.1, 0.3}), []guest{vm("1", "a", 4, 5)}, yes, "1ab cpu"},
		"nothing fits":              {nodes([2]float64{0.1, 0.9}, [2]float64{0.1, 0.4}), []guest{vm("1", "a", 0, 50)}, yes, ""},
		"it would swap them":        {nodes([2]float64{0.1, 0.6}, [2]float64{0.1, 0.1}), []guest{vm("1", "a", 0, 50)}, yes, ""},
		"a container stays":         {nodes([2]float64{0.1, 0.7}, [2]float64{0.1, 0.3}), []guest{container}, yes, ""},
		"not to a closed node":      {closed, []guest{vm("1", "a", 0, 20)}, yes, "1ac memory"},
		"the other resource counts": {nodes([2]float64{0.5, 0.7}, [2]float64{0.5, 0.3}), []guest{vm("1", "a", 4, 20)}, yes, ""},
		"Proxmox refuses the best": {nodes([2]float64{0.1, 0.7}, [2]float64{0.1, 0.3}), []guest{vm("1", "a", 0, 10), vm("2", "a", 0, 20)}, func(g guest, _ string) (answer, error) {
			return answer{refused: map[string]string{"2": "no"}[g.vmid]}, nil
		}, "1ab memory"},
		"local disks are not copied for this": {nodes([2]float64{0.1, 0.7}, [2]float64{0.1, 0.3}), []guest{vm("2", "a", 0, 20)}, func(guest, string) (answer, error) { return answer{note: "copy"}, nil }, ""},
		"one guest moves once":                {nodes([2]float64{0.1, 0.8}, [2]float64{0.1, 0.1}, [2]float64{0.1, 0.1}), []guest{vm("1", "a", 0, 15), vm("2", "a", 0, 15), vm("3", "a", 0, 15)}, yes, "1ab memory, 2ac memory, 3ab memory"},
		"nobody is open":                      {nil, []guest{vm("1", "a", 0, 20)}, yes, ""},
	} {
		moves, err := recommend(tc.nodes, tc.guests, tc.ask)
		if got := text(moves); err != nil || got != tc.want {
			t.Errorf("%s: %q, not %q (%v)", name, got, tc.want, err)
		}
	}
	moves, err := recommend(nodes([2]float64{0.1, 0.7}, [2]float64{0.1, 0.3}), []guest{vm("2", "a", 0, 20)}, yes)
	if err != nil || moves[0].Before != 0.7 || moves[0].After < 0.499 || moves[0].After > 0.501 {
		t.Errorf("the numbers of a move %+v %v", moves, err)
	}
	if _, err := recommend(nodes([2]float64{0.1, 0.7}, [2]float64{0.1, 0.3}), []guest{vm("2", "a", 0, 20)}, func(guest, string) (answer, error) { return answer{}, errors.New("away") }); err == nil {
		t.Error("a cluster that stops answering gives a plan")
	}
	many := []guest{}
	for i := range 40 {
		many = append(many, vm(string(rune('A'+i)), "a", 0, 1.5))
	}
	if moves, _ := recommend(nodes([2]float64{0.1, 0.7}, [2]float64{0.1, 0.1}), many, yes); len(moves) > mostMove {
		t.Errorf("%d moves at once", len(moves))
	}
	asked := 0
	if _, _ = recommend(nodes([2]float64{0.1, 0.7}, [2]float64{0.1, 0.1}), many, func(guest, string) (answer, error) { asked++; return answer{refused: "no"}, nil }); asked > mostAsk {
		// Each round may ask again, so the limit is for all of them.
		t.Errorf("%d questions", asked)
	}
}

func TestEmpty(t *testing.T) {
	ns := nodes([2]float64{0.1, 0.6}, [2]float64{0.1, 0.5}, [2]float64{0.1, 0.3})
	moves, left, err := empty(ns, []guest{vm("1", "a", 0, 20), vm("2", "a", 0, 30), vm("3", "a", 0, 60), vm("4", "b", 0, 10), vm("5", "a", 0, 1)}, "a", func(g guest, to string) (answer, error) {
		if g.vmid == "5" {
			return answer{refused: "It uses devices."}, nil
		}
		return answer{note: "slow"}, nil
	})
	if got := text(moves); err != nil || got != "2ac empty, 1ab empty" || moves[0].Note != "slow" {
		t.Errorf("%q %v", got, err)
	}
	if len(left) != 2 || left[0].VMID != "3" || !strings.Contains(left[0].Reason, "room") || left[1].Reason != "It uses devices." {
		t.Errorf("left %+v", left)
	}
}

func TestJudge(t *testing.T) {
	for name, tc := range map[string]struct {
		row           string
		kind          string
		refused, note string
	}{
		"free":           {`{"running":1,"allowed_nodes":["b"],"local_disks":[],"local_resources":[]}`, "qemu", "", ""},
		"silent":         {`{"running":1,"local_disks":[],"local_resources":[]}`, "qemu", "", ""},
		"devices":        {`{"local_resources":["hostpci0"]}`, "qemu", "hostpci0", ""},
		"mapped devices": {`{"mapped-resources":["hostpci1"]}`, "qemu", "hostpci1", ""},
		"storage":        {`{"not_allowed_nodes":{"b":{"unavailable_storages":["fast"]}}}`, "qemu", "The storage fast is not on b", ""},
		"kept apart":     {`{"not_allowed_nodes":{"b":{"blocking-ha-resources":[{"sid":"vm:7","cause":"resource-affinity"}]}}}`, "qemu", "high availability", ""},
		"another node":   {`{"allowed_nodes":["c"]}`, "qemu", "does not allow it on b", ""},
		"other spelling": {`{"allowed-nodes":["c"]}`, "lxc", "does not allow it on b", ""},
		"local disk":     {`{"allowed_nodes":["b"],"local_disks":[{"volid":"local:1"}]}`, "qemu", "", "copied"},
		"image in drive": {`{"allowed_nodes":["b"],"local_disks":[{"volid":"local:iso/x.iso","cdrom":1}]}`, "qemu", "drive", ""},
		"kept together":  {`{"allowed_nodes":["b"],"dependent-ha-resources":["vm:8"]}`, "qemu", "", "vm:8"},
		"container":      {`{"allowed-nodes":["b"]}`, "lxc", "", "restarts"},
	} {
		var row tenant.Row
		if err := json.Unmarshal([]byte(tc.row), &row); err != nil {
			t.Fatal(err)
		}
		got := judge(row, guest{kind: tc.kind}, "b")
		if (got.refused == "") != (tc.refused == "") || !strings.Contains(got.refused, tc.refused) || (got.note == "") != (tc.note == "") || !strings.Contains(got.note, tc.note) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestRoutes(t *testing.T) {
	k := apitest.New(t)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	const giga = 1 << 30
	var asked []string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v any
		switch path := strings.TrimPrefix(r.URL.Path, "/api2/json"); path {
		case "/cluster/resources":
			v = []any{
				map[string]any{"type": "node", "node": "pve1", "status": "online", "maxcpu": 8, "cpu": 0.1, "mem": 1 * giga, "maxmem": 64 * giga},
				map[string]any{"type": "node", "node": "pve2", "status": "online", "maxcpu": 8, "cpu": 0.1, "mem": 1 * giga, "maxmem": 64 * giga},
				map[string]any{"type": "node", "node": "pve3", "status": "online", "hastate": "maintenance", "maxcpu": 8, "mem": 0, "maxmem": 64 * giga},
				map[string]any{"type": "qemu", "vmid": 100, "name": "web", "node": "pve1", "status": "running", "maxcpu": 2, "cpu": 0.1, "mem": 12 * giga},
				map[string]any{"type": "qemu", "vmid": 101, "name": "off", "node": "pve1", "status": "stopped", "mem": 0},
			}
		case "/nodes/pve1/qemu/100/migrate":
			asked = append(asked, path)
			v = map[string]any{"running": 1, "allowed_nodes": []any{"pve2"}, "local_disks": []any{}, "local_resources": []any{}}
		default:
			t.Errorf("%s %s", r.Method, path)
		}
		if r.Method != http.MethodGet {
			t.Errorf("a plan sends %s", r.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": v})
	}))
	t.Cleanup(s.Close)
	sealed, err := k.Keys.Encrypt("root@pam!t=secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', $1, true, $2, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, s.URL, sealed); err != nil {
		t.Fatal(err)
	}
	get := func(v any, do func(*api.Call) error, c *api.Call) {
		t.Helper()
		if err := do(c); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &struct{ Data any }{v}); err != nil {
			t.Fatal(err)
		}
	}
	var plan []clusterView
	get(&plan, all, apitest.Call(t, k, ""))
	if len(plan) != 1 || !strings.Contains(plan[0].Problem, "not known yet") || len(plan[0].Moves) != 0 {
		t.Errorf("without records %+v", plan)
	}
	apitest.Exec(t, k, `INSERT INTO load_hours (connection_id, kind, object, at, readings, cores, cpu_sum, memory_sum, memory_size)
		SELECT 'c', v.kind, v.object, date_trunc('hour', now() AT TIME ZONE 'UTC'), 4, 8, 0.4, v.memory * 4 * 1073741824, 68719476736
		FROM (VALUES ('node', 'pve1', 45::float8), ('node', 'pve2', 10), ('guest', '100', 14)) v(kind, object, memory)`)
	plan = nil
	get(&plan, all, apitest.Call(t, k, ""))
	if len(plan) != 1 || plan[0].Problem != "" || text(plan[0].Moves) != "100pve1pve2 memory" || len(plan[0].Nodes) != 3 || plan[0].Nodes[0].Guests != 1 || plan[0].Nodes[2].Open {
		t.Errorf("the plan %+v", plan)
	}
	if len(asked) != 1 {
		t.Errorf("asked %q", asked)
	}
	var out struct {
		Moves []move
		Stuck []stuck
	}
	c := apitest.Call(t, k, "", "id", "c")
	c.R.URL.RawQuery = "node=pve1"
	get(&out, emptied, c)
	if text(out.Moves) != "100pve1pve2 empty" || len(out.Stuck) != 0 {
		t.Errorf("emptying a node %+v", out)
	}
	c = apitest.Call(t, k, "", "id", "c")
	c.R.URL.RawQuery = "node=other"
	if no := (*api.Refusal)(nil); !errors.As(emptied(c), &no) || no.Status != http.StatusNotFound {
		t.Error("a node that does not exist is emptied")
	}

	// A plan names nodes and guests, so all three rights are needed.
	apitest.Exec(t, k,
		`INSERT INTO rbac_permissions (id, name, category) SELECT p, p, 'x' FROM unnest(ARRAY['automation.view', 'node.view', 'vm.view']) p ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('some', 'Some', now(), now()), ('enough', 'Enough', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('some', 'automation.view'), ('some', 'node.view'), ('enough', 'automation.view'), ('enough', 'node.view'), ('enough', 'vm.view')`,
		`INSERT INTO users (id, email, role, created_at, updated_at) SELECT u, u || '@example.test', 'user', now(), now() FROM unnest(ARRAY['some', 'enough', 'narrow']) u`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT u, 'default', true, now() FROM unnest(ARRAY['some', 'enough', 'narrow']) u`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('1', 'some', 'some', 'global', NULL, 'default', now()), ('2', 'enough', 'enough', 'global', NULL, 'default', now()), ('3', 'narrow', 'enough', 'connection', 'c', 'default', now())`)
	var allowed []string
	for _, user := range []string{"some", "enough", "narrow"} {
		c := apitest.Call(t, k, "")
		c.Caller.UserID = user
		if all(c) == nil {
			allowed = append(allowed, user)
		}
	}
	if !slices.Equal(allowed, []string{"enough"}) {
		t.Errorf("a plan is shown to %q", allowed)
	}
}
