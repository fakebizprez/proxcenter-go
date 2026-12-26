package provision

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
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

// newAnn is a stand with its routes and with ann, who may do everything in its
// tenant.
func newAnn(t *testing.T) *stand {
	s := newStand(t)
	Register(s.kit)
	apitest.Exec(t, s.kit, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 't', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('ann', 'ann', 'role_super_admin', 'global', 't', now())`)
	return s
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
			s := newAnn(t)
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
			addresses, waits := `SELECT count(*) FROM vdc_ipam_allocations`, `SELECT count(*) FROM guest_walls`
			if tt.free {
				if first.Code != "" || number(t, s.kit, addresses) != 0 || number(t, s.kit, waits) != 0 || number(t, s.kit, `SELECT count(*) FROM once_requests`) != 0 {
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
			if s.created() != 1 || number(t, s.kit, addresses) != 1 || number(t, s.kit, waits) != 1 {
				t.Errorf("asked %d times, and %d addresses are taken", s.created(), number(t, s.kit, addresses))
			}
		})
	}
}

// copier is a server with a cluster that remembers its guests: guest 100 with a
// card on a network whose addresses are managed here, and a backup of it.
type copier struct {
	*api.Kit
	*lab.Cluster
	mu      sync.Mutex
	trouble *lab.Trouble // with the next copies and restores
	asked   int          // for one of them
}

func newCopier(t *testing.T) *copier {
	vault := &lab.Vault{}
	config := map[string]any{"name": "web", "memory": "512", "cores": 1.0, "scsi0": "disks:vm-100-disk-0,size=4G", "net0": "virtio=BC:24:11:00:00:01,bridge=net"}
	vault.Add(lab.Archive{Name: "backup/vzdump-qemu-100-2026_12_24-10_00_00.vma.zst", Kind: "qemu", VMID: 100, Time: 1, Config: config})
	s := &copier{Kit: apitest.New(t), Cluster: lab.New(t, "a", map[string]*lab.Vault{"vault": vault})}
	s.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		s.mu.Lock()
		defer s.mu.Unlock()
		if method != "POST" || !strings.HasSuffix(path, "/clone") && path != "/nodes/a/qemu" {
			return nil
		}
		s.asked++
		return s.trouble
	}
	s.Put(100, lab.Guest{Kind: "qemu", Config: config})
	s.Pools("p") // of the vDC below. Without it nobody knows which addresses are in use
	apitest.Connect(t, s.Kit, "c", s.URL, lab.Token)
	apitest.Exec(t, s.Kit, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v', 't', 'c', 'v', 'v', 'p', 'z')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('vn', 'v', 'net', 'Net', 1)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s', 'vn', '10.0.0.0/28', '10.0.0.1')`)
	Register(s.Kit)
	return s
}

// ails sets what goes wrong from now on, and returns how often the cluster was
// asked before.
func (s *copier) ails(trouble *lab.Trouble) (asked int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	asked, s.asked, s.trouble = s.asked, 0, trouble
	return asked
}

const (
	clonePath   = "/api/v1/connections/c/guests/qemu/a/100/clone"
	restorePath = "/api/v1/connections/c/nodes/a/restore"
	fromBackup  = `"archive":"vault:backup/vzdump-qemu-100-2026_12_24-10_00_00.vma.zst","storage":"disks"`
)

// testSameGuest sends a request for guest 105 again and again, whatever becomes
// of its answer. body has %s in the place of the number.
func testSameGuest(t *testing.T, path, body string) {
	for name, tt := range map[string]struct {
		trouble     *lab.Trouble
		done, there bool // it is known as done, and the guest is there
		free        bool
	}{
		"done":                         {done: true, there: true},
		"the answer is lost":           {trouble: &lab.Trouble{Lost: true}, there: true},
		"the connection broke":         {trouble: &lab.Trouble{Away: true}},
		"a proxy without an answer":    {trouble: &lab.Trouble{Status: 596}},
		"refused":                      {trouble: &lab.Trouble{Status: 500, Message: "no space"}, free: true},
		"a proxy without a connection": {trouble: &lab.Trouble{Status: 595}, free: true},
	} {
		t.Run(name, func(t *testing.T) {
			s := newCopier(t)
			ask := func(vmid, key string) again {
				t.Helper()
				return askOnce(t, s.Kit, "root", path, strings.ReplaceAll(body, "%s", vmid), key)
			}
			want := once.Thing{Kind: "guest", ID: "105", Name: "web-2", Connection: "c", Node: "a"}
			s.ails(tt.trouble)
			first := ask("105", "one")
			s.ails(nil)
			switch {
			case tt.free:
				if first.status < 400 || first.Code != "" {
					t.Errorf("the first answer is %+v", first)
				}
				if next := ask("105", "one"); next.status != 200 || next.replayed != "false" {
					t.Errorf("the next answer is %+v", next)
				}
			case tt.done:
				if next := ask("105", "one"); first.status != 200 || next.status != 200 || next.replayed != "true" || next.text != first.text {
					t.Errorf("the first answer is %+v and the next %+v", first, next)
				}
			default:
				if next := ask("105", "one"); first.Code != "ONCE_UNKNOWN" || first.Look != want || next.status != http.StatusConflict || next.Code != "ONCE_UNKNOWN" || next.Look != want {
					t.Errorf("the first answer is %+v and the next %+v", first, next)
				}
			}
			if fresh := ask("106", "one"); fresh.status != http.StatusUnprocessableEntity || fresh.Look != want {
				t.Errorf("a fresh number: %+v", fresh)
			}
			asked := s.ails(nil)
			if guests, there := s.Numbers(), tt.there || tt.free; asked != map[bool]int{true: 1, false: 0}[tt.free] || slices.Contains(guests, 105) != there || len(guests) > 2 {
				t.Errorf("asked %d more times, and the guests are %v", asked, guests)
			}
			if tt.done || tt.free {
				return
			}
			// After a person looked, a new key makes it, and with the number of then
			// Proxmox itself refuses a second one.
			if next := ask("105", "two"); (next.status == 200) == tt.there || next.Code != "" || !slices.Equal(s.Numbers(), []int{100, 105}) {
				t.Errorf("a new key: %+v, and the guests are %v", next, s.Numbers())
			}
		})
	}
}

func TestCloneOnce(t *testing.T) {
	testSameGuest(t, clonePath, `{"newid":%s,"name":"web-2"}`)
}

func TestRestoreOnce(t *testing.T) {
	testSameGuest(t, restorePath, `{"vmid":"%s","name":"web-2",`+fromBackup+`}`)
}

// With force, Proxmox does not refuse a number that is in use: it would replace the
// guest again, with all that was written into it since. So only the key stands in
// the way.
func TestForcedRestoreOnce(t *testing.T) {
	const body = `{"vmid":7,"archive":"fast:backup/x","force":true}`
	for name, tt := range map[string]struct {
		drop  bool
		proxy int
	}{"done": {}, "no answer": {drop: true}, "a proxy without an answer": {proxy: 596}} {
		t.Run(name, func(t *testing.T) {
			s := newAnn(t)
			restore := func(key string) again {
				t.Helper()
				return askOnce(t, s.kit, "ann", restorePath, body, key)
			}
			s.drop, s.proxy = tt.drop, tt.proxy
			first := restore("one")
			s.mu.Lock()
			s.drop, s.proxy = false, 0
			s.mu.Unlock()
			done := !tt.drop && tt.proxy == 0
			if (first.status == http.StatusOK) != done || (first.Code == "ONCE_UNKNOWN") == done {
				t.Errorf("the first answer is %+v", first)
			}
			for range 2 {
				next := restore("one")
				if done && (next.status != http.StatusOK || next.replayed != "true" || next.text != first.text) || !done && (next.status != http.StatusConflict || next.Code != "ONCE_UNKNOWN" || next.Look.ID != "7") {
					t.Errorf("the first answer is %+v and the next %+v", first, next)
				}
			}
			if s.created() != 1 || !strings.Contains(s.changes[0], "force=1") {
				t.Errorf("Proxmox was asked for %q", s.changes)
			}
			if next := restore("two"); next.status != http.StatusOK || s.created() != 2 {
				t.Errorf("Proxmox refuses a second one itself, so this proves nothing: %+v", next)
			}
		})
	}
}

// The rest of a copy is done after the answer, with the context of its request.
// It says nothing more about the key.
func TestCloneGoesOn(t *testing.T) {
	const body = `{"newid":"105","name":"web-2"}`
	for name, tt := range map[string]struct {
		full  bool // the audit log takes no row, although the copy is being made
		state string
	}{"done": {false, "done"}, "without its audit row": {true, "unknown"}} {
		t.Run(name, func(t *testing.T) {
			s := newCopier(t)
			if tt.full {
				apitest.Exec(t, s.Kit, `CREATE FUNCTION no() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''full''; END'`,
					`CREATE TRIGGER no BEFORE INSERT ON audit_logs FOR EACH ROW WHEN (NEW.action = 'clone') EXECUTE FUNCTION no()`)
			}
			copied := make(chan struct{})
			s.ails(&lab.Trouble{Until: copied})
			first := askOnce(t, s.Kit, "root", clonePath, body, "one")
			if (first.status == 200) == tt.full || (first.Code == "ONCE_UNKNOWN") != tt.full {
				t.Errorf("the first answer is %+v", first)
			}
			row := func() (state string) {
				t.Helper()
				if err := s.DB.QueryRow(t.Context(), `SELECT concat(state, ' ', status, ' ', answer_enc, ' ', problem) FROM once_requests`).Scan(&state); err != nil {
					t.Fatal(err)
				}
				return state
			}
			before := row()
			if !strings.HasPrefix(before, tt.state+" ") {
				t.Errorf("the row says %q", before)
			}
			s.Changes()
			close(copied)
			for range 500 {
				if number(t, s.Kit, `SELECT count(*) FROM vdc_ipam_allocations WHERE vmid = 105`) == 1 && len(s.Guest(105).Config) > 1 && s.Guest(105).Config["ipconfig0"] != nil {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if changes := s.Changes(); len(changes) == 0 {
				t.Error("the copy changed nothing after the answer, so this proves nothing")
			}
			if after := row(); after != before {
				t.Errorf("the row says %q after the copy, and %q before", after, before)
			}
			next := askOnce(t, s.Kit, "root", clonePath, body, "one")
			if tt.full && next.Code != "ONCE_UNKNOWN" || !tt.full && next.text != first.text {
				t.Errorf("the next answer is %+v", next)
			}
			if asked := s.ails(nil); asked != 1 {
				t.Errorf("asked %d times", asked)
			}
		})
	}
}
