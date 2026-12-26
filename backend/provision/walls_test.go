package provision

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// house is a server with a cluster that has the vDC of tenant t. Its network net
// is 10.0.0.0/28, and nobody manages the addresses of bare. ann is an
// administrator of the tenant. The machine web (100) and the container box (101)
// have a wall, and a backup.
type house struct {
	*testing.T
	*api.Kit
	lab     *lab.Cluster
	backups map[int]string

	mu    sync.Mutex
	fails func(method, path string, form url.Values) *lab.Trouble
}

// ails sets what goes wrong with the cluster from now on. Work in the background
// may ask it at the same time.
func (h *house) ails(f func(method, path string, form url.Values) *lab.Trouble) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.fails = f
}

const guestsPath = "/api/v1/connections/c/guests"

func newHouse(t *testing.T) *house {
	h := &house{T: t, Kit: apitest.New(t), lab: lab.New(t, "a", map[string]*lab.Vault{"vault": {}}), backups: map[int]string{}}
	h.lab.Trouble = func(method, path string, form url.Values) *lab.Trouble {
		h.mu.Lock()
		f := h.fails
		h.mu.Unlock()
		if f == nil {
			return nil
		}
		return f(method, path, form)
	}
	h.lab.Pools("p")
	h.lab.Firewall(true)
	apitest.Connect(t, h.Kit, "c", h.lab.URL, lab.Token)
	apitest.Exec(t, h.Kit, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name, allow_blank_vms) VALUES ('v', 't', 'c', 'v', 'v', 'p', 'z', true)`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n', 'v', 'a')`,
		`INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ('s1', 'v', 'disks'), ('s2', 'v', 'vault')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('vn', 'v', 'net', 'Net', 1), ('vb', 'v', 'bare', 'Bare', 2)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s', 'vn', '10.0.0.0/28', '10.0.0.1')`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 't', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('ann', 'ann', 'role_super_admin', 'global', 't', now())`)
	Register(h.Kit)
	walls.Register(h.Kit)
	h.made(h.ask("ann", "POST", guestsPath+"/qemu/a", `{"vmid":100,"name":"web","memory":512,"scsi0":"disks:4","net0":"virtio,bridge=net"}`))
	h.made(h.ask("ann", "POST", guestsPath+"/lxc/a", `{"vmid":101,"hostname":"box","memory":512,"ostemplate":"vault:vztmpl/debian.tar.zst","rootfs":"disks:4","net0":"name=eth0,bridge=net,ip=10.0.0.9/28,gw=10.0.0.1"}`))
	for _, vmid := range []int{100, 101} {
		if s := h.settled(vmid); s != "held" {
			t.Fatalf("guest %d is %s", vmid, s)
		}
		h.backups[vmid] = h.lab.BackUp(vmid, "vault")
	}
	return h
}

func (h *house) ask(user, method, path, body string, headers ...string) (status int, text string) {
	h.Helper()
	w := apitest.Ask(h.T, h.Kit, user, method, path, body, headers...)
	return w.Code, w.Body.String()
}

func (h *house) made(status int, text string) {
	h.Helper()
	if status != http.StatusOK {
		h.Fatalf("%d %s", status, text)
	}
}

// settled waits until nothing is left to do at a guest, and returns the state of
// its wall, or "none".
func (h *house) settled(vmid int) (state string) {
	h.Helper()
	for range 500 {
		if err := h.DB.QueryRow(h.Context(), `SELECT coalesce((SELECT state FROM guest_walls WHERE vmid = $1), 'none')`, vmid).Scan(&state); err != nil {
			h.Fatal(err)
		}
		if g := h.lab.Guest(vmid); g != nil && g.Config["lock"] == nil && state != "waiting" && h.provisioned(vmid) {
			return state
		}
		time.Sleep(10 * time.Millisecond)
	}
	return state
}

func (h *house) provisioning(vmid int) (state string, failures []string) {
	_, text := h.ask("root", "GET", fmt.Sprintf("%s/%s/a/%d/config", guestsPath, h.lab.Guest(vmid).Kind, vmid), "")
	var a struct {
		Provisioning *struct {
			State    string
			Failures []string
		}
	}
	_ = json.Unmarshal([]byte(text), &a)
	if a.Provisioning == nil {
		return "", nil
	}
	return a.Provisioning.State, a.Provisioning.Failures
}

func (h *house) provisioned(vmid int) bool {
	state, _ := h.provisioning(vmid)
	return state != "running"
}

// leaves checks through which firewalls a guest gets with an address.
func (h *house) leaves(vmid int, from string, want lab.Firewalls) {
	h.Helper()
	for _, proto := range []string{"tcp", "arp"} {
		if got := h.lab.Leaves(lab.Packet{VMID: vmid, From: from, To: "10.0.0.1", Proto: proto, Port: 443}); got != want {
			h.Errorf("%s of guest %d from %s leaves through %s, want %s", proto, vmid, from, got, want)
		}
	}
}

// own returns the address that was given to a machine.
func (h *house) own(vmid int) (ip string) {
	h.Helper()
	if err := h.DB.QueryRow(h.Context(), `SELECT coalesce((SELECT ip FROM vdc_ipam_allocations WHERE vmid = $1), '')`, vmid).Scan(&ip); err != nil {
		h.Fatal(err)
	}
	return ip
}

func TestNewGuestsAreHeld(t *testing.T) {
	const older = "10.0.0.2" // of web
	gone := func(vmid int) func(*house) {
		return func(h *house) {
			h.lab.Drop(vmid)
			apitest.Exec(h.T, h.Kit, fmt.Sprintf(`DELETE FROM guest_walls WHERE vmid = %d`, vmid), fmt.Sprintf(`DELETE FROM vdc_ipam_allocations WHERE vmid = %d`, vmid))
		}
	}
	restore := func(vmid, from int, more string) func(*house) (int, string) {
		return func(h *house) (int, string) {
			kind := map[int]string{100: "qemu", 101: "lxc"}[from]
			return h.ask("ann", "POST", "/api/v1/connections/c/nodes/a/restore", fmt.Sprintf(`{"vmid":%d,"type":"%s","archive":"%s","storage":"disks"%s}`, vmid, kind, h.backups[from], more))
		}
	}
	post := func(user, path, body string) func(*house) (int, string) {
		return func(h *house) (int, string) { return h.ask(user, "POST", guestsPath+path, body) }
	}
	off := func(h *house) {
		apitest.Exec(h.T, h.Kit, `INSERT INTO vdc_walls (vdc_id, automatic) VALUES ('v', false)`)
	}
	for name, tt := range map[string]struct {
		before func(*house)
		make   func(*house) (int, string)
		status int    // 200 when 0
		text   string // in a refusal
		state  string // held when empty
		uses   string // an address it may use, its own one when empty
		wide   bool   // it may use all that is free
		quiet  bool   // nothing has to be done
	}{
		"a machine of a tenant":                  {make: post("ann", "/qemu/a", `{"vmid":105,"net0":"virtio,bridge=net"}`)},
		"a machine of the provider":              {make: post("root", "/qemu/a", `{"vmid":105,"net0":"virtio,bridge=net","pool":"p"}`)},
		"a machine that starts at once":          {make: post("ann", "/qemu/a", `{"vmid":105,"net0":"virtio,bridge=net","start":1}`)},
		"a machine that asks for a lease":        {make: post("ann", "/qemu/a", `{"vmid":105,"net0":"virtio,bridge=net","ipconfig0":"ip=dhcp"}`), uses: "10.0.0.5", wide: true},
		"a machine on another network":           {make: post("ann", "/qemu/a", `{"vmid":105,"net0":"virtio,bridge=bare"}`), state: "none"},
		"a machine without a card":               {make: post("ann", "/qemu/a", `{"vmid":105}`), state: "none"},
		"a machine where walls are off":          {before: off, make: post("ann", "/qemu/a", `{"vmid":105,"net0":"virtio,bridge=net"}`), state: "none"},
		"a container":                            {make: post("ann", "/lxc/a", `{"vmid":105,"ostemplate":"vault:vztmpl/x.tar.zst","net0":"name=eth0,bridge=net,ip=10.0.0.12/28"}`), uses: "10.0.0.12"},
		"a container that asks for a lease":      {make: post("ann", "/lxc/a", `{"vmid":105,"ostemplate":"vault:vztmpl/x.tar.zst","net0":"name=eth0,bridge=net,ip=dhcp"}`), uses: "10.0.0.5", wide: true},
		"a container with the gateway":           {make: post("ann", "/lxc/a", `{"vmid":105,"ostemplate":"vault:vztmpl/x.tar.zst","net0":"name=eth0,bridge=net,ip=10.0.0.1/28"}`), status: 409, text: "10.0.0.1 is the gateway"},
		"a container with the address of web":    {make: post("ann", "/lxc/a", `{"vmid":105,"ostemplate":"vault:vztmpl/x.tar.zst","net0":"name=eth0,bridge=net,ip=10.0.0.2/28"}`), status: 409, text: "10.0.0.2"},
		"a container with the address of box":    {make: post("root", "/lxc/a", `{"vmid":105,"ostemplate":"vault:vztmpl/x.tar.zst","net0":"name=eth0,bridge=net,ip=10.0.0.9/28"}`), status: 409, text: "10.0.0.9"},
		"a machine with the address of box":      {make: post("ann", "/qemu/a", `{"vmid":105,"net0":"virtio,bridge=net","ipconfig0":"ip=10.0.0.9/28"}`), status: 409, text: "10.0.0.9"},
		"a copy of a held machine":               {make: post("ann", "/qemu/a/100/clone", `{"newid":105,"name":"copy"}`)},
		"a copy where walls are off":             {before: off, make: post("ann", "/qemu/a/100/clone", `{"newid":105,"name":"copy"}`)},
		"a copy of a held container":             {make: post("ann", "/lxc/a/101/clone", `{"newid":105,"name":"copy"}`), uses: "10.0.0.5", wide: true},
		"a restored machine":                     {make: restore(105, 100, `,"unique":true`), uses: "10.0.0.5", wide: true},
		"a restored machine that starts":         {make: restore(105, 100, `,"unique":true,"start":true`), uses: "10.0.0.5", wide: true},
		"a restored machine beside the old one":  {make: restore(105, 100, ``), uses: "10.0.0.5", wide: true},
		"a restored machine where walls are off": {before: off, make: restore(105, 100, `,"unique":true`), uses: "10.0.0.5", wide: true},
		"a restored container":                   {make: restore(105, 101, ``), uses: "10.0.0.5", wide: true},
		"a restored container, gone before":      {before: gone(101), make: restore(105, 101, ``), uses: "10.0.0.9", quiet: true},
		"a restored machine, gone before":        {before: gone(100), make: restore(105, 100, `,"unique":true`), uses: older},
		"a copy of a machine with sleeping rules": {before: func(h *house) {
			h.lab.Put(102, lab.Guest{Kind: "qemu", Pool: "p", Config: map[string]any{"name": "old", "net0": "virtio=BC:24:11:00:00:02,bridge=net,firewall=1"}})
			h.lab.Wall(102, map[string]any{}, map[string]any{"type": "in", "action": "DROP", "enable": 1, "source": "10.9.0.0/16"})
		}, make: post("ann", "/qemu/a/102/clone", `{"newid":105,"name":"copy"}`), state: "listed"},
		"a copy of a machine without a wall, where walls are off": {before: func(h *house) {
			off(h)
			h.lab.Put(102, lab.Guest{Kind: "qemu", Pool: "p", Config: map[string]any{"name": "old", "net0": "virtio=BC:24:11:00:00:02,bridge=net,firewall=1"}})
		}, make: post("ann", "/qemu/a/102/clone", `{"newid":105,"name":"copy"}`), state: "none"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHouse(t)
			if tt.before != nil {
				tt.before(h)
			}
			h.lab.Changes()
			status, text := tt.make(h)
			if status != max(tt.status, 200) || !strings.Contains(text, tt.text) {
				t.Fatalf("%d %s", status, text)
			}
			if tt.status != 0 {
				if changes := h.lab.Changes(); len(changes) != 0 || h.settledRow(105) != "none" {
					t.Errorf("a refusal did %q", changes)
				}
				return
			}
			want := map[bool]string{true: "held", false: tt.state}[tt.state == ""]
			if state := h.settled(105); state != want {
				t.Fatalf("its wall is %s, want %s", state, want)
			}
			if state, failures := h.provisioning(105); state != "" {
				t.Errorf("it is %s: %q", state, failures)
			}
			switch want {
			case "none":
				if sets := h.lab.Sets(105); len(sets) != 0 || len(h.lab.WallOptions(105)) != 0 {
					t.Errorf("it has %q and %v", sets, h.lab.WallOptions(105))
				}
				return
			case "listed":
				if options := h.lab.WallOptions(105); len(options) != 0 {
					t.Errorf("its options are %v", options)
				}
				return
			}
			uses := tt.uses
			if uses == "" {
				if uses = h.own(105); uses == "" || uses == older {
					t.Fatalf("its address is %q", uses)
				}
			}
			h.leaves(105, uses, lab.All)
			for _, ip := range []string{"10.0.0.1", older, "10.0.0.9", "10.0.0.13", "192.0.2.7"} {
				switch {
				case ip == uses:
				case ip == "10.0.0.13" && tt.wide:
					h.leaves(105, ip, lab.All)
				case h.lab.Guest(105).Kind == "lxc" && strings.Contains(fmt.Sprint(h.lab.Guest(105).Config["net0"]), "ip="+ip+"/"):
					// Proxmox adds the address of a container by itself, in the older firewall.
				default:
					h.leaves(105, ip, lab.None)
				}
			}
			// The guests that were there before are as they were.
			if h.lab.Guest(100) != nil {
				h.leaves(100, older, lab.All)
				h.leaves(100, uses, lab.None)
			}
			var rows string
			if err := h.DB.QueryRow(t.Context(), `SELECT coalesce(string_agg(concat_ws(' ', status, resource_id, coalesce(user_email, 'nobody'), tenant_id), ', '), '') FROM audit_logs WHERE action = 'walls.protect' AND resource_id = '105'`).Scan(&rows); err != nil || strings.Count(rows, "success 105") != map[bool]int{true: 0, false: 1}[tt.quiet] {
				t.Errorf("the audit log has %q (%v)", rows, err)
			}
		})
	}
}

func (h *house) settledRow(vmid int) (state string) {
	h.Helper()
	if err := h.DB.QueryRow(h.Context(), `SELECT coalesce((SELECT state FROM guest_walls WHERE vmid = $1), 'none')`, vmid).Scan(&state); err != nil {
		h.Fatal(err)
	}
	return state
}

// An answer that is lost, and a server that stops, leave the rest to the job. A
// sure refusal leaves nothing.
func TestWallAfterLostAnswer(t *testing.T) {
	bodies := map[string][2]string{
		"created":  {guestsPath + "/qemu/a", `{"vmid":105,"net0":"virtio,bridge=net"}`},
		"cloned":   {guestsPath + "/qemu/a/100/clone", `{"newid":105,"name":"copy"}`},
		"restored": {"/api/v1/connections/c/nodes/a/restore", `{"vmid":105,"archive":"%s","storage":"disks","unique":true}`},
	}
	for name, body := range bodies {
		for what, tt := range map[string]struct {
			trouble lab.Trouble
			row     bool
		}{
			"the answer is lost":     {lab.Trouble{Lost: true}, true},
			"nobody knows":           {lab.Trouble{Away: true}, true},
			"refused":                {lab.Trouble{Status: 500, Message: "no space"}, false},
			"its task fails":         {lab.Trouble{Exit: "no space"}, false},
			"its task ends its work": {lab.Trouble{Exit: "WARNINGS: 1"}, true},
		} {
			t.Run(name+", "+what, func(t *testing.T) {
				h := newHouse(t)
				h.ails(func(method, path string, _ url.Values) *lab.Trouble {
					if method == "POST" && (strings.HasSuffix(path, "/clone") || path == "/nodes/a/qemu") {
						return &tt.trouble
					}
					return nil
				})
				path, text := body[0], body[1]
				if strings.Contains(text, "%s") {
					text = fmt.Sprintf(text, h.backups[100])
				}
				h.ask("ann", "POST", path, text)
				h.ails(nil)
				if tt.row {
					if state := h.settledRow(105); state == "none" {
						t.Fatal("nothing is stored of the guest")
					}
					ctx, stop := context.WithCancel(t.Context())
					defer stop()
					go h.Kit.Run(ctx)
				} else {
					for range 300 {
						if h.settledRow(105) == "none" {
							break
						}
						time.Sleep(10 * time.Millisecond)
					}
				}
				switch g := h.lab.Guest(105); {
				case !tt.row && h.settledRow(105) != "none":
					t.Errorf("it left a row that is %s", h.settledRow(105))
				case g != nil:
					if state := h.settled(105); state != "held" {
						t.Fatalf("its wall is %s", state)
					}
					h.leaves(105, "10.0.0.1", lab.None)
					h.leaves(105, "10.0.0.2", lab.None)
				case tt.row && h.settledRow(105) != "waiting":
					t.Errorf("a guest that may still come is %s", h.settledRow(105))
				}
			})
		}
	}
}

// A creation with the number of another guest changes nothing of its wall.
func TestNumberIsTaken(t *testing.T) {
	h := newHouse(t)
	before := fmt.Sprint(h.lab.Sets(100), h.lab.WallOptions(100))
	if status, text := h.ask("ann", "POST", guestsPath+"/qemu/a", `{"vmid":100,"net0":"virtio,bridge=net"}`); status == http.StatusOK || !strings.Contains(text, "already exists") {
		t.Fatalf("%d %s", status, text)
	}
	if after := fmt.Sprint(h.lab.Sets(100), h.lab.WallOptions(100)); after != before || h.settledRow(100) != "held" {
		t.Errorf("it is %s with %s, and was %s", h.settledRow(100), after, before)
	}
	h.leaves(100, "10.0.0.2", lab.All)
}

// The row of a deleted guest is still there when its number is used again. The new guest
// takes nothing over from it, and is held also when nobody heard the answer.
func TestNumberIsUsedAgain(t *testing.T) {
	// The old row is gone for a moment before the new one is there.
	const row = `SELECT coalesce((SELECT concat_ws(' ', identity, state, spoofing, blocked, gone_at IS NOT NULL) FROM guest_walls WHERE vmid = 105), 'none')`
	for name, tt := range map[string]struct {
		trouble *lab.Trouble
		want    string
	}{
		"it is made":         {nil, " held t f f"},
		"the answer is lost": {&lab.Trouble{Lost: true}, " held t f f"},
		"it is refused":      {&lab.Trouble{Status: 500, Message: "no space"}, "old held t t t"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHouse(t)
			apitest.Exec(t, h.Kit, `INSERT INTO guest_walls (connection_id, vmid, kind, identity, spoofing, blocked, dns, state, up_at, gone_at, created_at, updated_at) VALUES ('c', 105, 'qemu', 'old', true, true, '{192.0.2.53}', 'held', now(), now(), now() - interval '1 day', now())`)
			// The job looks only for guests with a row, so the new one is never without.
			apitest.Exec(t, h.Kit, `CREATE FUNCTION stays() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
				IF NOT EXISTS (SELECT 1 FROM guest_walls WHERE vmid = OLD.vmid) THEN RAISE 'guest % has no row for a moment', OLD.vmid; END IF; RETURN NULL; END $$`)
			apitest.Exec(t, h.Kit, `CREATE CONSTRAINT TRIGGER stays AFTER DELETE ON guest_walls DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION stays()`)
			h.ails(func(method, path string, _ url.Values) *lab.Trouble {
				if method == "POST" && path == "/nodes/a/qemu" {
					return tt.trouble
				}
				return nil
			})
			h.ask("ann", "POST", guestsPath+"/qemu/a", `{"vmid":105,"net0":"virtio,bridge=net"}`)
			h.ails(nil)
			stored := func() (text string) {
				if err := h.DB.QueryRow(t.Context(), row).Scan(&text); err != nil {
					t.Fatal(err)
				}
				return text
			}
			if tt.trouble != nil && tt.trouble.Lost {
				h.job(func() bool { return strings.HasSuffix(stored(), tt.want) })
			}
			for range 200 {
				if strings.HasSuffix(stored(), tt.want) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if got := stored(); !strings.HasSuffix(got, tt.want) {
				t.Fatalf("the row says %q, want %q", got, tt.want)
			}
			if h.lab.Guest(105) != nil {
				h.leaves(105, h.own(105), lab.All)
				h.leaves(105, "10.0.0.1", lab.None)
			}
		})
	}
}

// older makes a backup of a guest as it was before it had a wall, with some rules.
func (h *house) older(vmid int, rules ...map[string]any) string {
	h.Helper()
	const aside = 199
	h.lab.Put(aside, *h.lab.Guest(vmid))
	h.lab.Wall(aside, map[string]any{}, rules...)
	defer h.lab.Drop(aside)
	return h.lab.BackUp(aside, "vault")
}

// A restore over a guest with a wall takes nothing of it away, also when the backup is
// from before it. The guest does not run until the wall is there again.
func TestRestoredOver(t *testing.T) {
	sleeps := map[string]any{"type": "in", "action": "ACCEPT", "enable": 1, "source": "10.9.0.0/16"}
	kinds := map[int]string{100: "qemu", 101: "lxc"}
	own := map[int]string{100: "10.0.0.2", 101: "10.0.0.9"}
	for name, tt := range map[string]struct {
		vmid    int // 100 when 0
		more    string
		rules   []map[string]any
		trouble *lab.Trouble
		before  func(*house)
		status  int    // 200 when 0
		state   string // held when empty
		runs    bool
		asIs    bool // nothing was restored
	}{
		"a machine":                             {},
		"a machine that is to start":            {more: `,"start":true`, runs: true},
		"a container that is to start":          {vmid: 101, more: `,"start":true`, runs: true},
		"with a rule that sleeps":               {more: `,"start":true`, rules: []map[string]any{sleeps}, state: "waiting"},
		"a container with a rule that sleeps":   {vmid: 101, more: `,"start":true`, rules: []map[string]any{sleeps}, state: "waiting"},
		"with a live start":                     {more: `,"start":true,"live":true`, status: http.StatusConflict, asIs: true},
		"while it runs":                         {before: func(h *house) { h.lab.Restart(100) }, status: http.StatusInternalServerError, runs: true, asIs: true},
		"its task fails":                        {trouble: &lab.Trouble{Exit: "no space"}, asIs: true},
		"the answer is lost":                    {trouble: &lab.Trouble{Lost: true}, status: http.StatusInternalServerError},
		"the answer is lost, and a rule sleeps": {trouble: &lab.Trouble{Lost: true}, status: http.StatusInternalServerError, rules: []map[string]any{sleeps}, state: "waiting"},
		"a warning":                             {trouble: &lab.Trouble{Exit: "WARNINGS: 1"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHouse(t)
			h.lab.Replaces = true
			vmid := max(tt.vmid, 100)
			h.wall(vmid, `{"outbound":{"blocked":true,"dns":["192.0.2.53"]}}`)
			archive := h.older(vmid, tt.rules...)
			if tt.before != nil {
				tt.before(h)
			}
			was := fmt.Sprint(h.lab.Sets(vmid), h.lab.WallOptions(vmid), h.lab.Rules(vmid))
			h.lab.Changes()
			h.ails(func(method, path string, _ url.Values) *lab.Trouble {
				if method == "POST" && path == "/nodes/a/"+kinds[vmid] {
					return tt.trouble
				}
				return nil
			})
			status, text := h.ask("ann", "POST", "/api/v1/connections/c/nodes/a/restore", fmt.Sprintf(`{"vmid":%d,"type":"%s","archive":"%s","storage":"disks","force":true%s}`, vmid, kinds[vmid], archive, tt.more))
			h.ails(nil)
			if status != max(tt.status, 200) {
				t.Fatalf("%d %s", status, text)
			}
			want := map[bool]string{true: "held", false: tt.state}[tt.state == ""]
			reason := func() (why string) {
				if err := h.DB.QueryRow(t.Context(), `SELECT problem FROM guest_walls WHERE vmid = $1`, vmid).Scan(&why); err != nil {
					t.Fatal(err)
				}
				return why
			}
			if tt.trouble != nil {
				h.job(func() bool {
					return h.settledRow(vmid) == want && (want == "held" || strings.Contains(reason(), "10.9.0.0/16"))
				})
			}
			for range 300 {
				if h.settledRow(vmid) == want && (want == "held" || strings.Contains(reason(), "10.9.0.0/16")) && (h.lab.Guest(vmid).Status == "running") == tt.runs {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			calls := h.lab.Changes()
			if state := h.settledRow(vmid); state != want || strings.Contains(reason(), "10.9.0.0/16") != (want == "waiting") {
				t.Fatalf("its wall is %s, because of %q", state, reason())
			}
			if runs := h.lab.Guest(vmid).Status == "running"; runs != tt.runs {
				t.Errorf("it runs: %v", runs)
			}
			switch {
			case tt.asIs:
				if now := fmt.Sprint(h.lab.Sets(vmid), h.lab.WallOptions(vmid), h.lab.Rules(vmid)); now != was {
					t.Errorf("its wall is %s, and was %s", now, was)
				}
			case !strings.HasPrefix(calls[0], "POST /nodes/a/"+kinds[vmid]+" ") || strings.Contains(calls[0], "start=1"):
				t.Errorf("Proxmox was asked to start it: %s", calls[0])
			case tt.runs && !strings.HasSuffix(strings.TrimSpace(calls[len(calls)-1]), "/status/start"):
				t.Errorf("the start is not the last: %q", calls)
			}
			blocked := func(want lab.Firewalls) {
				t.Helper()
				if got := h.lab.Leaves(lab.Packet{VMID: vmid, From: own[vmid], To: "192.0.2.1", Proto: "tcp", Port: 443}); got != want {
					t.Errorf("a connection leaves through %s, want %s", got, want)
				}
			}
			var spoofing, outbound bool
			if err := h.DB.QueryRow(t.Context(), `SELECT spoofing, blocked FROM guest_walls WHERE vmid = $1`, vmid).Scan(&spoofing, &outbound); err != nil || !spoofing || !outbound {
				t.Errorf("held to its addresses: %v, blocked: %v, %v", spoofing, outbound, err)
			}
			if want == "waiting" {
				if options := h.lab.WallOptions(vmid); len(options) != 0 {
					t.Errorf("something woke up: %v", options)
				}
				// The tenant sees what would wake up, and may put the wall up.
				path := fmt.Sprintf("%s/%s/a/%d/walls", guestsPath, kinds[vmid], vmid)
				_, text := h.ask("ann", "GET", path, "")
				_, seen, _ := strings.Cut(text, `"seen":"`)
				h.made(h.ask("ann", "PUT", path, `{"spoofing":{"on":true},"seen":"`+seen[:64]+`"}`))
			}
			h.leaves(vmid, "10.0.0.1", lab.None)
			blocked(lab.None)
			h.lab.Changes()
		})
	}
}

// The start under high availability comes last, and not without the wall.
func TestCloneOrder(t *testing.T) {
	for name, tt := range map[string]struct {
		fails string // the last part of a path
		state string
		ha    bool
	}{
		"all is well":            {"", "", true},
		"its list is refused":    {"/firewall/ipset", "walls: Proxmox says: got no lock", false},
		"its addresses are lost": {"/config", "ipam: ", true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHouse(t)
			h.lab.Shared()
			var order []string
			h.ails(func(method, path string, form url.Values) *lab.Trouble {
				if method == "GET" || !strings.Contains(path, "/105/") && !strings.Contains(path, "/ha/") {
					return nil
				}
				order = append(order, path[strings.LastIndex(path, "/"):])
				if tt.fails != "" && strings.Contains(path, "/105"+tt.fails) {
					return &lab.Trouble{Status: 500, Message: "got no lock"}
				}
				return nil
			})
			h.made(h.ask("root", "POST", guestsPath+"/qemu/a/100/clone", `{"newid":105,"name":"copy","ha":true}`))
			for !h.provisioned(105) {
				time.Sleep(10 * time.Millisecond)
			}
			state, failures := h.provisioning(105)
			if tt.state == "" && state != "" || tt.state != "" && (state != "failed" || !strings.HasPrefix(failures[0], tt.state)) {
				t.Errorf("the copy is %s: %q", state, failures)
			}
			ha := h.lab.HA("vm:105") != ""
			if ha != tt.ha {
				t.Errorf("under high availability: %v, after %q", ha, order)
			}
			if ha && order[len(order)-1] != "/resources" {
				t.Errorf("the order was %q", order)
			}
			if !tt.ha && !strings.Contains(strings.Join(failures, "; "), "ha: ") {
				t.Errorf("nobody says why it was not started: %q", failures)
			}
		})
	}
}

func init() { walls.First, walls.Every = 20*time.Millisecond, 50*time.Millisecond }

// job runs the job of the walls until something is so, or a second long.
func (h *house) job(until func() bool) {
	h.Helper()
	ctx, stop := context.WithCancel(h.Context())
	done := make(chan struct{})
	go func() { h.Kit.Run(ctx); close(done) }()
	for range 200 {
		if until() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	<-done
}
