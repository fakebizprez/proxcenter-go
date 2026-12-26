package templates

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// newLab is a server with a cluster that remembers its guests. Tenant t has a vDC
// there with the network net, and an image.
func newLab(t *testing.T) (*api.Kit, *lab.Cluster) {
	k, l := apitest.New(t), lab.New(t, "a", nil)
	l.Pools("p")
	l.Library("files", "import/x.qcow2")
	l.Firewall(true)
	apitest.Connect(t, k, "c", l.URL, lab.Token)
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v', 't', 'c', 'v', 'v', 'p', 'z')`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n', 'v', 'a')`, `INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ('s', 'v', 'disks')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('vn', 'v', 'net', 'Net', 1)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s', 'vn', '10.0.0.0/28', '10.0.0.1')`,
		`INSERT INTO custom_images (id, tenant_id, slug, name, source_type, volume_id, source_connection_id, source_node, is_shared, updated_at) VALUES ('i', 'default', 'x', 'X', 'volume', 'files:import/x.qcow2', 'c', 'a', true, now())`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 't', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('ann', 'ann', 'role_super_admin', 'global', 't', now())`)
	Register(k)
	return k, l
}

// A deployed machine is held before it starts for the first time. When that fails
// it does not start, and the deployment says why.
func TestNewGuestsAreHeld(t *testing.T) {
	for name, tt := range map[string]struct {
		before  string // in the database
		more    string // in the request
		fails   string // a part of a path
		status  string
		error   string
		state   string // of the wall
		running bool
	}{
		"deployed":                      {status: "completed", state: "held", running: true},
		"deployed and left off":         {more: `,"start":false`, status: "completed", state: "held"},
		"with an address of cloud-init": {more: `,"cloudInit":{"ciuser":"x","ipconfig0":"ip=10.0.0.7/28,gw=10.0.0.1"}`, status: "completed", state: "held", running: true},
		"its list is refused":           {fails: "/105/firewall/ipset", status: "failed", error: "not started", state: "waiting"},
		"its options are refused":       {fails: "/105/firewall/options", status: "failed", error: "got no lock", state: "waiting"},
		"it is not made":                {fails: "/nodes/a/qemu", status: "failed", error: "got no lock", state: "none"},
		"where walls are off":           {before: `INSERT INTO vdc_walls (vdc_id, automatic) VALUES ('v', false)`, fails: "/105/firewall/", status: "completed", state: "none", running: true},
	} {
		t.Run(name, func(t *testing.T) {
			k, l := newLab(t)
			if tt.before != "" {
				apitest.Exec(t, k, tt.before)
			}
			l.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
				if method != "GET" && tt.fails != "" && (strings.HasSuffix(path, tt.fails) || strings.HasSuffix(tt.fails, "/") && strings.Contains(path, tt.fails)) {
					return &lab.Trouble{Status: 500, Message: "got no lock"}
				}
				return nil
			}
			w := apitest.Ask(t, k, "ann", "POST", "/api/v1/templates/deploy", `{"connectionId":"c","node":"a","storage":"disks","vmid":105,"vmName":"web","imageSlug":"x","hardware":{"networkBridge":"net","diskSize":"20G"}`+tt.more+`}`)
			if w.Code != http.StatusOK {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			var status, problem, state, ip string
			for range 500 {
				if err := k.DB.QueryRow(t.Context(), `SELECT status, coalesce(error, ''), coalesce((SELECT state FROM guest_walls), 'none'), coalesce((SELECT ip FROM vdc_ipam_allocations), '') FROM deployments`).Scan(&status, &problem, &state, &ip); err != nil {
					t.Fatal(err)
				}
				if status == "completed" || status == "failed" {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if status != tt.status || !strings.Contains(problem, tt.error) || state != tt.state {
				t.Fatalf("it is %s: %q, and its wall is %s", status, problem, state)
			}
			g := l.Guest(105)
			if (g != nil && g.Status == "running") != tt.running || tt.state == "none" && tt.status == "failed" && (g != nil || ip != "") {
				t.Errorf("the machine is %+v, with %q", g, ip)
			}
			if tt.state != "held" {
				return
			}
			for from, want := range map[string]lab.Firewalls{ip: lab.All, "10.0.0.1": lab.None, "10.0.0.9": lab.None} {
				if got := l.Leaves(lab.Packet{VMID: 105, From: from, To: "10.0.0.1", Proto: "arp"}); got != want {
					t.Errorf("ARP from %s leaves through %s, want %s", from, got, want)
				}
			}
			changes := l.Changes()
			at := func(what string) int {
				return slices.IndexFunc(changes, func(c string) bool { return strings.Contains(c, what) })
			}
			if start := at("/status/start"); tt.running && start < at("/firewall/options") {
				t.Errorf("it was started without its wall: %q", changes)
			}
			if tt.more == "" && fmt.Sprint(g.Config["scsi0"]) != "disks:vm-105-disk-0,size=20G" {
				t.Errorf("its disk is %v", g.Config["scsi0"])
			}
		})
	}
}

// Before Proxmox is asked, the server writes down that the guest needs a wall. When
// it cannot, there is certainly no guest, and the record says so.
func TestNoGuestWithoutItsNote(t *testing.T) {
	k, l := newLab(t)
	apitest.Exec(t, k, `CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no ink left'; END $$`,
		`CREATE TRIGGER refuse BEFORE INSERT ON guest_walls FOR EACH ROW EXECUTE FUNCTION refuse()`)
	w := apitest.Ask(t, k, "ann", "POST", "/api/v1/templates/deploy", `{"connectionId":"c","node":"a","storage":"disks","vmid":105,"vmName":"web","imageSlug":"x","hardware":{"networkBridge":"net"}}`, once.Header, "one")
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var status, problem, made string
	var addresses int
	for range 500 {
		if err := k.DB.QueryRow(t.Context(), `SELECT status, coalesce(error, ''), coalesce(config->>'guestMade', 'nobody knows'), (SELECT count(*) FROM vdc_ipam_allocations) FROM deployments`).Scan(&status, &problem, &made, &addresses); err != nil {
			t.Fatal(err)
		}
		if status == "completed" || status == "failed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if status != "failed" || !strings.Contains(problem, "no ink left") || made != "false" || addresses != 0 || l.Guest(105) != nil {
		t.Errorf("it is %s: %q, made: %s, with %d addresses and the guest %v", status, problem, made, addresses, l.Guest(105))
	}
}
