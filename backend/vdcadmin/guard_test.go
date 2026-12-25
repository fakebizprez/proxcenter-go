package vdcadmin

import (
	"errors"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/netguard"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

type row = map[string]any

// ground is a cluster that keeps its networks and pools as Proxmox does.
func ground(t *testing.T) (*api.Kit, *lab.Cluster) {
	t.Helper()
	k, c := apitest.New(t), lab.New(t, "n1", nil)
	c.AddNode("n2")
	apitest.Connect(t, k, "c1", c.URL, lab.Token)
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`)
	return k, c
}

func answered(t *testing.T, k *api.Kit, do func(*api.Call) error, body string, params ...string) (string, error) {
	t.Helper()
	c := apitest.Call(t, k, body, params...)
	err := do(c)
	return c.W.(*httptest.ResponseRecorder).Body.String(), err
}

func paused(t *testing.T, what string, err error) {
	t.Helper()
	var p *netguard.Paused
	if !errors.As(err, &p) || p.Late {
		t.Errorf("%s while the cluster is paused: %v", what, err)
	}
}

func unchanged(t *testing.T, what string, c *lab.Cluster, want ...string) {
	t.Helper()
	if got := c.Changes(); !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

// While somebody else changes the network of a cluster, no vDC on it is made,
// moved or deleted, and nothing of it is touched.
func TestPausedVDC(t *testing.T) {
	k, c := ground(t)
	foreign := func(on bool) {
		if on {
			c.Stage("zones", "lab", row{"type": "simple"})
		} else {
			c.Stage("zones", "lab", nil)
		}
	}
	var id string
	one := func() string {
		if err := k.DB.QueryRow(t.Context(), `SELECT id FROM vdcs WHERE slug = 'a'`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	const apply = "PUT /cluster/sdn"

	foreign(true)
	_, err := answered(t, k, create, newVDC)
	paused(t, "make a vDC", err)
	unchanged(t, "make a vDC", c)
	if n := count(t, k, "vdcs"); n != 0 {
		t.Errorf("%d vDCs", n)
	}
	foreign(false)
	text, err := answered(t, k, create, newVDC)
	if err != nil || strings.Contains(text, "notApplied") {
		t.Fatalf("make a vDC: %s, %v", text, err)
	}
	if got := c.Changes(); len(got) != 3 || got[2] != apply {
		t.Errorf("make a vDC: %q", got)
	}

	// Move its zone.
	const wider = `{"transport": {"mode": "peers", "peers": ["10.0.0.1", "10.0.0.2"]}}`
	foreign(true)
	_, err = answered(t, k, change, wider, "id", one())
	paused(t, "move a vDC", err)
	unchanged(t, "move a vDC", c)
	if _, err := answered(t, k, change, `{"name": "Named"}`, "id", id); err != nil {
		t.Errorf("a new name needs no apply: %v", err)
	}
	foreign(false)
	c.Changed = func(call string) {
		if strings.HasPrefix(call, "PUT /cluster/sdn/zones") {
			foreign(true)
		}
	}
	if text, err = answered(t, k, change, wider, "id", id); err != nil || !strings.Contains(text, `"notApplied":true`) {
		t.Errorf("move a vDC, and somebody comes between: %s, %v", text, err)
	}
	c.Changed = nil
	if got := c.Changes(); len(got) != 1 || !strings.HasPrefix(got[0], "PUT /cluster/sdn/zones/za") {
		t.Errorf("move a vDC, and somebody comes between: %q", got)
	}

	// Sync it: what waits is what the database wants, so it is ours.
	_, err = answered(t, k, syncZone, "", "id", id)
	paused(t, "sync a vDC", err)
	foreign(false)
	if _, err := answered(t, k, syncZone, "", "id", id); err != nil {
		t.Errorf("sync a vDC: %v", err)
	}
	unchanged(t, "sync a vDC", c, apply)
	for what, fields := range map[string]row{"peers by hand": {"peers": "10.0.0.9"}, "a field nobody compares": {"peers": "10.0.0.9", "nodes": "n1"}, "a deletion": nil} {
		c.Stage("zones", "za", fields)
		text, err := answered(t, k, syncZone, "", "id", id)
		if what == "peers by hand" {
			if got := c.Changes(); err != nil || !strings.Contains(text, `"changed":true`) || len(got) != 2 || got[1] != apply {
				t.Errorf("%s are set right again: %q, %s, %v", what, got, text, err)
			}
			continue
		}
		paused(t, "sync a zone with "+what, err)
		unchanged(t, "sync a zone with "+what, c)
		if l, err := look(t, k); err != nil || len(l.Waiting) != 1 {
			t.Errorf("%s counts as ours after a refusal: %+v, %v", what, l, err)
		}
		c.Stage("zones", "za", row{"type": "vxlan", "peers": "10.0.0.1,10.0.0.2", "nodes": nil})
	}

	// Delete it. A guest that is gone stays in the pool, and the bindings stay.
	apitest.Exec(t, k,
		`INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") SELECT 'b1', 'b1', 'pbs', "baseUrl", "apiTokenEnc", now() FROM "Connection"`,
		`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace, mode) SELECT 'x', id, 'b1', 'main', 'a', 'manual' FROM vdcs`)
	c.Pool("vdc-acme-a", 999)
	foreign(true)
	_, err = answered(t, k, remove, "", "id", id)
	paused(t, "delete a vDC", err)
	unchanged(t, "delete a vDC", c)
	if count(t, k, "vdcs") != 1 || count(t, k, "vdc_pbs_namespaces") != 1 || !slices.Equal(c.Members("vdc-acme-a"), []int{999}) {
		t.Errorf("something of the vDC is gone, its pool has %v", c.Members("vdc-acme-a"))
	}
	c.Put(100, lab.Guest{Kind: "qemu", Status: "running", Config: row{"name": "web"}})
	c.Pool("vdc-acme-a", 100)
	_, err = answered(t, k, remove, "", "id", id)
	paused(t, "delete a vDC with guests", err) // the pause is named before the guests
	foreign(false)
	if _, err := answered(t, k, remove, "", "id", id); status(err) != 409 || !strings.Contains(err.Error(), "still contains 1") {
		t.Errorf("delete a vDC with guests: %v", err)
	}
	c.Drop(100)
	c.Changes()
	c.Changed = func(call string) {
		if strings.HasPrefix(call, "DELETE /cluster/sdn") {
			foreign(true)
		}
	}
	if text, err := answered(t, k, remove, "", "id", id); err != nil || !strings.Contains(text, `"success":true`) || !strings.Contains(text, `"notApplied":true`) {
		t.Errorf("delete a vDC, and somebody comes between: %s, %v", text, err)
	}
	c.Changed = nil
	if got := c.Changes(); slices.Contains(got, apply) || count(t, k, "vdcs") != 0 {
		t.Errorf("delete a vDC, and somebody comes between: %q", got)
	}

	// One without a zone and networks has nothing to apply.
	apitest.Exec(t, k, `INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('bare', 'acme', 'c1', 'Bare', 'bare', 'bare')`)
	c.Pool("bare")
	if text, err := answered(t, k, remove, "", "id", "bare"); err != nil || strings.Contains(text, "notApplied") {
		t.Errorf("delete a vDC without networks: %s, %v", text, err)
	}
	unchanged(t, "delete a vDC without networks", c, "DELETE /pools/bare")
}

func look(t *testing.T, k *api.Kit) (netguard.Look, error) {
	t.Helper()
	conn, err := k.Loader.PVE(t.Context(), provider, "c1")
	if err != nil {
		t.Fatal(err)
	}
	return netguard.Of(k).Look(t.Context(), conn)
}

// The interfaces of a transport network go into the same file as the changes of
// somebody else, and loading them would load those too.
func TestProvisionWaits(t *testing.T) {
	k, c := ground(t)
	apitest.Exec(t, k,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name, vxlan_transport_mode, transport_vlan_id, transport_device, transport_cidr, transport_node_addresses)
			VALUES ('v1', 'acme', 'c1', 'A', 'a', 'a', 'za', 'transport', 7, 'eno1', '10.7.0.0/24', '{"n1": "10.7.0.1", "n2": "10.7.0.2"}')`)
	c.Stage("zones", "za", row{"type": "vxlan", "peers": "10.7.0.1,10.7.0.2"})
	c.Settle()
	c.Cards("n1", "+auto vmbr7")
	do := func() string {
		t.Helper()
		text, err := answered(t, k, provision, "", "id", "v1")
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	text := do()
	if !strings.Contains(text, `{"node":"n1","iface":"eno1.7","action":"error","message":"`) || !strings.Contains(text, "A change of its network waits already") ||
		!strings.Contains(text, `{"node":"n2","iface":"eno1.7","action":"created"}`) || !strings.Contains(text, `"notApplied":true`) || strings.Contains(text, "vmbr7") {
		t.Errorf("one node waits: %s", text)
	}
	got := c.Changes()
	if len(got) != 2 || !strings.HasPrefix(got[0], "POST /nodes/n2/network ") || got[1] != "PUT /nodes/n2/network" {
		t.Errorf("one node waits: %q", got)
	}

	// The task that loads the network of a node ends a moment later, and the look
	// before the apply does not find our own change there.
	c.Cards("n1", "")
	until := make(chan struct{})
	c.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "PUT" && path == "/nodes/n1/network" {
			return &lab.Trouble{Until: until}
		}
		if strings.HasSuffix(path, "/status") && strings.Contains(path, "srvreload") {
			select {
			case <-until:
			default:
				close(until)
			}
		}
		return nil
	}
	if text := do(); !strings.Contains(text, `{"node":"n1","iface":"eno1.7","action":"created"}`) || !strings.Contains(text, `{"node":"n2","iface":"eno1.7","action":"unchanged"}`) || strings.Contains(text, "notApplied") {
		t.Errorf("both nodes: %s", text)
	}
	if got := c.Changes(); len(got) != 3 || got[2] != "PUT /cluster/sdn" {
		t.Errorf("both nodes: %q", got)
	}

	// A node that did not load its network is named.
	c.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "PUT" && path == "/nodes/n1/network" {
			return &lab.Trouble{Exit: "command 'ifreload -a' failed: exit code 1"}
		}
		return nil
	}
	apitest.Exec(t, k, `UPDATE vdcs SET vxlan_mtu = 1450`)
	if text := do(); !strings.Contains(text, `"node":"n1","iface":"eno1.7","action":"error","message":"The node did not load its network: command 'ifreload -a' failed: exit code 1"`) {
		t.Errorf("a node that did not load its network: %s", text)
	}
}
