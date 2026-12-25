package app

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness"
)

// down scrolls the page.
func (w *window) down(by float32) { w.Scroll(ui.Point{X: 500, Y: 400}, 0, by) }

func TestVDCPage(t *testing.T) {
	w, c, pve, cluster := ada(t)
	ctx := t.Context()
	pve.Room()
	vault := servertest.NewBackup(t)
	if _, err := client.Send[any](ctx, c, http.MethodPost, "/api/v1/connections", vault.Connection()); err != nil {
		t.Fatal(err)
	}
	if err := c.SaveTenant(ctx, client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	if err := c.SavePolicy(ctx, cluster, client.Policy{Name: "Gold", Storage: "ceph"}); err != nil {
		t.Fatal(err)
	}
	w.click("Virtual datacenters")
	w.until("No virtual datacenters.", true)
	w.click("New datacenter")
	w.until("Choose a cluster", true)
	w.choose("Tenant", "Acme")
	w.choose("Cluster", "lab")
	w.fill("Name", "Lab")
	w.fill("Short name", "lab")
	w.until("Choose nodes", true)
	w.click("Save")
	w.until("Choose the nodes and a storage for disks.", true)
	w.choose("Nodes for its guests", "pve1")
	w.Key(0, ui.KeyEscape)
	w.choose("Storage for disks", "ceph")
	w.fill("Processors", "8")
	w.fill("Memory in GB", "16")
	w.picture("vdc-form")
	w.down(500)
	w.choose("Storage policy", "Gold on ceph")
	w.fill("Up to GB", "100")
	w.click("Add policy")
	w.until("Gold on ceph, up to 100 GB", true)
	w.picture("vdc-form-2")
	w.down(400)
	w.choose("Bridge for VLANs", "vmbr0")
	w.fill("First VLAN", "100")
	w.click("Add VLANs")
	w.until("Fill in the first and the last VLAN", true)
	w.fill("Last VLAN", "110")
	w.click("Add VLANs")
	w.until("VLAN 100 to 110 on vmbr0", true)
	w.down(900)
	w.click("Only some")
	w.fill("Models", "host, x86-64-v3")
	w.picture("vdc-form-3")
	w.click("Save")
	w.until("“Lab” is saved", true)
	w.until("0 of 8", true)
	w.picture("vdcs")
	all, err := c.VDCs(ctx)
	if err != nil || len(all) != 1 || *all[0].Limits.Memory != 16384 || !slices.Equal(all[0].Processors.Allowed, []string{"host", "x86-64-v3"}) || *all[0].Policies[0].Quota != 102400 {
		t.Fatalf("%+v %v", all, err)
	}

	w.click("Lab")
	w.click("Details")
	w.until("Nothing was measured in this time.", true)
	w.picture("vdc-use")
	files := w.saves()
	w.click("Save as a table")
	w.until("“use-lab.csv” is saved", true)
	if v, _ := files.Load("use-lab.csv"); !strings.Contains(v.(string), "vcpus") {
		t.Errorf("the file holds %q", v)
	}

	w.click("Its networks")
	w.until("No networks.", true)
	w.click("New network")
	w.fill("Name", "web")
	w.fill("Addresses", "10.5.0.0/24")
	w.fill("Gateway", "10.5.0.1")
	w.picture("vdc-network-new")
	w.click("Make it")
	w.until("The network “web” is made", true)
	w.until("0 of 253", true)
	w.click("web")
	w.click("Its addresses")
	w.until("No guest has an address here.", true)
	w.picture("vdc-addresses")
	w.click("Close")
	w.click("Change")
	w.fill("Description", "Shop")
	w.click("Save")
	w.until("Shop", true)
	w.picture("vdc-networks")
	w.click("Delete")
	w.fill("Type its name to go on", "web")
	w.click("Delete it")
	w.until("The network “web” is deleted", true)
	w.until("No networks.", true)

	pve.Answer("GET /storage/pbs-acme-lab", harness.PVERefusal{Status: 500, Message: "storage 'pbs-acme-lab' does not exist"})
	pve.Answer("POST /storage", nil)
	pve.Answer("DELETE /storage/pbs-acme-lab", nil)
	w.click("Its backups")
	w.until("It has no place for backups.", true)
	w.click("Add a place for backups")
	w.choose("Backup Server", "vault")
	w.choose("Datastore", "main")
	w.picture("vdc-backup-new")
	w.click("Add")
	w.until("The datacenter can make backups there", true)
	w.until("tenant-acme/vdc-lab", true)
	w.until("pbs-acme-lab", true)
	w.picture("vdc-backups")
	w.click("main")
	w.click("Take away")
	w.until("The backups stay on the Backup Server", true)
	w.fill("Type its name to go on", "main")
	w.click("Take it away")
	w.until("It has no place for backups.", true)

	// One that was made by hand is only noted.
	pve.Calls()
	w.click("Add a place for backups")
	w.choose("Backup Server", "vault")
	w.choose("Datastore", "main")
	w.click("Use one that is there")
	w.fill("Namespace", "by-hand/acme")
	w.picture("vdc-backup-there")
	w.click("Add")
	w.until("The place for backups is noted", true)
	w.until("by-hand/acme", true)
	if calls := strings.Join(pve.Calls(), "\n"); strings.Contains(calls, `"method":"POST"`) {
		t.Errorf("something was made in Proxmox: %s", calls)
	}

	w.click("Its graphics cards")
	w.until("It may not use graphics cards.", true)
	w.picture("vdc-cards")
	w.click("Its guests")
	w.click("Refresh")
	w.until("No guests.", false)
	w.click("web")
	w.click("Move to another datacenter")
	w.until("The tenant has no virtual datacenter on another cluster.", true)
	w.picture("vdc-move-blocked")
	w.click("Cancel")
	w.click("Back")

	// The server refuses while there are guests.
	pve.Answer("GET /pools/vdc-acme-lab", map[string]any{"members": []any{map[string]any{"id": "qemu/100", "vmid": 100, "type": "qemu", "node": "pve1"}}})
	remove := func() {
		w.until("0 of 8", true)
		w.click("Lab")
		w.click("Delete")
		w.fill("Type its name to go on", "Lab")
		w.click("Delete it")
	}
	remove()
	w.until("1 VM", true)
	w.picture("vdc-refused")
	pve.Answer("GET /pools/vdc-acme-lab", map[string]any{"members": []any{}})
	pve.Answer("DELETE /pools/vdc-acme-lab", nil)
	pve.Answer("DELETE /cluster/sdn/zones/"+all[0].Zone, nil)
	remove()
	w.until("“Lab” is deleted", true)
	w.until("No virtual datacenters.", true)
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}

	acme := tenantCalled(t, c, "Acme")
	bob := customer(t, c, acme, "bob@example.test", "role_tenant_admin")
	bob.click("Tenants")
	bob.until("Only the provider of this server sees this page", true)
	if strings.Contains(strings.Join(bob.Texts(), " "), "New datacenter") {
		t.Error("a member may make datacenters")
	}
}

func TestVDCMove(t *testing.T) {
	w, c, pve, cluster := ada(t)
	ctx := t.Context()
	pve.Room()
	pve.Answer("GET /nodes/pve1/qemu/100/status/current", map[string]any{"status": "running", "vmid": 100})
	east := servertest.NewCluster(t)
	east.Room()
	east.Answer("GET /pools/vdc-acme-far", map[string]any{"members": []any{}})
	east.Answer("GET /cluster/resources", []any{map[string]any{"id": "node/pve1", "type": "node", "node": "pve1", "status": "online", "maxcpu": 16, "maxmem": 64 << 30, "cpu": 0.1, "mem": 64 << 30}})
	pve.Answer("POST /nodes/pve1/qemu/100/remote_migrate", "UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:qmigrate:100:root@pam!harness:")
	pve.Answer("GET /nodes/pve1/tasks/UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:qmigrate:100:root@pam!harness:/status", map[string]any{"status": "running"})
	body := east.Connection()
	body["name"] = "east"
	made, err := client.Send[struct{ Data struct{ ID string } }](ctx, c, http.MethodPost, "/api/v1/connections", body)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SaveTenant(ctx, client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	acme := tenantCalled(t, c, "Acme")
	for name, on := range map[string]string{"Lab": cluster, "Far": made.Data.ID} {
		if err := c.SaveVDC(ctx, client.VDC{Tenant: acme.ID, Cluster: on, Name: name, Slug: strings.ToLower(name), Nodes: []string{"pve1"}, Storage: "ceph", Edge: "tenant", Bridges: []client.SharedBridge{{Bridge: "vmbr0", Label: "Office"}},
			Processors: client.Processors{Mode: "unrestricted", Advanced: true}}); err != nil {
			t.Fatal(err)
		}
	}
	w.click("Virtual datacenters")
	w.until("Far", true)
	w.click("Lab")
	w.click("Details")
	w.click("Its guests")
	w.click("Refresh")
	w.until("No guests.", false)
	w.click("web")
	move := func() {
		w.click("Move to another datacenter")
		w.until("Keep it running while it moves", true)
		w.picture("vdc-move")
		w.click("Move it")
	}
	move()
	w.until("No node of the other datacenter has room for it.", true)
	east.Answer("GET /cluster/resources", []any{
		map[string]any{"id": "node/pve1", "type": "node", "node": "pve1", "status": "online", "maxcpu": 16, "maxmem": 64 << 30, "cpu": 0.1, "mem": 16 << 30},
		map[string]any{"id": "storage/pve1/ceph", "type": "storage", "node": "pve1", "storage": "ceph", "status": "available", "plugintype": "rbd", "content": "images,rootdir", "shared": 1, "disk": 1 << 40, "maxdisk": 4 << 40},
	})
	move()
	w.until("“web” is on its way", true)
	w.until("Moves between datacenters", true)
	w.picture("vdc-moving")
	if calls := strings.Join(pve.Calls(), "\n"); !strings.Contains(calls, "/remote_migrate") || !strings.Contains(calls, `"online":["1"]`) {
		t.Errorf("Proxmox got %s", calls)
	}
}

func TestBars(t *testing.T) {
	w := ui.NewTester(func() {
		ui.Column().Style(content, s.Padding(24)).Children(func() {
			labels, values := []string{}, []float64{}
			for i := range 30 {
				labels, values = append(labels, "Dec "+itoa(i+1)), append(values, float64(2048*(i%7+1)))
			}
			bars("Memory over time", labels, values, fromMB, true)
			bars("Nothing", []string{"Dec 1"}, []float64{0}, plainNumber, false)
		})
	}, 800, 560)
	defer w.Close()
	(&window{Tester: w, t: t}).picture("bars")
	if !w.HasText("Dec 1") || !w.HasText("Dec 29") || w.HasText("Dec 3") || !w.HasText("10 GB") {
		t.Errorf("the chart shows %q", w.Texts())
	}
}
