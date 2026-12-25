package app

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// begun returns the settings of the newest migration of a machine, once there is
// one, and waits until it is over. The stand-ins refuse every change, so that it
// fails.
func (m mover) begun(source client.Connection, machine string) (job client.Migration, config map[string]any) {
	m.t.Helper()
	for end := time.Now().Add(30 * time.Second); ; m.Frame() {
		all, err := m.c.Migrations(m.t.Context(), source.ID, machine)
		if err != nil || time.Now().After(end) {
			m.t.Fatalf("no migration of %s: %+v %v, it shows %q", machine, all, err, m.Texts())
		}
		if len(all) > 0 && all[0].Over() {
			job = all[0]
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := json.Unmarshal([]byte(m.column(job.ID, "config")), &config); err != nil {
		m.t.Fatal(err)
	}
	return job, config
}

// selects chooses several rows of a table.
func (m mover) selects(names ...string) {
	m.t.Helper()
	m.HoldModifiers(ui.Cmd)
	defer m.HoldModifiers(0)
	for _, n := range names {
		m.click(n)
	}
}

func text(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

func TestBringOne(t *testing.T) {
	w := movers(t)
	esx := w.esxi()
	if err := w.c.SetNetworkMaps(t.Context(), esx.ID, w.cluster, []client.NetworkMap{{Source: "Storage & Backup", Bridge: "vmbr1", VLAN: 30}}); err != nil {
		t.Fatal(err)
	}
	w.shell.Ready.Store(false)
	w.click("Other machines")
	w.until("web", true)
	w.click("web")
	w.click("Bring over")
	w.until("Before the start", true)
	w.until("lacks tools for a warm migration", true)
	w.until("fast has room", true)
	w.picture("bring-missing")
	w.click("Start") // off, because something stops it
	w.until("Where to", true)

	// What is missing is installed from here, after a question.
	w.click("Prepare the node")
	w.until("OpenVDDK from the internet", true)
	w.click("Go on")
	w.until("It is installed on pve1", true)
	w.until("has the tools for a warm migration", true)
	w.until("lacks", false)

	w.takes("Storage of the disks", "fast, 900 GB free")
	w.fill("Longest pause in minutes", "10")
	w.picture("bring-where")
	w.tab("Disks")
	w.takes("Storage of Hard disk 1", "With the others")
	w.click("Hard disk 2, 200 GB")
	w.until("It stays at the source", true)
	w.picture("bring-disks")
	w.tab("Network")
	w.takes("Network of Network adapter 2", "vmbr1") // as it was kept
	w.takes("Address of Network adapter 1", "This one")
	w.until("An address of a card looks like", true)
	w.fill("New address of Network adapter 1", "BC:24:11:12:34:56")
	w.until("An address of a card looks like", false)
	w.fill("VLAN of Network adapter 1", "5000")
	w.until("A VLAN is a number", true)
	w.refill("VLAN of Network adapter 1", "20")
	w.picture("bring-network")
	w.tab("Machine")
	w.takes("Processor type", "x86-64-v3, for newer systems such as RHEL 10")
	w.fill("Number", "7")
	w.until("A machine number is from 100", true)
	w.refill("Number", "130")
	w.fill("Memory in MB", "4096")
	w.click("Its firmware knows the keys of Microsoft")
	w.click("Start it at the end")
	w.until("pve1 can give the guest the drivers of Proxmox.", true)
	w.picture("bring-machine")

	w.click("Start")
	w.until("“web” is on its way", true)
	w.until("from esx to pve1 of lab", true) // the page of the migration
	_, config := w.begun(esx, "vm-1")
	for name, want := range map[string]string{
		"migrationType": `"warm"`, "cutoverMode": `"manual"`, "downtimeBudgetSec": "600", "cpuType": `"x86-64-v3"`, "targetVmid": "130", "startAfterMigration": "true", "convertGuest": "true",
		"disks":    `[{"exclude":true,"index":1}]`,
		"nics":     `[{"bridge":"vmbr0","index":0,"mac":"BC:24:11:12:34:56","macMode":"custom","vlanTag":20},{"bridge":"vmbr1","index":1,"vlanTag":30}]`,
		"hardware": `{"efiPreEnrolledKeys":false,"memoryMB":4096}`,
	} {
		if got := text(config[name]); got != want {
			t.Errorf("%s is %s and not %s", name, got, want)
		}
	}
	w.tracked()
}

// A machine that runs is turned off at the start of an offline migration, which
// is asked first.
func TestBringOffline(t *testing.T) {
	w := movers(t)
	esx := w.esxi()
	w.click("Other machines")
	w.until("old-app", true)
	w.click("old-app")
	w.click("Bring over")
	w.until("Before the start", true)
	w.click("Start first")
	w.until("This way needs SSH on the host.", true)
	w.click("Offline")
	w.until("as if its power went", true)
	w.until("fast has room", true)
	w.picture("bring-offline")
	w.click("Start")
	w.until("Turn “old-app” off and bring it over?", true)
	w.click("Cancel")
	if all, err := w.c.Migrations(t.Context(), esx.ID, ""); err != nil || len(all) != 0 {
		t.Fatalf("it began without an answer: %+v %v", all, err)
	}
	w.click("Start")
	w.click("Go on")
	w.until("“old-app” is on its way", true)
	if _, config := w.begun(esx, "vm-2"); config["migrationType"] != "cold" {
		t.Errorf("settings %v", config)
	}
}

// The other platforms have fewer choices.
func TestBringFromHyperV(t *testing.T) {
	w := movers(t)
	hyperv := w.source(client.NewSource{Name: "hv", Kind: client.HyperV, Address: servertest.NewHyperV(t), User: "Administrator", Share: "VMs"})
	w.click("Other machines")
	w.until("café", true)
	w.click("café")
	w.click("Bring over")
	w.until("Nobody told how large its disks are.", true)
	w.until("has the tools for the conversion", true)
	w.tab("Disks")
	w.fill("Files of the disks", "/etc/passwd")
	w.until("begin with /mnt/hyperv/", true)
	w.refill("Files of the disks", "/mnt/hyperv/cafe/cafe.vhdx")
	w.tab("Network")
	w.takes("Network", "vmbr1")
	w.picture("bring-hyperv")
	w.click("Start")
	w.until("“café” is on its way", true)
	_, config := w.begun(hyperv, "11111111-2222-3333-4444-555555555555")
	if text(config["diskPaths"]) != `["/mnt/hyperv/cafe/cafe.vhdx"]` || config["networkBridge"] != "vmbr1" {
		t.Errorf("settings %v", config)
	}
	w.tracked()
}

// A vCenter gives out disks through its hosts, and virt-v2v converts them on the
// node.
func TestBringFromVCenter(t *testing.T) {
	w := movers(t)
	vc := w.source(client.NewSource{Name: "vc", Kind: client.VMware, Way: "vcenter", Address: servertest.NewVSphere(t).VCenter, User: "administrator@vsphere.local", Datacenter: "Vienna"})
	w.shell.Ready.Store(false)
	w.click("Other machines")
	w.until("win", true)
	w.click("win")
	w.click("Bring over")
	w.until("lacks tools for the conversion", true)
	w.until("lacks the drivers that a Windows gets for Proxmox.", true)
	w.until("the disks wait there on their way", true)
	w.until("Start first", false)
	w.picture("bring-vcenter")

	// The download of the drivers goes on at the node, and the page follows it.
	w.click("Get the drivers")
	w.until("about 700 MB", true)
	w.click("Go on")
	w.until("The drivers are on their way to pve1", true)
	w.shell.Percent.Store(100)
	w.until("It is installed on pve1", true)
	w.until("lacks", false)

	w.tab("Machine")
	w.click("Give the guest the drivers of Proxmox")
	w.until("gets no drivers of Proxmox on the way", true)
	w.until("the disks wait there on their way", false) // virt-v2v has nothing to do
	w.click("Give the guest the drivers of Proxmox")
	w.takes("Folder of the node for work in progress", "/var/lib/vz, 50 GB free")
	w.until("/var/lib/vz on pve1 has 50 GB free", true)
	w.until("They need 60 GB. Choose a larger folder under Machine.", true)
	w.click("Start") // off
	if all, err := w.c.Migrations(t.Context(), vc.ID, ""); err != nil || len(all) != 0 {
		t.Errorf("it begins without room: %+v %v", all, err)
	}
	w.tracked()
}

func TestBringSeveral(t *testing.T) {
	w := movers(t)
	esx := w.esxi()
	w.click("Other machines")
	w.until("win", true)
	w.selects("web", "win", "desk")
	w.until("Bring 3 over", true)
	w.click("Bring over")
	w.until("Before the start", true)
	w.until("desk: It is suspended.", true)
	w.until("fast has room for all.", true)
	w.picture("bring-several")
	w.tab("Machines")
	w.click("desk")
	w.until("desk: It is suspended.", false)
	w.takes("Node of win", "pve2")
	w.until("Bring 2 machines over", true)
	w.picture("bring-several-machines")
	w.tab("Networks")
	w.takes("Network for Storage & Backup", "vmbr1")
	w.fill("VLAN for Storage & Backup", "30")
	w.until("The processor of pve2 cannot give the type x86-64-v3.", true)
	w.tab("The new machines")
	w.takes("Processor type", "host, as the node, and then moves only between equal nodes")
	w.until("The processor of pve2", false)
	w.tab("Where to")
	w.takes("At the same time", "1 machine")
	w.takes("Storage of the disks", "fast, 900 GB free")
	w.until("fast has room for all.", true)
	w.click("Start")
	w.until("Bring 2 machines over?", true)
	w.click("Go on")
	w.until("From esx to lab", true)
	w.picture("batch-begun")
	job, config := w.begun(esx, "vm-3")
	if job.Node != "pve2" || !strings.Contains(text(config["networkMap"]), `{"bridge":"vmbr1","source":"Storage \u0026 Backup","vlanTag":30}`) {
		t.Errorf("a machine of the batch: %+v %v", job, config)
	}
	kept, err := w.c.NetworkMaps(t.Context(), esx.ID, w.cluster)
	if err != nil || !slices.Contains(kept, client.NetworkMap{Source: "Storage & Backup", Bridge: "vmbr1", VLAN: 30}) {
		t.Errorf("networks for the next time: %+v %v", kept, err)
	}
	w.tracked()
}

func TestBatchPage(t *testing.T) {
	w := movers(t)
	esx := w.esxi()
	if _, err := w.db.Exec(t.Context(), `INSERT INTO migration_batches (id, source_connection_id, target_connection_id, concurrency, status, created_by, created_at, updated_at) VALUES ('later', $1, $2, 2, 'paused', (SELECT id FROM users), now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC')`, esx.ID, w.cluster); err != nil {
		t.Fatal(err)
	}
	for id, v := range map[string]map[string]string{
		"ready": {"batch_order": "0", "status": "'delta_sync'", "current_step": "'delta_sync'", "progress": "90"},
		"other": {"batch_order": "1", "source_vm_id": "'vm-3'", "source_vm_name": "'win'", "status": "'delta_sync'", "current_step": "'delta_sync'", "progress": "70"},
		"waits": {"batch_order": "2", "source_vm_id": "'vm-2'", "source_vm_name": "'old-app'", "status": "'queued'", "current_step": "'queued'", "started_at": "NULL"},
	} {
		v["batch_id"], v["config"] = "'later'", byHand
		servertest.Migration(t, w.db, id, esx.ID, w.cluster, v)
	}
	w.click("Batches")
	w.until("2 at work, 1 waiting", true)
	w.picture("batches")
	w.click("Paused")
	w.click("Open")
	w.until("From esx to lab", true)
	w.until("Waits for its turn", true)
	w.picture("batch")
	w.click("Speed")
	w.until("Not faster than", true)
	w.fill("Not faster than, in MB a second", "80")
	w.click("Save")
	w.until("The speed is changed", true)
	w.click("How often")
	w.until("Minutes between two copies", true)
	w.fill("Minutes between two copies", "15")
	w.click("Save")
	w.becomes("ready", "config", `"syncIntervalSec": 900`)

	w.until("Cut 2 over", true)
	w.click("web") // only this one
	w.until("Cut 1 over", true)
	w.click("Cut over")
	w.until("Cut web over now?", true)
	w.click("Go on")
	w.until("1 machine being cut over", true)
	w.becomes("ready", "cutover_requested_at", "-")
	if w.column("other", "cutover_requested_at") != "" {
		t.Error("another machine is cut over too")
	}
	w.click("Go on")
	w.until("At work: 2 at work", true)
	w.click("Pause")
	w.until("No more machines begin.", true)
	w.until("Paused: 2 at work", true)
	w.click("Cancel those that wait")
	w.until("This cancels 1 machine of which nothing was copied yet", true)
	w.click("Go on")
	w.becomes("waits", "status", "cancelled")
	if b, err := w.c.Batch(t.Context(), "later", nil); err != nil || b.Limit == nil || b.Limit.Rate != 80 {
		t.Errorf("the batch %+v %v", b, err)
	}
	w.click("Open")
	w.until("from esx to pve1 of lab", true)
	w.tracked()
}

func TestPreparationPage(t *testing.T) {
	w := movers(t)
	esx := w.esxi()
	w.source(client.NewSource{Name: "pool", Kind: client.XCPng, Way: "xapi", Address: servertest.NewXen(t), User: "root"})
	w.shell.Ready.Store(false)
	w.click("Preparation")
	w.until("Warm migrations from VMware", true)
	w.until("Warm migrations from XCP-ng", true)
	w.until("nbd-client, missing", true)
	w.picture("prepare-missing")
	w.click("Install the tools")
	w.until("Install the tools for conversions on pve1?", true)
	w.click("Go on")
	w.until("It is installed on pve1", true)
	w.until("missing", false)
	w.picture("prepare-ready")

	w.tab("Networks")
	w.until("Nothing is kept for these two.", true)
	w.click("Add a line")
	w.until("Each line needs", true)
	w.fill("Network of VMware 1", "VM Network")
	w.takes("Network of the cluster 1", "vmbr1")
	w.fill("VLAN 1", "12")
	w.picture("prepare-networks")
	w.click("Save")
	w.until("The networks are kept", true)
	kept, err := w.c.NetworkMaps(t.Context(), esx.ID, w.cluster)
	if err != nil || !slices.Equal(kept, []client.NetworkMap{{Source: "VM Network", Bridge: "vmbr1", VLAN: 12}}) {
		t.Errorf("networks %+v %v", kept, err)
	}

	w.tab("Limits")
	w.until("per host as usual", true)
	w.click("esx")
	w.click("Change")
	w.fill("Minutes between two copies of changes", "0")
	w.until("is a whole number from 1 to 1440", true)
	w.refill("Minutes between two copies of changes", "10")
	w.fill("Machines at once from each host", "3")
	w.picture("prepare-limits")
	w.click("Save")
	w.until("per host 3", true)
	w.until("10 min", true)
	w.click("lab")
	w.click("Change")
	w.fill("Machines at once", "4")
	w.click("Compare samples of each copy with the source")
	w.click("Save")
	w.until("4, per node as usual", true)
	v, err := w.c.Settings(t.Context(), w.cluster)
	if err != nil || v.AtOnce == nil || *v.AtOnce != 4 || v.Compares == nil || *v.Compares {
		t.Errorf("limits %+v %v", v, err)
	}
	w.tracked()
}

// A user who may bring machines over but not change nodes is told whom to ask.
func TestReadinessWithoutRights(t *testing.T) {
	i := &installer{}
	out := toolHints(client.NodeTools{SSH: true}, need{at: client.Way{Node: "pve1"}, system: "Debian"}, i)
	if worst(out) != stop || out[0].fix != "" || !strings.Contains(out[0].todo, "Ask someone") {
		t.Errorf("hints %+v", out)
	}
	i.may = true
	if out = toolHints(client.NodeTools{SSH: true}, need{at: client.Way{Node: "pve1"}, system: "Debian"}, i); out[0].fix == "" || out[0].do == nil {
		t.Errorf("hints for someone who may %+v", out)
	}
	if out = toolHints(client.NodeTools{Problems: []string{"no route"}}, need{at: client.Way{Node: "pve1"}}, i); len(out) != 1 || out[0].level != stop {
		t.Errorf("a node without SSH %+v", out)
	}
}
