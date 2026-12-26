package app

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// twoSites opens the window of an administrator with two clusters that share a
// backup storage.
func twoSites(t *testing.T) (w *window, c *client.Client, home, away *lab.Cluster) {
	t.Helper()
	every, agile := marked.Every, marked.Agile
	marked.Every, marked.Agile = 5*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { marked.Every, marked.Agile = every, agile })
	vault := &lab.Vault{}
	home, away = lab.New(t, "home1", map[string]*lab.Vault{"vault": vault}), lab.New(t, "away1", map[string]*lab.Vault{"vault": vault})
	home.Put(100, lab.Guest{Kind: "qemu", Status: "running", Config: map[string]any{"name": "db", "agent": "1", "memory": 2048, "onboot": 1, "smbios1": "uuid=aaaa", "scsi0": "disks:vm-100-disk-0,size=4G", "scsi1": "disks:vm-100-disk-1,size=9G,backup=0", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0"}})
	home.Put(101, lab.Guest{Kind: "qemu", Status: "running", Config: map[string]any{"name": "web", "agent": "1", "memory": 1024, "smbios1": "uuid=bbbb", "scsi0": "disks:vm-101-disk-0,size=4G", "net0": "virtio=BC:24:11:00:00:02,bridge=vmbr0"}})
	vault.Add(lab.Archive{Kind: "qemu", VMID: 100, Time: time.Now().Add(-9 * time.Hour).Unix(), Config: home.Guest(100).Config})

	server := servertest.Start(t)
	c, fingerprint := connected(t, server)
	if err := c.Setup(t.Context(), servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(t.Context(), "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	for name, l := range map[string]*lab.Cluster{"Home": home, "Away": away} {
		if _, err := client.Send[any](t.Context(), c, http.MethodPost, "/api/v1/connections", l.Connection(name)); err != nil {
			t.Fatal(err)
		}
	}
	w = windowOf(t, c, fingerprint)
	w.until("2 of 2", true)
	return w, c, home, away
}

// tick chooses several options of a field.
func (w *window) tick(field string, options ...string) {
	w.t.Helper()
	w.click(field)
	w.Key(0, ui.KeySpace)
	w.Frame()
	for _, o := range options {
		w.click(o)
	}
	w.until("✓", true)
	w.Key(0, ui.KeyEscape)
	w.until("✓", false) // while the options show, the next click only closes them
}

func TestReplicationAndRecovery(t *testing.T) {
	w, c, home, away := twoSites(t)
	w.click("Replication")
	w.until("Nothing is replicated yet.", true)
	w.click("New plan")
	w.until("New replication plan", true)
	w.fill("Name", "Shop")
	w.choose("From cluster", "Home")
	w.choose("To cluster", "Away")
	w.tick("Guests", "100 db", "101 web")
	w.until("Choose the node and the three storages.", false)
	w.picture("replication-plan")
	w.click("Save")
	w.until("The plan “Shop” is saved", true)
	w.until("2 of 2 too old", true)
	w.click("Shop")
	w.click("Copy all now")
	w.until("all new enough", true)
	if got := away.Numbers(); !slices.Equal(got, []int{90000, 90001}) || away.Guest(90000).Status != "stopped" {
		t.Errorf("there are %v", got)
	}
	w.click("db")
	w.until("The disk scsi1 is not in it", true)
	w.picture("replication")
	w.click("Earlier copies")
	w.until("Earlier copies of “Shop”", true)
	w.picture("replication-history")
	w.click("Close")

	w.click("Recovery plans")
	w.until("There is no recovery plan yet.", true)
	w.click("New plan")
	w.until("Network of a rehearsal", true)
	w.until("A public address stays with its cluster, so the copy of a guest has none.", true)
	w.fill("Name", "Site")
	w.tick("Guests", "100 db", "101 web")
	w.click("Add a network")
	w.until("Each network needs a bridge on both sides.", true)
	w.choose("Bridge on the target", "vmbr9")
	w.picture("recovery-plan")
	w.click("Save")
	w.until("none of late", true)
	w.click("Site")

	// A rehearsal that waits.
	w.click("Rehearsal")
	w.until("the copy was made just now", true)
	w.click("Wait before the clones are deleted, so that I can look at them")
	w.picture("rehearsal")
	w.click("Start the rehearsal")
	w.until("I have looked, clean up", true)
	if got := away.Numbers(); len(got) != 4 {
		t.Errorf("there are %v", got)
	}
	w.picture("rehearsal-waits")
	w.click("I have looked, clean up")
	w.until("It went well.", true)
	if got := away.Numbers(); !slices.Equal(got, []int{90000, 90001}) {
		t.Errorf("after the rehearsal there are %v", got)
	}
	w.click("Back")
	w.until("Away", true)
	w.click("Site")

	// An emergency start needs the name, and stops at a source that runs.
	w.click("Emergency start")
	w.until("Two running copies of a guest destroy its data", true)
	w.until("It runs on Home now", true)
	w.picture("emergency")
	if err := w.Click("Start the copies"); err == nil && !w.HasText("Two running copies") {
		t.Error("an emergency start does not ask for the name")
	}
	w.fill("Type the name of the plan to go on", "Site")
	w.click("Start the copies")
	w.until("Start it all the same", true)
	w.picture("emergency-waits")
	if away.Guest(90000).Status != "stopped" {
		t.Error("the copy started although the source runs")
	}
	w.click("Start it all the same")
	w.until("Start the copy although the guest runs?", true)
	w.picture("emergency-anyway")
	w.click("Cancel")
	w.until("Start the copy although the guest runs?", false)
	w.click("Give up")
	w.until("Give up this run?", true)
	w.click("Go on")
	w.until("It was given up.", true)
	w.click("Back")
	w.until("Away", true)
	w.click("Site")

	w.click("Planned move")
	w.until("The guests are shut down", true)
	w.picture("move-start")
	w.click("Shut down and move")
	w.until("It went well.", true)
	w.picture("move-done")
	if home.Guest(100).Status != "stopped" || home.Guest(101).Status != "stopped" {
		t.Error("a source still runs")
	}
	running := 0
	for _, n := range away.Numbers() {
		if g := away.Guest(n); g.Status == "running" {
			if running++; g.Config["net0"] == nil || !strings.Contains(g.Config["net0"].(string), "bridge=vmbr9") {
				t.Errorf("the machine %d is %+v", n, g)
			}
		}
	}
	if running != 2 {
		t.Errorf("%d machines run on the other side", running)
	}

	w.click("Replication")
	w.until("Its copy runs in its place now.", true)
	w.until("none is copied now", true)
	w.click("Shop")
	w.click("Delete")
	w.until("Delete the plan “Shop”?", true)
	w.click("Delete the copies and their backups too")
	w.fill("Type its name to go on", "Shop")
	w.picture("replication-delete")
	w.click("Delete it")
	w.until("Nothing is replicated yet.", true)
	if n := len(away.Numbers()); n != 2 {
		t.Errorf("%d machines are left of the two that took over", n)
	}
	if all, err := c.RecoveryPlans(t.Context()); err != nil || len(all) != 1 || len(all[0].Runs) != 3 {
		t.Errorf("the plans are %+v (%v)", all, err)
	}
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}
}

func TestDrillsPage(t *testing.T) {
	w, _, home, _ := twoSites(t)
	w.click("Restore drills")
	w.until("0 of 2 guests have a proven backup", true)
	w.click("db")
	w.click("Try its backup")
	w.until("Try the newest backup of “db”", true)
	w.until("Choose a node and two storages.", false)
	w.picture("drill")
	w.click("Try it")
	w.until("1 of 2 guests have a proven backup", true)
	w.picture("drills-guests")
	w.click("Drills")
	w.until("Its guest agent answered.", true)
	w.picture("drills")
	w.click("Plans")
	w.until("There is no plan.", true)
	w.click("New plan")
	w.until("New plan of drills", true)
	w.fill("Name", "Nightly")
	w.choose("Cluster", "Home")
	w.click("Chosen guests")
	w.tick("Guests", "101 web")
	w.until("Choose a node and two storages.", false) // Save is off until the storages are read
	w.picture("drill-plan")
	w.click("Save")
	w.until("The plan “Nightly” is saved", true)
	w.until("1 chosen, 3 a time", true)
	w.click("Nightly")
	w.click("Run now")
	w.until("The drills of “Nightly” start", true)
	w.picture("drill-plans")
	w.click("Proven backups")
	if got := home.Numbers(); len(got) > 3 {
		t.Errorf("there are %v", got)
	}
	w.click("Drills")
	w.until("There is no backup of this guest on vault", true)
	w.picture("drills-failed")
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}
}
