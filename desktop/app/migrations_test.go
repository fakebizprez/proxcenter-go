package app

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

const byHand = `'{"migrationType": "warm", "cutoverMode": "manual", "startAfterMigration": true}'`

func TestMigrationPages(t *testing.T) {
	w := movers(t)
	esx := w.esxi()
	set := func(id string, columns map[string]string) {
		servertest.Migration(t, w.db, id, esx.ID, w.cluster, columns)
	}
	name := func(vm, name string) map[string]string {
		return map[string]string{"source_vm_id": "'" + vm + "'", "source_vm_name": "'" + name + "'"}
	}
	with := func(base map[string]string, more map[string]string) map[string]string {
		for k, v := range more {
			base[k] = v
		}
		return base
	}
	set("follow", with(name("vm-1", "web"), map[string]string{"status": "'delta_sync'", "current_step": "'delta_sync'", "config": byHand, "target_vmid": "120", "progress": "80", "bytes_transferred": "107374182400", "total_bytes": "257698037760",
		"logs": `'[{"level": "step", "msg": "First copy", "ts": "2026-12-24T10:00:00.000Z"}, {"level": "info", "msg": "Disk 1 is copied", "ts": "2026-12-24T10:00:01.000Z"}, {"level": "warn", "msg": "The guest has no agent", "ts": "2026-12-24T10:00:02.000Z"}]'`}))
	set("off", with(name("vm-2", "old-app"), map[string]string{"status": "'cutover'", "current_step": "'awaiting_power_off'", "config": byHand}))
	set("root", with(name("vm-3", "win"), map[string]string{"status": "'verify'", "current_step": "'awaiting_root_choice'", "config": `'{"migrationType": "warm", "v2vRootCandidates": [{"device": "/dev/sda1", "description": "AlmaLinux 9"}, {"device": "/dev/sdb1", "description": "An old one"}]}'`}))
	set("gate", with(name("vm-5", "busy"), map[string]string{"status": "'awaiting_cutover'", "current_step": "'awaiting_cutover'", "config": `'{"migrationType": "warm", "cutoverMode": "auto"}'`}))
	set("copy", with(name("vm-6", "files"), map[string]string{"current_step": "'streaming_disk_1'", "progress": "45", "total_disks": "2", "current_disk": "1", "transfer_speed": "'110 MB/s'"}))
	set("done", with(name("vm-7", "mail"), map[string]string{"status": "'completed'", "current_step": "'completed'", "progress": "100", "target_vmid": "121", "completed_at": "now() AT TIME ZONE 'UTC'"}))
	set("failed", with(name("vm-4", "desk"), map[string]string{"status": "'failed'", "current_step": "'failed'", "error": "'The host refuses to turn the machine off.'", "completed_at": "now() AT TIME ZONE 'UTC'"}))

	w.click("Migrations")
	w.until("Copies disk 2", true)
	w.until("Follows the changes", true)
	w.until("Waits until the source is off", true)
	w.picture("migrations")
	w.click("At work")
	w.until("desk", false)
	w.click("All")
	w.until("desk", true)
	w.tab("Numbers")
	w.until("esx, VMware ESXi", true)
	w.picture("migration-numbers")
	w.tab("Newest")

	visit := func(name string) {
		t.Helper()
		w.until("Reading…", false)
		w.click(name)
		w.click("Open")
		w.until("from esx to pve1 of lab", true)
	}

	// One that follows its source: a test machine, the speed, and the cutover.
	visit("web")
	w.until("The copy is whole.", true)
	w.until("The guest has no agent", true)
	w.picture("migration-follow")
	if _, err := w.db.Exec(t.Context(), `UPDATE migration_jobs SET logs = logs || '[{"level": "info", "msg": "Changes 1 are copied", "ts": "2026-12-24T10:01:00.000Z"}]'::jsonb WHERE id = 'follow'`); err != nil {
		t.Fatal(err)
	}
	w.until("Changes 1 are copied", true)
	w.until("The guest has no agent", true)
	w.click("Speed")
	w.until("Not faster than", true)
	w.fill("Not faster than, in MB a second", "50")
	w.click("Only at some hours")
	w.fill("At other hours", "x")
	w.until("whole numbers of MB", true)
	w.refill("At other hours", "200")
	w.picture("migration-speed")
	w.click("Save")
	w.until("The speed is changed", true)
	if r, err := w.c.CopyRate(t.Context(), "follow"); err != nil || r.Limit.Rate != 50 || r.Limit.Schedule == nil || r.Limit.Schedule.Rest != 200 || !strings.Contains(r.Limit.Schedule.Zone, "/") && r.Limit.Schedule.Zone != "UTC" {
		t.Errorf("speed %+v %v", r, err)
	}
	w.click("How often")
	w.until("Minutes between two copies", true)
	w.fill("Minutes between two copies", "5")
	w.click("Save")
	w.until("It is changed", true)
	w.becomes("follow", "config", `"syncIntervalSec": 300`)
	w.click("Start a test machine")
	w.until("What it writes goes to", true)
	w.takes("Network", "vmbr1")
	w.until("both would answer", true)
	w.fill("VLAN", "20")
	w.picture("migration-test")
	w.click("Start it")
	w.until("A test machine is being made from the copy.", true)
	if _, err := w.db.Exec(t.Context(), `UPDATE migration_jobs SET test_state = '{"phase": "running", "testVmid": 901, "endsAt": "2027-01-01T10:00:00.000Z"}' WHERE id = 'follow'`); err != nil {
		t.Fatal(err)
	}
	w.until("The test machine 901 runs until", true)
	w.picture("migration-testing")
	w.click("End the test")
	w.until("The test machine is removed with all it wrote.", true)
	w.click("Go on")
	w.becomes("follow", "test_stop_requested_at", "-")
	if _, err := w.db.Exec(t.Context(), `UPDATE migration_jobs SET test_state = '{"phase": "failed", "reason": "it did not start"}', test_request = NULL, test_stop_requested_at = NULL WHERE id = 'follow'`); err != nil {
		t.Fatal(err)
	}
	w.until("The last test failed: it did not start.", true)
	w.click("Cut over now")
	w.until("The source is shut down", true)
	w.picture("migration-cutover")
	w.click("Go on")
	w.until("The cutover begins as soon as", true)
	w.becomes("follow", "cutover_requested_at", "-")
	w.click("Cancel it")
	w.until("stays on the storage", true)
	w.click("Also delete what was copied in full")
	w.until("The new machine is deleted with all", true)
	w.picture("migration-cancel")
	w.click("Cancel the migration")
	w.becomes("follow", "cancel_removes_target", "true")
	w.until("Try again", true)
	w.click("Back")

	visit("old-app")
	w.until("still runs", true)
	w.click("Turn it off by force")
	w.until("as if its power went", true)
	w.picture("migration-force")
	if w.column("off", "force_poweroff_requested_at") != "" {
		t.Error("it is turned off without an answer")
	}
	w.click("Go on")
	w.until("being turned off by force", true)
	w.becomes("off", "force_poweroff_requested_at", "-")
	w.click("Back")

	visit("win")
	w.click("An old one, /dev/sdb1")
	w.picture("migration-root")
	w.click("Start from this one")
	w.becomes("root", "root_choice", "/dev/sdb1")
	w.click("Back")

	visit("busy")
	w.until("changes faster than", true)
	w.click("Cut over now")
	w.click("Go on")
	w.becomes("gate", "cutover_requested_at", "-")
	w.click("Back")

	visit("files")
	w.until("Copies disk 2, 45 %, disk 2 of 2", true)
	w.click("Cancel it")
	w.until("What was copied so far is deleted.", true)
	w.click("Let it go on")
	w.click("Back")
	if w.column("copy", "status") != "transferring" {
		t.Error("it is cancelled without an answer")
	}

	visit("mail")
	w.until("Keep the source until you have seen the new machine work", true)
	w.until("Cancel it", false)
	w.click("Back")

	visit("desk")
	w.until("The host refuses to turn the machine off.", true)
	w.picture("migration-failed")
	w.click("Try again")
	w.until("“desk” begins once more", true)
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		all, err := w.c.Migrations(t.Context(), esx.ID, "vm-4")
		if err != nil || time.Now().After(end) {
			t.Fatalf("the second try: %+v %v", all, err)
		}
		if len(all) == 2 && all[0].Over() {
			break
		}
	}
	w.tracked()
}

func TestWording(t *testing.T) {
	for seconds, want := range map[int]string{0: "0 s", 45: "45 s", 90: "2 min", 3600: "1 h", 5400: "1 h 30 min"} {
		if got := lasting(seconds); got != want {
			t.Errorf("%d seconds are %q", seconds, got)
		}
	}
	if got := phase(client.Migration{Status: "failed", Step: "streaming_disk_0"}); got != "Failed" {
		t.Errorf("a failed copy %q", got)
	}
	limit := &client.CopyLimit{Rate: 50, Schedule: &client.Schedule{From: "22:00", To: "06:00", Zone: "Europe/Vienna", Rest: 0}}
	if got, problem := newPace(limit).value(); problem != "" || got.Rate != 50 || *got.Schedule != *limit.Schedule {
		t.Errorf("a limit after a visit to its form: %+v %q", got, problem)
	}
	if got, problem := newPace(nil).value(); got != nil || problem != "" {
		t.Errorf("no limit: %+v %q", got, problem)
	}
	// Every step the engine writes has words.
	for _, step := range strings.Fields("queued pending preflight planning creating_vm transferring configuring converting_disks enabling_cbt preparing_disks full_copy delta_sync awaiting_cutover cutover verify completed failed cancelled awaiting_power_off awaiting_root_choice guest_conversion catch_up source_shutdown drive_mirror") {
		if movePhases[step] == "" {
			t.Errorf("no words for %s", step)
		}
	}
	if !slices.Contains([]string{"UTC"}, ownZone()) && !strings.Contains(ownZone(), "/") {
		t.Errorf("the zone %q", ownZone())
	}
}
