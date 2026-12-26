package app

import (
	"net/http"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// scrolls moves the form in the dialog that shows. Only what is in view can be clicked.
func (w *window) scrolls(by float32) {
	w.Scroll(ui.Point{X: 550, Y: 1100}, 0, by)
	w.Advance(time.Second)
}

func TestDatabasePlatformsPage(t *testing.T) {
	serving := servertest.StartServing(t)
	ctx := t.Context()
	c, fingerprint := connected(t, serving.Server)
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	w := windowOf(t, c, fingerprint)

	// A cluster that lacks something. The form stays, and says what.
	w.click("Databases")
	w.until("No platforms.", true)
	w.click("New platform")
	w.fill("Name", "Main")
	w.takes("Kubernetes cluster", "one")
	w.fill("Storage class", "slow")
	w.takes("Bucket for backups", "store")
	w.fill("Range", "10.0.0.64/28")
	w.fill("Network", "10.0.0.0/24")
	w.fill("Gateway", "10.0.0.1")
	w.scrolls(400)
	w.click("Three instances, which needs three nodes")
	w.fill("Size", "large")
	w.fill("Processors", "4")
	w.fill("Memory in MiB", "16384")
	w.click("Check it")
	w.until("Add the size you have typed, or empty its fields.", true)
	w.click("Add size")
	w.until("large: 4 processors, 16 GB", true)
	w.scrolls(900)
	w.fill("Everybody behind these addresses", "192.0.2.10")
	w.picture("platform-new")
	w.click("Check it")
	w.until("What the cluster lacks", true)
	w.until("slow", true)
	w.until("3 nodes take databases.", true)
	w.picture("platform-check")
	w.click("Close")
	w.click("Save")
	w.until("This cluster cannot serve databases like this.", true)
	w.until("What the cluster lacks", true)
	w.click("Close")
	if all, err := c.DatabasePlatforms(ctx); err != nil || len(all) != 0 {
		t.Fatalf("%+v %v", all, err)
	}
	w.scrolls(-2000)
	w.overwrite("Storage class", "fast")
	w.click("Check it")
	w.until("The cluster fits", true)
	w.until("The cluster can serve databases.", true)
	w.click("Close")
	w.until("The cluster fits", false)
	w.click("Save")
	w.until("“Main” is saved", true)
	w.ends("Done")
	w.picture("platform-run")
	w.click("Close")
	w.click("Refresh")
	w.until("serves databases", true)
	w.picture("platforms")
	all, err := c.DatabasePlatforms(ctx)
	if err != nil || len(all) != 1 || len(all[0].Instances) != 2 || len(all[0].Sizes) != 2 || all[0].Allow.Addresses || len(all[0].Allow.Shared) != 1 {
		t.Fatalf("stored %+v %v", all, err)
	}
	p := all[0]

	// Who may use it.
	w.click("Main")
	w.click("Details")
	w.until("The cluster can serve databases.", true)
	w.until("everybody behind 192.0.2.10", true)
	w.picture("platform-cluster")
	w.click("Who may use it")
	w.until("No datacenter may use it yet.", true)
	w.click("Let a datacenter use it")
	w.takes("Datacenter", "Shop of Acme")
	w.overwrite("Databases", "many")
	w.click("Save")
	w.until("Limits are whole numbers.", true)
	w.overwrite("Databases", "2")
	w.picture("platform-grant")
	w.click("Save")
	w.until("The datacenter may have 2 databases", true)
	w.until("0 of 2", true)
	w.picture("platform-grants")

	ann := customer(t, c, tenantCalled(t, c, "Acme"), "ann@example.test", "role_tenant_admin")
	if _, err := client.Send[struct{}](ctx, ann.app.client, http.MethodPost, "/api/v1/vdcs/shop/databases", map[string]any{"platform": p.ID, "name": "orders", "version": "18", "size": "small", "storageGb": 20, "instances": 1}); err != nil {
		t.Fatal(err)
	}
	state := func(want string) client.TenantDatabase {
		t.Helper()
		for end := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
			all, err := c.TenantDatabases(ctx, p)
			if err != nil || len(all) != 1 || time.Now().After(end) {
				t.Fatalf("%+v %v", all, err)
			}
			if all[0].State == want {
				return all[0]
			}
		}
	}
	d := state("ready")
	w.click("Its databases")
	w.exactly("orders")
	w.exactly("works")
	w.picture("platform-databases")
	w.click("orders")
	w.click("Details")
	w.until("10.0.0.64:5432", true)
	w.until("Its last work", true)
	w.until("Make the database: done", true)
	w.picture("platform-database")
	w.click("Close")

	// It is where it was. Taking it over writes its settings again.
	w.click("It is gone") // is off
	w.until("gone for good?", false)
	w.click("Take it over")
	w.until("writes all of its settings again", true)
	w.picture("platform-settle")
	w.click("Take it over")
	w.until("“orders” is taken over", true)
	state("ready")
	w.click("Refresh")

	// Deleting needs the name, and leaves the backups.
	w.click("Remove its backups") // is off
	w.until("Remove the backups of “orders”?", false)
	w.click("Delete")
	w.until("It belongs to “Shop” of Acme. A last backup is taken first", true)
	w.click("Without a last backup")
	w.until("All that was written since the backup before is lost then.", true)
	w.click("Without a last backup")
	w.fill("Type its name to go on", "orders")
	w.picture("platform-delete")
	w.click("Delete it")
	w.until("“orders” is being deleted", true)
	if d = state(client.DatabaseKept); d.KeptUntil == nil {
		t.Fatalf("%+v", d)
	}
	w.click("Refresh")
	w.until("deleted, its backups stay", true)
	if _, err := serving.DB.Exec(ctx, `UPDATE databases SET kept_until = now() AT TIME ZONE 'UTC' - interval '1 day'`); err != nil {
		t.Fatal(err)
	}
	w.click("Remove its backups")
	w.until("Its tenant was told that it can restore them until", true)
	w.click("Cancel")
	w.click("Refresh")
	w.until(", over", true)
	w.picture("platform-kept")
	w.click("Remove its backups")
	w.until("these backups are its only copy.", true)
	w.until("Its tenant was told", false)
	w.fill("Type its name to go on", "orders")
	w.click("Remove them")
	w.until("The backups of “orders” are being removed", true)
	for all, err := c.TenantDatabases(ctx, p); len(all) > 0; all, err = c.TenantDatabases(ctx, p) {
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	w.click("Refresh")
	w.until("No databases.", true)
	w.click("Back")
	w.exactly("Main")
	w.click("Main")
	w.click("Delete")
	w.fill("Type its name to go on", "Main")
	w.click("Delete it")
	w.until("“Main” is no platform any more", true)
	w.until("No platforms.", true)
	w.tracked()

	ann.click("Databases")
	ann.until("Only the provider of this server sees this page.", true)
}
