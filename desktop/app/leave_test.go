package app

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// What one person was doing neither goes on nor shows when the next one signs in at
// the same window.
func TestNextOneSeesNothing(t *testing.T) {
	server, db := servertest.StartDB(t)
	way := servertest.NewShaky(t, server)
	pve := lab.New(t, "z1", nil)
	pve.Shared()
	w, c, cluster := adaOn(t, way.Server, db, pve.Connection("zeta"))
	ctx := t.Context()
	if err := c.SaveTenant(ctx, client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	acme := tenantCalled(t, c, "Acme")
	if err := c.SaveVDC(ctx, client.VDC{Tenant: acme.ID, Cluster: cluster, Name: "Lab", Slug: "lab", Nodes: []string{"z1"}, Storage: "disks", Edge: "tenant", Processors: client.Processors{Mode: "unrestricted", Advanced: true}}); err != nil {
		t.Fatal(err)
	}
	member(t, c, acme, "bob@example.test", "role_tenant_viewer")
	bob := func() {
		t.Helper()
		w.signsInAs("bob@example.test", password)
		w.until("Guests running", true)
	}
	ada := func() {
		t.Helper()
		w.click("Sign out")
		w.signsIn(password)
		w.until("1 of 1", true) // the nodes
	}

	// The dialog about somebody else's work in the network of a cluster.
	w.click("Virtual datacenters")
	w.until("Lab", true)
	w.click("Lab")
	w.click("Details")
	w.click("Its networks")
	w.until("No networks.", true)
	pve.Stage("zones", "late", map[string]any{"type": "simple"})
	w.click("New network")
	w.fill("Name", "web")
	w.click("Make it")
	w.until("The zone “late” will be made", true)
	if _, err := db.Exec(ctx, `DELETE FROM sessions`); err != nil {
		t.Fatal(err)
	}
	w.app.refresh(false)
	w.until("Your session has ended.", true)
	bob()
	if w.HasText("Network changes are paused") || w.HasText("late") {
		t.Errorf("Bob reads %q", w.Texts())
	}

	// What the server says only now was for Bob, and not for Ada.
	hold := make(chan struct{})
	for _, err := range []error{
		&client.Error{Status: 409, Code: client.BlockedAll, Message: "paused", Body: []byte(`{"code":"NETWORK_PAUSED","connectionId":"c","digest":"d"}`)},
		&client.Error{Status: 401, Message: "Not authenticated"}, errors.New("the storage “secret” is full"), nil,
	} {
		w.app.change("“secret” is made", func(context.Context, *client.Client) error { <-hold; return err }, func() { t.Errorf("after %v something was read", err) })
	}
	ada()
	close(hold)
	for end := time.Now().Add(500 * time.Millisecond); time.Now().Before(end); w.Frame() {
		if w.HasText("secret") || w.HasText("Network changes are paused") || !w.HasText("Guests running") {
			t.Fatalf("Ada reads what was for Bob: %q", w.Texts())
		}
		time.Sleep(5 * time.Millisecond)
	}

	// A guest whose answer got lost. The server knows the key only of Ada, and only in
	// the tenant where she wanted the guest.
	pve.Stage("zones", "late", nil)
	pve.Settle()
	lost := func(name string) {
		t.Helper()
		way.Loses("/guests/qemu/z1", 99, true)
		w.click("Guests")
		w.click("New guest")
		w.until("Storage of the disk", true)
		w.until("Reading…", false)
		w.fill("Name", name)
		w.until("The name can have", false)
		w.click("Create")
		w.until("No answer yet about guest", true)
	}
	quiet := func(guests ...int) {
		t.Helper()
		way.Loses("/guests/qemu/z1", 0, false)
		for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); w.Frame() {
			time.Sleep(5 * time.Millisecond)
		}
		if sent := way.Sent(); len(sent) > 0 {
			t.Errorf("asked in the name of somebody else: %q", sent)
		}
		if !slices.Equal(pve.Numbers(), guests) {
			t.Errorf("the guests are %v, want %v", pve.Numbers(), guests)
		}
	}
	lost("one")
	w.click("Sign out")
	w.until("Nobody knows whether guest 100 “one” was made.", true)
	w.picture("signed-out-unsure")
	quiet(100)
	bob()
	w.until("guest 100", false) // it was for Ada
	quiet(100)

	ada()
	lost("two")
	w.choose("You work in", "Acme")
	w.until("Nobody knows whether guest 101 “two” was made.", true)
	quiet(100, 101)
	w.tracked()
}
