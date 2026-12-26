package app

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// walled opens the window of an administrator with the datacenter "Shop" of the
// tenant Acme, whose guests have no walls.
func walled(t *testing.T) (w *window, c *client.Client, pve *lab.Cluster, cluster string) {
	t.Helper()
	server, db := servertest.StartDB(t)
	pve = servertest.NewWalled(t)
	w, c, cluster = adaOn(t, server, db, pve.Connection("Lab"))
	if err := c.SaveTenant(t.Context(), client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	servertest.Walled(t, db, tenantCalled(t, c, "Acme").ID, cluster)
	w.until("3 of 3", true)
	pve.Changes()
	return w, c, pve, cluster
}

func TestWallsPage(t *testing.T) {
	w, c, pve, cluster := walled(t)
	ctx, web := t.Context(), client.Ref{Cluster: cluster, Kind: "qemu", Node: "pve1", VMID: 100}
	quiet := func(when string) {
		t.Helper()
		if calls := pve.Changes(); len(calls) > 0 {
			t.Errorf("%s this was changed: %q", when, calls)
		}
	}
	w.click("Guests")
	w.click("web")
	w.click("Details")
	w.tab("Walls")
	w.until("It can send from any address, also from that of another guest or of the gateway.", true)
	w.until("nothing holds it", true)
	w.until("It may open connections to everybody.", true)
	w.picture("walls-none")

	// Every change shows before it is made.
	w.click("Hold it to its addresses")
	w.until("Hold “web” to its own addresses?", true)
	w.until("net0 may send only from 10.0.0.3.", true)
	w.until("The firewall of the guest goes on.", true)
	w.until("This takes effect as well", false)
	w.picture("walls-question")
	w.click("Cancel")
	quiet("before a person agreed")

	// Something wakes up, and then something else changes before the answer.
	pve.Wall(100, map[string]any{"dhcp": 0})
	w.click("Hold it to its addresses")
	w.until("This takes effect as well, although nobody ordered it:", true)
	pve.Wall(100, map[string]any{}, map[string]any{"type": "in", "action": "DROP", "enable": 1, "source": "10.9.0.0/16"})
	pve.Changes()
	w.click("Do it")
	w.until("Something has changed since you looked, so nothing was done.", true)
	w.until("10.9.0.0/16", true)
	quiet("with an old look")
	w.picture("walls-again")
	w.click("Do it")
	w.until("“web” is held to its own addresses", true)
	w.until("It can send only from its own addresses.", true)
	w.until("its configuration", true)
	w.until("10.0.0.3", true)
	if pve.Leaves(lab.Packet{VMID: 100, From: "10.0.0.4", To: "10.0.0.1", Proto: "tcp", Port: 443}) != lab.None {
		t.Error("it can still pass for another guest")
	}

	// An address that guests share.
	w.click("Extra addresses")
	w.until("It uses only its own addresses.", true)
	w.fill("Address", "10.0.0.1")
	w.click("Look at the changes")
	w.until("because it is the gateway", true)
	w.click("Extra addresses")
	w.fill("Address", "10.0.0.9")
	w.fill("What for", "shared")
	w.click("Add address")
	w.until("10.0.0.9 at net0, shared", true)
	w.picture("walls-extra")
	pve.Changes()
	w.click("Look at the changes")
	w.until("Change the extra addresses of “web”?", true)
	quiet("before a person agreed to an address")
	w.click("Do it")
	w.until("a person allowed it", true)

	// Outbound traffic.
	w.click("Outbound traffic")
	w.click("Block it: the guest answers who calls it, and opens no connection itself")
	w.until("Name servers it may ask", true)
	w.fill("To", "198.51.100.0/24")
	w.choose("Protocol", "tcp")
	w.fill("Ports", "443")
	w.click("Allow it")
	w.until("198.51.100.0/24 with tcp 443", true)
	w.picture("walls-outbound")
	pve.Changes()
	w.click("Look at the changes")
	w.until("Block the outbound traffic of “web”?", true)
	w.until("192.0.2.53", true)
	quiet("before a person agreed to block it")
	w.picture("walls-outbound-question")
	w.click("Do it")
	w.until("The outbound traffic of “web” is blocked", true)
	w.until("It may ask the name servers 192.0.2.53.", true)
	w.until("It may reach 198.51.100.0/24 with tcp 443.", true)
	w.picture("walls-held")
	v, err := c.Walls(ctx, web)
	if err != nil || !v.Outbound.Blocked || v.Outbound.Typed != nil || len(v.Outbound.Allowed) != 1 || len(v.Own.Extra) != 1 {
		t.Errorf("stored %+v %v", v, err)
	}
	w.click("Outbound traffic")
	w.click("None")
	w.click("Look at the changes")
	w.until("Block the outbound traffic of “web”?", true)
	w.click("Do it")
	w.until("It may ask no name server.", true)
	w.click("Outbound traffic")
	w.click("Block it: the guest answers who calls it, and opens no connection itself")
	w.click("Look at the changes")
	w.until("What the guest sends is not blocked any more.", true)
	w.until("It is forgotten that the guest may open connections to 198.51.100.0/24 with tcp port 443.", true)
	w.picture("walls-forgets")
	w.click("Do it")
	w.until("It may open connections to everybody.", true)

	w.click("Let it use any address")
	w.until("Let “web” send from any address?", true)
	w.until("The extra address 10.0.0.9 of net0 (shared) is forgotten. Somebody else can get it.", true)
	w.click("Do it")
	w.until("It can send from any address, also from that of another guest or of the gateway.", true)

	// An order that breaks off has done a part, and the page shows it by itself.
	pve.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == http.MethodPut && strings.HasSuffix(path, "/qemu/100/firewall/options") {
			return &lab.Trouble{Status: 500, Message: "got no lock"}
		}
		return nil
	}
	w.click("Hold it to its addresses")
	w.until("net0 may send only from 10.0.0.3.", true)
	w.click("Do it")
	w.until("Its wall is not whole yet.", true)
	w.until("got no lock", true)
	w.picture("walls-half")
	pve.Trouble = nil
	w.click("Hold it to its addresses")
	w.until("The filter for addresses goes on.", true)
	w.click("Do it")
	w.until("It can send only from its own addresses.", true)
	w.tracked()

	// A tenant may put a wall up, and not take it away.
	bob := customer(t, c, tenantCalled(t, c, "Acme"), "bob@example.test", "role_tenant_admin")
	bob.click("Guests")
	bob.until("box", true)
	bob.click("box")
	bob.click("Details")
	bob.tab("Walls")
	bob.until("It can send from any address", true)
	bob.click("Hold it to its addresses")
	bob.until("net0 may send only from 10.0.0.4.", true)
	bob.click("Do it")
	bob.until("Only your provider can switch this off", true)
	pve.Changes()
	bob.click("Let it use any address") // is off
	bob.until("Let “box” send from any address?", false)
	quiet("by a tenant")
	vic := customer(t, c, tenantCalled(t, c, "Acme"), "vic@example.test", "role_tenant_viewer")
	vic.click("Guests")
	vic.until("app", true)
	vic.click("app")
	vic.click("Details")
	vic.tab("Walls")
	vic.until("It can send from any address", true)
	vic.click("Hold it to its addresses") // is off
	vic.until("Hold “app” to its own addresses?", false)
}

func TestWallsOfVDC(t *testing.T) {
	w, c, pve, _ := walled(t)
	ctx, shop := t.Context(), client.VDC{ID: "v1"}
	w.click("Virtual datacenters")
	w.until("Shop", true)
	w.click("Shop")
	w.click("Details")
	w.tab("Its walls")
	w.until("New guests are held by themselves.", true)
	w.until("100 web", true)
	w.until("not held", true)
	w.picture("vdc-walls")

	// One guest is held from the list, after the same question.
	w.click("102 app")
	w.click("Hold it to its addresses")
	w.until("Hold “app” to its own addresses?", true)
	if calls := pve.Changes(); len(calls) > 0 {
		t.Errorf("before a person agreed %q", calls)
	}
	w.click("Do it")
	w.until("held to what nobody has", true)
	w.click("Details")
	w.until("Walls of “app”", true)
	w.until("because nobody knows which one is its own", true)
	w.picture("vdc-walls-guest")
	w.click("Back to the list")

	// New guests.
	w.until("Do not hold new guests", true)
	w.click("Do not hold new guests")
	w.until("Guests that have a wall keep it.", true)
	w.click("Go on")
	w.until("New guests are not held until somebody does it.", true)
	if v, err := c.VDCWalls(ctx, shop); err != nil || v.Automatic {
		t.Errorf("stored %+v %v", v, err)
	}
	w.click("Hold new guests")
	w.until("New guests are held by themselves.", true)

	// After an import nothing goes on before somebody has seen what changes.
	exec := func(sql string) {
		t.Helper()
		if _, err := w.db.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE guest_walls SET state = 'paused', shown = '{"state": "paused", "changes": ["net0 may send from 10.0.0.5, too."]}'`)
	w.click("Refresh")
	w.until("so the walls of 1 guest rest.", true)
	w.click("Let walls go on")
	w.until("Let the walls of “Shop” go on?", true)
	w.until("net0 may send from 10.0.0.5, too.", true)
	w.picture("vdc-walls-rest")
	exec(`UPDATE guest_walls SET shown = '{"state": "paused", "changes": ["net0 may send from 10.0.0.6, too."]}'`)
	w.click("Let them go on")
	w.until("Look at the list first", true)
	if v, err := c.VDCWalls(ctx, shop); err != nil || v.Resting() != 1 {
		t.Errorf("an old list let them go on: %+v %v", v, err)
	}
	for w.HasText("Let the walls of “Shop” go on?") {
		w.Frame()
	}
	w.click("Refresh")
	for seen := false; !seen; { // the list is read once more
		w.click("Let walls go on")
		w.until("Let the walls of “Shop” go on?", true)
		if seen = w.HasText("net0 may send from 10.0.0.6, too."); !seen {
			w.click("Cancel")
			w.until("Let the walls of “Shop” go on?", false)
		}
	}
	w.click("Let them go on")
	w.until("The walls of “Shop” go on", true)
	w.until("so the walls of", false)
	w.tracked()
	if strings.Contains(strings.Join(w.Texts(), " "), "rests") {
		t.Errorf("a wall still rests: %q", w.Texts())
	}

	// One that the server has not looked at since the import rests on.
	w.click("100 web")
	w.click("Hold it to its addresses")
	w.until("Hold “web” to its own addresses?", true)
	w.click("Do it")
	w.until("“web” is held to its own addresses", true)
	exec(`UPDATE guest_walls SET state = 'paused', shown = CASE vmid WHEN 102 THEN '{"state": "paused", "changes": ["net0 may send from 10.0.0.6, too."]}'::jsonb END`)
	w.click("Refresh")
	w.until("so the walls of 2 guests rest.", true)
	w.click("Let walls go on")
	w.until("net0 may send from 10.0.0.6, too.", true)
	w.until("The server has not looked at this guest since the import.", true)
	w.until("Its wall rests on, because nobody knows yet what would change.", true)
	w.picture("vdc-walls-unseen")
	if w.HasText("Nothing changes.") {
		t.Errorf("it knows more than the server: %q", w.Texts())
	}
	w.click("Let them go on")
	w.until("The walls of “Shop” go on, but not yet those of 1 guest", true)
	w.until("so the walls of 1 guest rest.", true)
	w.tracked()
}
