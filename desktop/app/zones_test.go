package app

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestZonesPage(t *testing.T) {
	type config = map[string]any
	home := lab.New(t, "home1", nil)
	home.Firewall(true)
	home.Put(100, lab.Guest{Kind: "qemu", Status: "running", Config: config{"name": "web", "tags": "shop", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1", "ipconfig0": "ip=10.0.0.10/24"}})
	home.Put(101, lab.Guest{Kind: "lxc", Status: "running", Config: config{"hostname": "db", "tags": "shop", "net0": "name=eth0,bridge=vmbr0,firewall=1,hwaddr=BC:24:11:00:00:02,ip=10.0.0.11/24"}})
	home.Put(102, lab.Guest{Kind: "qemu", Status: "running", Config: config{"name": "old", "net0": "virtio=BC:24:11:00:00:03,bridge=vmbr0"}})
	own := config{"type": "in", "action": "ACCEPT", "enable": 1, "source": "10.9.0.0/16", "proto": "tcp", "dport": "22", "comment": "office"}
	home.Wall(100, config{"enable": 1, "policy_in": "ACCEPT"}, own)
	home.Wall(101, config{"enable": 1, "policy_in": "ACCEPT"})

	server := servertest.Start(t)
	c, fingerprint := connected(t, server)
	if err := c.Setup(t.Context(), servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(t.Context(), "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Send[any](t.Context(), c, http.MethodPost, "/api/v1/connections", home.Connection("Home")); err != nil {
		t.Fatal(err)
	}
	w := windowOf(t, c, fingerprint)
	w.until("3 of 3", true)

	w.click("Guest zones")
	w.until("There is no zone yet.", true)
	w.picture("zones-none")
	w.click("New zone")
	w.until("Give the zone a name.", true)
	w.fill("Name", "Web")
	w.click("Watched")
	w.tick("Guests", "100 web", "102 old")
	w.click("Add a line")
	w.fill("Ports, or none for all", "80, 443")
	w.fill("Why", "the shop")
	w.picture("zone-new")
	w.click("Save")
	w.until("“Web” is saved.", true)
	w.until("tcp 80,443 from anywhere", true)

	w.click("New zone")
	w.until("Give the zone a name.", true)
	w.fill("Name", "Data")
	w.click("Watched")
	w.click("Add all with the tag shop") // web is in a zone already
	w.click("Add a line")
	w.choose("From", "Zone Web")
	w.fill("Ports, or none for all", "5432")
	w.click("Save")
	w.until("tcp 5432 from Web", true)
	w.until("What is set here is not applied yet.", true)
	w.click("Data")
	w.until("Guests of “Data”", true)
	w.picture("zones")
	if calls := home.Changes(); len(calls) > 0 {
		t.Errorf("saving changed Proxmox: %q", calls)
	}

	// Every change shows first, and a firewall is only switched on when chosen.
	w.click("Look at the changes")
	w.until("The firewall of these guests is off", true)
	w.until("102 old is not protected", true)
	w.picture("zones-changes")
	w.click("102 old in “Web”")
	w.until("102 old is not protected", false)
	w.picture("zones-changes-on")
	w.click("Apply")
	w.until("Connections that are open now stay open.", true)
	w.picture("zones-ask")
	w.click("Go on")
	w.until("It is through.", true)
	w.picture("zones-run")
	if got := home.Rules(100); len(got) != 3 || got[0] != "in ACCEPT 10.9.0.0/16 tcp 22 office" {
		t.Errorf("the rules of web are %q", got)
	}
	if home.WallOptions(102)["enable"] != 1 || !strings.Contains(fmt.Sprint(home.Guest(102).Config["net0"]), "firewall=1") {
		t.Error("the firewall of old is not on")
	}
	w.click("Back")
	w.until("watched since", true)

	// What nothing allows becomes a line.
	home.Logs("home1", fmt.Sprintf("101 5 veth101i0-IN %s ACCEPT: IN=fwbr101i0 OUT=fwbr101i0 PHYSIN=fwln101i0 PHYSOUT=veth101i0 MAC=00 SRC=10.0.0.10 DST=10.0.0.11 LEN=60 PROTO=TCP SPT=5000 DPT=22 SEQ=1", time.Now().Format("02/Jan/2006:15:04:05 -0700")))
	w.click("What nothing allows")
	w.until("let through", true)
	w.picture("zones-refused")
	w.click("let through")
	w.click("Allow this")
	w.until("Change the zone", true)
	w.picture("zone-allow")
	w.click("Save")
	w.until("Change the zone", false)
	w.until("let through", false)
	w.click("Back")
	w.until("tcp 22 from Web", true)

	// Enforcing, while a step fails on the way.
	w.click("Data")
	w.click("Change")
	w.until("Change the zone", true)
	w.click("Enforced")
	w.click("Save")
	w.until("enforced, now watched", true)
	home.Drop(102)
	home.Put(102, lab.Guest{Kind: "lxc", Status: "stopped", Config: config{"hostname": "another"}})
	w.click("Look at the changes")
	w.until("belongs to another guest now", true)
	home.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
		if method == http.MethodGet {
			return nil
		}
		return &lab.Trouble{Status: 500, Message: "got no lock"}
	}
	w.click("Apply")
	w.click("Go on")
	w.until("It waits for you.", true)
	w.until("got no lock", true)
	w.picture("zones-waits")
	w.click("Back")
	w.until("The last run has not come to its end", true)
	w.picture("zones-open-run")
	w.click("The last run")
	w.until("got no lock", true)
	home.Trouble = nil
	w.click("Continue")
	w.until("It is through.", true)
	if a, logged := home.Verdict(lab.Packet{VMID: 101, From: "10.0.0.77", Proto: "tcp", Port: 80}); a != "DROP" || !logged {
		t.Error("the zone is not enforced")
	}
	if a, _ := home.Verdict(lab.Packet{VMID: 101, From: "10.0.0.10", Proto: "tcp", Port: 22}); a != "ACCEPT" {
		t.Error("the new line does not count")
	}
	w.click("Back")
	w.until("enforced", true)

	// Somebody takes the rules away in Proxmox.
	home.Edit("guest/101", func([]map[string]any) []map[string]any { return nil })
	w.click("Firewall")
	w.click("Guest zones")
	w.until("Proxmox differs from what was applied.", true)
	w.picture("zones-differ")

	w.click("Take everything away")
	w.until("The guests are then reachable as before.", true)
	w.until("Delete what no zone needs", true)
	w.picture("zones-clear")
	w.click("Take it away")
	w.until("Take everything away?", true)
	w.click("Go on")
	w.until("It is through.", true)
	if left := home.Shelves(); len(left) > 0 || !slices.Equal(home.Rules(100), []string{"in ACCEPT 10.9.0.0/16 tcp 22 office"}) {
		t.Errorf("something is left: %v %q", left, home.Rules(100))
	}
	w.click("Back")
	w.until("tcp 5432 from Web", true)
	w.until("watched since", false)
	w.click("Data")
	w.click("Delete")
	w.until("Delete the zone “Data”?", true)
	w.click("Go on")
	w.until("The zone is deleted", true)
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}
}

// A new rule of a guest goes before the rules of its zone.
func TestBeforeZones(t *testing.T) {
	mine, zone := client.Rule{Comment: "mine"}, client.Rule{Comment: "[pc-microseg] rest pcz-web"}
	for want, all := range map[int][]client.Rule{0: {zone, zone}, 1: {mine, zone, zone}, 2: {mine, mine}, 3: {zone, mine, mine}} {
		if got := beforeZones(all); got != want {
			t.Errorf("%d, want %d", got, want)
		}
	}
}
