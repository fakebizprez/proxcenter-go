package portal_test

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// db and box are the pages of db-01 and of the container cache-01.
const (
	db  = "/portal/machines/lab/qemu/101"
	box = "/portal/machines/lab/lxc/102"
)

// has checks a value in the configuration of a machine on Lab.
func has(s *portaltest.Stage, vmid int, key, want string) {
	s.Helper()
	if got := s.Lab.Guest(vmid).Config[key]; fmt.Sprint(got) != want {
		s.Errorf("%s of %d is %v, want %s", key, vmid, got, want)
	}
}

func TestResizeChangedMeanwhile(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Operator)
	page := b.Open(web).Has("2 cores", "2 GiB").Follow("Change the size").At(web + "/size")
	if form := page.Form("Change it"); form.Get("cores") != "2" || form.Get("memory") != "2" || form.Get("digest") == "" {
		t.Fatalf("the form has %v", form)
	}
	s.Lab.Change(100, func(g *lab.Guest) { g.Config["cores"] = 3 })
	page = page.Press("Change it", "cores", "4", "memory", "8").Is(409).Has("Somebody changed this meanwhile", "Now it is “3”.")
	has(s, 100, "cores", "3")
	has(s, 100, "memory", "2048")
	if form := page.Form("Change it"); form.Get("cores") != "4" || form.Get("memory") != "8" {
		t.Errorf("what was typed is gone: %v", form)
	}
	page.Press("Change it").At(web).Has("web-01 has another size now.", "4 cores", "8 GiB")
	has(s, 100, "cores", "4")
	has(s, 100, "memory", "8192")
	has(s, 100, "sockets", "1")

	b.Open(web + "/size").Press("Change it").Is(422).Has("This is the size it has.")
	b.Open(web+"/size").Press("Change it", "cores", "64").Is(409).Has("This is more than you may have", "Processors: 7 of 32 are used, and this takes 60 more.", "ask the provider for more")
	b.Open(web+"/size").Press("Change it", "memory", "much").Is(422).Has("Type a number, such as 4 or 0.5.")
	has(s, 100, "cores", "4")

	// One that takes it only at its next start says so.
	s.Lab.Change(100, func(g *lab.Guest) { g.Fixed = true })
	b.Open(web+"/size").Press("Change it", "cores", "6").At(web).Has("6 cores, from the next start")
	b.Open(web).Press("Restart").Has("6 cores").Lacks("from the next start")
	b.Open(box+"/size").Press("Change it", "memory", "0.75").At(box).Has("768 MiB")

	viewer := s.As(portaltest.Viewer)
	viewer.Open(web).Has("6 cores").Withholds("Change the size")
	viewer.Open(web + "/size").Is(403)
	viewer.Post(web+"/size", "tenant", "acme", "cores", "1", "memory", "1").Is(403).Has("Your role does not allow this")
	s.As(portaltest.Neighbor).Post(web+"/size", "tenant", "beta", "cores", "1", "memory", "1").Is(404)
	has(s, 100, "cores", "6")
}

func TestDisks(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Operator)
	page := b.Open(web).Has("scsi0", "20 GiB", "disks").Follow("Make larger of scsi0").At(web + "/disks/scsi0/grow")
	page.Press("Make it larger", "size", "10").Is(500).Has("A disk can only grow.")
	page.Press("Make it larger", "size", "a lot").Is(422).Has("Type a whole number, such as 40.")
	page.Press("Make it larger", "size", "30").At(web).Has("The disk scsi0 is being made larger. This page follows it.", "30 GiB")
	// The size is that of the whole disk, so the same form does no more the second time.
	page.Press("Make it larger", "size", "30").At(web)
	has(s, 100, "scsi0", "disks:vm-100-disk-0,size=30G")

	page = b.Open(web).Follow("Add a disk").At(web + "/disks/new").Lacks("vault-production")
	page.Press("Add the disk", "size", "0").Is(422).Has("Type a whole number, such as 40.")
	page.Press("Add the disk", "size", "9000").Is(409).Has("This is more than you may have")
	page = page.Press("Add the disk", "size", "5").At(web).Has("The disk scsi1 is added.", "5 GiB")
	if line := fmt.Sprint(s.Lab.Guest(100).Config["scsi1"]); !strings.HasPrefix(line, "disks:") {
		t.Errorf("the new disk is %s", line)
	}

	// A storage with a policy has its name, and one for backups is none for disks.
	s.Exec(`INSERT INTO storage_policies (id, connection_id, name, storage_id, updated_at) VALUES ('fast', 'lab', 'Fast', 'quick', now())`,
		`INSERT INTO vdc_storage_policies (id, vdc_id, policy_id, quota_mb) VALUES ('fast', 'production', 'fast', 20480)`)
	b.Open(web+"/disks/new").Has("Fast").Press("Add the disk", "size", "5", "storage", "vault-production").Is(422).Has("Choose one of the list.")
	b.Open(web+"/disks/new").Press("Add the disk", "size", "7", "storage", "quick").At(web).Has("The disk scsi2 is added.", "7 GiB Fast")
	if line := fmt.Sprint(s.Lab.Guest(100).Config["scsi2"]); !strings.HasPrefix(line, "quick:") {
		t.Errorf("the disk on another storage is %s", line)
	}
	s.Lab.Change(100, func(g *lab.Guest) { delete(g.Config, "scsi2") })

	// Taken off, it is still there, and can come back.
	page = page.Follow("Take off of scsi1").At(web + "/disks/scsi1/off").Has("Nothing on it is deleted.").Lacks("starts from this disk")
	page = page.Press("Take it off").At(web).Has("The disk scsi1 is taken off.", "Taken off")
	page = page.Press("Put back of unused0").At(web).Has("The disk is back as scsi1.").Lacks("Taken off")
	b.Open(web + "/disks/scsi0/off").Has("web-01 starts from this disk")

	// Deleting one takes its name.
	page = page.Follow("Take off of scsi1").Press("Take it off").Follow("Delete of unused0").At(web+"/disks/unused0/delete").Has("cannot be brought back", "Type web-01 to go on.")
	before := page
	page = page.Press("Delete the disk", "name", "web-1").Is(422).Has("This is another name. Nothing was changed.")
	volume := fmt.Sprint(s.Lab.Guest(100).Config["unused0"])
	s.Lab.Change(100, func(g *lab.Guest) { g.Config["unused0"] = "disks:vm-100-disk-7" })
	page.Press("Delete the disk", "name", "web-01").Is(409).Has("Another disk is called unused0 now")
	has(s, 100, "unused0", "disks:vm-100-disk-7")
	s.Lab.Change(100, func(g *lab.Guest) { g.Config["unused0"] = volume })
	before.Press("Delete the disk", "name", "web-01").At(web).Has("The disk is deleted.").Lacks("unused0")
	b.Open(web + "/disks/scsi7/grow").Is(404)
	b.Open(web + "/disks/net0/off").Is(404)
	b.Open(box).Has("rootfs", "4 GiB").Withholds("Add a disk", "Take off of rootfs")

	viewer := s.As(portaltest.Viewer)
	viewer.Open(web).Has("scsi0").Withholds("Make larger of scsi0", "Take off of scsi0", "Add a disk")
	for _, path := range []string{"/disks/new", "/disks/scsi0/grow", "/disks/scsi0/off", "/disks/scsi0/delete"} {
		viewer.Open(web + path).Is(403)
		viewer.Post(web+path, "tenant", "acme", "size", "50", "storage", "disks", "name", "web-01").Is(403)
	}
	has(s, 100, "scsi0", "disks:vm-100-disk-0,size=30G")
}

func TestCards(t *testing.T) {
	s := portaltest.New(t)
	s.Exec(`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, zone_name) VALUES ('store', 'production', 'store', 'Storage', 104, 'vxlan', 'zprod')`)
	b := s.As(portaltest.Operator)
	const card = "virtio=BC:24:11:00:00:00,bridge=front,firewall=1"
	page := b.Open(web).Has("net0", "Front", "Plugged in").Press("Unplug of net0").At(web).Has("The card net0 is unplugged.", "Unplugged")
	has(s, 100, "net0", card+",link_down=1")
	page = page.Press("Plug in of net0").At(web).Has("The card net0 is plugged in.")
	has(s, 100, "net0", card)

	page = page.Follow("Change of net0").At(web+"/cards/net0").Has("Storage").Lacks("Hidden", "Back (")
	page.Press("Move it").Is(422).Has("It is in this network already.")
	page = page.Press("Move it", "network", "store").At(web).Has("The card net0 is in Storage now.")
	has(s, 100, "net0", strings.Replace(card, "front", "store", 1))

	page = page.Follow("Add a card").At(web+"/cards/new").Press("Add the card", "network", "front").At(web).Has("The card net1 is added.", "net1")
	if line := fmt.Sprint(s.Lab.Guest(100).Config["net1"]); !strings.Contains(line, "bridge=front") || !strings.Contains(line, "firewall=1") {
		t.Errorf("the new card is %s", line)
	}
	page.Follow("Remove of net1").At(web + "/cards/net1/delete").Has("Its address").Press("Remove the card").At(web).Has("The card net1 is removed.").Lacks("Remove of net1")
	if _, there := s.Lab.Guest(100).Config["net1"]; there {
		t.Error("the card is still there")
	}
	// The network of another tenant is refused by the route.
	b.Post(web+"/cards/new", "tenant", "acme", "network", "hidden").Is(403)
	b.Post(web+"/cards/net0", "tenant", "acme", "network", "hidden").Is(403)
	has(s, 100, "net0", strings.Replace(card, "front", "store", 1))
	b.Open(web + "/cards/net9").Is(404)

	b.Open(box).Has("10.20.0.12").Follow("Add a card").Press("Add the card", "network", "store").At(box)
	if line := fmt.Sprint(s.Lab.Guest(102).Config["net1"]); !strings.HasPrefix(line, "name=eth1,bridge=store,ip=dhcp") {
		t.Errorf("the card of a container is %s", line)
	}

	viewer := s.As(portaltest.Viewer)
	viewer.Open(web).Has("net0").Withholds("Unplug of net0", "Add a card", "Remove of net0", "Change of net0")
	s.Lab.Changes()
	for _, path := range []string{"/cards/new", "/cards/net0", "/cards/net0/off", "/cards/net0/on", "/cards/net0/delete"} {
		viewer.Post(web+path, "tenant", "acme", "network", "front").Is(403)
	}
	if got := s.Lab.Changes(); len(got) > 0 {
		t.Errorf("somebody who may only look did %q", got)
	}
}

func TestNotes(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Operator)
	page := b.Open(web).Has("Nobody has written anything about it.").Follow("Write").At(web+"/notes").Press("Keep it", "content", "The shop.\n<b>Ask Mira</b>").At(web).Has("The notes are kept.", "The shop.", "<b>Ask Mira</b>")
	has(s, 100, "description", "The shop.\n<b>Ask Mira</b>")
	form := page.Follow("Change the notes")
	s.Lab.Change(100, func(g *lab.Guest) { g.Config["description"] = "Moved to Zürich." })
	form = form.Press("Keep it", "content", "Mine").Is(409).Has("Somebody changed this meanwhile", "Now it is “Moved to Zürich.”")
	has(s, 100, "description", "Moved to Zürich.")
	form.Press("Keep it").At(web).Has("Mine")
	has(s, 100, "description", "Mine")

	const sealed = "<!-- pxc-secure:v1:0123456789abcdef:AAAAAAAAAAAAAAAAAAAAAA:600000:AAAAAAAAAAAAAAAA:AAAA -->"
	s.Lab.Change(100, func(g *lab.Guest) { g.Config["description"] = "Open.\n\n" + sealed })
	b.Open(web).Has("There is an encrypted note too.").Lacks("pxc-secure").Follow("Change the notes").Press("Keep it", "content", "Still open.").At(web)
	has(s, 100, "description", "Still open.\n\n"+sealed)

	viewer := s.As(portaltest.Viewer)
	viewer.Open(web).Has("Still open.").Withholds("Change the notes")
	viewer.Open(web + "/notes").Is(403)
	viewer.Post(web+"/notes", "tenant", "acme", "content", "x").Is(403)
}

func TestTasksOfAMachine(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Viewer)
	b.Open(web).Has("Nothing has been done with it lately.")
	admin := s.As(portaltest.Admin)
	admin.Open(web).Press("Restart")
	page := b.Open(web).Has("Restart", "Done").Lacks("1970", "minutes")
	if strings.Contains(page.HTML, "UPID") || strings.Contains(page.HTML, "root@pam") {
		t.Errorf("the page tells how Proxmox calls it: %s", page)
	}
	until := make(chan struct{})
	s.Lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Until: until} }
	admin.Open(db).Press("Start")
	b.Open(db).Has("Start Runs", "Off")
	b.Open(web).Lacks("Runs")
	close(until)
	s.Lab.Trouble = nil
	s.Lab.Change(100, func(g *lab.Guest) { g.Stubborn = true })
	admin.Open(web).Press("Shut down")
	b.Open(web).Has("Failed", "It took too long.").Lacks("got timeout")
}

// TestDiskThatDoesNotGrow has a task that is started, and then fails. Nobody may read
// that the disk is larger.
func TestDiskThatDoesNotGrow(t *testing.T) {
	s := portaltest.New(t)
	s.Lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Exit: "command 'lvextend' failed"} }
	s.As(portaltest.Operator).Open(web+"/disks/scsi0/grow").Press("Make it larger", "size", "30").At(web).
		Has("The disk scsi0 is being made larger. This page follows it.", "20 GiB", "Make a disk larger", "Failed", "the number").Lacks("30 GiB", "lvextend")
}

// TestWhatWaits changes a machine that takes its hardware only at its next start.
// Until then it is as it was, and the page has to say so: above all when somebody
// takes it off a network.
func TestWhatWaits(t *testing.T) {
	s := portaltest.New(t)
	s.Exec(`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, zone_name) VALUES ('store', 'production', 'store', 'Depot', 104, 'vxlan', 'zprod')`)
	b := s.As(portaltest.Operator)
	fixed := func() {
		s.Lab.Change(100, func(g *lab.Guest) { g.Fixed = true })
	}
	fixed()
	const next = "at the next start of web-01."

	page := b.Open(web).Press("Unplug of net0").At(web).Has("The card net0 is unplugged "+next, "Until then it stays connected.", "Unplugged from the next start").Lacks("is unplugged. ")
	page.Press("Plug in of net0").At(web).Has("The card net0 is plugged in.", "Plugged in")
	page = b.Open(web+"/cards/net0").Press("Move it", "network", "store").At(web).Has("The card net0 comes into Depot "+next, "Until then it stays in Front.", "From the next start").Lacks("is in Depot now")
	page = page.Follow("Remove of net0").Press("Remove the card")
	if !strings.Contains(page.HTML, `<div class="note care"`) {
		t.Errorf("a change that waits looks as if it was done: %s", page.HTML)
	}
	page.At(web).Has("The card net0 is removed "+next, "Until then web-01 stays connected with it.", "Front", "Until the next start").
		Lacks("is removed. ", "in no network", "Depot").Withholds("Remove of net0", "Unplug of net0", "Change of net0")
	b.Open(web + "/cards/net0/delete").Is(404)
	// The new card does not take the name of the one that is still there.
	page = page.Follow("Add a card").Press("Add the card", "network", "front").At(web).Has("The card net1 is added "+next, "From the next start", "Until the next start")

	page = page.Follow("Take off of scsi0").Press("Take it off").At(web).Has("The disk scsi0 is taken off "+next, "Until then web-01 uses it.", "20 GiB", "Until the next start").
		Lacks("Put it back", "Taken off", "has no disk").Withholds("Put back of unused0", "Take off of scsi0", "Make larger of scsi0")
	b.Open(web+"/size").Press("Change it", "cores", "6").At(web).Has("web-01 gets another size at its next start.", "This page says what it does not use yet.", "6 cores, from the next start").Lacks("has another size now")
	b.Open(web+"/disks/new").Press("Add the disk", "size", "5").At(web).Has("The disk scsi1 is added " + next)
	b.Open(web).Press("Protect it").At(web).Has("web-01 is protected against deletion now.") // this never waits

	// The part “Walls” is another matter: it trusts a start only when it was some seconds after the change.
	page = b.Open(web).Press("Restart").At(web).Has("net1", "Front", "Plugged in", "Taken off", "scsi1", "6 cores").
		Lacks("From the next start", "from the next start", "Until the next start", "at the next start", "at its next start", "net0")
	fixed()
	page.Press("Put back of unused0").At(web).Has("The disk is back as scsi0 "+next, "From the next start").Lacks("Taken off")
	// What was taken off can be deleted at once.
	s.Lab.Change(100, func(g *lab.Guest) { g.Config["unused3"] = "disks:vm-100-disk-9" })
	b.Open(web+"/disks/unused3/delete").Press("Delete the disk", "name", "web-01").At(web).Has("The disk is deleted.").Lacks("unused3")
}

// TestChangeThatGoesOn has a cluster that needs longer for a change than anybody
// waits. It is not done yet then, and the page must not say so.
func TestChangeThatGoesOn(t *testing.T) {
	was := proxmox.ConfigWait
	proxmox.ConfigWait = proxmox.TaskWait{Timeout: 10 * time.Millisecond, Interval: time.Millisecond}
	defer func() { proxmox.ConfigWait = was }()
	s := portaltest.New(t)
	s.Lab.Change(100, func(g *lab.Guest) { g.Config["unused0"] = "disks:vm-100-disk-9" })
	b := s.As(portaltest.Operator)
	until := make(chan struct{})
	defer close(until)
	s.Lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Until: until} }
	for _, tt := range []struct {
		page, press string
		typed       []string
		says        string
	}{
		{"/size", "Change it", []string{"cores", "4"}, "web-01 gets another size."},
		{"/disks/new", "Add the disk", []string{"size", "5"}, "The disk scsi1 is being added."},
		{"/disks/scsi0/off", "Take it off", nil, "The disk scsi0 is being taken off."},
		{"", "Put back of unused0", nil, "The disk is being put back as scsi1."},
		{"/disks/unused0/delete", "Delete the disk", []string{"name", "web-01"}, "The disk is being deleted."},
		{"/cards/new", "Add the card", nil, "The card net1 is being added."},
		{"/cards/net0", "Move it", []string{"network", "store"}, "The card net0 is being moved to Depot."},
		{"", "Unplug of net0", nil, "The card net0 is being unplugged."},
		{"/cards/net0/delete", "Remove the card", nil, "The card net0 is being removed."},
		{"", "Protect it", nil, "web-01 is being protected against deletion."},
	} {
		if tt.press == "Move it" {
			s.Exec(`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, zone_name) VALUES ('store', 'production', 'store', 'Depot', 104, 'vxlan', 'zprod')`)
		}
		b.Open(web+tt.page).Press(tt.press, tt.typed...).At(web).Has(tt.says, "This page follows it.", "unused0", "Plugged in", "2 cores").Lacks("now.", " is added.", "is removed", "is deleted", "is taken off")
	}
}

// TestSizeWithoutANumber is about guests whose configuration does not name what
// everybody has: a machine has one core then, and a container all of the host.
func TestSizeWithoutANumber(t *testing.T) {
	s := portaltest.New(t)
	for _, vmid := range []int{100, 102} {
		s.Lab.Change(vmid, func(g *lab.Guest) { delete(g.Config, "cores") })
	}
	b := s.As(portaltest.Operator)
	page := b.Open(web).Has("Processors 1 core").Lacks("All of the host").Follow("Change the size")
	if form := page.Form("Change it"); form.Get("cores") != "1" {
		t.Errorf("the form of a machine has %v", form)
	}
	page.Press("Change it", "memory", "3").At(web).Has("1 core", "3 GiB")
	has(s, 100, "cores", "<nil>")

	page = b.Open(box).Has("Processors All of the host").Follow("Change the size").Has("Empty means all of the host.")
	if form := page.Form("Change it"); form.Get("cores") != "" {
		t.Errorf("the form of a container has %v", form)
	}
	page.Press("Change it", "memory", "").Is(422).Has("Type a number, such as 4 or 0.5.")
	page.Press("Change it").Is(422).Has("This is the size it has.")
	page.Press("Change it", "memory", "1").At(box).Has("All of the host", "1 GiB")
	has(s, 102, "cores", "<nil>")
	b.Open(box+"/size").Press("Change it", "cores", "2").At(box).Has("2 cores")
	has(s, 102, "cores", "2")
	// Once there is a number, it cannot be left out by mistake.
	b.Open(box+"/size").Lacks("Empty means").Press("Change it", "cores", "").Is(422).Has("Type a number, such as 4 or 0.5.")
	has(s, 102, "cores", "2")
}

// TestDiskSizes is about disks that are not a whole number of GiB, as those from
// images are.
func TestDiskSizes(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Operator)
	for size, want := range map[string]string{"2252M": "3", "20G": "20", "2T": "2048", "1.5G": "2", "528K": "1", "4194304": "1", "": "", "large": ""} {
		s.Lab.Change(100, func(g *lab.Guest) { g.Config["scsi0"] = "disks:vm-100-disk-0,size=" + size })
		if got := b.Open(web + "/disks/scsi0/grow").Form("Make it larger").Get("size"); got != want {
			t.Errorf("for a disk of %q the form has %q, want %q", size, got, want)
		}
	}
}

// TestDiskThatCannotComeBack is about buttons that would do nothing.
func TestDiskThatCannotComeBack(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Operator)
	nothing := func() {
		t.Helper()
		if got := s.Lab.Changes(); len(got) > 0 {
			t.Errorf("the cluster was asked for %q", got)
		}
	}
	s.Lab.Change(102, func(g *lab.Guest) { g.Config["unused0"] = "disks:vm-102-disk-1" })
	b.Open(box).Has("Taken off").Offers("Delete of unused0").Withholds("Put back of unused0")
	b.Post(box+"/disks/unused0/back", "tenant", "acme").Is(409).Has("A disk cannot be put back into a container here", "Ask the provider", "Nothing was changed.")

	// One that is taken off already stays: a second time would delete it, without
	// its name.
	s.Lab.Change(100, func(g *lab.Guest) { g.Config["unused0"] = "disks:vm-100-disk-9" })
	b.Open(web + "/disks/unused0/off").Is(409).Has("unused0 is taken off already")
	b.Post(web+"/disks/unused0/off", "tenant", "acme").Is(409).Has("unused0 is taken off already", "Nothing was changed.")
	has(s, 100, "unused0", "disks:vm-100-disk-9")
	b.Post(web+"/disks/scsi0/back", "tenant", "acme").Is(409).Has("scsi0 is in use already")

	s.Lab.Change(100, func(g *lab.Guest) {
		for n := range 31 {
			g.Config[fmt.Sprint("scsi", n)] = fmt.Sprintf("disks:vm-100-disk-%d,size=1G", 100+n)
		}
	})
	b.Open(web).Press("Put back of unused0").Is(409).Has("This machine has no place for another disk", "Nothing was changed.")
	nothing()
}
