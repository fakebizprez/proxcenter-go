package portal_test

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// walled is a server whose cluster filters, with a name server.
func walled(t *testing.T) *portaltest.Stage {
	s := portaltest.New(t)
	s.Lab.Firewall(true)
	s.Lab.NameServers("10.20.0.2")
	return s
}

// quiet checks that nothing was changed in Proxmox since the last time.
func quiet(s *portaltest.Stage) {
	s.Helper()
	if changes := s.Lab.Changes(); len(changes) != 0 {
		s.Errorf("this was changed: %q", changes)
	}
}

func TestWallsPage(t *testing.T) {
	s := walled(t)
	b := s.As(portaltest.Admin)
	page := b.Open(web).Has("Walls", "May send from every address", "Outbound traffic Not blocked").Offers("Hold it to its addresses", "Block outbound traffic").Withholds("Extra addresses", "Open outbound traffic", "Put it right")

	// What a click would do stands there before it.
	page = page.Follow("Hold it to its addresses").At(web+"/walls/hold").Has("Hold web-01 to its own addresses?", "net0 may send only from the free addresses of 10.20.0.0/24.", "The firewall of web-01 goes on.")
	quiet(s)
	page = page.Press("Hold it to its addresses").At(web).Has("web-01 is held to its addresses now.", "Held to its network", "Wide", "10.20.0.0/24").Offers("Extra addresses").Withholds("Hold it to its addresses")
	s.Lab.Changes()
	page = b.Open(box).Follow("Hold it to its addresses").Press("Hold it to its addresses").At(box).Has("Held to its own addresses", "10.20.0.12", "from its configuration")

	// Extra addresses. One that is wrong is said at its field.
	page = page.Follow("Extra addresses").At(box + "/walls/extra")
	const first, second = "spoofing.extra.0.", "spoofing.extra.1."
	page.Press("Change them", first+"address", "10.20.0.50", second+"address", "10.20.0.300").Is(400).Has("10.20.0.300 is no address")
	page.Press("Change them", first+"address", "10.20.0.1").Is(400).Has("it is the gateway")
	// A line that is left out in between does not move the message to another one.
	wrong := page.Press("Change them", second+"address", "10.20.0.1").Is(400)
	if form := wrong.Form("Change them"); form.Get(first+"address") != "10.20.0.1" || !strings.Contains(wrong.HTML, `id="`+first+`address-e"`) {
		t.Errorf("the form is %v", form)
	}
	page = page.Press("Change them", first+"address", "10.20.0.50", first+"note", "shared with web-01").At(box).Has("10.20.0.50", "shared with web-01")
	if got := s.Lab.Sets(102)["ipfilter-net0 [pc-wall]"]; !slices.ContainsFunc(got, func(e string) bool { return strings.HasPrefix(e, "10.20.0.50 ") }) {
		t.Errorf("the list has %q", got)
	}
	page = page.Follow("Extra addresses")
	if form := page.Form("Change them"); form.Get(first+"address") != "10.20.0.50" || form.Get(first+"note") != "shared with web-01" {
		t.Errorf("the form is %v", form)
	}
	// The running guest uses it, so taking it away asks first.
	s.Lab.Change(102, func(g *lab.Guest) { g.Speaks("BC:24:11:00:01:02", "10.20.0.12", "10.20.0.50") })
	s.Lab.Changes()
	page = page.Press("Change them", first+"address", "").Is(409).Has("Change the extra addresses of cache-01?", "says that it uses 10.20.0.50 on net0. That stops.", "Nothing was changed.")
	quiet(s)
	page.Press("Change them").At(box).Lacks("10.20.0.50")

	// Everybody sees it, and only some may change it.
	for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
		b := s.As(who)
		b.Open(web).Has("What each card may send from", "without what others have").Withholds("Block outbound traffic", "Extra addresses")
		for _, path := range []string{"/walls/hold", "/walls/extra", "/walls/outbound", "/walls/open"} {
			b.Open(web + path).Is(403)
			b.Post(web+path, "tenant", "acme", "servers", "machine").Is(403)
		}
	}
	s.As(portaltest.Neighbor).Post(web+"/walls/outbound", "tenant", "beta", "servers", "machine").Is(404)
	s.As(portaltest.OneVDC).Open(web).Offers("Block outbound traffic")
}

func TestBlockOutboundPage(t *testing.T) {
	s := walled(t)
	b := s.As(portaltest.Admin)
	const to, proto, ports, note = "outbound.allowed.0.to", "outbound.allowed.0.proto", "outbound.allowed.0.ports", "outbound.allowed.0.note"
	page := b.Open(web).Follow("Block outbound traffic").At(web+"/walls/outbound").Has("Block outbound traffic of web-01?", "web-01 may ask the name server 10.20.0.2.",
		"web-01 opens no other connection by itself any more.", "Updates from the internet stop, unless you allow their address below.", "Networks or addresses, up to 30.")
	page.Press("Block outbound traffic", to, "10.20.0.300").Is(400).Has("10.20.0.300 is no address and no network")
	page.Press("Block outbound traffic", to, "198.51.100.7", ports, "443").Is(400).Has("Ports need the protocol tcp or udp")
	page.Press("Block outbound traffic", "servers", "typed").Is(422).Has("Type at least one address")
	page.Press("Block outbound traffic", "outbound.dns", "9.9.9.9").Is(422).Has("Choose “These” as well")
	page.Press("Block outbound traffic", "servers", "typed", "outbound.dns", "web").Is(400).Has("Web is no address.")
	page.Press("Block outbound traffic", ports, "443").Is(422).Has("Type where it may go")
	quiet(s)

	// Something that sleeps wakes up, and that is a question of its own once more was typed
	// than the page had shown.
	s.Lab.Wall(100, entry{}, entry{"type": "out", "action": "ACCEPT", "enable": 1, "dest": "192.0.2.25", "comment": "mail"}, entry{"type": "in", "action": "DROP", "enable": 1, "comment": "sleeps"})
	page = b.Open(web+"/walls/outbound").Has("The rule “in DROP sleeps” takes effect.").Press("Block outbound traffic", to, "198.51.100.0/24", proto, "tcp", ports, "443", note, "updates").
		Is(409).Has("Block outbound traffic of web-01?", "web-01 may open connections to 198.51.100.0/24 with tcp port 443.", "The rule “in DROP sleeps” takes effect.", "Nothing was changed.")
	quiet(s)
	page = page.Press("Block outbound traffic").At(web).Has("Outbound traffic of web-01 is blocked.", "Blocked", "10.20.0.2", "198.51.100.0/24", "TCP 443", "updates", "1 rule that somebody wrote lets traffic out too.").
		Offers("Change what it may reach", "Open outbound traffic").Withholds("Block outbound traffic")
	if got := s.Lab.WallOptions(100); got["policy_out"] != "DROP" {
		t.Errorf("the options are %v", got)
	}

	// Another destination, and name servers that somebody types.
	page = page.Follow("Change what it may reach").At(web + "/walls/outbound").Has("What web-01 may reach")
	if form := page.Form("Change it"); form.Get(to) != "198.51.100.0/24" || form.Get(proto) != "tcp" || form.Get(ports) != "443" || form.Get(note) != "updates" || form.Get("servers") != "machine" {
		t.Errorf("the form is %v", form)
	}
	page = page.Press("Change it", ports, "80, 443", "servers", "typed", "outbound.dns", "9.9.9.9, 149.112.112.112").At(web).Has("9.9.9.9", "149.112.112.112", "TCP 80,443").Lacks("10.20.0.2")
	page = page.Follow("Change what it may reach")
	if form := page.Form("Change it"); form.Get("servers") != "typed" || form.Get("outbound.dns") != "9.9.9.9, 149.112.112.112" {
		t.Errorf("the form is %v", form)
	}
	page = page.Press("Change it", to, "", proto, "", ports, "", note, "", "servers", "none", "outbound.dns", "").At(web).Has("Name servers None", "Nothing else is allowed")

	// And open again.
	page = page.Follow("Open outbound traffic").At(web+"/walls/open").Has("Open outbound traffic of web-01?", "What web-01 sends is not blocked any more.")
	page.Press("Open outbound traffic").At(web).Has("The block on outbound traffic of web-01 is gone.").Offers("Block outbound traffic")
	if got := s.Lab.WallOptions(100); got["policy_out"] != nil {
		t.Errorf("the options are %v", got)
	}

	// Somebody changed the rules between the look and the click.
	page = b.Open(web + "/walls/outbound")
	s.Lab.Wall(100, entry{}, entry{"type": "in", "action": "DROP", "enable": 1, "comment": "new"})
	s.Lab.Changes()
	page.Press("Block outbound traffic").Is(409).Has("The rule “in DROP new” takes effect.", "Nothing was changed.")
	quiet(s)

	// Nobody knows a name server, and the firewall of the cluster is off.
	s.Lab.NameServers()
	page = b.Open(web + "/walls/outbound").Is(200).Has("No name server of this machine is known.")
	if form := page.Form("Block outbound traffic"); form.Get("servers") != "typed" {
		t.Errorf("the form is %v", form)
	}
	page.Press("Block outbound traffic", "servers", "machine").Is(409).Has("No name server of this machine is known.")
	s.Lab.Firewall(false)
	b.Open(web+"/walls/outbound").Is(409).Has("The firewall of the whole cluster is off, so nothing would be blocked", "Only the provider can switch it on.")
}

// What is not right with a wall is said, with a way to put it right.
func TestWallTrouble(t *testing.T) {
	s := walled(t)
	b := s.As(portaltest.Admin)
	b.Open(web).Follow("Hold it to its addresses").Press("Hold it to its addresses")
	s.Lab.Wall(100, entry{"enable": 1, "policy_in": "ACCEPT"})
	page := b.Open(web).Has("Changed by hand", "Somebody switched off the filter for addresses.")
	page = page.Follow("Put it right").Has("Put the wall of web-01 right?", "The filter for addresses goes on.").Press("Put it right").At(web).Has("Held to its network")
	s.Lab.Firewall(false)
	b.Open(web).Has("Not all in effect yet", "The firewall of the cluster is off, so nothing is filtered.")
	s.Lab.Firewall(true)

	// A form that is sent when somebody else was faster.
	page = b.Open(box + "/walls/hold")
	s.Lab.Wall(102, entry{}, entry{"type": "in", "action": "DROP", "enable": 1, "comment": "new"})
	page = page.Press("Hold it to its addresses").Is(409).Has("Hold cache-01 to its own addresses?", "The rule “in DROP new” takes effect.", "Nothing was changed.")
	page.Press("Hold it to its addresses").At(box).Has("Held to its own addresses")

	// A list that somebody made stands in the way.
	b.Open(web + "/walls/hold")
	s.Lab.Put(103, lab.Guest{Kind: "qemu", Status: "running", Pool: portaltest.Production, Config: map[string]any{"name": "old-01", "smbios1": "uuid=old", "net0": "virtio=BC:24:11:00:01:03,bridge=front,firewall=1"}})
	s.Lab.GuestSet(103, "ipfilter-net0", "by hand", "10.20.0.9")
	const old = "/portal/machines/lab/qemu/103"
	b.Open(old).Has("Somebody made the list ipfilter-net0 by hand. Only the provider can take it away.")
	b.Open(old+"/walls/hold").Press("Hold it to its addresses").Is(409).Has("Somebody made a list for a card of this machine by hand", "Only the provider can take it away.")

	// One that is in no managed network has nothing to be held to.
	s.Exec(`UPDATE vdc_subnets SET ipam_enabled = false WHERE id = 'front'`)
	b.Open(old + "/walls/hold").Press("Hold it to its addresses").Is(409).Has("No network of this machine has addresses that are managed here")

	// The route fails, and the rest of the page stays.
	s.Lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if strings.HasSuffix(path, "/firewall/ipset") {
			return &lab.Trouble{Status: 500, Message: "no such luck at pve1"}
		}
		return nil
	}
	b.Open(web).Is(200).Has("Walls", "This could not be read.", "Disks").Lacks("pve1")
}

func TestWallsOfVDC(t *testing.T) {
	s := walled(t)
	b := s.As(portaltest.Admin)
	const list = "/portal/machines/walls"
	b.Open(box).Follow("Hold it to its addresses").Press("Hold it to its addresses")
	b.Open(web).Follow("Block outbound traffic").Press("Block outbound traffic")
	page := b.Open("/portal/machines").Follow("Walls").At(list).Has("Walls", "3 in Production", "web-01", "db-01", "cache-01", "Held to its own addresses", "May send from every address", "Blocked", "New machines are held to their own addresses from the start.").
		Lacks("secret-01", "test-01").Offers("Hold it of web-01", "Hold it of db-01").Withholds("Hold it of cache-01")
	page.Follow("Hold it of db-01").At(db + "/walls/hold").Press("Hold it to its addresses").At(db)
	b.Open(list).Withholds("Hold it of db-01").Follow("web-01").At(web)
	s.Exec(`INSERT INTO vdc_walls (vdc_id, automatic) VALUES ('production', false)`)
	b.Open(list).Has("The provider has switched walls for new machines off.")
	s.As(portaltest.Viewer).Open(list).Has("web-01").Withholds("Hold it of web-01")
	s.As(portaltest.OneVDC).Open(list).Has("web-01")
	s.As(portaltest.Neighbor).Open(list).Has("secret-01").Lacks("web-01")
}
