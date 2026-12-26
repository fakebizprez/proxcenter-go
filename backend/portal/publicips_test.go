package portal_test

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func init() { publicips.Settling, publicips.Taking = time.Millisecond, 20*time.Millisecond }

const (
	publicIPs = "/portal/public-ips"
	ours      = publicIPs + "/production"
	allIPs    = "/api/v1/vdcs/production/public-ips"
)

// opening is a server whose provider has a pool of public addresses, from which
// Production may have three and Beta two. web-01 has a cloud-init drive.
func opening(t *testing.T) (s *portaltest.Stage, pool string) {
	s = filtering(t)
	return s, opensIPs(s, "Main", "203.0.113.10", "203.0.113.20", map[string]int{portaltest.Production: 3, portaltest.Beta: 2})
}

func opensIPs(s *portaltest.Stage, name, first, last string, most map[string]int) (pool string) {
	s.Helper()
	s.Lab.Wire("pve1", entry{"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2", "bridge_vlan_aware": 1}, entry{"iface": "eno2", "type": "eth"})
	pool = asked[struct{ ID string }](s, portaltest.Root, "POST", "/api/v1/admin/public-ip-pools", entry{"name": name, "connectionId": "lab", "network": "vmbr1", "vlan": 200,
		"cidr": "203.0.113.0/24", "gateway": "203.0.113.1", "first": first, "last": last, "dns": []string{"9.9.9.9"}}).ID
	for vdc, n := range most {
		asked[any](s, portaltest.Root, "PUT", "/api/v1/admin/public-ip-pools/"+pool+"/grants/"+vdc, entry{"most": n})
	}
	s.Lab.Change(100, func(g *lab.Guest) {
		g.Config["ide2"], g.Config["ipconfig0"] = "disks:vm-100-cloudinit,media=cdrom", "ip=10.20.0.10/24,gw=10.20.0.1"
	})
	s.Lab.Changes()
	return pool
}

// asked asks a route directly, for what a page does not do.
func asked[T any](s *portaltest.Stage, who, method, path string, body any) (out T) {
	s.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		s.Fatal(err)
	}
	r := apitest.Ask(s.T, s.Kit, who, method, path, string(raw))
	var answer struct{ Data T }
	if err := json.Unmarshal(r.Body.Bytes(), &answer); err != nil || r.Code > 299 {
		s.Fatalf("%s %s: %d %s", method, path, r.Code, r.Body)
	}
	return answer.Data
}

type anIP struct {
	ID, Address, State string
	Open               []struct{ Proto, Ports, From, Note string }
	Problems, Effects  []string
}

func ipsOf(s *portaltest.Stage) []anIP {
	s.Helper()
	return asked[struct{ Addresses []anIP }](s, portaltest.Admin, "GET", allIPs, nil).Addresses
}

// taken gives Production an address, and returns its page.
func taken(s *portaltest.Stage, pool, ip string) string {
	s.Helper()
	return ours + "/" + asked[anIP](s, portaltest.Admin, "POST", allIPs, entry{"pool": pool, "address": ip}).ID
}

// settled waits until nobody works on an address any more, and opens its page.
func settled(b *portaltest.Browser, s *portaltest.Stage, page string) *portaltest.Page {
	s.Helper()
	for end := time.Now().Add(20 * time.Second); s.Count(`SELECT count(*) FROM public_ip_cards WHERE holder <> ''`) > 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			s.Fatal("the work on an address does not end")
		}
	}
	return b.Open(page)
}

// putOn puts an address on a machine as a person does.
func putOn(b *portaltest.Browser, s *portaltest.Stage, page, machine, way string) *portaltest.Page {
	s.Helper()
	b.Open(page).Follow("Put it on a machine").Press("Go on", "machine", machine, "way", way).Press("Put it on this machine").At(page)
	return settled(b, s, page)
}

func TestPublicAddressesPage(t *testing.T) {
	s, _ := opening(t)
	b := s.As(portaltest.Admin)
	page := b.Open(publicIPs)
	if !slices.Contains(page.Menu(), "Public addresses") {
		t.Errorf("the menu is %q", page.Menu())
	}
	page.Has("No public address yet", "None of 3 in use").Withholds("Give it back")
	if n := strings.Count(page.Text, "Take an address"); n != 1 {
		t.Errorf("there are %d buttons for a first address", n)
	}

	// Taking one. What is wrong stands at its field.
	form := page.Follow("Take an address").At(ours + "/new").Has("It costs from now on, also while no machine uses it.")
	form.Press("Take it", "address", "web").Is(400).Has("Name an address such as 203.0.113.10")
	form.Press("Take it", "address", "203.0.113.1").Is(409).Has("This address is not available. Take another one, or leave this empty.")
	first := form.Press("Take it", "address", "203.0.113.12", "note", "the shop").Is(200)
	at := first.Address
	first.Has("203.0.113.12 is yours.", "It costs from now on, until you give it back.", "the shop", "On no machine", "Nothing is open").Offers("Put it on a machine", "Change what is open", "Change the note", "Give it back").Withholds("Take it off")
	if !strings.HasPrefix(at, ours+"/") || first.Title() != "203.0.113.12" {
		t.Errorf("the page is %s with the title %q", at, first.Title())
	}
	// The same form sent twice takes one.
	form.Press("Take it", "address", "203.0.113.12", "note", "the shop").At(at)
	if all := ipsOf(s); len(all) != 1 {
		t.Errorf("there are %v", all)
	}

	// What it is for.
	b.Open(at).Follow("Change the note").At(at+"/note").Press("Change it", "note", "the shop\u202e").At(at)
	b.Open(at+"/note").Press("Change it", "note", strings.Repeat("x", 201)).Is(400).Has("A note has up to 200 characters")
	b.Open(at+"/note").Press("Change it", "note", "the new shop").At(at).Has("the new shop", "The note is changed.")

	// What will happen stands there before it.
	s.Lab.Changes()
	choose := b.Open(at).Follow("Put it on a machine").At(at + "/machine")
	choose.Has("web-01", "db-01", "cache-01", "It answers and leaves by this address").Lacks("secret-01", "test-01")
	choose.Press("Go on", "machine", "").Is(422).Has("Choose a machine.")
	plan := choose.Press("Go on", "machine", "qemu/100").At(at+"/machine/qemu/100?way=public").Has("Put 203.0.113.12 on web-01?",
		"web-01 gets another network card, with 203.0.113.12.",
		"It uses the address after a restart from here. A restart from inside is not enough.",
		"it makes new SSH host keys, and sets its user, password and keys again.",
		"Its private card gives up its way out", "The firewall of web-01 is switched on.",
		"Nothing comes in by this address until you open something.")
	quiet(s)
	page = plan.Press("Put it on this machine").At(at).Has("203.0.113.12 is being put on web-01.")
	page = settled(b, s, at).Has("On web-01", "Waits for a restart", "web-01 uses it after a restart from here.", "Nothing is open").Offers("Take it off", "Restart web-01").Withholds("Put it on a machine", "Give it back")
	if line, _ := s.Lab.Guest(100).Config["net1"].(string); !strings.Contains(line, "bridge=vmbr1") || !strings.Contains(line, "firewall=1") {
		t.Errorf("the card is %q", line)
	}
	b.Open(at + "/machine").Is(200).Has("web-01 has 203.0.113.12 now. Take it off first.").Withholds("Go on")
	b.Open(at + "/give-back").Is(200).Has("web-01 has 203.0.113.12 now. Take it off first.").Withholds("Give 203.0.113.12 back")

	// Openings.
	open := page.Follow("Change what is open").At(at + "/open").Has("Empty means the whole internet.")
	open.Press("Change it", "open.0.proto", "tcp", "open.0.ports", "70000").Is(400).Has("“70000” is no port")
	open.Press("Change it", "open.0.from", "198.51.100.7").Is(422).Has("Name the ports, such as 80,443 or 8000:8100. To close this, choose “Nothing” as the protocol.")
	// The empty lines come back ready to be filled in, and not closed.
	if form := open.Press("Change it", "open.0.ports", "70000").Form("Change it"); form.Get("open.1.proto") != "tcp" || form.Get("open.2.proto") != "tcp" || form.Has("open.3.proto") {
		t.Errorf("after a refusal the form is %v", form)
	}
	page = open.Press("Change it", "open.0.proto", "tcp", "open.0.ports", "80, 443", "open.0.note", "the website", "open.1.proto", "tcp", "open.1.ports", "22", "open.1.from", "198.51.100.0/24").At(at).
		Has("What is open is changed.", "The whole internet TCP 80,443 the website", "198.51.100.0/24 TCP 22")
	if rules := strings.Join(s.Lab.Rules(100), "\n"); !strings.Contains(rules, "80,443") || !strings.Contains(rules, "198.51.100.0/24") {
		t.Errorf("the rules are %s", rules)
	}
	b.Open(publicIPs).Has("the new shop web-01", "TCP 80,443 for the whole internet, TCP 22 for 198.51.100.0/24", "1 of 3 in use")

	// Something that nobody wants the whole internet to reach is a question.
	wide := b.Open(at+"/open").Press("Change it", "open.1.from", "").Is(409).Has("Open this to the whole internet?", "The whole internet reaches TCP 22 (SSH) of web-01.", "Nothing was changed.")
	if all := ipsOf(s); all[0].Open[1].From != "198.51.100.0/24" {
		t.Errorf("open is %v", all[0].Open)
	}
	wide.Press("Open it to everybody").At(at).Has("The whole internet TCP 22")
	// Whoever emptied all lines closes everything.
	b.Open(at+"/open").Press("Change it", "open.0.proto", "", "open.1.proto", "").At(at).Has("Nothing is open", "Nobody reaches web-01 by this address.")

	// The page of the machine.
	page = b.Open(web).Has("Public address", "203.0.113.12", "Nothing is open").Follow("203.0.113.12").At(at)

	// Taking it off, and giving it back.
	page = page.Follow("Take it off").At(at+"/off").Has("Take 203.0.113.12 off web-01?", "Nobody reaches web-01 by it any more.", "The address stays yours, and still costs.")
	page.Press("Take it off").At(at).Has("203.0.113.12 is being taken off web-01.")
	settled(b, s, at).Has("On no machine").Offers("Give it back")
	if s.Lab.Guest(100).Config["net1"] != nil {
		t.Error("the card is still there")
	}
	back := b.Open(at).Follow("Give it back").At(at+"/give-back").Has("Give 203.0.113.12 back?", "Type 203.0.113.12 to go on.", "It costs nothing any more.", "DNS")
	back.Press("Give 203.0.113.12 back", "name", "203.0.113.13").Is(422).Has("This is another address. Nothing was changed.")
	page = back.Press("Give 203.0.113.12 back", "name", "203.0.113.12").At(publicIPs).Has("203.0.113.12 is given back.", "Given back", "Nobody else gets it before").Offers("Take it back of 203.0.113.12")
	again := page.Press("Take it back of 203.0.113.12").Has("203.0.113.12 is yours.")
	if again.Address == at || !strings.HasPrefix(again.Address, ours+"/") {
		t.Errorf("it is at %s", again.Address)
	}
}

// Everybody sees the addresses, and only some may change them.
func TestWhoHasPublicAddresses(t *testing.T) {
	s, pool := opening(t)
	at := taken(s, pool, "203.0.113.10")
	putOn(s.As(portaltest.Admin), s, at, "qemu/100", "public")
	before := s.Lab.Changes()
	for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
		b := s.As(who)
		b.Open(publicIPs).Has("203.0.113.10", "web-01").Withholds("Take an address")
		b.Open(at).Has("203.0.113.10", "web-01").Withholds("Take it off", "Change what is open", "Change the note", "Put it on a machine", "Give it back")
		b.Open(web).Has("203.0.113.10").Withholds("Take it off", "Put a public address on it")
		for _, below := range []string{"/note", "/machine", "/machine/qemu/100", "/open", "/off", "/give-back"} {
			b.Open(at + below).Is(403)
			b.Post(at+below, "tenant", "acme", "in", "production", "name", "203.0.113.10", "machine", "qemu/100", "way", "public", "note", "x").Is(403)
		}
		b.Post(ours+"/new", "tenant", "acme", "in", "production", "pool", pool).Is(403)
	}
	// Somebody who has the right for this virtual datacenter alone may do it all.
	s.As(portaltest.OneVDC).Open(at).Offers("Take it off", "Change what is open")

	// Nobody of another tenant learns anything.
	b := s.As(portaltest.Neighbor)
	b.Open(publicIPs).Has("No public address yet").Lacks("203.0.113.10")
	for _, path := range []string{at, at + "/off", strings.Replace(at, "/production/", "/beta/", 1), strings.Replace(at, "/production/", "/beta/", 1) + "/off", strings.Replace(at, "/production/", "/beta/", 1) + "/open"} {
		b.Open(path).Is(404).Lacks("203.0.113.10", "web-01")
		if strings.HasSuffix(path, "/off") || strings.HasSuffix(path, "/open") {
			b.Post(path, "tenant", "beta", "in", "beta", "name", "203.0.113.10").Lacks("web-01").Is(404)
		}
	}
	mine := asked[anIP](s, portaltest.Neighbor, "POST", "/api/v1/vdcs/beta/public-ips", entry{"pool": pool})
	b.Open(publicIPs + "/beta/" + mine.ID + "/machine/qemu/100?way=public").Is(404).Lacks("web-01")

	// Who may change addresses and no cards does not get a form that is refused in the end.
	s.Person("cards", "acme", "role_tenant_viewer")
	s.Exec(`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('addresses', 'addresses', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('addresses', 'publicip.manage')`)
	s.Give("cards", "acme", "addresses", "global", "")
	b = s.As("cards")
	other := taken(s, pool, "")
	b.Open(other).Offers("Change what is open", "Give it back").Withholds("Put it on a machine")
	b.Open(other + "/machine").Is(403).Has("It takes the right")
	b.Open(at).Withholds("Take it off")
	b.Open(at + "/off").Is(403)
	if after := s.Lab.Changes(); len(after) != 0 || len(before) == 0 {
		t.Errorf("this was changed: %q", after)
	}
}

// Where the provider has opened nothing, nothing shows.
func TestNoPublicAddresses(t *testing.T) {
	s := filtering(t)
	b := s.As(portaltest.Admin)
	page := b.Open("/portal")
	if slices.Contains(page.Menu(), "Public addresses") {
		t.Errorf("the menu is %q", page.Menu())
	}
	b.Open(web).Lacks("Public address")
	b.Open(publicIPs).Has("The provider has not opened public addresses here.").Withholds("Take an address")
	b.Open(ours + "/new").Is(404).Has("The provider has not opened public addresses here").Withholds("Take it")
}

// The limit, and a pool that has none to give.
func TestPublicAddressLimit(t *testing.T) {
	s := filtering(t)
	pool := opensIPs(s, "Main", "203.0.113.10", "203.0.113.12", map[string]int{portaltest.Production: 2, portaltest.Beta: 3})
	b := s.As(portaltest.Admin)
	form := b.Open(ours + "/new")
	at := taken(s, pool, "203.0.113.10")
	taken(s, pool, "203.0.113.11")
	b.Open(publicIPs).Has("2 of 2 in use", "You have all that you may have. The provider can raise the limit.").Withholds("Take an address")
	b.Open(ours + "/new").Has("You have all that you may have.").Withholds("Take it")
	form.Press("Take it").Is(409).Has("This virtual datacenter may have 2 addresses of this pool, and has them all.")
	b.Open(at+"/give-back").Press("Give 203.0.113.10 back", "name", "203.0.113.10")
	b.Open(publicIPs).Has("2 of 2 in use", "One that you gave back still counts").Offers("Take it back of 203.0.113.10").Withholds("Take an address")
	form.Press("Take it", "address", "203.0.113.12").Is(409).Has("One that was given back still counts until", "You can take it back.")

	// Nobody hears how many the provider has left, only that there is none.
	s.Exec(`UPDATE public_ip_grants SET most = 5`)
	asked[anIP](s, portaltest.Neighbor, "POST", "/api/v1/vdcs/beta/public-ips", entry{"pool": pool})
	taken(s, pool, "203.0.113.10")
	b.Open(publicIPs).Has("2 of 5 in use", "There is no address to take right now. Ask the provider.").Withholds("Take an address")
	form.Press("Take it", "address", "203.0.113.12").Is(409).Has("This address is not available.")
	s.Exec(`UPDATE public_ip_pools SET looked_at = now() - interval '2 days'`)
	form.Press("Take it").Is(503).Has("Not possible at the moment", "No public address can be taken or put on a machine at the moment.")

	// With two pools somebody chooses.
	opensIPs(s, "Second", "203.0.113.100", "203.0.113.110", map[string]int{portaltest.Production: 1})
	b.Open(publicIPs).Has("Main", "Second", "None of 1 in use").Offers("Take an address")
	page := b.Open(ours+"/new").Has("From", "Second")
	page.Press("Take it").Has("203.0.113.100 is yours.")
}

// The other ways to put an address on a machine, and what somebody has to do inside it.
func TestPublicAddressByHand(t *testing.T) {
	s, pool := opening(t)
	b := s.As(portaltest.Admin)
	at := taken(s, pool, "203.0.113.10")
	asked[any](s, portaltest.Admin, "PUT", allIPs+"/"+at[len(ours)+1:], entry{"open": []entry{{"proto": "tcp", "ports": "443"}, {"proto": "icmp", "from": "198.51.100.7"}}})
	s.Lab.Wall(101, entry{}, entry{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "5432", "comment": "sleeps"})

	// A machine without cloud-init takes nothing from its settings.
	plan := b.Open(at+"/machine/qemu/101?way=public").Has("Put 203.0.113.10 on db-01?", "db-01 has no cloud-init drive, so it does not take the address by itself.", "The page of the address then shows what to type inside it.",
		"The rule “in ACCEPT tcp port 5432 sleeps” takes effect.", "The whole internet reaches TCP 443 of db-01.", "198.51.100.7 reaches ICMP (ping) of db-01.").Lacks("The guest", "the guest")
	plan.Press("Put it on this machine").At(at)
	page := settled(b, s, at).Has("On db-01", "Set it inside db-01", "203.0.113.10/24", "203.0.113.1", "9.9.9.9", "Nobody can see from here whether that was done.")
	if mac := s.Lab.Guest(101).Config["net1"].(string)[len("virtio="):][:17]; !strings.Contains(page.Text, mac) {
		t.Errorf("the page does not name the hardware address %s", mac)
	}
	// Openings of others above ours are named.
	s.Lab.Wall(101, s.Lab.WallOptions(101), append([]entry{{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "25", "comment": "mail"}}, rulesOf(s, 101)...)...)
	b.Open(at).Has("Somebody made rules in the firewall of db-01 that let in more here", "“in ACCEPT tcp port 25 mail”")
	b.Open(publicIPs).Has("Rules of the machine let in more")
	b.Open(at + "/off").Press("Take it off")
	settled(b, s, at)

	// With a way out of its own somebody pastes a few lines.
	b.Open(at+"/machine/lxc/102?way=own").Has("Put 203.0.113.10 on cache-01?", "It uses the address at once.", "Nothing works by this address until somebody has pasted a few lines inside cache-01.").Lacks("gives up its way out").Press("Put it on this machine")
	settled(b, s, at).Has("On cache-01", "Set it inside cache-01", "ip rule add from 203.0.113.10 table", "Its way out Its private network, as before", "They are gone after a restart")

	// Another machine cannot get it, and this one no second one.
	b.Open(at + "/machine/qemu/100?way=public").Is(409).Has("Another machine has this address. Take it off first")
	b.Open(taken(s, pool, "") + "/machine/lxc/102?way=public").Is(409).Has("This machine has a public address already, and can have one at most")
	b.Open(taken(s, pool, "") + "/machine").Lacks("cache-01")
}

func rulesOf(s *portaltest.Stage, vmid int) (rules []entry) {
	s.Lab.Edit("guest/"+strconv.Itoa(vmid), func(all []entry) []entry { rules = slices.Clone(all); return all })
	return rules
}

// What goes wrong is said, with what a person can do.
func TestPublicAddressInTrouble(t *testing.T) {
	s, pool := opening(t)
	b := s.As(portaltest.Admin)
	at := taken(s, pool, "203.0.113.10")
	id := at[len(ours)+1:]

	// Something changed between the look and the click.
	plan := b.Open(at + "/machine/qemu/100?way=public")
	s.Lab.Wall(100, entry{}, entry{"type": "in", "action": "ACCEPT", "enable": 1, "comment": "new"})
	s.Lab.Changes()
	plan = plan.Press("Put it on this machine").Is(409).Has("Something has changed since you looked. This is what happens now.", "in ACCEPT", "takes effect.")
	quiet(s)
	// Somebody opened more meanwhile. That is another plan too.
	asked[any](s, portaltest.Admin, "PUT", allIPs+"/"+id, entry{"open": []entry{{"proto": "tcp", "ports": "22"}}})
	plan = plan.Press("Put it on this machine").Is(409).Has("This is what happens now.", "The whole internet reaches TCP 22 (SSH) of web-01.")
	quiet(s)

	// The cluster says no. The address waits, and the page says why.
	s.Lab.Trouble = func(method, path string, form url.Values) *lab.Trouble {
		if method == "PUT" && form.Get("net1") != "" {
			return &lab.Trouble{Status: 500, Message: "no such luck"}
		}
		return nil
	}
	plan.Press("Put it on this machine").At(at)
	settled(b, s, at).Has("On no machine", "The address could not be put on the machine web-01 (100). The provider can find out why, with the number ").Offers("Put it on a machine").Lacks("pve1", "the guest", "The guest", "no such luck")
	s.Lab.Trouble = nil
	putOn(b, s, at, "qemu/100", "public").Has("On web-01").Lacks("no such luck")

	// While somebody works on it.
	s.Exec(`UPDATE public_ip_cards SET holder = 'x', beat = now() AT TIME ZONE 'UTC'`)
	b.Open(at+"/off").Press("Take it off").Is(409).Has("Something is being done with this address right now.", "Wait until that has ended, then try again.")
	b.Open(at+"/open").Press("Change it", "open.0.ports", "2222").Is(409).Has("Something is being done with this address right now.")
	s.Exec(`UPDATE public_ip_cards SET holder = '', beat = NULL`)

	// The openings are stored, and the firewall has no room.
	s.Lab.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
		if method == "POST" {
			return &lab.Trouble{Status: 500, Message: "no space at pve1"}
		}
		return nil
	}
	b.Open(at+"/open").Press("Change it", "open.0.ports", "443").Is(502).Has("This is written down, but the firewall of the machine does not have it all yet.", "Send it once more.").Lacks("Nothing was changed", "pve1")
	s.Lab.Trouble = nil
	b.Open(at + "/open").Press("Change it").At(at).Has("What is open is changed.")

	// The card is gone after a rollback, as the job finds it.
	s.Exec(`UPDATE public_ip_cards SET problem = 'The guest does not have the card net1 any more, such as after going back to a snapshot. Put the address on the guest again, or take it off.', alerts = '{missing}'`)
	b.Open(at + "/machine/qemu/100").Has("What is missing of 203.0.113.10 at web-01 is put back").Lacks("gets another network card")
	b.Open(publicIPs).Has("Look at it")
	b.Open("/portal").Has("203.0.113.10: The machine does not have the card net1 any more").Follow("203.0.113.10").At(at)
	b.Open(web).Has("The machine does not have the card net1 any more")
	b.Open(at).Has("The machine does not have the card net1 any more, such as after going back to a snapshot. Put the address on the machine again, or take it off.").Offers("Put it on again", "Take it off").
		Follow("Put it on again").At(at + "/machine/qemu/100?way=public")
	s.Exec(`UPDATE public_ip_cards SET problem = '', alerts = '{}'`)

	// The machine left the virtual datacenter. Nothing leads to its page.
	s.Lab.Change(100, func(g *lab.Guest) { g.Pool = portaltest.Beta })
	page := b.Open(at + "?again").Has("The machine is not in this virtual datacenter any more. Ask the provider to take the address off.").Lacks(web)
	page.Follow("Take it off").Press("Take it off").Is(409).Has("The machine is not in this virtual datacenter any more", "Ask the provider to take the address off.")
	s.Lab.Change(100, func(g *lab.Guest) { g.Pool = portaltest.Production })

	// The cluster is silent. What was seen last stays.
	s.Lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Away: true} }
	b.Open(at).Is(200).Has("203.0.113.10", "The cluster does not answer now, so this is as it was seen last.")
	s.Lab.Trouble = nil

	// A database relies on it.
	other := taken(s, pool, "203.0.113.11")
	s.Exec(`INSERT INTO public_ip_cards (id, ip_id, connection_id, vmid, kind, name, identity, card, mac, state, way, created_at, updated_at) SELECT 'c', '`+other[len(ours)+1:]+`', 'lab', 555, 'qemu', 'lost-01', 'x', 'net1', 'x', 'attaching', 'public', now(), now()`,
		`UPDATE public_ip_cards SET problem = 'The server stopped in the middle of it. Go on, or take the address off.' WHERE id = 'c'`)
	b.Open(other).Has("Not finished", "The server stopped in the middle of it. Go on, or take the address off.", "lost-01 is in no list of machines any more.", "If it was deleted, take the address off. Until then it costs.").Offers("Take it off")
}

// An address of a balancer says so, and leads nowhere.
func TestPublicAddressOfBalancer(t *testing.T) {
	s, pool := opening(t)
	publicips.Named("test-balancer", `SELECT 'edge-' || $1::text`)
	b := s.As(portaltest.Admin)
	at := taken(s, pool, "203.0.113.10")
	s.Exec(`UPDATE public_ips SET owner_kind = 'test-balancer', owner_id = '7'`)
	b.Open(publicIPs).Has("Load balancer edge-7")
	b.Open(at).Has("The load balancer edge-7 uses this address.", "What it lets in is set there.").Withholds("Take it off", "Give it back", "Change what is open", "Put it on a machine").Offers("Change the note")
	for _, below := range []string{"/open", "/off", "/give-back", "/machine"} {
		b.Open(at+below).Is(200).Has("The load balancer edge-7 uses").Withholds("Change it", "Take it off", "Go on")
	}
	b.Post(at+"/open", "tenant", "acme", "in", "production", "open.0.proto", "tcp", "open.0.ports", "443").Is(409).Has("A load balancer uses this address", "Change it there.", "Nothing was changed.")
	b.Post(at+"/off", "tenant", "acme", "in", "production").Is(409).Has("A load balancer uses this address")
	b.Post(at+"/give-back", "tenant", "acme", "in", "production", "name", "203.0.113.10").Is(409).Has("A load balancer uses this address")
}

// What a copy or a restored machine could not get rid of.
func TestPublicAddressNotices(t *testing.T) {
	s, _ := opening(t)
	b := s.As(portaltest.Admin)
	note := func(vmid, kind, name, about, message, tenant string) {
		s.Exec(`INSERT INTO public_ip_notes (connection_id, vmid, about, kind, name, tenant_id, message, created_at) VALUES ('lab', ` + vmid + `, '` + about + `', '` + kind + `', '` + name + `', '` + tenant + `', '` + message + `', now())`)
	}
	note("101", "qemu", "db-01", "card", "x", "acme")
	note("102", "lxc", "cache-01", "way", "x", "acme")
	note("100", "qemu", "web-01", "start", "The restored guest web-01 (100) was not started: The guest is locked (backup).", "acme")
	note("200", "qemu", "secret-01", "card", "x", "beta")
	for _, at := range []string{publicIPs, "/portal"} {
		b.Open(at).Has("db-01 has a public card that is not its own.", "It came from a copy, a backup or a snapshot, and could not be taken out. Do not start db-01 before you have removed that card.",
			"cache-01 has no way out any more.", "web-01 was restored and not started.", "The machine is locked (backup).").Lacks("secret-01").Follow("db-01").At(db)
	}
	b.Open(db).Has("db-01 has a public card that is not its own.").Lacks("cache-01 has no way out")
	s.As(portaltest.Neighbor).Open(publicIPs).Has("secret-01 has a public card").Lacks("db-01")
}

// From the page of a machine somebody gets there without an address, and with one.
func TestPublicAddressForMachine(t *testing.T) {
	s, pool := opening(t)
	b := s.As(portaltest.Admin)
	page := b.Open(web).Has("It has none, so nobody reaches it from the internet by an address of its own.").Follow("Put one on it").At(ours+"/for/qemu/100").
		Has("A public address for web-01", "You have no address that no machine uses.").Withholds("Go on")
	page = page.Follow("Take a new address").Press("Take it").Has("203.0.113.10 is yours.", "Put 203.0.113.10 on web-01?")
	if !strings.HasSuffix(page.Address, "/machine/qemu/100?way=") {
		t.Errorf("the browser is at %s", page.Address)
	}
	at := strings.TrimSuffix(page.Address, "/machine/qemu/100?way=")
	page = b.Open(ours+"/for/qemu/100").Offers("Take a new address").Press("Go on", "way", "own").Has("Put 203.0.113.10 on web-01?", "It keeps its private way out.")
	page.Press("Put it on this machine").At(at)
	settled(b, s, at)
	page = b.Open(web).Has("Public address", "203.0.113.10").Offers("Take it off").Withholds("Put one on it", "Change of net1", "Unplug of net1", "Remove of net1").Follow("Public address").At(at)
	b.Open(ours + "/for/qemu/100").Has("web-01 has 203.0.113.10 now. Take it off first.").Withholds("Go on")
	b.Open(ours + "/for/qemu/200").Is(404)
	b.Open(ours + "/for/other/100").Is(404)
	_ = taken(s, pool, "")
}

// What other pages of a machine say of its address before they do something, and how they
// word a refusal because of one.
func TestPublicAddressOnOtherPages(t *testing.T) {
	s, pool := opening(t)
	b := s.As(portaltest.Admin)
	snap := func(name string) {
		s.Lab.Change(100, func(g *lab.Guest) {
			then := map[string]any{}
			for key, value := range g.Config {
				then[key] = value
			}
			g.Snapshots = append(g.Snapshots, lab.Snapshot{Name: name, Time: 1790000000, Config: then})
		})
	}
	b.Open(web + "/snapshots/x/back").Is(404)
	snap("before")
	b.Open(web + "/snapshots/before/back").Lacks("public address")
	b.Open(web + "/copy").Lacks("public address")
	at := taken(s, pool, "203.0.113.10")
	putOn(b, s, at, "qemu/100", "public")
	snap("with")
	const stays = "The public address 203.0.113.10 stays on it only if the snapshot has it too."
	b.Open(web + "/snapshots/before/back").Has(stays)
	b.Open(web + "/copy").Has("The copy does not get the public address 203.0.113.10.")

	// Somebody works on it, so nothing may give the machine another configuration.
	s.Exec(`UPDATE public_ip_cards SET holder = 'x', beat = now() AT TIME ZONE 'UTC'`)
	b.Open(web+"/snapshots/with/back").Press("Go back", "name", "web-01").Is(409).Has("Somebody still puts the public address 203.0.113.10 on this machine or takes it off", "Wait until that has ended.", "Nothing was changed.")
	s.Exec(`UPDATE public_ip_cards SET holder = '', beat = NULL`)
	b.Post(web+"/cards/net1/off", "tenant", "acme", "in", "production").Is(409).Has("net1 belongs to the public address 203.0.113.10 of this machine, so it stays as it is", "Take the address off first.", "Nothing was changed.")

	// The snapshot has an address that the machine does not have any more.
	b.Open(at + "/off").Press("Take it off")
	settled(b, s, at)
	b.Open(web+"/snapshots/with/back").Press("Go back", "name", "web-01").Is(409).Has("This snapshot has net1 with the public address 203.0.113.10, and the machine does not have that now",
		"If the address is still yours, put it on this machine first.", "Nothing was changed.").Lacks("Rollback refused", "guest")

	// A card that came from elsewhere.
	s.Lab.Change(101, func(g *lab.Guest) { g.Config["net1"] = "virtio=BC:24:11:00:09:09,bridge=vmbr1,tag=200,firewall=1" })
	b.Open(db).Press("Start").Is(409).Has("This machine has net1 on the network of public addresses, and did not get that here", "Remove that card under “Networks”, then start the machine.", "Nothing was changed.").Lacks("guest")
	b.Open(db).Follow("Remove of net1").Press("Remove the card").At(db)
	b.Open(db).Press("Start").At(db).Has("db-01 is being started.")

	// A backup that nobody can read stops a restore before it began.
	s.Lab.Replaces = true
	s.Vaults[portaltest.Production].Add(lab.Archive{Kind: "qemu", VMID: 101, Time: 1790000000, Config: s.Lab.Guest(101).Config})
	s.Lab.Change(101, func(g *lab.Guest) { g.Status = "stopped" })
	replace := db + "/backups/main%2Fproduction%2Fvm%2F101%2F1790000000/replace"
	s.Lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if strings.Contains(path, "extractconfig") {
			return &lab.Trouble{Status: 500, Message: "no such luck at pve1"}
		}
		return nil
	}
	b.Open(replace).Press("Replace it", "name", "db-01").Is(503).Has("Not possible at the moment", "The backup cannot be read right now.", "Nothing was changed.").Lacks("Nobody knows", "pve1")
	s.Lab.Trouble = nil

	// Whoever deletes a machine reads that the address stays, before and after.
	putOn(b, s, at, "qemu/101", "public")
	b.Open(replace).Has("The public address 203.0.113.10 stays on it only if the backup has it too.")
	b.Open(db+"/delete").Has("You keep the public address 203.0.113.10, and it still costs.").Press("Delete db-01", "name", "db-01").At("/portal/machines").
		Has("db-01 is being deleted.", "You still have its public address 203.0.113.10, and it costs until you give it back.")
	b.Open(at).Has("On db-01")
}

// Nothing promises that nobody gets in while something does, or while nobody knows.
func TestPublicAddressPromises(t *testing.T) {
	s, pool := opening(t)
	b := s.As(portaltest.Admin)
	at := taken(s, pool, "203.0.113.10")
	b.Open(at).Has("Nothing is open", "Everything else is refused.")
	putOn(b, s, at, "qemu/101", "public").Has("Everything else is refused.", "Nothing is open. Nobody reaches db-01 by this address.")
	const nobody, refused = "Nobody reaches db-01", "Everything else is refused"

	// A rule of somebody else lets in more.
	mail := entry{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "25", "comment": "mail"}
	s.Lab.Wall(101, s.Lab.WallOptions(101), append([]entry{mail}, rulesOf(s, 101)...)...)
	b.Open(at+"/open").Press("Change it", "open.0.ports", "443").At(at).Lacks(nobody, refused)
	b.Open(at+"/open").Press("Change it", "open.0.proto", "").At(at).Has("What is open is changed.", "Rules that somebody made at db-01 still let something in.", "“in ACCEPT tcp port 25 mail”", "You have opened nothing.").Lacks(nobody, refused, "Nothing is open")

	// The rule that refuses the rest is gone.
	s.Lab.Wall(101, s.Lab.WallOptions(101))
	b.Open(at).Has("is missing in the firewall", "You have opened nothing.").Lacks(nobody, refused, "Nothing is open")
	b.Open(at+"/open").Press("Change it").At(at).Has("What is open is changed.", nobody, refused) // that puts it back

	// The cluster says nothing.
	s.Lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Away: true} }
	b.Open(at).Has("The cluster does not answer now", "You have opened nothing.").Lacks(nobody, refused, "Nothing is open")
}

// When the public card goes, a machine that was set up by hand can lose its way out, and
// only somebody inside can give it back.
func TestPublicAddressLeavesNoWayOut(t *testing.T) {
	s, pool := opening(t)
	b := s.As(portaltest.Admin)
	at := taken(s, pool, "203.0.113.10")
	const byHand = "If the gateway of its private card was taken off inside db-01, it has no way out until somebody sets it there again."
	putOn(b, s, at, "qemu/101", "public").Has("Take the gateway off the private card inside db-01 too.")
	b.Open(at+"/off").Has(byHand).Press("Take it off").At(at).Has("203.0.113.10 is being taken off db-01.", byHand)
	settled(b, s, at)
	putOn(b, s, at, "qemu/101", "own")
	b.Open(at + "/off").Lacks("no way out").Press("Take it off").At(at).Lacks("no way out")
	settled(b, s, at)

	s.Lab.Change(100, func(g *lab.Guest) { g.Config["ipconfig0"] = "ip=dhcp" })
	const byLease = "If the system inside web-01 was told to leave by the card net1, it has no way out until somebody tells it to leave by its private card again."
	putOn(b, s, at, "qemu/100", "public").Has("Its private card asks for a way out by DHCP.")
	b.Open(at+"/off").Has(byLease).Press("Take it off").At(at).Has("203.0.113.10 is being taken off web-01.", byLease)
}
