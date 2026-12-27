package portal_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

const (
	balancers = "/portal/balancers"
	newOne    = balancers + "/production/new"
	papers    = balancers + "/production/certificates"
)

// ofProvider are words about the machines of load balancers that no page may have.
var ofProvider = []string{"pve1", "pve2", "pxc-", "9000", "9001", "9002", "9003", "vmbr1"}

// openBalancers lets the virtual datacenter Production have load balancers: two nodes with
// a template, a pool of public addresses, and an address for web-01.
func openBalancers(s *portaltest.Stage) {
	s.Helper()
	marked.Every, publicips.Taking = time.Millisecond, time.Millisecond
	s.Lab.AddNode("pve2")
	s.Lab.Firewall(true)
	s.Lab.Storage("local", entry{"type": "dir", "path": "/var/lib/vz", "content": "import,snippets"})
	s.Lab.Pools(portaltest.Production, portaltest.Beta, "pxc-balancers")
	for i, node := range []string{"pve1", "pve2"} {
		s.Lab.Wire(node, entry{"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2", "bridge_vlan_aware": 1})
		s.Lab.Put(9000+i, lab.Guest{Kind: "qemu", Node: node, Pool: "pxc-balancers", Inside: &lab.Inside{Sealed: true}, Config: entry{"name": "pxc-balancer-template", "template": 1, "smbios1": fmt.Sprint("uuid=t", 9000+i), "agent": "enabled=1",
			"scsi0": "disks:base-0-disk-0,size=8G", "ide2": "disks:vm-0-cloudinit,media=cdrom"}})
	}
	offersBalancers(s)
	s.Lab.Changes()
}

// offersBalancers is what the database has of that.
func offersBalancers(s *portaltest.Stage) {
	s.Helper()
	s.Exec(`INSERT INTO balancer_platforms (connection_id, offered, nodes, storage, images, snippets, pool, first_number, most, network, created_at, updated_at) VALUES ('lab', true, '{pve1,pve2}', 'disks', 'local', 'local', 'pxc-balancers', 9000, 3, '{"bridge": "vmbr0"}', now(), now())`,
		`INSERT INTO balancer_templates (id, connection_id, node, vmid, name, ours, uuid, state, made_at, created_at) VALUES ('pve1', 'lab', 'pve1', 9000, 'x', true, 't9000', 'ready', now(), now()), ('pve2', 'lab', 'pve2', 9001, 'x', true, 't9001', 'ready', now(), now())`,
		`INSERT INTO public_ip_pools (id, name, connection_id, network, bridge, tag, cidr, gateway, first, last, rest_hours, looked_at, created_at, updated_at) VALUES ('main', 'Main', 'lab', 'vmbr1', 'vmbr1', 200, '203.0.113.0/24', '203.0.113.1', '203.0.113.10', '203.0.113.30', 24, now() AT TIME ZONE 'UTC', now(), now()) ON CONFLICT DO NOTHING`, // or the pool of TestServe
		`INSERT INTO public_ip_grants (pool_id, vdc_id, most, created_at, updated_at) SELECT id, 'production', 4, now(), now() FROM public_ip_pools WHERE name = 'Main' ON CONFLICT DO NOTHING`,
		`INSERT INTO vdc_ipam_allocations (id, subnet_id, vnet_id, connection_id, vdc_id, ip, ip_int, mac, vmid, hostname, created_at) VALUES ('web', 'front', 'front', 'lab', 'production', '10.20.0.11', 169082891, 'BC:24:11:00:00:00', 100, 'web-01', now()) ON CONFLICT DO NOTHING`)
}

// ofBalancer returns a column of the row of a balancer.
func ofBalancer(s *portaltest.Stage, name, column string) (text string) {
	s.Helper()
	if err := s.Kit.DB.QueryRow(s.Context(), `SELECT coalesce((SELECT `+column+`::text FROM balancers WHERE name = $1), 'gone')`, name).Scan(&text); err != nil {
		s.Fatal(err)
	}
	return text
}

// first are the fields of the first port in the form for a new one, and of the only one in
// that for a port.
func first(field string) string { return "listeners.0." + field }

// aPort is what somebody types for a port: a public web page on web-01.
var aPort = []string{first("port"), "80", first("who"), "everybody", first("targets.0.vmid"), "100", first("targets.0.port"), "8080"}

// make a balancer through its pages, and return the address of its page.
func makeBalancer(s *portaltest.Stage, b *portaltest.Browser, name string, typed ...string) string {
	s.Helper()
	page := b.Open(newOne).Press("Review it", append(append([]string{"name", name}, aPort...), typed...)...).Is(200).Press("Make " + name).Is(200)
	k8sruns.Of(s.Kit).Wait()
	b.Open(page.Address).Has("Serves").Lacks(ofProvider...)
	return page.Address
}

// paper makes a certificate with its key, as somebody gets it.
func paper(t *testing.T, until time.Time, names ...string) (cert, key string) {
	t.Helper()
	own, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	about := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: until}
	raw, err := x509.CreateCertificate(rand.Reader, about, about, own.Public(), own)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := x509.MarshalPKCS8PrivateKey(own)
	if err != nil {
		t.Fatal(err)
	}
	text := func(kind string, raw []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: raw}))
	}
	return text("CERTIFICATE", raw), text("PRIVATE KEY", secret)
}

func TestBalancersPage(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Admin)
	if slices.Contains(b.Open("/portal").Menu(), "Load balancers") {
		s.Error("the menu has what the provider does not offer")
	}
	b.Open(balancers).Is(200).Has("No load balancer can be made here now.", "The provider does not offer load balancers here.", "There is no load balancer yet").Withholds("New load balancer")
	b.Open(newOne).Is(409).Has("The provider does not offer load balancers here.")
	openBalancers(s)

	s.Run("who sees what", func(s *portaltest.Stage) {
		for _, who := range []string{portaltest.Admin, portaltest.Operator, portaltest.Viewer, portaltest.OneVDC} {
			page := s.As(who).Open("/portal").Follow("Load balancers").Is(200).At(balancers).Has("0 of 3 load balancers in Production", "There is no load balancer yet").Lacks("No load balancer can be made")
			may := who == portaltest.Admin || who == portaltest.OneVDC
			if may {
				page.Offers("New load balancer", "Certificates")
				continue
			}
			page.Withholds("New load balancer").Offers("Certificates")
			s.As(who).Open(newOne).Is(403).Has("balancer.manage")
			s.As(who).Post(newOne, "tenant", "acme", "name", "mine").Is(403)
			s.As(who).Open(papers + "/new").Is(403)
			s.As(who).Post(papers+"/new", "tenant", "acme", "name", "mine").Is(403)
		}
		s.As(portaltest.Neighbor).Open(newOne).Is(404)
		s.As(portaltest.Neighbor).Open(papers).Is(404)
	})

	var shop string
	// No person reads what the route calls a field.
	inWords := func(p *portaltest.Page) {
		t.Helper()
		if strings.Contains(p.Text, "listeners") {
			t.Errorf("the page has the name of a field: %s", p.Text)
		}
	}
	s.Run("a new one", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		form := b.Open(balancers).Follow("New load balancer").Is(200).At(newOne).Has("Front", "10.20.0.0/24", "Two", "Small", "5,000 connections", "A new one", "It is taken when you make the load balancer.").Lacks(append([]string{"a month"}, ofProvider...)...)
		// Nothing is open to everybody because a field was forgotten.
		page := form.Press("Review it", "name", "shop", first("port"), "80", first("targets.0.port"), "x").Is(422).Has("Say who may come in.", "Choose a machine, or type an address.", "Type a whole number.")
		if got := page.Form("Review it"); got.Get("name") != "shop" || got.Get(first("port")) != "80" {
			s.Errorf("the form forgot what was typed: %v", got)
		}
		for _, wrong := range []struct {
			say   string
			typed []string
		}{
			{"Give it a name.", []string{"name", " "}},
			{"is no network", []string{first("who"), "these", first("sources"), "10.0.0.0/33"}},
			{"Name at least one network", []string{first("who"), "these"}},
			{"Empty this, or choose no machine.", []string{first("targets.0.address"), "10.20.0.11"}},
			{"This is no address.", []string{first("targets.0.vmid"), "", first("targets.0.address"), "web-01"}},
			{"HTTPS needs a certificate", []string{first("protocol"), "https"}},
			{"reaches no target here", []string{first("protocol"), "redirect"}},
		} {
			inWords(form.Press("Review it", append(append([]string{"name", "shop"}, aPort...), wrong.typed...)...).Is(422).Has(wrong.say))
		}
		for _, wrong := range []struct {
			say   string
			typed []string
		}{
			{"A port is a number from 1 to 65535.", []string{first("port"), "70000"}},
			{"This machine has no address in the network of the load balancer.", []string{first("targets.0.vmid"), "101"}},
			{"10.20.9.9 is not in the network of the load balancer, 10.20.0.0/24.", []string{first("targets.1.address"), "10.20.9.9", first("targets.1.port"), "80"}},
		} {
			page := form.Press("Review it", append(append([]string{"name", "shop"}, aPort...), wrong.typed...)...).Is(400).Has(wrong.say)
			inWords(page)
			if !regexp.MustCompile(`class="error" id="listeners\.0\.`).MatchString(page.HTML) {
				s.Errorf("%s does not stand at its field: %s", wrong.say, page.HTML)
			}
		}
		if len(s.Lab.Changes()) != 0 || s.Count(`SELECT count(*) FROM balancers`) != 0 {
			s.Error("looking made something")
		}

		// The second page says what is made and opened, and one more port fits.
		review := form.Press("Review it", append([]string{"name", "shop", "machines", "2"}, aPort...)...).Is(200).Has("Make shop?", "A new one of the pool “Main”", "Front (10.20.0.0/24)", "2, small: 1 core, 1 GiB", "Port 80 (http) for everybody, to web-01 (100) at port 8080.", "number 1 of 3").Lacks("Costs")
		if got := review.Press("Change something").Is(200).Form("Review it"); got.Get("name") != "shop" || got.Get(first("targets.0.vmid")) != "100" || got.Get(first("who")) != "everybody" {
			s.Errorf("the way back forgot what was typed: %v", got)
		}
		more := review.Press("Add another port").Is(200).Has("Port 2")
		more.Press("Review it").Is(200).Has("Port 80 (http)").Lacks("Port 2 ")
		more.Press("Review it", "listeners.1.port", "80", "listeners.1.who", "everybody").Is(400).Has("Two listeners have the same port")
		review = more.Press("Review it", "listeners.1.port", "5432", "listeners.1.protocol", "tcp", "listeners.1.who", "these", "listeners.1.sources", "192.0.2.7 198.51.100.9/24",
			"listeners.1.targets.0.address", "10.20.0.12", "listeners.1.targets.0.port", "5432").Is(200).Has("Port 5432 (tcp) for 192.0.2.7/32, 198.51.100.0/24, to 10.20.0.12 at port 5432.")

		page = review.Press("Make shop").Is(200).Has("shop is being made.", "Is being made", "Reserve two private addresses", "203.0.113.10").Withholds("Add a port", "Renew them", "Delete shop").Lacks(ofProvider...)
		shop = page.Address
		k8sruns.Of(s.Kit).Wait()
		page = b.Open(shop).Has("Serves", "Port 80", "HTTP, for everybody.", "web-01", "10.20.0.11:8080", "Answers", "TCP, for 192.0.2.7/32 and 198.51.100.0/24.", "10.20.0.2", "10.20.0.3", "let 10.20.0.2 and 10.20.0.3 in there", "2 of 2", "Small").Lacks(append([]string{"Its work", "same host", "Reserve two"}, ofProvider...)...)
		page.Offers("Add a port", "Change of Port 80", "Close of Port 80", "Renew them", "Delete shop", "Check now")

		// The same form once more makes no second one.
		review.Press("Make shop").Is(200).At(shop)
		if n := s.Count(`SELECT count(*) FROM balancers`); n != 1 {
			s.Errorf("there are %d load balancers", n)
		}
		b.Open(newOne).Press("Review it", append([]string{"name", "shop"}, aPort...)...).Is(409).Has("There is one of this name already.").Offers("Review it")
		b.Open(balancers).Has("1 of 3 load balancers", "shop", "Serves", "203.0.113.10", "80, 5432", "2 of 2")
		for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
			s.As(who).Open(shop).Is(200).Has("web-01", "Serves").Offers("Check now").Withholds("Add a port", "Change of Port 80", "Close of Port 80", "Renew them", "Delete shop", "Change")
			for _, at := range []string{"/name", "/renew", "/delete", "/ports/new"} {
				s.As(who).Open(shop + at).Is(403)
				s.As(who).Post(shop+at, "tenant", "acme", "name", "shop", "version", "1").Is(403)
			}
		}
		s.As(portaltest.Neighbor).Open(shop).Is(404).Lacks("web-01", "203.0.113.10")
		s.As(portaltest.Neighbor).Open(strings.Replace(shop, "production", "beta", 1)).Is(404)
	})

	s.Run("a port of it", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		form := b.Open(shop).Follow("Change of Port 80").Is(200).Has("Port 80 of shop")
		form.Press("Review it").Is(422).Has("This is how it is already.")
		inWords(form.Press("Review it", first("check.every"), "1").Is(400).Has("A check comes every 2 to 60 seconds."))
		form.Press("Review it", first("port"), "5432").Is(422).Has("shop has port 5432 already.")
		form.Press("Review it", first("check.host"), "x.test").Is(422).Has("Empty this and the host")
		review := form.Press("Review it", first("targets.1.address"), "10.20.0.12", first("targets.1.port"), "80", first("targets.1.weight"), "3", first("check.type"), "http", first("check.path"), "/health").Is(200).
			Has("Until now", "to web-01 (100) at port 8080.", "From then on", "10.20.0.12 at port 80 with the weight 3", "a check of /health", "Everything else stays as it is.").Lacks("5432")
		s.Lab.Changes()
		if got := review.Press("Change something").Form("Review it"); got.Get(first("targets.1.weight")) != "3" || got.Get(first("check.type")) != "http" {
			s.Errorf("the way back forgot what was typed: %v", got)
		}
		if did := s.Lab.Changes(); len(did) != 0 {
			s.Errorf("looking changed %q", did)
		}
		number := ofBalancer(s, "shop", "listeners->0->'targets'->0->>'id'")
		review.Press("Change shop").At(shop).Has("The change of shop is on its way.")
		k8sruns.Of(s.Kit).Wait()
		b.Open(shop).Has("Serves", "10.20.0.12:80 Answers 3", "The page /health, every 5 seconds")
		if got := ofBalancer(s, "shop", "listeners->0->'targets'->0->>'id'"); got != number {
			s.Errorf("the target that stays is %s and was %s, so its clients go elsewhere", got, number)
		}
		// The same answer once more, and a form from before.
		review.Press("Change shop").Is(409).Has("Somebody changed this load balancer meanwhile.")
		form.Press("Review it", first("port"), "81").Is(409).Has("Somebody changed this load balancer meanwhile.")

		// A new port, and one goes.
		b.Open(shop).Follow("Add a port").Press("Review it", first("port"), "81", first("protocol"), "redirect", first("who"), "everybody").Is(200).Has("Port 81 (http) for everybody, which sends them to HTTPS.").Lacks("Until now").
			Press("Change shop").At(shop)
		k8sruns.Of(s.Kit).Wait()
		gone := b.Open(shop).Has("Port 81", "Send to HTTPS, for everybody.").Follow("Close of Port 5432").Has("Close port 5432 of shop?")
		gone.Press("Close port 5432").At(shop).Has("Port 5432 of shop is being closed.")
		k8sruns.Of(s.Kit).Wait()
		b.Open(shop).Has("Port 80", "Port 81").Lacks("5432")
		gone.Press("Close port 5432").Is(404)

		// A machine that is gone keeps nobody from changing the rest.
		s.Lab.Drop(100)
		b.Open(shop).Follow("Close of Port 81").Press("Close port 81").At(shop)
		k8sruns.Of(s.Kit).Wait()
		b.Open(shop).Has("Machine 100", "Gets nothing", "It is not in this network any more.").Lacks("Port 81")
		page := b.Open(shop).Follow("Change of Port 80")
		if got := page.Form("Review it").Get(first("targets.0.vmid")); got != "100" {
			s.Errorf("the form lost a target that is gone, and has %q", got)
		}
		page.Press("Review it", first("targets.0.vmid"), "", first("targets.0.port"), "", first("targets.0.weight"), "").Is(200).Press("Change shop").At(shop)
		k8sruns.Of(s.Kit).Wait()
		b.Open(shop).Has("Serves", "10.20.0.12:80").Lacks("Machine 100")
	})

	s.Run("its targets", func(s *portaltest.Stage) {
		b := s.As(portaltest.Viewer)
		for _, vmid := range []int{9002, 9003} {
			s.Lab.Open(vmid, func(in *lab.Inside) { in.Checks = map[string]string{"10.20.0.12:80": "L7STS 503"} })
		}
		s.Exec(`UPDATE balancers SET checked_at = now() AT TIME ZONE 'UTC' - interval '1 minute'`)
		b.Open(shop).Has("Answers").Follow("Check now").Is(200).Has("Gets nothing", "It answers 503.")
		b.Open(balancers).Has("0 of 1")
	})

	s.Run("its name", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		form := b.Open(shop + "/name")
		form.Press("Keep them", "name", "").Is(400).Has("A name is one line of up to 64 characters.")
		s.Lab.Changes()
		form.Press("Keep them", "name", "store", "note", "Ask Ann.\nShe knows.").At(shop).Has("It is called store.", "Ask Ann.")
		form.Press("Keep them", "name", "other").Is(409).Has("Somebody changed this load balancer meanwhile.", "Now it is “store”.")
		if did := s.Lab.Changes(); len(did) != 0 {
			s.Errorf("a name changed %q", did)
		}
	})

	s.Run("new machines", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		b.Open(shop).Lacks("A newer version")
		s.Exec(`UPDATE balancer_machines SET template_id = 'before'`)
		page := b.Open(shop).Has("A newer version of its machines is there.").Follow("Renew them").Has("Renew the machines of store", "When they take over")
		if form := page.Form("Renew them"); form.Get("machines") != "2" || form.Get("size") != "small" {
			s.Errorf("the form does not have what is there: %v", form)
		}
		page.Press("Renew them", "machines", "1", "size", "medium").At(shop).Has("store gets new machines.")
		k8sruns.Of(s.Kit).Wait()
		b.Open(shop).Has("Serves", "1 of 1", "Medium").Lacks("A newer version")
	})

	s.Run("deleting it", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		page := b.Open(shop).Follow("Delete store").Has("Port 80 of 203.0.113.10 closes", "The targets and the certificates stay.")
		page.Press("Delete store", "name", "shop").Is(422).Has("This is another name. Nothing was changed.")
		if ofBalancer(s, "store", "deleting_at IS NULL") != "true" {
			s.Error("it goes without its name")
		}
		page.Press("Delete store", "name", "store").At(balancers).Has("store is being deleted.")
		k8sruns.Of(s.Kit).Wait()
		b.Open(shop).Is(404)
		page.Press("Delete store", "name", "store").Is(404)
		b.Open(balancers).Has("There is no load balancer yet").Lacks("store")
		if s.Lab.Guest(9002) != nil || s.Lab.Guest(9003) != nil {
			s.Error("its machines are still there")
		}
	})
}

// TestBalancerStates has each state in words, and work that stopped.
func TestBalancerStates(t *testing.T) {
	s := portaltest.New(t)
	openBalancers(s)
	b := s.As(portaltest.Admin)

	// Its making stops at the first machine, and goes on when somebody says so.
	s.Lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "POST" && strings.HasSuffix(path, "/clone") {
			return &lab.Trouble{Status: 500, Message: "pve1: storage 'disks' is full"}
		}
		return nil
	}
	at := b.Open(newOne).Press("Review it", append([]string{"name", "web", "machines", "1"}, aPort...)...).Press("Make web").Is(200).Address
	k8sruns.Of(s.Kit).Wait()
	page := b.Open(at).Has("Its work stopped", "Its making stopped at “Make its machines”.", "Stopped", "Reserve two private addresses", "Done").Offers("Go on", "Delete web").Withholds("Add a port", "Renew them", "Change of Port 80").Lacks(append([]string{"is full"}, ofProvider...)...)
	b.Open(balancers).Has("Its work stopped", "not known")
	b.Open(at+"/ports/new").Press("Review it", append(slices.Clone(aPort), first("port"), "81")...).Is(409).Has("This load balancer never served")
	s.As(portaltest.Viewer).Open(at).Has("Its work stopped").Withholds("Go on", "Delete web")
	s.As(portaltest.Viewer).Post(at+"/continue", "tenant", "acme").Is(403)
	s.Lab.Trouble = nil
	page.Press("Go on").At(at).Has("The work goes on.")
	k8sruns.Of(s.Kit).Wait()
	b.Open(at).Has("Serves", "1 of 1").Lacks("Its making stopped").Withholds("Go on")
	page.Press("Go on").Is(409).Has("No work on this load balancer has stopped")

	s.Exec(`UPDATE balancers SET checked_at = now() AT TIME ZONE 'UTC'`)
	for state, tt := range map[string]struct {
		problem, says string
		stands        bool
	}{
		"serving":  {"Somebody has changed one of its machines by hand. Renew it.", "Serves", true},
		"degraded": {"One of its two machines does not serve at the moment.", "Serves, but not as it should", true},
		"waiting":  {"The last change is not in yet. The one before it serves.", "Serves, without the last change", true},
		"down":     {"It does not serve at the moment.", "Does not serve", true},
		"unknown":  {"Nobody can see at the moment whether it serves.", "Not known at the moment", true},
	} {
		s.Exec(`UPDATE balancers SET state = '` + state + `', problem = '` + tt.problem + `'`)
		b.Open(at).Has(tt.says, tt.problem).Offers("Add a port", "Delete web")
		b.Open(balancers).Has(tt.says)
	}
	s.Exec(`UPDATE balancers SET state = 'serving', problem = ''`)

	// While somebody works on it, the form can be sent again later.
	form := b.Open(at + "/ports/new")
	s.Exec(`UPDATE k8s_runs SET status = 'running', lock = 'balancer:' || (SELECT id FROM balancers), finished_at = NULL, seen_at = now() + interval '1 hour'`)
	b.Open(at).Has("Is being").Withholds("Add a port", "Delete web")
	form.Press("Review it", append(slices.Clone(aPort), first("port"), "81")...).Is(200).Press("Change web").Is(409).Has("Not possible at the moment", "Work on this load balancer still goes on.").Offers("Try again")
	s.Exec(`UPDATE k8s_runs SET status = 'done', lock = NULL, finished_at = now()`)

	// Rest after an import: all of it can be seen, and nothing changed.
	s.Exec(`UPDATE balancer_platforms SET paused = true`)
	b.Open(balancers).Has("Load balancers rest until the provider has compared them", "web").Withholds("New load balancer")
	b.Open(at+"/delete").Press("Delete web", "name", "web").Is(409).Has("Not possible at the moment", "Load balancers rest").Offers("Try again")
	s.Exec(`UPDATE balancer_platforms SET paused = false`)

	// A cluster that does not answer.
	s.Lab.Trouble = func(string, string, url.Values) *lab.Trouble {
		return &lab.Trouble{Status: 500, Message: "pve1: no quorum"}
	}
	b.Open(at).Is(200).Has("web", "Machine 100").Lacks("pve1")
	s.Lab.Trouble = nil

	// Both machines on one host.
	s.Exec(`UPDATE balancer_platforms SET nodes = '{pve1}'`)
	b.Open(makeBalancer(s, b, "pair")).Has("Both machines are on the same host.")

	// A deletion that stops, and goes on.
	s.Lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "DELETE" && strings.HasPrefix(path, "/nodes/") {
			return &lab.Trouble{Status: 500, Message: "pve1: it is locked"}
		}
		return nil
	}
	b.Open(at+"/delete").Press("Delete web", "name", "web").At(balancers)
	k8sruns.Of(s.Kit).Wait()
	page = b.Open(at).Has("Its work stopped", "Its deletion stopped", "Delete its machines").Offers("Go on deleting web").Withholds("Delete web", "Go on", "Add a port").Lacks("locked", "pve1")
	s.Lab.Trouble = nil
	page.Press("Go on deleting web").Is(200)
	k8sruns.Of(s.Kit).Wait()
	b.Open(at).Is(404)
}

// TestBalancerMeanwhile has two people at the same load balancer. The form of the first one
// knows from which version it was made, whatever happens to it before it is taken.
func TestBalancerMeanwhile(t *testing.T) {
	const changed = "Somebody changed this load balancer meanwhile."
	s := portaltest.New(t)
	openBalancers(s)
	b, other := s.As(portaltest.Admin), s.As(portaltest.OneVDC)
	at := makeBalancer(s, b, "web")
	port := at + "/ports/" + ofBalancer(s, "web", "listeners->0->>'id'")
	// limits is what the other person does: only one network may come in.
	limits := func(network string) {
		s.Helper()
		other.Open(port).Press("Review it", first("who"), "these", first("sources"), network).Is(200).Press("Change web").At(at)
		k8sruns.Of(s.Kit).Wait()
	}
	sources := func(want string) {
		s.Helper()
		if got := ofBalancer(s, "web", "(listeners->0->'sources'->>0)"); got != want {
			s.Errorf("%s may come in, want %s", got, want)
		}
	}

	form := b.Open(at + "/name")
	other.Open(at+"/name").Press("Keep them", "note", "Ask first").At(at)
	page := form.Press("Keep them", "name", "").Is(400).Press("Keep them", "name", "web").Is(409).Has(changed)
	if note := ofBalancer(s, "web", "note"); note != "Ask first" {
		s.Errorf("the note of somebody else is %q now", note)
	}
	// Then the form is about what this person has seen.
	page.Press("Keep them", "name", "").Is(400).Press("Keep them", "name", "web", "note", "Ask Ann").At(at)

	// A mistake first, and then the change.
	form = b.Open(port)
	wrong := form.Press("Review it", first("check.every"), "x").Is(422)
	limits("192.0.2.0/24")
	wrong.Press("Review it", first("check.every"), "7").Is(409).Has(changed, "Now it is “192.0.2.0/24”")
	form.Press("Review it", first("check.every"), "x").Is(409).Has(changed)
	sources("192.0.2.0/24")

	// Back from the second page.
	review := b.Open(port).Press("Review it", first("check.every"), "7").Is(200)
	limits("198.51.100.0/24")
	back := review.Press("Change something").Is(200)
	back.Press("Review it", first("check.every"), "8").Is(409).Has(changed)
	review.Press("Change web").Is(409).Has(changed)
	sources("198.51.100.0/24")

	// The question before a port is closed.
	question := b.Open(port + "/delete")
	limits("203.0.113.0/24")
	question = question.Press("Close port 80").Is(409).Has(changed)
	sources("203.0.113.0/24")
	question.Press("Close port 80").At(at)
	k8sruns.Of(s.Kit).Wait()
	b.Open(at).Has("None is open")
}

// TestBalancerNothing is about a 0 that somebody types. The route takes it for something that
// was left out, and a person means something else with it.
func TestBalancerNothing(t *testing.T) {
	s := portaltest.New(t)
	openBalancers(s)
	b := s.As(portaltest.Admin)
	form := b.Open(makeBalancer(s, b, "web")).Follow("Change of Port 80")
	for field, say := range map[string]string{
		"targets.0.weight": "From 1 to 100. To take a target out, empty its line.",
		"check.every":      "From 2 to 60.", "check.fall": "From 1 to 10.", "check.rise": "From 1 to 10.", "idleSeconds": "From 10 to 86400.",
	} {
		page := form.Press("Review it", first(field), "0").Is(422).Has(say)
		if got := page.Form("Review it").Get(first(field)); got != "0" {
			s.Errorf("%s has %q now", field, got)
		}
	}
	// Nothing at all is the usual value, and 0 connections are as many as there can be.
	form.Press("Review it", first("targets.0.weight"), "", first("check.every"), "", first("check.fall"), "", first("check.rise"), "", first("idleSeconds"), "", first("limit"), "0").Is(422).Has("This is how it is already.")
}

// TestBalancerFirstCertificate is about the one that a browser gets when none has the name it
// asks for. It is the first one, so a change of something else must not turn them round.
func TestBalancerFirstCertificate(t *testing.T) {
	s := portaltest.New(t)
	openBalancers(s)
	b := s.As(portaltest.Admin)
	ids := map[string]string{}
	for _, name := range []string{"zulu", "alpha", "mike"} {
		cert, key := paper(t, time.Now().AddDate(0, 6, 0), name+".example.test")
		b.Open(papers+"/new").Press("Add it", "name", name, "certificate", cert, "privateKey", key).At(papers)
		var id string
		if err := s.Kit.DB.QueryRow(s.Context(), `SELECT id FROM balancer_certificates WHERE name = $1`, name).Scan(&id); err != nil {
			s.Fatal(err)
		}
		ids[name] = id
	}
	at := makeBalancer(s, b, "web", first("port"), "443", first("protocol"), "https", first("certificates"), ids["zulu"])
	port := at + "/ports/" + ofBalancer(s, "web", "listeners->0->>'id'")
	// send presses the button with some more certificates than the page has chosen.
	send := func(more ...string) {
		s.Helper()
		form := b.Open(port).Has("When none fits, it gets the one that was chosen first.", "It answers when no name fits.").Form("Review it")
		var typed []string
		for name, values := range form {
			for _, value := range values {
				typed = append(typed, name, value)
			}
		}
		for _, name := range more {
			typed = append(typed, first("certificates"), ids[name])
		}
		b.Post(port, append(typed, first("check.every"), "9")...).Is(200).Press("Change web").At(at)
		k8sruns.Of(s.Kit).Wait()
	}
	order := func(want ...string) {
		s.Helper()
		var all []string
		for _, name := range want {
			all = append(all, `"`+ids[name]+`"`)
		}
		if got := ofBalancer(s, "web", "(listeners->0->'certificates')"); got != "["+strings.Join(all, ", ")+"]" {
			s.Errorf("the certificates are %s, want %q of %v", got, want, ids)
		}
	}
	send("alpha", "mike")
	order("zulu", "alpha", "mike")
	b.Open(port).Press("Review it", first("idleSeconds"), "70").Is(200).Press("Change web").At(at)
	k8sruns.Of(s.Kit).Wait()
	order("zulu", "alpha", "mike")
}

func TestBalancerCertificates(t *testing.T) {
	s := portaltest.New(t)
	openBalancers(s)
	b := s.As(portaltest.Admin)
	cert, key := paper(t, time.Now().AddDate(0, 6, 0), "www.example.test", "example.test")
	other, otherKey := paper(t, time.Now().AddDate(0, 0, 10), "www.example.test")
	middle := func(pem string) string { return strings.Split(pem, "\n")[1][:40] } // a part of its first line

	form := b.Open(balancers).Follow("Certificates").At(papers).Has("There is no certificate yet").Follow("Add a certificate").Has("no page shows it again")
	form.Press("Add it", "name", "shop", "certificate", cert, "privateKey", otherKey).Is(400).Has("Paste it again").Lacks(middle(key), middle(otherKey))
	// A key in the wrong field comes back in no page, and reaches no route.
	for _, field := range []string{"certificate", "chain", "name"} {
		typed := []string{"name", "shop", "certificate", cert, "privateKey", key}
		page := form.Press("Add it", append(typed, field, cert+key)...).Is(422).Has("There was a private key in this field").Lacks(middle(key))
		if got := page.Form("Add it").Get(field); got != "" {
			s.Errorf("%s still has %q", field, got)
		}
	}
	form.Press("Add it", "name", "shop", "certificate", "nonsense", "privateKey", key).Is(400).Lacks(middle(key))
	page := form.Press("Add it", "name", "shop", "certificate", strings.ReplaceAll(cert, "\n", "\r\n"), "privateKey", strings.ReplaceAll(key, "\n", "\r\n")).At(papers).Has("The certificate shop is there.", "www.example.test and example.test", "Holds", "Nothing").Lacks(middle(key))
	b.Open(papers+"/new").Press("Add it", "name", "shop", "certificate", cert, "privateKey", key).Is(409).Has("There is one of this name already.")

	// A port shows it.
	at := makeBalancer(s, b, "web", first("port"), "443", first("protocol"), "https")
	b.Open(at).Has("HTTPS, for everybody.", "shop for www.example.test and example.test", "Holds")
	page = b.Open(papers).Has("web").Withholds("Delete of shop")
	id := regexp.MustCompile(papers + `/([0-9a-f-]{36})`).FindStringSubmatch(page.HTML)[1]
	b.Open(papers + "/" + id + "/delete").Press("Delete shop").Is(409).Has("This certificate is still used by web.")

	// Another one in its place, which ends soon.
	form = page.Follow("Change of shop").Has("It goes to web at once.").Lacks(middle(key))
	form.Press("Change it").Is(422).Has("This is how it is already.")
	form.Press("Change it", "certificate", other).Is(400).Lacks(middle(key))
	form.Press("Change it", "name", "store", "certificate", other, "privateKey", otherKey).At(papers).Has("The certificate store is changed.", "web gets the new one now.", "Ends soon").Lacks(middle(otherKey))
	k8sruns.Of(s.Kit).Wait()
	b.Open(at).Has("Serves", "store for www.example.test", "Ends soon")

	for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
		s.As(who).Open(papers).Is(200).Has("store").Withholds("Add a certificate", "Change of store")
		s.As(who).Open(papers + "/" + id).Is(403)
		s.As(who).Post(papers+"/"+id+"/delete", "tenant", "acme").Is(403)
	}
	s.As(portaltest.Neighbor).Open(papers + "/" + id).Is(404)
	b.Open(papers + "/nothing").Is(404).Follow("Certificates").At(papers)

	// Unused, it goes.
	b.Open(at).Follow("Close of Port 443").Press("Close port 443").At(at)
	k8sruns.Of(s.Kit).Wait()
	b.Open(at).Has("None is open, so nobody reaches anything through it.")
	b.Open(papers).Follow("Delete of store").Has("keep your own copy").Press("Delete store").At(papers).Has("The certificate store is deleted.", "There is no certificate yet")
	if s.Logged(middle(key)) != 0 || s.Logged(middle(otherKey)) != 0 {
		s.Error("a key is in the log")
	}
}

// TestBalancerCosts is about prices: only for who sees costs, before anything is made.
func TestBalancerCosts(t *testing.T) {
	s := portaltest.New(t)
	openBalancers(s)
	s.Exec(`INSERT INTO meter_prices (meter, vdc_id, price, monthly, updated_at) VALUES ('balancer', '', 0.01, false, now()), ('public-ip', '', 0.002, false, now())`)
	b := s.As(portaltest.Admin)
	b.Open(newOne).Lacks("a month")
	showsCosts(s, "acme", thisMonth(), "")
	b.Open(newOne).Has("€7.30 a month", "€29.20 a month", "€1.46 a month").
		Press("Review it", append([]string{"name", "web", "size", "medium"}, aPort...)...).Has("€29.20 a month from the moment it serves, and €1.46 a month for the public address from now on.")
}

// TestBalancerAtHeldAddress takes an address that the virtual datacenter has already. It is
// chosen by itself when nothing is left of the pool, and stays theirs after a deletion.
func TestBalancerAtHeldAddress(t *testing.T) {
	s := portaltest.New(t)
	openBalancers(s)
	s.Exec(`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, note, taken_at, busy) VALUES ('kept', '203.0.113.30', 'main', 'Main', 'production', 'Production', 'acme', 'Acme GmbH', 'BC:24:11:00:0A:01', 'for the old shop', now(), true)`)
	b := s.As(portaltest.Admin)
	b.Open(newOne).Has("203.0.113.30", "Its note: for the old shop.")
	s.Exec(`UPDATE public_ip_grants SET most = 1`)
	b.Open(newOne).Has("You have as many as you may have, which is 1.").Press("Review it", append([]string{"name", "web"}, aPort...)...).Is(200).Has("203.0.113.30, which the virtual datacenter has already")
	at := makeBalancer(s, b, "web")
	b.Open(at).Has("203.0.113.30").Follow("Delete web").Press("Delete web", "name", "web").At(balancers)
	k8sruns.Of(s.Kit).Wait()
	b.Open(newOne).Has("203.0.113.30")
	makeBalancer(s, b, "again")

	// The provider took its pool away meanwhile.
	s.Exec(`UPDATE public_ips SET owner_kind = '', owner_id = '', pool_id = 'gone' WHERE id = 'kept'`, `DELETE FROM balancers`)
	if got := b.Open(newOne).Press("Review it", append([]string{"name", "third", "address", "address kept"}, aPort...)...).Has("This address cannot be used any more.").Form("Review it"); got.Get("name") != "third" {
		s.Errorf("the form is lost: %v", got)
	}
}
