package portal_test

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/blank"
	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

const (
	newMachine = "/portal/machines/new"
	fromBlank  = newMachine + "/production/blank"
	annsKey    = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEmRXg19S0AuMBfQELwcDoPKxseX1sFuZjQP4yaGk6ah ann@laptop"
	annsPrint  = "SHA256:fTADS8w3KmPyvKZ4GrxDksE59bZlIzP54DlXxU9VgTM"
)

// makings are the machines that Proxmox was asked to make: how often, and what
// goes wrong with the next ones.
type makings struct {
	asked   atomic.Int32
	trouble atomic.Pointer[lab.Trouble]
	others  sync.Map // by the call, such as "PUT /nodes/pve1/qemu/102/config"
}

// fails lets another call fail until the part of the test is over.
func (m *makings) fails(s *portaltest.Stage, call string, t lab.Trouble) {
	m.others.Store(call, &t)
	s.Cleanup(func() { m.others.Delete(call) })
}

// newStage has a library of images on the cluster, an image and a blueprint that
// the provider gives to everybody, and one of each that it gives to nobody.
func newStage(t *testing.T) (*portaltest.Stage, *makings) {
	s, m := portaltest.New(t), &makings{}
	s.Lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if t, ok := m.others.Load(method + " " + path); ok {
			return t.(*lab.Trouble)
		}
		if method != "POST" || path != "/nodes/pve1/qemu" {
			return nil
		}
		m.asked.Add(1)
		return m.trouble.Load()
	}
	s.Lab.Library("files", "import/shop.qcow2", "iso/debian.iso", "iso/custom-beta-secret.iso")
	s.Exec(`INSERT INTO custom_images (id, tenant_id, slug, name, format, source_type, volume_id, source_connection_id, source_node, recommended_cores, recommended_memory, default_disk_size, is_shared, updated_at) VALUES
			('shop', 'default', 'custom-shop', 'Shop system', 'qcow2', 'volume', 'files:import/shop.qcow2', 'lab', 'pve1', 3, 3072, '30G', true, now()),
			('far', 'default', 'custom-far', 'Only on Far', 'qcow2', 'volume', 'files:import/far.qcow2', 'far', 'far1', 1, 1024, '10G', true, now()),
			('none', 'default', 'custom-none', 'Given to nobody', 'qcow2', 'volume', 'files:import/shop.qcow2', 'lab', 'pve1', 1, 1024, '10G', false, now())`,
		`INSERT INTO blueprints (id, tenant_id, name, description, image_slug, hardware, cloud_init, is_shared, updated_at) VALUES
			('web', 'default', 'Web server', 'With the settings of the shop.', 'custom-shop', '{"cores": 1, "sockets": 2, "memory": 1536, "diskSize": "12G", "networkBridge": "vmbr0", "vlanTag": 7, "ostype": "l26", "agent": true, "bios": "ovmf", "machine": "q35"}',
				'{"ciuser": "deploy", "sshKeys": "`+annsKey+`", "ipconfig0": "ip=192.0.2.1/24", "searchdomain": "shop.example.test"}', true, now()),
			('bare', 'default', 'Bare', NULL, 'custom-shop', '{}', NULL, true, now()),
			('hidden', 'default', 'Hidden blueprint', NULL, 'custom-shop', '{}', NULL, false, now())`,
		`INSERT INTO vdc_iso_libraries (id, vdc_id, storage_id, allow_uploads) VALUES ('files', 'production', 'files', false)`,
		`UPDATE vdc_subnets SET dns_servers = '192.0.2.53, 192.0.2.54' WHERE id = 'front'`)
	return s, m
}

// allowsBlank switches machines without an image on or off.
func allowsBlank(s *portaltest.Stage, on bool) {
	s.Helper()
	s.Exec(fmt.Sprintf(`UPDATE vdcs SET allow_blank_vms = %t WHERE id = 'production'`, on))
}

// ready follows the page of a new machine until it is done.
func ready(s *portaltest.Stage, p *portaltest.Page) *portaltest.Page {
	s.Helper()
	for range 200 {
		if !strings.Contains(p.Text, "is being made") {
			return p
		}
		time.Sleep(50 * time.Millisecond)
		p = p.Follow("Look again")
	}
	s.Fatalf("it does not end: %s", p)
	return nil
}

// walled waits until a machine is held to its own addresses, because that goes on
// after the answer.
func walled(s *portaltest.Stage, vmid int) {
	s.Helper()
	for range 200 {
		if s.Count(fmt.Sprintf(`SELECT count(*) FROM guest_walls WHERE connection_id = 'lab' AND vmid = %d AND state = 'held'`, vmid)) == 1 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.Fatalf("machine %d got no wall", vmid)
}

// config is the configuration of a machine, as Proxmox has it.
func config(s *portaltest.Stage, vmid int, want map[string]string) {
	s.Helper()
	g := s.Lab.Guest(vmid)
	if g == nil {
		s.Fatalf("there is no machine %d, only %v", vmid, s.Lab.Numbers())
	}
	for key, text := range want {
		got := ""
		if v := g.Config[key]; v != nil {
			got = fmt.Sprint(v)
		}
		if text == "" && got != "" || !strings.Contains(got, text) {
			s.Errorf("%s of machine %d is %q, want %q", key, vmid, got, text)
		}
	}
}

func TestNewMachine(t *testing.T) {
	s, making := newStage(t)

	s.Run("from an image", func(s *portaltest.Stage) {
		admin := s.As(portaltest.Admin)
		page := admin.Open(newMachine).Is(200).Has("New machine", "In Production, from an image", "Shop system", "3 cores, 3 GiB", "Ubuntu 26.04 LTS", "More images",
			"27 cores, 59.5 GiB of memory, 3.9 TiB of storage and 17 machines are left", "Front", "10.20.0.0/24").
			Lacks("Only on Far", "Given to nobody", "Hidden", "Without an image", "pve1")
		if f := page.Form("Review it"); f.Get("image") != "custom-shop" || f.Get("size") != "recommended" || f.Get("network") != "front" {
			s.Errorf("chosen before anybody chose: %v", f)
		}

		// What cannot be right is said at its field, and the rest stays as typed.
		page = page.Press("Review it", "image", "custom-shop", "name", "web 02", "size", "own", "cores", "0", "memory", "much", "disk", "-1", "user", "Ann Example", "keys", annsKey+"\nnonsense").
			Is(422).Has("Shop system", "This cannot be the name of a machine.", "A whole number from 1 to 128", "In GiB, such as 4 or 0.5", "A whole number of GiB", "Small letters", "Line 2 was no public key, so it is gone").
			Lacks("Make web 02", "nonsense")
		if f := page.Form("Review it"); f.Get("image") != "custom-shop" || f.Get("name") != "web 02" || f.Get("size") != "own" || f.Get("keys") != annsKey {
			s.Errorf("what was typed is gone: %v", f)
		}
		page = page.Press("Review it", "name", "web-02", "size", "recommended", "disk", "", "user", "", "keys", "").Is(422).Has("Nobody could sign in")

		// The second page says all of it, but no host and no password.
		page = page.Press("Review it", "keys", "\r\n"+annsKey+"\r\n", "password", "correct horse").Is(200).
			Has("Make web-02?", "Shop system", "3 cores", "3 GiB", "30 GiB", "Front", "10.20.0.0/24", "a free address", annsPrint, "ann@laptop", "Set. It is not shown again.", "It starts when it is ready",
				"8 of 32 cores", "7.5 of 64 GiB", "74 GiB of 4 TiB", "4 of 20").
			Lacks("pve1", "correct horse", "disks")
		if s.Lab.Changes(); s.Count(`SELECT count(*) FROM deployments`) != 0 {
			s.Error("the second page made something")
		}

		// Whoever changes their mind finds the first page as it was.
		again := page.Press("Change something").Is(200).Has("Shop system")
		if f := again.Form("Review it"); f.Get("image") != "custom-shop" || f.Get("name") != "web-02" || strings.TrimSpace(f.Get("keys")) != annsKey || f.Get("password") != "" {
			s.Errorf("the first page has %v", f)
		}

		wait := make(chan struct{})
		making.trouble.Store(&lab.Trouble{Until: wait})
		page = page.Press("Make web-02").Is(200).Has("web-02 is being made", "It goes on, also when you leave this page.", "Fetch the image", "Make the machine", "Set it up").
			Lacks("Open web-02", "Failed")
		// The script reads this page again until the machine is there, and no longer.
		if live := admin.Refresh(page.Address).HTML; !strings.Contains(live, `<div id="made" data-live="3">`) {
			s.Errorf("nothing keeps the page fresh: %s", live)
		}
		making.trouble.Store(nil)
		close(wait)
		if !strings.HasPrefix(page.Address, newMachine+"/made/") {
			s.Errorf("it led to %s", page.Address)
		}
		page = ready(s, page).Has("web-02 is ready", "10.20.0.2").Lacks("pve1", "correct horse")
		if live := admin.Refresh(page.Address).HTML; !strings.Contains(live, `<div id="made">`) || strings.Contains(live, "data-live") {
			s.Errorf("the page is read again although nothing changes any more: %s", live)
		}
		config(s, 103, map[string]string{"name": "web-02", "cores": "3", "sockets": "1", "memory": "3072", "scsi0": "size=30G", "net0": "bridge=front", "cpu": "x86-64-v2-AES",
			"cipassword": "correct horse", "sshkeys": "ann%40laptop", "ipconfig0": "ip=10.20.0.2/24,gw=10.20.0.1", "nameserver": "192.0.2.53 192.0.2.54", "ciuser": "", "agent": "1"})
		if g := s.Lab.Guest(103); g.Pool != portaltest.Production || g.Status != "running" {
			s.Errorf("the machine is %+v", g)
		}
		if page.Follow("Open web-02").Address != "/portal/machines/lab/qemu/103" {
			s.Error("it leads elsewhere")
		}
		if s.Count(`SELECT count(*) FROM audit_logs WHERE category = 'templates' AND user_id = 'admin' AND tenant_id = 'acme'`) == 0 {
			s.Error("nobody wrote it down")
		}
		if s.Count(`SELECT count(*) FROM deployments WHERE config::text LIKE '%correct horse%'`) != 0 {
			s.Error("the password is stored")
		}
		// By now a machine of another tenant may have the number. Its address is none of
		// the business of whoever has the old page.
		s.Lab.Change(103, func(g *lab.Guest) { g.Pool = portaltest.Beta })
		admin.Open(page.Address).Has("web-02 is ready").Lacks("10.20.0.2", "ssh ")
		s.Lab.Change(103, func(g *lab.Guest) { g.Pool = portaltest.Production })
	})

	s.Run("another size", func(s *portaltest.Stage) {
		page := s.As(portaltest.Admin).Open(newMachine).Press("Review it", "image", "custom-shop", "name", "small", "size", "own", "cores", "1", "memory", "0.5", "disk", "8", "user", "ann", "keys", annsKey).
			Is(200).Has("1 core", "512 MiB", "8 GiB", "ann", "The image recommends 30 GiB")
		ready(s, page.Press("Make small")).Has("small is ready", "ssh ann@")
		config(s, 104, map[string]string{"cores": "1", "memory": "512", "scsi0": "size=8G", "ciuser": "ann"})
	})

	s.Run("from a blueprint", func(s *portaltest.Stage) {
		page := s.As(portaltest.Admin).Open(newMachine).Follow("From a blueprint").Is(200).
			Has("Web server", "With the settings of the shop.", "2 cores, 1.5 GiB", "user deploy", "1 key").Lacks("Hidden blueprint")
		page.Press("Review it", "blueprint", "bare", "name", "bare").Is(422).Has("Nobody could sign in")
		page = page.Press("Review it", "blueprint", "web", "name", "web-03").Is(200).
			Has("Make web-03?", "Web server", "Shop system", "2 cores", "1.5 GiB", "12 GiB", "deploy", "ann@laptop", "Front").Lacks("vmbr0", "192.0.2.1")
		ready(s, page.Press("Make web-03")).Has("web-03 is ready")
		config(s, 105, map[string]string{"cores": "1", "sockets": "2", "memory": "1536", "scsi0": "size=12G", "bios": "ovmf", "machine": "q35", "net0": "bridge=front", "ciuser": "deploy",
			"sshkeys": "ann%40laptop", "searchdomain": "shop.example.test", "ipconfig0": "ip=10.20.0."})
		if card := fmt.Sprint(s.Lab.Guest(105).Config["net0"]); strings.Contains(card, "tag=") {
			s.Errorf("the card has the VLAN of another network: %s", card)
		}
	})

	s.Run("without an image", func(s *portaltest.Stage) {
		admin := s.As(portaltest.Admin)
		allowsBlank(s, false)
		admin.Open(newMachine).Lacks("Without an image")
		admin.Open(fromBlank).Is(403).Has("Your provider allows no machines without an image here").Lacks("Review it")

		allowsBlank(s, true)
		page := admin.Open(newMachine).Follow("Without an image").Is(200).Has("debian.iso", "None", "Windows").Lacks("custom-beta-secret", "SSH", "pve1")
		page = page.Press("Review it", "name", "empty-01", "disc", "files:iso/debian.iso").Is(200).
			Has("Make empty-01?", "2 cores", "4 GiB", "32 GiB", "debian.iso", "Front. A free address of 10.20.0.0/24 is reserved, and you see it next.", "It starts from the disc").Lacks("pve1")
		// The provider decides, also between the two pages.
		allowsBlank(s, false)
		page.Press("Make empty-01").Is(403).Has("This vDC does not allow blank VMs")
		allowsBlank(s, true)

		page.Press("Make empty-01").At("/portal/machines").Has("empty-01 is being made.", "It has the number 106 and is in the list in a moment.", "/24, with the gateway 10.20.0.1 and the name servers 192.0.2.53 and 192.0.2.54. Type them in")
		// The line shows once, and an installation takes longer. So the page of the machine
		// says it for good, also to who may not make one.
		const itsPage = "/portal/machines/lab/qemu/"
		for _, who := range []string{portaltest.Admin, portaltest.Operator, portaltest.Viewer} {
			s.As(who).Open(itsPage+"106").Is(200).Has("Network Front", "Address 10.20.0.", "/24", "Gateway 10.20.0.1", "Name servers 192.0.2.53 192.0.2.54")
			s.As(who).Open(itsPage + "100").Is(200).Has("Stars of web-01.").Lacks("Gateway")
		}
		s.As(portaltest.OneVDC).Open(itsPage + "106").Is(200).Lacks("Gateway")
		s.Lab.Change(106, func(g *lab.Guest) { g.Pool = portaltest.Beta })
		admin.Open(itsPage+"106").Is(404).Lacks("Gateway", "10.20.0.")
		s.Lab.Change(106, func(g *lab.Guest) { g.Pool = portaltest.Production })
		want := blank.Plan{Kind: "qemu", Name: "empty-01", Cores: 2, Memory: 4096, Disk: 32, Storage: "disks", Source: "files:iso/debian.iso", Bridge: "front"}.Settings()
		for key, v := range want {
			switch got := fmt.Sprint(s.Lab.Guest(106).Config[key]); key {
			case "scsi0", "net0", "ide2":
				if got == "<nil>" {
					s.Errorf("%s is missing", key)
				}
			default:
				if got != fmt.Sprint(v) {
					s.Errorf("%s is %s, and the app makes it %v", key, got, v)
				}
			}
		}
		if g := s.Lab.Guest(106); g.Status != "running" || g.Pool != portaltest.Production {
			s.Errorf("the machine is %+v", g)
		}

		// Windows needs more, and a machine without a disc and a network has nothing
		// to start.
		page = admin.Open(fromBlank).Press("Review it", "name", "desk", "windows", "yes", "disc", "", "network", "").Is(200).Has("Windows", "No network", "It stays off")
		page.Press("Make desk").At("/portal/machines").Has("desk is being made.", "number 107").Lacks("Its address")
		config(s, 107, map[string]string{"sata0": "size=32G", "bios": "ovmf", "tpmstate0": "disks:", "net0": "", "ide2": ""})
		if g := s.Lab.Guest(107); g.Status != "stopped" {
			s.Errorf("the machine is %+v", g)
		}
	})

	// The provider can allow only some processors. Then the server chooses one of them,
	// and the usual one that the app names would be refused.
	s.Run("only some processors", func(s *portaltest.Stage) {
		admin := s.As(portaltest.Admin)
		s.Exec(`UPDATE vdcs SET cpu_model_mode = 'selected', cpu_allowed_models = '{kvm64}' WHERE id = 'production'`)
		for _, start := range []struct{ at, name string }{{fromBlank, "old-blank"}, {newMachine, "old-image"}} {
			next, typed := s.Lab.Next(), []string{"name", start.name}
			if start.at == newMachine {
				typed = append(typed, "image", "custom-shop", "keys", annsKey)
			}
			page := admin.Open(start.at).Press("Review it", typed...).Is(200).Press("Make " + start.name)
			if start.at == newMachine {
				ready(s, page).Has("is ready")
			}
			config(s, next, map[string]string{"name": start.name, "cpu": "kvm64"})
			walled(s, next)
			s.Lab.Drop(next)
		}
		s.Exec(`UPDATE vdcs SET cpu_model_mode = 'unrestricted', cpu_allowed_models = '{}' WHERE id = 'production'`)
	})

	// What a provider can offer besides: a disc as an image, a system that starts only
	// with the settings of its template, storages with limits, and shared networks.
	s.Run("other images, storages and networks", func(s *portaltest.Stage) {
		s.Lab.Put(9000, lab.Guest{Kind: "qemu", Config: map[string]any{"name": "golden", "bios": "ovmf", "machine": "pc-q35-9.0", "ostype": "l26", "sata0": "files:9000/vm-9000-disk-0.qcow2,size=2G"}})
		s.Lab.Library("files", "import/shop.qcow2", "iso/debian.iso", "iso/setup.iso", "9000/vm-9000-disk-0.qcow2")
		s.Exec(`INSERT INTO custom_images (id, tenant_id, slug, name, format, source_type, volume_id, source_connection_id, source_node, ostype, is_shared, updated_at) VALUES
				('setup', 'default', 'custom-setup', 'Setup disc', 'iso', 'volume', 'files:iso/setup.iso', 'lab', 'pve1', 'win11', true, now()),
				('isourl', 'default', 'custom-isourl', 'Disc from an address', 'iso', 'url', 'files:iso/setup.iso', NULL, NULL, 'l26', true, now()),
				('ownurl', 'acme', 'custom-ownurl', 'Own from an address', 'qcow2', 'url', NULL, NULL, NULL, 'l26', false, now()),
				('own', 'acme', 'custom-own', 'Own from a storage', 'qcow2', 'volume', 'files:import/shop.qcow2', 'lab', 'pve1', 'l26', false, now()),
				('golden', 'default', 'custom-golden', 'Golden', 'qcow2', 'volume', 'files:9000/vm-9000-disk-0.qcow2', 'lab', 'pve1', 'l26', true, now())`,
			`INSERT INTO storage_policies (id, connection_id, name, storage_id, updated_at) VALUES ('fast', 'lab', 'Fast', 'quick', now())`,
			`INSERT INTO vdc_storage_policies (id, vdc_id, policy_id, quota_mb) VALUES ('fast', 'production', 'fast', 20480)`,
			`INSERT INTO vdc_shared_bridges (id, vdc_id, bridge, label) VALUES ('office', 'production', 'vmbr9', 'Office')`)
		admin := s.As(portaltest.Admin)
		page := admin.Open(newMachine).Has("Setup disc", "You install the system yourself", "Golden", "Where its disk goes", "Fast", "20 GiB left", "Office", "asks there for an address", "Own from a storage", "Your own image.").Lacks("Disc from an address", "Own from an address")
		if f := page.Form("Review it"); f.Get("image") == "custom-setup" || f.Get("storage") != "disks" || strings.Contains(page.Text, "vmbr9") {
			s.Errorf("chosen before anybody chose: %v", f)
		}
		next := s.Lab.Next()

		disc := page.Press("Review it", "image", "custom-setup", "name", "by-hand", "storage", "disks").Is(200).
			Has("Make by-hand?", "Setup disc", "Address", "/24, with the gateway 10.20.0.1 and the name servers 192.0.2.53 and 192.0.2.54. Type them in", "It stays off").Lacks("SSH keys", "User")
		ready(s, disc.Press("Make by-hand")).Has("by-hand is ready", "Address 10.20.0.", "/24", "Gateway 10.20.0.1", "Name servers 192.0.2.53 192.0.2.54", "Type this in").Lacks("ssh ", "Sign in", "first start")
		config(s, next, map[string]string{"ide2": "files:iso/setup.iso", "bios": "ovmf", "sata0": "disks:", "net0": "e1000e"})
		if g := s.Lab.Guest(next); g.Status != "stopped" {
			s.Errorf("the machine is %+v", g)
		}

		golden := admin.Open(newMachine).Press("Review it", "image", "custom-golden", "name", "copy", "storage", "disks", "network", "vmbr9", "keys", annsKey).Is(200).Has("Office. It asks there for an address.")
		ready(s, golden.Press("Make copy")).Has("copy is ready").Lacks("Reach it")
		config(s, next+1, map[string]string{"bios": "ovmf", "machine": "q35", "sata0": "size=20G", "net0": "bridge=vmbr9", "ipconfig0": "ip=dhcp"})

		page.Press("Review it", "image", "custom-shop", "name", "x", "storage", "quick", "disk", "30", "keys", annsKey).Is(200).Has("30 GiB on Fast", "This is more than you have left", "Fast: 20 GiB")
		s.Lab.Drop(next)
		s.Lab.Drop(next + 1)
		s.Exec(`DELETE FROM vdc_storage_policies`, `DELETE FROM vdc_shared_bridges`)
	})

	s.Run("over the limit", func(s *portaltest.Stage) {
		admin := s.As(portaltest.Admin)
		page := admin.Open(newMachine).Press("Review it", "image", "custom-shop", "name", "large", "size", "own", "cores", "40", "memory", "8", "keys", annsKey).
			Is(200).Has("This is more than you have left", "cores")
		before := s.Lab.Numbers()
		page = page.Press("Make large").Is(409).Has("Make large?", "This is more than you may have. Processors: 15 of 32 are used, and this takes 40 more. Take less, or ask the provider for more.").Lacks("more than you have left")
		if !slices.Equal(s.Lab.Numbers(), before) {
			s.Errorf("a machine was made: %v", s.Lab.Numbers())
		}
		page.Press("Change something").Press("Review it", "cores", "1").Is(200).Lacks("more than you have left")
		s.Exec(`UPDATE vdc_quotas SET max_vms = 8 WHERE vdc_id = 'production'`, `DELETE FROM vdc_usage_cache`) // it is counted every 15 seconds
		admin.Open(newMachine).Has("You have all 8 machines you may have")
		s.Exec(`UPDATE vdc_quotas SET max_vms = 20 WHERE vdc_id = 'production'`)
	})

	s.Run("no host can take it", func(s *portaltest.Stage) {
		admin := s.As(portaltest.Admin)
		first := admin.Open(newMachine)
		send := func(p *portaltest.Page) *portaltest.Page {
			return p.Press("Review it", "image", "custom-shop", "name", "late", "keys", annsKey)
		}
		second := send(first).Is(200)
		s.Exec(`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('gone', 'production', 'gone')`, `DELETE FROM vdc_nodes WHERE id = 'production'`)
		page := send(first).Is(503).Has("No host can take a new machine right now.").Lacks("pve1", "gone")
		if f := page.Form("Review it"); f.Get("name") != "late" || f.Get("keys") != annsKey {
			s.Errorf("what was typed is gone: %v", f)
		}
		second.Press("Make late").Is(403)
		s.Exec(`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('production', 'production', 'pve1')`, `DELETE FROM vdc_nodes WHERE id = 'gone'`)
		page.Press("Review it").Is(200).Has("Make late?")
	})

	s.Run("a number that is gone", func(s *portaltest.Stage) {
		admin := s.As(portaltest.Admin)
		for i, kind := range []string{"qemu", "lxc"} {
			next := s.Lab.Next()
			number := func(n int) string { return "Number " + strconv.Itoa(next+n) }
			soon, too := fmt.Sprintf("soon-%d", i), fmt.Sprintf("soon-too-%d", i)
			image := admin.Open(newMachine).Press("Review it", "image", "custom-shop", "name", soon, "keys", annsKey).Is(200).Has(number(0))
			empty := admin.Open(fromBlank).Press("Review it", "name", too).Is(200).Has(number(0))
			s.Lab.Put(next, lab.Guest{Kind: kind, Config: map[string]any{"name": "of somebody else"}})

			const says = "Somebody took the number of the new machine meanwhile."
			image = image.Press("Make "+soon).Is(409).Has("Make "+soon+"?", says, number(1)).Lacks("of somebody else", number(0))
			ready(s, image.Press("Make "+soon)).Has(soon + " is ready")
			empty = empty.Press("Make "+too).Is(500).Has("Make "+too+"?", says, number(2)).Lacks("pve1", number(0))
			empty.Press("Make " + too).At("/portal/machines").Has(fmt.Sprintf("number %d", next+2))
			config(s, next+1, map[string]string{"name": soon})
			config(s, next+2, map[string]string{"name": too})
			if g := s.Lab.Guest(next); g.Kind != kind || g.Config["name"] != "of somebody else" {
				s.Errorf("the guest of somebody else is %+v", g)
			}
		}
	})

	s.Run("who may", func(s *portaltest.Stage) {
		for who, says := range map[string]string{
			portaltest.Operator: "An administrator of Acme GmbH can give it to you",
			portaltest.Viewer:   "An administrator of Acme GmbH can give it to you",
			portaltest.OneVDC:   "You hold it for Production only",
		} {
			b := s.As(who)
			for _, address := range []string{newMachine, newMachine + "/production/blueprint", fromBlank} {
				b.Open(address).Is(403).Has("Your role does not allow this", says).Lacks("Review it", "Shop system")
			}
			b.Post(newMachine+"/production/image", "tenant", "acme", "image", "custom-shop", "name", "mine", "keys", annsKey).Is(403)
		}
		admin := s.As(portaltest.Admin)
		admin.Open(newMachine + "/beta/image").Is(404)
		admin.Open(newMachine + "/production/nonsense").Is(404)
		admin.Post(newMachine+"/production/nonsense", "tenant", "acme", "image", "custom-shop", "name", "x", "size", "recommended", "network", "front", "keys", annsKey).Is(404)
		s.As(portaltest.Owner).Open(newMachine).At("/portal")

		// What belongs to others cannot be named either.
		for field, value := range map[string]string{"image": "custom-none", "network": "hidden"} {
			admin.Open(newMachine).Press("Review it", "image", "custom-shop", "name", "x", "keys", annsKey)
			form := []string{"tenant", "acme", "image", "custom-shop", "name", "x", "size", "recommended", "network", "front", "keys", annsKey}
			form[slices.Index(form, field)+1] = value
			admin.Post(newMachine+"/production/image", form...).Is(422).Has("not there any more").Lacks("Make x?")
		}
		admin.Post(fromBlank, "tenant", "acme", "name", "x", "size", "small", "disk", "8", "network", "front", "disc", "files:iso/custom-beta-secret.iso").Is(422).Has("not there any more")
		s.As(portaltest.Neighbor).Open(newMachine).Is(200).Has("In Secret plans,", "Hidden", "10.20.2.0/24").Lacks("Production", "10.20.0.0")

		// A role of one's own that makes machines and does not start them, only on the
		// connection.
		s.Exec(`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('maker', 'Maker', now(), now())`,
			`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'maker', id FROM rbac_permissions WHERE name = 'vm.create'`)
		s.Person("maker", "acme", "role_tenant_viewer")
		s.Give("maker", "acme", "maker", "connection", "lab")
		next := s.Lab.Next()
		off := s.As("maker").Open(newMachine).Press("Review it", "image", "custom-shop", "name", "off", "keys", annsKey).Is(200).Has("It stays off, because your role does not let you start it.")
		ready(s, off.Press("Make off")).Has("off is ready")
		if g := s.Lab.Guest(next); g == nil || g.Status != "stopped" {
			s.Errorf("the machine is %+v", g)
		}

		// Another tab may open another virtual datacenter meanwhile.
		page := admin.Open(newMachine)
		admin.Open("/portal").Press("Go", "vdc", portaltest.Staging)
		page.Press("Review it", "image", "custom-shop", "name", "x", "keys", annsKey).Is(200).Has("Make x?", "Front, with").Lacks("Back,", "10.20.1.0")
	})

	s.Run("nothing to put it on", func(s *portaltest.Stage) {
		admin := s.As(portaltest.Admin)
		s.Exec(`DELETE FROM vdc_subnets WHERE id = 'back'`, `DELETE FROM vdc_vnets WHERE id = 'back'`)
		admin.Open(newMachine + "/staging/image").Is(200).Has("There is no network in Staging yet").Lacks("Review it")
	})
}

// TestPrivateKey pastes the wrong half of a key. It never comes back in a page,
// whatever else is wrong and whatever the machine starts with.
func TestPrivateKey(t *testing.T) {
	const secret = "c2VjcmV0c2VjcmV0"
	s, _ := newStage(t)
	allowsBlank(s, true)
	s.Lab.Library("files", "import/shop.qcow2", "iso/debian.iso")
	s.Exec(`INSERT INTO custom_images (id, tenant_id, slug, name, format, source_type, volume_id, source_connection_id, source_node, is_shared, updated_at) VALUES
		('setup', 'default', 'custom-setup', 'Setup disc', 'iso', 'volume', 'files:iso/debian.iso', 'lab', 'pve1', true, now())`)
	keys := map[string]string{
		"of OpenSSH":      "-----BEGIN OPENSSH PRIVATE KEY-----\n" + secret + "\n-----END OPENSSH PRIVATE KEY-----",
		"of PuTTY":        "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: ann\nPublic-Lines: 1\nAAAA\nPrivate-Lines: 1\n" + secret + "\nPrivate-MAC: 00",
		"the end of one":  "Private-Lines: 1\n" + secret,
		"after a public":  annsKey + "\n-----BEGIN RSA PRIVATE KEY-----\n" + secret,
		"in its comment":  annsKey + " -----BEGIN OPENSSH PRIVATE KEY----- " + secret,
		"without a frame": secret,
	}
	s.Exec(`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('gone', 'production', 'gone')`)
	host := func(there bool) {
		s.Exec(`DELETE FROM vdc_nodes WHERE id = 'production'`)
		if there {
			s.Exec(`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('production', 'production', 'pve1')`)
		}
	}
	for kind, private := range keys {
		s.Run(kind, func(s *portaltest.Stage) {
			admin := s.As(portaltest.Admin)
			says := "This is a private key."
			if kind == "without a frame" {
				says = "Line 1 was no public key"
			}
			send := func(from string, values ...string) *portaltest.Page {
				if !slices.Contains(values, "name") {
					values = append(values, "name", "web-02")
				}
				if !slices.Contains(values, "size") {
					values = append(values, "size", "recommended")
				}
				return admin.Post(newMachine+"/production/"+from, append(values, "tenant", "acme", "network", "front", "keys", private)...).Lacks(secret, "Private-Lines")
			}
			host(true)
			page := send("image", "image", "custom-shop").Is(422).Has(says)
			if got, want := page.Form("Review it").Get("keys"), map[string]string{"after a public": annsKey}[kind]; got != want {
				s.Errorf("the page has the keys %q, want %q", got, want)
			}
			send("image", "image", "custom-gone").Is(422)
			send("image", "image", "custom-setup", "name", "web 02").Is(422)
			send("blueprint", "blueprint", "web").Is(422).Has(says)
			send("blueprint", "blueprint", "gone").Is(422)
			send("blank", "size", "small", "name", "web 02").Is(422)
			send("nonsense")
			send("image", "image", "custom-shop", "change", "yes")
			admin.Post(newMachine+"/production/image", "tenant", "beta", "keys", private).Lacks(secret)
			host(false)
			send("image", "image", "custom-shop")
			send("blank", "size", "small").Is(503)
			host(true)
		})
	}
}

// TestNumberOfNewMachine makes machines while others are being made. Each gets a
// number of its own, also when its image takes long.
func TestNumberOfNewMachine(t *testing.T) {
	s, making := newStage(t)
	allowsBlank(s, true)
	s.Exec(`INSERT INTO custom_images (id, tenant_id, slug, name, format, source_type, download_url, is_shared, updated_at) VALUES
		('slow', 'default', 'custom-slow', 'Slow system', 'qcow2', 'url', 'https://images.example.test/slow.qcow2', true, now())`,
		`INSERT INTO vdc_iso_libraries (id, vdc_id, storage_id, allow_uploads) VALUES ('theirs', 'beta', 'files', false)`)
	review := func(who, name string) *portaltest.Page {
		return s.As(who).Open(newMachine).Press("Review it", "image", "custom-slow", "name", name, "keys", annsKey).Is(200)
	}
	wait := make(chan struct{})
	making.fails(s, "POST /nodes/pve1/storage/files/download-url", lab.Trouble{Until: wait})
	first, same := review(portaltest.Admin, "first").Has("Number 103"), review(portaltest.Admin, "same").Has("Number 103")
	first = first.Press("Make first").Has("first is being made")
	second := review(portaltest.Admin, "second").Has("Number 104").Press("Make second").Has("second is being made")
	// Whoever had the page open already hears of it. The neighbor is on the same
	// cluster, but without the network of the others.
	same = same.Press("Make same").Is(409).Has("Make same?", "Number 105", "Somebody took the number of the new machine meanwhile").Lacks("103")
	same = same.Press("Make same").Has("same is being made")
	neighbor := review(portaltest.Neighbor, "theirs").Has("Number 106").Press("Make theirs").Has("theirs is being made")
	s.As(portaltest.Admin).Open(fromBlank).Press("Review it", "name", "empty").Has("Number 107")
	close(wait)
	for page, name := range map[*portaltest.Page]string{first: "first", second: "second", same: "same", neighbor: "theirs"} {
		ready(s, page).Has(name + " is ready")
	}
	for vmid, name := range map[int]string{103: "first", 104: "second", 105: "same", 106: "theirs"} {
		config(s, vmid, map[string]string{"name": name})
	}
	if n := making.asked.Load(); n != 4 {
		s.Errorf("Proxmox was asked for %d machines", n)
	}
}

// TestNewMachineFails lets each step of a deployment fail. The page says what is left
// of the machine, and never what Proxmox said about its hosts.
func TestNewMachineFails(t *testing.T) {
	s, making := newStage(t)
	s.Exec(`INSERT INTO custom_images (id, tenant_id, slug, name, format, source_type, download_url, volume_id, source_connection_id, source_node, is_shared, updated_at) VALUES
		('slow', 'default', 'custom-slow', 'Slow system', 'qcow2', 'url', 'https://images.example.test/slow.qcow2', NULL, NULL, NULL, true, now()),
		('setup', 'default', 'custom-setup', 'Setup disc', 'iso', 'volume', NULL, 'files:iso/debian.iso', 'lab', 'pve1', true, now())`)
	const (
		shop, slow, setup = "custom-shop", "custom-slow", "custom-setup"
		download, create  = "POST /nodes/pve1/storage/files/download-url", "POST /nodes/pve1/qemu"
		config, resize    = "PUT /nodes/pve1/qemu/{number}/config", "PUT /nodes/pve1/qemu/{number}/resize"
		start             = "POST /nodes/pve1/qemu/{number}/status/start"
		wall              = "PUT /nodes/pve1/qemu/{number}/firewall/options"

		nothing = "Nothing was made."
		half    = "{name} is there with the number {number}, but it is not set up. Delete it before you make another one."
		unknown = "Nobody knows whether {name} was made. Look under “Machines” whether number {number} is there before you make another one."
		hidden  = "Something went wrong."
		number  = "If you ask the provider, name the number"
	)
	refused := lab.Trouble{Status: 500, Message: "pve1 cannot do it"}
	take := func(ip string) string {
		return `INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac) VALUES ('` + ip + `', 'production', 'front', 'front', 'lab', '` + ip + `', '` + ip + `'::inet - '0.0.0.0'::inet, 'BC:24:11:00:01:01')`
	}
	for _, tt := range []struct {
		what, image string
		call        string // that goes wrong
		trouble     lab.Trouble
		between     func(*portaltest.Stage, *portaltest.Page) // the two pages
		step        string                                    // that failed
		has, lacks  []string
		there       bool // and the page leads to the machine
	}{
		{what: "the download is refused", image: slow, call: download, trouble: refused, step: "Fetch the image", has: []string{hidden, number, nothing}},
		{what: "the download fails", image: slow, call: download, trouble: lab.Trouble{Exit: "pve1: 404 Not Found"}, step: "Fetch the image", has: []string{hidden, number, nothing}},
		{what: "the address is gone", image: setup, step: "Make the machine", has: []string{"is taken by now.", nothing, "Make another one, and it gets another address."}, lacks: []string{number},
			between: func(s *portaltest.Stage, p *portaltest.Page) {
				s.Exec(take(regexp.MustCompile(`10\.20\.0\.\d+/24, with`).FindString(p.Text)[:9]))
			}},
		{what: "the creation is refused", image: shop, call: create, trouble: refused, step: "Make the machine", has: []string{hidden, number, nothing}},
		{what: "somebody was faster", image: shop, call: create, trouble: lab.Trouble{Status: 500, Message: "unable to create VM 1 - CT 1 already exists on node 'pve1'"}, step: "Make the machine",
			has: []string{"Somebody took the number of the new machine meanwhile.", nothing, "Make another one, and it gets another number."}, lacks: []string{number}},
		{what: "the creation fails", image: shop, call: create, trouble: lab.Trouble{Exit: "no space left on pve1"}, step: "Make the machine", has: []string{hidden, number, nothing}},
		{what: "the answer is lost", image: shop, call: create, trouble: lab.Trouble{Lost: true}, step: "Make the machine", has: []string{hidden, number, unknown}},
		{what: "it is made with warnings", image: shop, call: create, trouble: lab.Trouble{Exit: "WARNINGS: 1"}, step: "Make the machine", has: []string{hidden, number, half}, there: true},
		{what: "its settings are refused", image: shop, call: config, trouble: refused, step: "Set it up", has: []string{hidden, number, half}, there: true},
		{what: "its disk does not grow", image: shop, call: resize, trouble: refused, step: "Set it up", has: []string{hidden, number, half}, there: true},
		{what: "it cannot be held", image: shop, call: wall, trouble: refused, step: "Set it up",
			has: []string{"It could not be held to its own addresses, so it was not started.", "{name} has the number {number} and is set up, but it is off. The server tries this again every five minutes."}, lacks: []string{"Delete it", "not set up", number}, there: true},
		{what: "a disc that cannot be held", image: setup, call: wall, trouble: refused, step: "Make the machine", has: []string{"It could not be held to its own addresses", "and is set up, but it is off."}, lacks: []string{"Delete it", number}, there: true},
		{what: "the start is refused", image: shop, call: start, trouble: lab.Trouble{Status: 500, Message: "start failed: not enough memory on pve1"}, step: "Start it",
			has: []string{"{name} is there, but its start failed", hidden, number, "DoneSet it up", "{name} has the number {number} and is set up. Open it, and start it if it does not run."}, lacks: []string{"Delete it", "not set up", "was not finished"}, there: true},
		// The last one, because the network stays full.
		{what: "no address is left", image: shop, step: "Make the machine", has: []string{"There is no free address left in the network.", nothing}, lacks: []string{number},
			between: func(s *portaltest.Stage, _ *portaltest.Page) {
				s.Exec(`UPDATE vdc_subnets SET cidr = '10.20.0.0/30' WHERE id = 'front'`)
			}},
	} {
		s.Run(tt.what, func(s *portaltest.Stage) {
			name, next := strings.ReplaceAll(tt.what, " ", "-"), s.Lab.Next()
			fill := strings.NewReplacer("{name}", name, "{number}", strconv.Itoa(next)).Replace
			page := s.As(portaltest.Admin).Open(newMachine).Press("Review it", "image", tt.image, "name", name, "disk", "40", "keys", annsKey).Is(200)
			if tt.between != nil {
				tt.between(s, page)
			}
			making.fails(s, fill(tt.call), tt.trouble)
			page = ready(s, page.Press("Make "+name)).Has("Failed"+tt.step).Lacks("pve1", "(host)", "PVE ", "message", "is ready")
			for _, text := range tt.has {
				page.Has(fill(text))
			}
			for _, text := range tt.lacks {
				page.Lacks(fill(text))
			}
			if g := s.Lab.Guest(next); (g != nil) != (tt.there || tt.trouble.Lost) {
				s.Errorf("the machine is %+v", g)
			}
			if tt.there {
				if to := page.Follow("Open " + name).Address; to != fmt.Sprintf("/portal/machines/lab/qemu/%d", next) {
					s.Errorf("it leads to %s", to)
				}
			} else {
				page.Lacks("Open " + name).Follow("Make another one").At(newMachine).Is(200)
			}
		})
	}
}

// TestNewMachineOnce sends the second page again after every way to lose an
// answer. There is never more than one machine.
func TestNewMachineOnce(t *testing.T) {
	s, making := newStage(t)
	allowsBlank(s, true)
	limit := func(cores int) {
		s.Exec(fmt.Sprintf(`UPDATE vdc_quotas SET max_vcpus = %d, max_vms = 100 WHERE vdc_id = 'production'`, cores))
	}
	limit(200)
	called := func(s *portaltest.Stage, name string) (all []int) {
		for _, vmid := range s.Lab.Numbers() {
			if s.Lab.Guest(vmid).Config["name"] == name {
				all = append(all, vmid)
			}
		}
		return all
	}
	one := func(s *portaltest.Stage, name string, calls int32) {
		s.Helper()
		if all := called(s, name); len(all) != 1 || making.asked.Swap(0) != calls {
			s.Errorf("there are the machines %v called %s", all, name)
		}
	}
	image := func(s *portaltest.Stage, name string) *portaltest.Page {
		return s.As(portaltest.Admin).Open(newMachine).Press("Review it", "image", "custom-shop", "name", name, "keys", annsKey).Is(200)
	}

	s.Run("sent twice", func(s *portaltest.Stage) {
		page := image(s, "twice")
		first, second := page.Press("Make twice"), page.Press("Make twice")
		if first.Address != second.Address {
			s.Errorf("%s and %s", first.Address, second.Address)
		}
		ready(s, second)
		page.Press("Make twice").At(first.Address).Has("twice is ready")
		one(s, "twice", 1)

		page = s.As(portaltest.Admin).Open(fromBlank).Press("Review it", "name", "twice-empty")
		address := page.Press("Make twice-empty").Address
		page.Press("Make twice-empty").At(address)
		one(s, "twice-empty", 1)
	})

	// Nothing keeps the second page, because it is the answer to a form. So whoever goes
	// back to it sends the first form again, and gets a page with a fresh number.
	s.Run("back, and the first form again", func(s *portaltest.Stage) {
		admin := s.As(portaltest.Admin)
		for _, from := range []string{"image", "blank"} {
			name := "back-" + from
			first, typed := admin.Open(newMachine), []string{"image", "custom-shop", "name", name, "keys", annsKey}
			done := func(p *portaltest.Page) { ready(s, p) }
			if from == "blank" {
				first, typed = admin.Open(fromBlank), []string{"name", name}
				done = func(*portaltest.Page) {} // it is there at once
			}
			number := s.Lab.Next()
			done(first.Press("Review it", typed...).Has(fmt.Sprintf("Number %d", number)).Press("Make " + name))
			back := first.Press("Review it", typed...).Is(200).Has(fmt.Sprintf("Number %d", number+1))
			asked := back.Press("Make "+name).Is(422).Has("This form was sent before, with other values", fmt.Sprintf("That was about guest %d “%s”. Look at it first.", number, name))
			one(s, name, 1)

			// It may be what the person wants.
			done(asked.Press("Make another one"))
			if all := called(s, name); !slices.Equal(all, []int{number, number + 1}) || making.asked.Swap(0) != 1 {
				s.Errorf("there are the machines %v", all)
			}

			// A form that somebody opens afresh is for another machine.
			done(admin.Open(first.Address).Press("Review it", append(typed, "name", name+"-2")...).Press("Make " + name + "-2"))
			one(s, name+"-2", 1)
		}
	})

	// The number of the second page is of no use after a refusal, but its key is.
	s.Run("back after a refusal", func(s *portaltest.Stage) {
		admin := s.As(portaltest.Admin)
		first := admin.Open(fromBlank)
		allowsBlank(s, false)
		second := func() *portaltest.Page {
			allowsBlank(s, true)
			return first.Press("Review it", "name", "refused").Is(200)
		}
		page := second()
		allowsBlank(s, false)
		page.Press("Make refused").Is(403)
		second().Press("Make refused")
		one(s, "refused", 1)
	})

	// The end of the first machine is not known, and the number of the second page is
	// that of somebody else by now. It is not the machine from before.
	s.Run("another one after a lost answer", func(s *portaltest.Stage) {
		first := s.As(portaltest.Admin).Open(fromBlank)
		number := s.Lab.Next()
		making.trouble.Store(&lab.Trouble{Lost: true})
		first.Press("Review it", "name", "unsure").Press("Make unsure").Has("Nobody knows whether this was done")
		making.trouble.Store(nil)
		asked := first.Press("Review it", "name", "unsure").Press("Make unsure").Is(422).Has(fmt.Sprintf("That was about guest %d “unsure”", number))
		s.Lab.Put(number+1, lab.Guest{Kind: "qemu", Config: map[string]any{"name": "of somebody else"}})
		asked.Press("Make another one").Has("Make unsure?", "Somebody took the number", fmt.Sprintf("Number %d", number+2)).Lacks("most likely the one from before")
		making.asked.Store(0)
	})

	s.Run("the answer of Proxmox is lost", func(s *portaltest.Stage) {
		page := s.As(portaltest.Admin).Open(fromBlank).Press("Review it", "name", "lost").Is(200)
		look := fmt.Sprintf("Look whether guest %d “lost” is there.", s.Lab.Next())
		making.trouble.Store(&lab.Trouble{Lost: true})
		lost := page.Press("Make lost").Has("Nobody knows whether this was done", look)
		making.trouble.Store(nil)
		// The second page once more, as when it was still open.
		page.Press("Make lost").Is(409).Has(look)
		one(s, "lost", 1)
		// And against the advice. The number is taken, so Proxmox refuses, and nobody is
		// offered another one: it is most likely the machine from before.
		lost.Press("It is not there, make it").Is(409).Has("There is a machine with the number", "most likely the one from before").Lacks("Number", "Make lost?")
		if all := called(s, "lost"); len(all) != 1 {
			s.Errorf("there are the machines %v", all)
		}
		making.asked.Store(0)
	})

	s.Run("a container has the number after a lost answer", func(s *portaltest.Stage) {
		page := s.As(portaltest.Admin).Open(fromBlank).Press("Review it", "name", "gone").Is(200)
		next := s.Lab.Next()
		making.trouble.Store(&lab.Trouble{Away: true}) // it never arrived, and nobody can know that
		lost := page.Press("Make gone").Has("Nobody knows whether this was done")
		making.trouble.Store(nil)
		// The page stays at this number, also when something else is in the way first.
		number := fmt.Sprintf("Number %d", next)
		s.Lab.Put(next, lab.Guest{Kind: "lxc", Config: map[string]any{"hostname": "of somebody else"}})
		limit(1)
		full := lost.Press("It is not there, make it").Is(409).Has("This is more than you may have", number)
		full = full.Press("Change something").Press("Review it", "size", "small").Has(number)
		limit(200)
		full.Press("Make gone").Is(409).Has(fmt.Sprintf("There is a machine with the number %d already", next)).Lacks("Make gone?")
		making.asked.Store(0)
	})

	s.Run("the answer is lost while an image is copied", func(s *portaltest.Stage) {
		page := image(s, "lost-image")
		making.trouble.Store(&lab.Trouble{Lost: true})
		first := page.Press("Make lost-image")
		failed := ready(s, first).Has("Nobody knows whether lost-image was made")
		making.trouble.Store(nil)
		page.Press("Make lost-image").At(failed.Address).Has("Nobody knows whether lost-image was made")
		one(s, "lost-image", 1)
	})
}
