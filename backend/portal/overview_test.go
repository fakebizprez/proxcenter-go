package portal_test

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestOverview(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Viewer)

	s.Run("what there is", func(s *portaltest.Stage) {
		page := b.Open("/portal").Is(200).Has("3 machines, 2 running", "Processors 5 of 32 cores", "Memory 4.5 of 64 GiB", "Storage 44 GiB of 4 TiB", "Machines 3 of 20", "Nothing is being done.").Lacks("secret-01")
		// The other virtual datacenter is there too, and a button opens it.
		page.Has("Other virtual datacenters", "Staging", "2 of 32").Press("Open of Staging").At("/portal").Has("1 machine, none running", "Processors 2 of 32 cores", "Production")
		s.As(portaltest.OneVDC).Open("/portal").Has("3 machines, 2 running").Lacks("Other virtual datacenters", "Staging")
		s.As(portaltest.Neighbor).Open("/portal").Has("1 machine, 1 running").Lacks("web-01")
	})
	b.Open("/portal").Press("Open of Production")

	s.Run("work that runs", func(s *portaltest.Stage) {
		until := make(chan struct{})
		s.Lab.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
			if method == "GET" {
				return nil
			}
			return &lab.Trouble{Until: until}
		}
		s.As(portaltest.Operator).Open(web).Press("Restart")
		page := b.Open("/portal").Has("web-01", "Restart", "Runs").Lacks("Nothing is being done.")
		if !strings.Contains(page.HTML, `data-live="3"`) {
			s.Error("the page is not read often enough while something runs")
		}
		page.Follow("web-01").At(web)
		s.As(portaltest.Neighbor).Open("/portal").Has("Nothing is being done.")
		close(until)
		s.Lab.Trouble = nil
	})

	s.Run("machines without a backup job", func(s *portaltest.Stage) {
		b.Open("/portal").Has("No backup job covers 3 machines", "cache-01, db-01 and web-01").Lacks("secret-01")
		s.Lab.Backups(map[string]any{"id": "nightly", "enabled": 1, "vmid": "100,102", "storage": "vault-production"})
		b.Open("/portal").Has("No backup job covers 1 machine", "db-01").Lacks("cache-01")
		s.Lab.Backups(map[string]any{"id": "nightly", "enabled": 1, "all": 1, "storage": "vault-production"})
		b.Open("/portal").Lacks("No backup job")
	})

	s.Run("work that nobody can read", func(s *portaltest.Stage) {
		s.Lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
			if strings.HasSuffix(path, "/tasks") {
				return &lab.Trouble{Status: 500, Message: "pve1 is on fire"}
			}
			return nil
		}
		defer func() { s.Lab.Trouble = nil }()
		b.Open("/portal").Is(200).Has("What runs could not be read.").Lacks("Nothing is being done.", "on fire", "pve1")
	})

	s.Run("a cluster that does not answer", func(s *portaltest.Stage) {
		s.Lab.Trouble = func(string, string, url.Values) *lab.Trouble {
			return &lab.Trouble{Status: 500, Message: "pve1 is on fire"}
		}
		defer func() { s.Lab.Trouble = nil }()
		// The figures of before stay, with their time. Nothing says that nothing is used.
		s.Exec(`UPDATE vdc_usage_cache SET last_synced_at = now() AT TIME ZONE 'UTC' - interval '1 hour'`)
		b.Open("/portal").Is(200).Has("Processors 5 of 32 cores", "The cluster does not answer right now. These figures are from").Lacks(" 0 of 32", "on fire", "pve1", "No backup job covers")
		s.Exec(`DELETE FROM vdc_usage_cache`)
		b.Open("/portal").Is(200).Has("Processors not known").Lacks(" 0 of 32", "0 machines")
	})
}

// TestBetweenTheAreas follows the links from one area to what it is about in another.
func TestBetweenTheAreas(t *testing.T) {
	s := portaltest.New(t)
	s.Exec(`INSERT INTO vdc_ipam_allocations (id, subnet_id, vnet_id, connection_id, vdc_id, ip, ip_int, mac, vmid, hostname, created_at) VALUES
		('one', 'front', 'front', 'lab', 'production', '10.20.0.11', 169082891, 'BC:24:11:00:00:00', 100, 'web-01', now())`)
	back(s, portaltest.Production, 100, "web-01", time.Hour, lab.Archive{})
	back(s, portaltest.Production, 300, "gone-01", time.Hour, lab.Archive{})
	b := s.As(portaltest.Viewer)
	b.Open("/portal").Follow("Look at the backups").At("/portal/backups").Follow("web-01").At(web)
	b.Open(web).Follow("Front").At("/portal/networks/production/front").Follow("web-01").At(web)
	b.Open(stored + "vm/100").Follow("Open web-01").At(web)
	b.Open(stored + "vm/300").Has("gone-01").Lacks("Open ")
	// Both areas say the same of a backup that cannot be read any more.
	back(s, portaltest.Production, 101, "db-01", time.Hour, lab.Archive{Check: "failed"})
	b.Open(db).Has("Damaged").Lacks("Not checked")
	s.Lab.Ran("qmstart", 100, time.Minute, time.Second, "OK", "")
	b.Open("/portal/activity").Follow("web-01").At(web)
	// Who sees no networks gets no link that ends in a refusal.
	s.As(portaltest.OneVDC).Open(web).Has("Front").Withholds("Front")
}

// TestOrderOfParts keeps what belongs together side by side, also when another area adds a
// part: what brings a machine back beside its disks, and what decides who reaches it
// beside its networks.
func TestOrderOfParts(t *testing.T) {
	s := portaltest.New(t)
	showsCosts(s, "acme", thisMonth(), "")
	b := s.As(portaltest.Admin)
	for path, want := range map[string]string{
		"/portal": "Usage, Look at this, Work that runs, Costs in " + thisMonth().Format("January") + ", Other virtual datacenters",
		web:       "Load, Size, Disks, Snapshots, Backups, Networks, Firewall rules, Walls, Notes, Tasks, Power, Copy and delete",
	} {
		var got []string
		for _, title := range regexp.MustCompile(`<header>\s*<h2>([^<]*)</h2>`).FindAllStringSubmatch(b.Open(path).Is(200).HTML, -1) {
			got = append(got, title[1])
		}
		if parts := strings.Join(got, ", "); parts != want {
			t.Errorf("%s has %s\nwant %s", path, parts, want)
		}
	}
}
