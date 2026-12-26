package portal_test

import (
	"net/url"
	"strings"
	"testing"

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
