package portal_test

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestPower(t *testing.T) {
	s := portaltest.New(t)
	did := func(s *portaltest.Stage, want ...string) {
		s.Helper()
		if got := s.Lab.Changes(); !slices.Equal(got, want) {
			s.Errorf("the cluster was asked for %q, want %q", got, want)
		}
	}

	s.Run("on and off", func(s *portaltest.Stage) {
		for _, who := range []string{portaltest.Admin, portaltest.Operator, portaltest.OneVDC} {
			b := s.As(who)
			page := b.Open(db).Has("Off").Withholds("Shut down", "Restart", "Pause it").Press("Start").At(db).Has("db-01 is being started.", "Running")
			did(s, "POST /nodes/pve1/qemu/101/status/start")
			page = page.Press("Restart").At(db).Has("db-01 is being restarted.")
			did(s, "POST /nodes/pve1/qemu/101/status/reboot")
			page.Press("Shut down").At(db).Has("db-01 is being shut down.", "Off")
			did(s, "POST /nodes/pve1/qemu/101/status/shutdown")
		}
		s.As(portaltest.Admin).Open("/portal/machines").Has("db-01")
		if s.Count(`SELECT count(*) FROM audit_logs WHERE action = 'start' AND resource_id = '101' AND ip_address = '192.0.2.7' AND status = 'success'`) != 3 {
			s.Error("the audit log lacks a start")
		}
	})

	s.Run("paused", func(s *portaltest.Stage) {
		page := s.As(portaltest.Operator).Open(web).Press("Pause it").At(web).Has("web-01 is being paused.", "Paused").Withholds("Shut down")
		page.Press("Go on").At(web).Has("web-01 goes on.", "Running").Lacks("Paused")
		did(s, "POST /nodes/pve1/qemu/100/status/suspend", "POST /nodes/pve1/qemu/100/status/resume")
	})

	s.Run("at once", func(s *portaltest.Stage) {
		b := s.As(portaltest.Operator)
		page := b.Open(web).Follow("Switch it off at once").At(web+"/stop").Has("Switch web-01 off at once?", "as if somebody pulled the plug", "is lost")
		page.Follow("Leave it as it is").At(web)
		did(s)
		page.Press("Switch it off at once").At(web).Has("web-01 is being switched off.", "Off")
		b.Open(web).Press("Start")
		b.Open(web).Follow("Reset it").Press("Reset it").At(web).Has("web-01 is being reset.")
		did(s, "POST /nodes/pve1/qemu/100/status/stop", "POST /nodes/pve1/qemu/100/status/start", "POST /nodes/pve1/qemu/100/status/reset")
		b.Open(box).Offers("Restart", "Switch it off at once").Withholds("Pause it", "Reset it")
	})

	s.Run("another machine with the number", func(s *portaltest.Stage) {
		b := s.As(portaltest.Operator)
		stop, reset, grow := b.Open(web+"/stop"), b.Open(web+"/reset"), b.Open(web+"/disks/scsi0/grow")
		old := s.Lab.Guest(100)
		s.Lab.Change(100, func(g *lab.Guest) {
			g.Config["smbios1"], g.Config["name"] = "uuid=11111111-0000-4000-8000-000000000001", "other-01"
		})
		for _, page := range []*portaltest.Page{stop.Press("Switch it off at once"), reset.Press("Reset it"), grow.Press("Make it larger", "size", "30")} {
			page.Is(409).Has("Another machine has this number now", "Nothing was changed.")
		}
		b.Post(web+"/stop", "tenant", "acme").Is(409)
		did(s)
		s.Lab.Put(100, *old)
		stop.Press("Switch it off at once").At(web).Has("web-01 is being switched off.")
		b.Open(web).Press("Start")
		did(s, "POST /nodes/pve1/qemu/100/status/stop", "POST /nodes/pve1/qemu/100/status/start")
	})

	s.Run("who may not", func(s *portaltest.Stage) {
		b := s.As(portaltest.Viewer)
		b.Open(web).Withholds("Restart", "Shut down", "Pause it", "Switch it off at once", "Reset it")
		b.Open(db).Withholds("Start")
		for _, action := range []string{"start", "stop", "shutdown", "reboot", "reset", "suspend", "resume"} {
			b.Post(web+"/"+action, "tenant", "acme").Is(403).Has("Your role does not allow this", "Nothing was changed.")
			s.As(portaltest.Neighbor).Post(web+"/"+action, "tenant", "beta").Is(404).Lacks("web-01")
		}
		b.Open(web + "/stop").Is(403).Has("Your role does not allow this")
		did(s)
	})

	s.Run("what stands in the way", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		page := b.Open(db)
		page.Press("Start")
		page.Press("Start").Is(500).Has("This machine runs already")
		s.Lab.Change(101, func(g *lab.Guest) { g.Config["lock"] = "backup" })
		b.Open(db).Has("Being backed up")
		s.Lab.Change(101, func(g *lab.Guest) { g.Status = "stopped" })
		b.Open(db).Has("Being backed up").Withholds("Start")
		// One that went to sleep goes on with a start.
		s.Lab.Change(101, func(g *lab.Guest) { g.Config["lock"] = "suspended" })
		if asleep := b.Open(db).Offers("Start"); strings.Contains(asleep.HTML, `data-live="3"`) {
			s.Error("a machine that sleeps is read as if something went on")
		}
		s.Lab.Change(101, func(g *lab.Guest) { delete(g.Config, "lock") })
		page = b.Open(db)
		s.Lab.Change(101, func(g *lab.Guest) { g.Config["lock"] = "backup" })
		page.Press("Start").Is(500).Has("This machine is busy with something else: backup", "Wait until that has ended")
		s.Lab.Change(101, func(g *lab.Guest) { delete(g.Config, "lock") })
		s.Lab.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
			if method == "GET" {
				return nil
			}
			return &lab.Trouble{Lost: true}
		}
		defer func() { s.Lab.Trouble = nil }()
		if page = page.Press("Start").Has("Nobody knows whether this was done"); strings.Contains(page.HTML, "pve1") {
			s.Errorf("the page names a host: %s", page)
		}
	})
}
