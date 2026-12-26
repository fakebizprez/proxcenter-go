package portal_test

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestMachines(t *testing.T) {
	s := portaltest.New(t)
	s.Lab.Change(101, func(g *lab.Guest) { g.Config["tags"] = "orders;db" })
	for i := range 60 {
		s.Far.Put(300+i, lab.Guest{Kind: "qemu", Pool: portaltest.Staging, Config: map[string]any{"name": fmt.Sprintf("many-%02d", i)}})
	}

	s.Run("the list", func(s *portaltest.Stage) {
		admin := s.As(portaltest.Admin)
		page := admin.Open("/portal").Follow("Machines").At("/portal/machines").
			Has("3 in Production", "web-01", "Running", "2 GiB", "20 GiB", "db-01", "orders, db", "Off", "cache-01", "10.20.0.12", "512 MiB").Lacks("secret-01", "test-01")
		if strings.Index(page.Text, "cache-01") > strings.Index(page.Text, "db-01") {
			s.Error("the machines are not sorted by their names")
		}
		admin.Open("/portal/machines?q=ORDERS").Has("db-01", "1 of 3 in Production").Lacks("web-01")
		admin.Open("/portal/machines?q=10.20.0.12").Has("cache-01").Lacks("web-01", "db-01")
		page = page.Press("Show", "state", "stopped").Has("db-01").Lacks("web-01", "cache-01")
		if page.Form("Show").Get("state") != "stopped" {
			s.Error("the choice is gone")
		}
		page.Press("Show", "q", "nothing").Has("No machine fits")
		page.Press("Go", "vdc", portaltest.Staging).At("/portal/machines").Has("many-01", "61 in Staging").Lacks("web-01")
		s.As(portaltest.OneVDC).Open("/portal/machines").Has("web-01").Lacks("test-01")
	})

	// The way to a new one is there for who may make it, and nowhere else.
	s.Run("a new one", func(s *portaltest.Stage) {
		for _, from := range []string{"/portal", "/portal/machines"} {
			s.As(portaltest.Admin).Open(from).Follow("New machine").At("/portal/machines/new").Is(200)
			for _, who := range []string{portaltest.Operator, portaltest.Viewer, portaltest.OneVDC} {
				s.As(who).Open(from).Is(200).Withholds("New machine")
			}
		}
	})

	s.Run("many of them", func(s *portaltest.Stage) {
		b := s.As(portaltest.Viewer)
		b.Open("/portal/machines").Press("Go", "vdc", portaltest.Staging).Has("61 in Staging", "1 to 50 of 61", "many-00").Lacks("many-50").
			Follow("Next").Has("51 to 61 of 61", "many-50", "test-01").Lacks("many-49").Follow("Previous").Has("many-49")
		b.Open("/portal/machines?page=99").Is(200).Has("51 to 61 of 61")
		b.Open("/portal/machines?page=x").Is(200).Has("1 to 50 of 61")
		b.Open("/portal/machines?q=many&page=2").Has("51 to 60 of 60").Follow("Previous").Has("many-00", "60 of 61 in Staging")
	})

	s.Run("a cluster that does not answer", func(s *portaltest.Stage) {
		s.Lab.Trouble = func(string, string, url.Values) *lab.Trouble {
			return &lab.Trouble{Status: 500, Message: "pve1 is on fire"}
		}
		defer func() { s.Lab.Trouble = nil }()
		s.As(portaltest.Admin).Open(web).Lacks("pve1", "on fire")
	})

	s.Run("a role for one machine", func(s *portaltest.Stage) {
		s.Person("only", "acme", "")
		s.Give("only", "acme", "role_tenant_operator", "vm", "lab:pve1:qemu:100")
		b := s.As("only")
		if menu := b.Open("/portal").Is(200).Menu(); !slices.Contains(menu, "Machines") {
			s.Errorf("the menu has no machines: %q", menu)
		}
		b.Open("/portal/machines").Has("web-01", "1 in Production").Lacks("db-01")
		b.Open(web).Is(200).Has("web-01").Offers("Restart").Withholds("Delete web-01")
		b.Open("/portal/machines/lab/qemu/101").Is(404)
	})
}

// TestMachineMoved lets a machine move to another node while the list still has it
// on the old one.
func TestMachineMoved(t *testing.T) {
	s := portaltest.New(t)
	s.Lab.AddNode("pve2")
	s.Exec(`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('second', 'production', 'pve2')`)
	b := s.As(portaltest.Admin)
	page := b.Open(web).Is(200).Has("web-01", "Running")
	s.Lab.Change(100, func(g *lab.Guest) { g.Node = "pve2" })
	b.Open(web).Is(200).Has("web-01", "Running", "2 cores").Lacks("could not be read", "pve2")
	s.Lab.Changes()
	page.Press("Shut down").At(web).Has("web-01 is being shut down.")
	if got := s.Lab.Changes(); !slices.Equal(got, []string{"POST /nodes/pve2/qemu/100/status/shutdown"}) {
		t.Errorf("the cluster was asked for %q", got)
	}
	// A new one is there at once, though the list is a few seconds old.
	s.Lab.Put(103, lab.Guest{Kind: "qemu", Pool: portaltest.Production, Config: map[string]any{"name": "fresh-01"}})
	b.Open("/portal/machines/lab/qemu/103").Is(200).Has("fresh-01")
	// One that is gone is gone, also when the list still has it.
	s.Lab.Drop(100)
	b.Open(web).Is(404).Has("This is gone, or it is not yours")
	page.Press("Shut down").Is(404)
}
