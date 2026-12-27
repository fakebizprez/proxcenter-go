package portal_test

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestBackupAndRestore(t *testing.T) {
	s := portaltest.New(t)
	s.Lab.Replaces = true
	b := s.As(portaltest.Admin)

	page := b.Open(web).Has("No backups yet").Follow("Back it up now").At(web + "/backups/new")
	page = page.Press("Back it up", "notes", "before the move").At(web).Has("web-01 is being backed up.", "before the move", "3 GiB", "Checked")
	all := s.Vaults[portaltest.Production].Archives()
	if len(all) != 1 || all[0].VMID != 100 {
		t.Fatalf("the backups are %+v", all)
	}
	restores := "Restore of " + time.Unix(all[0].Time, 0).UTC().Format("2 January 2006, 15:04 UTC")

	s.Run("beside it", func(s *portaltest.Stage) {
		restore := page.Follow(restores)
		restore.Has("Make a new machine of it", "Replace web-01")
		form := restore.Follow("Make a new machine of it")
		if v := form.Form("Make the machine"); v.Get("name") != "web-01-restored" || v.Get("number") == "" || v.Get("key") == "" {
			s.Fatalf("the form has %v", v)
		}
		number := form.Form("Make the machine").Get("number")
		s.Lab.Changes()
		form.Press("Make the machine", "name", "web-02").At("/portal/machines").Has("web-02 is being restored.", "It has the number "+number)
		// The same form once more makes no second one.
		form.Press("Make the machine", "name", "web-02").At("/portal/machines")
		got := slices.DeleteFunc(s.Lab.Changes(), func(call string) bool {
			return !strings.HasPrefix(call, "POST ") || strings.Contains(call, "/firewall/")
		}) // the server gives it an address and a wall
		if len(got) != 1 || !strings.Contains(got[0], "unique=1") || strings.Contains(got[0], "force") {
			s.Errorf("the cluster was asked for %q", got)
		}
		has(s, 100, "name", "web-01")
		n, _ := strconv.Atoi(number)
		has(s, n, "name", "web-02")
		form.Press("Make the machine", "name", "web-03").Is(422).Has("This form was sent before, with other values")
	})

	s.Run("in its place", func(s *portaltest.Stage) {
		s.Lab.Change(100, func(g *lab.Guest) { g.Config["cores"] = 16 })
		question := b.Open(web).Follow(restores).Follow("Replace web-01").Has("web-01 still runs", "Shut it down first").Withholds("Replace it")
		b.Open(web).Press("Shut down")
		question = b.Open(question.Address).Has("Everything on its disks is deleted", "Type web-01 to go on.")
		question.Press("Replace it", "name", "web").Is(422)
		has(s, 100, "cores", "16")
		// Another machine got the number since the form was made.
		old := s.Lab.Guest(100)
		s.Lab.Change(100, func(g *lab.Guest) { g.Config["smbios1"] = "uuid=11111111-0000-4000-8000-000000000001" })
		s.Lab.Changes()
		question.Press("Replace it", "name", "web-01").Is(409).Has("Another machine has this number now")
		if got := s.Lab.Changes(); len(got) > 0 {
			s.Errorf("the cluster was asked for %q", got)
		}
		s.Lab.Put(100, *old)
		question.Press("Replace it", "name", "web-01").At(web).Has("web-01 is being restored.", "2 cores")
		has(s, 100, "cores", "2")
	})

	s.Run("who may not", func(s *portaltest.Stage) {
		at := func(b *portaltest.Browser) string {
			return b.Open(web).Follow(restores).Address
		}(b)
		s.Lab.Changes()
		for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
			b := s.As(who)
			b.Open(web).Has("before the move").Withholds("Back it up now", restores)
			b.Open(at).Is(403)
			for _, path := range []string{web + "/backups/new", at + "/new", at + "/replace"} {
				b.Open(path).Is(403)
				b.Post(path, "tenant", "acme", "name", "web-01", "number", "500", "key", "k", "is", "x", "storage", "vault-production").Is(403)
			}
		}
		s.As(portaltest.OneVDC).Open(web).Has("before the move")
		s.As(portaltest.Neighbor).Open(at).Is(404)
		s.As(portaltest.Neighbor).Post(at+"/new", "tenant", "beta", "name", "x", "number", "500", "key", "k").Is(404)
		if got := s.Lab.Changes(); len(got) > 0 {
			s.Errorf("the cluster was asked for %q", got)
		}
		b.Open(web + "/backups/nothing").Is(404)
	})

	s.Run("no place for backups", func(s *portaltest.Stage) {
		s.Exec(`DELETE FROM vdc_pbs_namespaces WHERE id = 'staging'`)
		b.Open("/portal/machines/far/qemu/110").Has("The provider has set up no place for backups.").Withholds("Back it up now")
	})
}

// TestReplaceWithoutAnswer is about a replacement of which nobody knows whether it was
// done. The number of the machine is there in any case, and a button that does it once
// more would delete what was written since.
func TestReplaceWithoutAnswer(t *testing.T) {
	s := portaltest.New(t)
	s.Lab.Replaces = true
	at := time.Now()
	s.Vaults[portaltest.Production].Add(lab.Archive{Kind: "qemu", VMID: 101, Time: at.Unix(), Config: s.Lab.Guest(101).Config})
	b := s.As(portaltest.Admin)
	question := b.Open(db).Follow("Restore of " + at.UTC().Format("2 January 2006, 15:04 UTC")).Follow("Replace db-01")
	restores := func() (n int) {
		for _, call := range s.Lab.Changes() {
			if strings.HasPrefix(call, "POST /nodes/pve1/qemu ") {
				n++
			}
		}
		return n
	}
	looks := func(page *portaltest.Page) *portaltest.Page {
		t.Helper()
		page.Has("Nobody knows whether db-01 was replaced", "start at the backup again").Lacks("Nothing was changed", "make it").Withholds("It is not there, make it", "Look again")
		if strings.Contains(page.HTML, `name="again"`) || strings.Contains(page.HTML, `name="key"`) {
			t.Errorf("the page can send it once more: %s", page.HTML)
		}
		return page.Follow("Look at db-01 and its tasks").At(db + "#tasks")
	}

	s.Lab.Changes()
	s.Lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "POST" && strings.HasSuffix(path, "/qemu") {
			return &lab.Trouble{Lost: true}
		}
		return nil
	}
	looks(question.Press("Replace it", "name", "db-01")).Has("Restore Done")
	s.Lab.Trouble = nil
	s.Lab.Change(101, func(g *lab.Guest) { g.Config["description"] = "written since" })
	// Going back in the browser and pressing it again does nothing either.
	looks(question.Press("Replace it", "name", "db-01").Is(409))
	if n := restores(); n != 1 {
		t.Errorf("it was replaced %d times", n)
	}
	has(s, 101, "description", "written since")

	// Whoever wants it again starts at the question, and types the name.
	again := b.Open(question.Address)
	again.Press("Replace it").Is(422)
	again.Press("Replace it", "name", "db-01").At(db).Has("db-01 is being restored.")
	if n := restores(); n != 1 {
		t.Errorf("it was replaced %d times", n)
	}
	// It was done, but the answer cannot be read any more.
	s.Exec(`UPDATE once_requests SET answer_enc = NULL`)
	looks(again.Press("Replace it", "name", "db-01").Is(409))
	// The cluster failed, and nobody can say with what.
	s.Lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "POST" && strings.HasSuffix(path, "/qemu") {
			return &lab.Trouble{Status: 500, Message: "broken pipe on pve1"}
		}
		return nil
	}
	looks(b.Open(question.Address).Press("Replace it", "name", "db-01").Is(500).Has("name the number").Lacks("pve1"))
	if n := restores(); n != 0 {
		t.Errorf("it was replaced %d times", n)
	}
}

func TestCopy(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Admin)
	s.Lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "POST" && strings.HasSuffix(path, "/clone") {
			return &lab.Trouble{Lost: true}
		}
		return nil
	}
	form := b.Open(web).Follow("Copy web-01").At(web + "/copy")
	number := form.Form("Make the copy").Get("number")
	page := form.Press("Make the copy", "name", "web-02").Has("Nobody knows whether this was done", "Look whether guest "+number+" “web-02” is there")
	s.Lab.Trouble = nil
	// The copy was made, and the answer got lost. The same form makes no second one.
	form.Press("Make the copy", "name", "web-02").Is(409).Has("Nobody knows whether this was done")
	if got := s.Lab.Numbers(); len(got) != 5 {
		t.Errorf("the machines are %v", got)
	}
	page.Offers("It is not there, make it")
	b.Open(web+"/copy").Press("Make the copy", "name", "web-03").Has("web-03 is being made.")
	if got := s.Lab.Numbers(); len(got) != 6 {
		t.Errorf("the machines are %v", got)
	}
}

// TestSealedIsForOne sends what the server sealed for somebody else: a form that can
// be sent once more, and the host of a new machine.
func TestSealedIsForOne(t *testing.T) {
	s := portaltest.New(t)
	s.Person("second", "acme", "role_tenant_admin")
	at := time.Now()
	s.Vaults[portaltest.Production].Add(lab.Archive{Kind: "qemu", VMID: 100, Time: at.Unix(), Config: s.Lab.Guest(100).Config})
	first, second := s.As(portaltest.Admin), s.As("second")
	sends := func(p *portaltest.Page, button string, more ...string) *portaltest.Page {
		t.Helper()
		var values []string
		for name, all := range p.Form(button) {
			if name == "person" { // it is no secret, so the seal has to hold without it
				all = []string{"second"}
			}
			values = append(values, name, all[0])
		}
		s.Lab.Changes()
		page := second.Post(p.Address, append(values, more...)...)
		if got := s.Lab.Changes(); len(got) > 0 && page.Status != 200 {
			t.Errorf("the cluster was asked for %q", got)
		}
		return page
	}

	s.Lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "POST" && strings.HasSuffix(path, "/clone") {
			return &lab.Trouble{Lost: true}
		}
		return nil
	}
	again := first.Open(web+"/copy").Press("Make the copy", "name", "web-02").Offers("It is not there, make it")
	s.Lab.Trouble = nil
	sends(again, "It is not there, make it").Is(400).Has("This page is too old")

	fresh := func(b *portaltest.Browser) *portaltest.Page {
		return b.Open(web).Follow("Restore of " + at.UTC().Format("2 January 2006, 15:04 UTC")).Follow("Make a new machine of it")
	}
	sends(fresh(first), "Make the machine").Is(400).Has("This page is too old")
	sends(fresh(second), "Make the machine").Is(200).Has("web-01-restored is being restored.")
}

func TestDeleteNeedsTheName(t *testing.T) {
	s := portaltest.New(t)
	s.Vaults[portaltest.Production].Add(lab.Archive{Kind: "qemu", VMID: 101, Time: time.Now().Unix(), Config: s.Lab.Guest(101).Config})
	b := s.As(portaltest.Admin)
	b.Open(web).Follow("Delete web-01").At(web+"/delete").Has("web-01 still runs", "Shut it down first").Withholds("Delete web-01")
	b.Post(web+"/delete", "tenant", "acme", "name", "web-01").Is(409)

	question := b.Open(db).Follow("Delete db-01").At(db+"/delete").Has("its disk of 20 GiB", "Its backups stay", "Type db-01 to go on.")
	question.Press("Delete db-01", "name", "db-1").Is(422).Has("This is another name. Nothing was changed.")
	question.Press("Delete db-01", "name", "").Is(422)
	there := func(vmid int) bool { return slices.Contains(s.Lab.Numbers(), vmid) }
	if !there(101) {
		t.Fatal("the machine is gone without its name")
	}

	// The number belongs to another machine of the same name by now.
	old := s.Lab.Guest(101)
	s.Lab.Change(101, func(g *lab.Guest) { g.Config["smbios1"] = "uuid=22222222-0000-4000-8000-000000000001" })
	question.Press("Delete db-01", "name", "db-01").Is(409).Has("Another machine has this number now", "Nothing was changed.")
	if !there(101) {
		t.Fatal("another machine was deleted")
	}
	s.Lab.Put(101, *old)

	s.Lab.Change(101, func(g *lab.Guest) { g.Config["protection"] = 1 })
	b.Open(db + "/delete").Has("db-01 is protected against deletion.").Withholds("Delete db-01")
	question.Press("Delete db-01", "name", "db-01").Is(500).Has("This machine is protected against deletion.")
	s.Lab.Change(101, func(g *lab.Guest) { delete(g.Config, "protection") })

	s.Lab.Changes()
	question.Press("Delete db-01", "name", "db-01").At("/portal/machines").Has("db-01 is being deleted.")
	if got := s.Lab.Changes(); !slices.Equal(got, []string{"DELETE /nodes/pve1/qemu/101"}) || there(101) {
		t.Errorf("the cluster was asked for %q", got)
	}
	if len(s.Vaults[portaltest.Production].Archives()) != 1 {
		t.Error("the backup is gone")
	}
	// Sent once more, it does nothing: also when a new machine has the number.
	question.Press("Delete db-01", "name", "db-01").Is(404)
	s.Lab.Put(101, lab.Guest{Kind: "qemu", Pool: portaltest.Production, Config: map[string]any{"name": "db-01", "smbios1": "uuid=33333333-0000-4000-8000-000000000001"}})
	question.Press("Delete db-01", "name", "db-01")
	if !there(101) {
		t.Error("the new machine is gone")
	}

	s.Lab.Change(102, func(g *lab.Guest) { g.Status = "stopped" })
	for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
		b := s.As(who)
		b.Open(box).Withholds("Delete cache-01", "Copy cache-01")
		b.Open(box + "/delete").Is(403)
		b.Post(box+"/delete", "tenant", "acme", "name", "cache-01").Is(403)
	}
	s.As(portaltest.Neighbor).Post(box+"/delete", "tenant", "beta", "name", "cache-01").Is(404)
	if !there(102) {
		t.Fatal("somebody who may not deleted a container")
	}
	s.As(portaltest.OneVDC).Open(box+"/delete").Press("Delete cache-01", "name", "cache-01").Has("cache-01 is being deleted.")
	if there(102) {
		t.Error(fmt.Sprint(s.Lab.Numbers()))
	}
}
