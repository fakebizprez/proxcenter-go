package portal_test

import (
	"slices"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestSnapshots(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Operator)
	page := b.Open(web).Has("No snapshots yet").Follow("Make one").At(web + "/snapshots/new")
	page.Press("Make the snapshot", "name", "before update").Is(400).Has("Use only letters, numbers, dashes and underscores.")
	page = page.Press("Make the snapshot", "name", "before-update", "description", "Before <version> 2").At(web).
		Has("The snapshot “before-update” is being made.", "before-update", "Before <version> 2")
	if got := s.Lab.Guest(100).Snapshots; len(got) != 1 || got[0].Memory {
		t.Fatalf("the snapshots are %+v", got)
	}
	b.Open(web+"/snapshots/new").Press("Make the snapshot", "name", "with-memory", "vmstate", "yes")
	if got := s.Lab.Guest(100).Snapshots; len(got) != 2 || !got[1].Memory {
		t.Fatalf("the snapshots are %+v", got)
	}
	page.Follow("Describe of before-update").At(web+"/snapshots/before-update").Press("Keep it", "description", "Version 1").At(web).Has("Version 1").Lacks("Before <version> 2")

	// Going back loses what came after, so it takes the name of the machine.
	s.Lab.Change(100, func(g *lab.Guest) { g.Config["cores"] = 8 })
	question := b.Open(web).Has("8 cores").Follow("Go back to it of before-update").At(web+"/snapshots/before-update/back").
		Has("Everything that was written since", "web-01 is off afterwards", "Type web-01 to go on.")
	question.Press("Go back", "name", "web").Is(422).Has("This is another name. Nothing was changed.")
	has(s, 100, "cores", "8")
	question.Press("Go back", "name", "web-01").At(web).Has("web-01 goes back to “before-update”.", "2 cores", "Off")
	has(s, 100, "cores", "2")
	b.Open(web + "/snapshots/with-memory/back").Has("runs afterwards as it did then")

	// Another snapshot with the same name is not the one that was shown.
	gone := b.Open(web + "/snapshots/before-update/delete")
	s.Lab.Change(100, func(g *lab.Guest) { g.Snapshots[0].Time -= 3600 })
	s.Lab.Changes()
	for _, p := range []*portaltest.Page{gone.Press("Delete the snapshot"), question.Press("Go back", "name", "web-01")} {
		p.Is(409).Has("Another snapshot has this name now")
	}
	if got := s.Lab.Changes(); len(got) > 0 {
		t.Errorf("the cluster was asked for %q", got)
	}
	b.Open(web + "/snapshots/before-update/delete").Has("web-01 stays as it is").Press("Delete the snapshot").At(web).Has("The snapshot “before-update” is being deleted.").Withholds("Describe of before-update")
	b.Open(web + "/snapshots/before-update/delete").Is(404)
	gone.Press("Delete the snapshot").Is(404)

	// What the provider allows.
	s.Exec(`UPDATE vdc_quotas SET max_snapshots = 1 WHERE vdc_id = 'production'`)
	b.Open(web+"/snapshots/new").Press("Make the snapshot", "name", "one-more").Is(409).Has("This is more than you may have")

	viewer := s.As(portaltest.Viewer)
	viewer.Open(web).Has("with-memory").Withholds("Make one", "Delete of with-memory", "Go back to it of with-memory", "Describe of with-memory")
	s.Lab.Changes()
	for _, path := range []string{"/snapshots/new", "/snapshots/with-memory", "/snapshots/with-memory/back", "/snapshots/with-memory/delete"} {
		viewer.Open(web + path).Is(403)
		viewer.Post(web+path, "tenant", "acme", "name", "web-01", "is", "x", "description", "x").Is(403)
		s.As(portaltest.Neighbor).Open(web + path).Is(404)
	}
	if got := s.Lab.Changes(); !slices.Equal(got, nil) {
		t.Errorf("somebody who may only look did %q", got)
	}
}
