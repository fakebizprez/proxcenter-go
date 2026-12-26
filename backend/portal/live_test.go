package portal_test

import (
	"net/url"
	"regexp"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// TestLive is about what the server does for the script: it marks the parts that
// stay fresh, says how often, and answers with them.
func TestLive(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Admin)
	marked := regexp.MustCompile(`<div id="([a-z-]+)" data-live="(\d+)">`)
	parts := func(p *portaltest.Page) map[string]string {
		out := map[string]string{}
		for _, m := range marked.FindAllStringSubmatch(p.HTML, -1) {
			out[m[1]] = m[2]
		}
		return out
	}
	calm := parts(b.Open(web))
	if len(calm) < 4 || calm["now"] != "15" || calm["tasks"] != "15" {
		t.Fatalf("the parts are %v", calm)
	}

	until := make(chan struct{})
	s.Lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Until: until} }
	page := b.Open(web).Press("Restart").Has("web-01 is being restarted.", "Restart Runs")
	for id, seconds := range parts(page) {
		if seconds != "3" {
			t.Errorf("%s is read every %s seconds while something goes on", id, seconds)
		}
	}
	// The first machine appears too, and how many there are changes with them.
	for _, address := range []string{"/portal/machines", "/portal/machines?q=nothing"} {
		if got := parts(b.Refresh(address)); got["list"] != "15" || got["count"] != "15" {
			t.Errorf("%s has %v", address, got)
		}
	}

	// The same parts come again, without those that take long.
	s.Lab.Trouble = nil
	close(until)
	fresh := b.Refresh(web).Is(200).Has("web-01", "scsi0", "No snapshots yet").Lacks("No backups yet", "Nobody has written")
	if got := parts(fresh); len(got) != len(calm) {
		t.Errorf("the parts are %v, and were %v", got, calm)
	}
	b.Open(web).Has("No backups yet", "Nobody has written")

	// A line for the next page waits for somebody who opens it.
	quiet := s.As(portaltest.Operator)
	form := quiet.Open(web + "/notes").Form("Keep it")
	form.Set("content", "x")
	quiet.PostOnly(web+"/notes", form)
	quiet.Refresh(web).Lacks("The notes are kept.")
	quiet.Open(web).Has("The notes are kept.")
	quiet.Open(web).Lacks("The notes are kept.")

	// Who was signed out is led away, which the script notices.
	s.Exec(`UPDATE sessions SET revoked_at = now() AT TIME ZONE 'UTC' WHERE user_id = 'operator'`)
	if got := quiet.Refresh(web); len(got.Trail) == 0 {
		t.Errorf("no way to the sign-in: %s", got)
	}
}
