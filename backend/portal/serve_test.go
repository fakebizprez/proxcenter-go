package portal_test

import (
	"flag"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

var serve = flag.Duration("serve", 0, "how long TestServe keeps the portal running for a browser")

// TestServe runs the portal with its stand-ins, so that somebody can look at it:
//
//	go test ./backend/portal -v -timeout 2h -run TestServe -serve 1h
//
// It writes down the address. It has to be opened as it stands there, because the
// cookies belong to it.
func TestServe(t *testing.T) {
	if *serve == 0 {
		t.Skip("only with -serve")
	}
	s := portaltest.New(t)
	s.Lab.Replaces = true
	yesterday := time.Now().Add(-24 * time.Hour).Unix()
	for _, vmid := range []int{100, 101} {
		s.Vaults[portaltest.Production].Add(lab.Archive{Kind: "qemu", VMID: vmid, Time: yesterday, Notes: "every night", Config: s.Lab.Guest(vmid).Config})
	}
	s.Lab.Change(100, func(g *lab.Guest) {
		g.Snapshots = []lab.Snapshot{{Name: "before-update", Description: "Goes when the shop runs.", Time: yesterday, Config: g.Config}}
	})
	t.Logf("open %s/portal for %s, and sign in as %s with the password “%s”. The others are in portaltest.", s.URL, *serve, portaltest.Mail(portaltest.Admin), portaltest.Password)
	time.Sleep(*serve)
}
