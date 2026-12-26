package netguard

import (
	"errors"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// The alert opens once a change was refused, and ends when nothing foreign waits
// any more. Until then nobody asks the cluster.
func TestPausedAlert(t *testing.T) {
	g, c, conn := stage(t)
	var asked atomic.Int32
	c.Trouble = func(string, string, url.Values) *lab.Trouble { asked.Add(1); return nil }
	find := func(want int) []alerts.Finding {
		t.Helper()
		all, err := g.findings(t.Context())
		if err != nil || len(all["default"]) != want || len(all) > 1 {
			t.Errorf("%+v, %v, want %d", all, err, want)
		}
		return all["default"]
	}

	c.Stage("zones", "lab", row{"mtu": 1400})
	find(0)
	if n := asked.Load(); n != 0 {
		t.Errorf("a cluster that is not paused was asked %d times", n)
	}
	var paused *Paused
	if err := g.Clear(t.Context(), conn); !errors.As(err, &paused) {
		t.Fatal(err)
	}
	if got := find(1); len(got) == 1 && got[0] != (alerts.Finding{Key: "c", Severity: "warn", Message: "Network changes of tenants are paused on cluster c", Source: "c", Kind: "cluster", ID: "c", Name: "c"}) {
		t.Errorf("%+v", got[0])
	}
	// It goes on while nobody can tell.
	c.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if path == zonesPath {
			return &lab.Trouble{Away: true}
		}
		return nil
	}
	find(1)
	c.Trouble = nil
	find(1)
	c.Stage("zones", "lab", row{"mtu": nil})
	find(0)
	if !g.PausedSince(conn).IsZero() {
		t.Error("the pause has not ended")
	}

	// A connection that was deleted meanwhile is forgotten.
	c.Stage("zones", "lab", row{"mtu": 1400})
	if err := g.Clear(t.Context(), conn); err == nil {
		t.Fatal("not paused")
	}
	apitest.Exec(t, g.kit, `DO $$ BEGIN DELETE FROM provider_connections; DELETE FROM "Connection"; END $$`)
	find(0)
	if len(g.paused) != 0 {
		t.Error("a connection that is gone is still paused")
	}
}

// Another server does not know what the last one refused. The open alert says so, and it
// goes on until nothing foreign waits.
func TestPausedAlertOutlivesTheServer(t *testing.T) {
	g, c, _ := stage(t)
	c.Stage("zones", "lab", row{"mtu": 1400})
	open := func(status string) {
		apitest.Exec(t, g.kit, `INSERT INTO frontend_alerts (id, tenant_id, fingerprint, severity, message, source, source_type, entity_id, status, first_seen_at, last_seen_at, created_at, updated_at)
			VALUES ('`+status+`', 'default', 'network-guard:`+status+`', 'warn', 'x', 'c', 'network-guard', 'c', '`+status+`', now(), now(), now(), now())`)
	}
	find := func(g *Guard, want int) {
		t.Helper()
		if all, err := g.findings(t.Context()); err != nil || len(all["default"]) != want {
			t.Errorf("%+v, %v, want %d", all, err, want)
		}
	}
	open("resolved")
	find(Of(apitest.Restart(t, g.kit)), 0)
	open("acknowledged")
	next := Of(apitest.Restart(t, g.kit))
	find(next, 1)
	find(next, 1)
	c.Stage("zones", "lab", row{"mtu": nil})
	find(next, 0)
	c.Stage("zones", "lab", row{"mtu": 1400})
	find(next, 0) // nothing was refused since
}
