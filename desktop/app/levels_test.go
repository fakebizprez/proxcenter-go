package app

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

func TestServiceLevelsPage(t *testing.T) {
	w, c, _, cluster, db := adaDB(t)
	ctx := t.Context()
	for _, q := range []string{
		`INSERT INTO uptime_objects (connection_id, kind, object, state, name, type, node, tags) VALUES ($1, 'cluster', '', 'up', 'lab', '', '', '{}'), ($1, 'node', 'pve1', 'up', 'pve1', '', '', '{}'), ($1, 'node', 'pve2', 'down', 'pve2', '', '', '{}'),
			($1, 'guest', '100', 'up', 'web', 'qemu', 'pve1', '{gold}'), ($1, 'guest', '200', 'down', 'dns', 'lxc', 'pve2', '{gold}')`,
		`INSERT INTO uptime_states (connection_id, kind, object, since, state, node) SELECT $1, v.kind, v.object, now() AT TIME ZONE 'UTC' - v.ago::interval, v.state, 'pve1' FROM (VALUES
			('cluster', '', '20 days', 'up'), ('node', 'pve1', '20 days', 'up'), ('node', 'pve2', '20 days', 'up'), ('node', 'pve2', '9 hours', 'down'),
			('guest', '100', '20 days', 'up'), ('guest', '100', '6 days', 'down'), ('guest', '100', '143 hours', 'up'), ('guest', '200', '20 days', 'up'), ('guest', '200', '9 hours', 'down')) v(kind, object, ago, state)`,
		`INSERT INTO uptime_seen (connection_id, from_at, to_at) VALUES ($1, now() AT TIME ZONE 'UTC' - interval '20 days', now() AT TIME ZONE 'UTC' - interval '3 days'), ($1, now() AT TIME ZONE 'UTC' - interval '60 hours', now() AT TIME ZONE 'UTC')`,
	} {
		if _, err := db.Exec(ctx, q, cluster); err != nil {
			t.Fatal(err)
		}
	}
	w.click("Service levels")
	w.until("Measured", true)
	w.until("pve2", true)
	w.click("Week")
	w.until("9 h 0 min", true)
	w.picture("levels")
	w.click("Policies")
	w.until("No policies.", true)
	w.click("New policy")
	w.fill("Name", "Gold")
	w.until("Choose guests, tags or pools.", true)
	w.fill("Guests with these tags", "gold")
	w.choose("Add a guest", "web (100) in lab")
	w.until("Allows 43 min down in 30 days.", true)
	w.picture("levels-policy")
	w.click("Save")
	w.until("“Gold” is saved", true)
	w.until("over by", true)
	w.picture("levels-policies")
	all, target, err := c.Levels(ctx, "7d")
	if err != nil || target != 99.9 || len(all) != 1 || all[0].Figures.Guests != 2 || len(all[0].Guests) != 1 {
		t.Fatalf("%+v %v", all, err)
	}
	w.click("Gold")
	w.click("Its guests")
	w.until("dns (200)", true)
	w.picture("levels-guests")
	w.click("Back")

	w.click("Planned work")
	w.until("No planned work.", true)
	w.click("New planned work")
	w.click("A node")
	w.choose("Node", "pve2")
	w.until("Say why.", true)
	w.fill("Why", "new disks")
	w.picture("levels-planning")
	w.click("Save")
	w.until("The planned work is saved", true)
	w.until("pve2 and its guests, in lab", true)
	plans, err := c.Planned(ctx)
	if err != nil || len(plans) != 1 || plans[0].Ends.Sub(plans[0].Starts).Hours() != 2 {
		t.Fatalf("%+v %v", plans, err)
	}
	w.click("Settings")
	w.until("Target of new policies in percent", true)
	if err := c.SetLevelSettings(ctx, client.LevelSettings{Days: 90, Target: 99}); err != nil {
		t.Fatal(err)
	}
}

func TestShare(t *testing.T) {
	for want, p := range map[string]float64{"100 %": 100, "99.999 %": 99.9994, "99.900 %": 99.9, "98.9 %": 98.94, "0.0 %": 0} {
		if got := upShare(&p); got != want {
			t.Errorf("%v is %s, not %s", p, got, want)
		}
	}
	for want, n := range map[string]int64{"none": 0, "under 1 min": 20, "1 min": 40, "2 h 5 min": 7500, "-3 min": -180, "3 days 2 h": 74 * 3600} {
		if got := long(n); got != want {
			t.Errorf("%d is %s, not %s", n, got, want)
		}
	}
}
