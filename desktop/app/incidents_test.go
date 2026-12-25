package app

import (
	"strings"
	"testing"
)

func TestIncidentsPage(t *testing.T) {
	w, c, _, cluster, db := adaDB(t)
	ctx := t.Context()
	for _, q := range []string{
		`INSERT INTO frontend_alerts (id, tenant_id, fingerprint, severity, message, source, first_seen_at, last_seen_at, updated_at) VALUES
			('a1', 'default', 'rule:r:' || $1 || ':node:pve2', 'crit', 'pve2 does not answer', 'lab', now() AT TIME ZONE 'UTC' - interval '3 hours', now() AT TIME ZONE 'UTC', now()),
			('a2', 'default', 'rule:r:' || $1 || ':guest:200', 'warn', 'dns is stopped', 'lab', now() AT TIME ZONE 'UTC' - interval '2 hours', now() AT TIME ZONE 'UTC', now())`,
		`INSERT INTO change_log (connection_id, at, since, kind, object, name, action, fields, who) VALUES ($1, now() AT TIME ZONE 'UTC' - interval '4 hours', now() AT TIME ZONE 'UTC' - interval '250 minutes', 'options', '', 'Datacenter', 'changed', '[{"key":"migration","before":"","after":"insecure"}]', '{}')`,
		`INSERT INTO uptime_objects (connection_id, kind, object, state, name, type, node, tags) VALUES ($1, 'node', 'pve2', 'down', 'pve2', '', '', '{}')`,
		`INSERT INTO uptime_states (connection_id, kind, object, since, state, node) VALUES ($1, 'node', 'pve2', now() AT TIME ZONE 'UTC' - interval '9 days', 'up', ''), ($1, 'node', 'pve2', now() AT TIME ZONE 'UTC' - interval '185 minutes', 'down', '')`,
		`INSERT INTO uptime_seen (connection_id, from_at, to_at) VALUES ($1, now() AT TIME ZONE 'UTC' - interval '9 days', now() AT TIME ZONE 'UTC')`,
	} {
		if _, err := db.Exec(ctx, q, cluster); err != nil {
			t.Fatal(err)
		}
	}
	w.click("Alerts")
	w.until("pve2 does not answer", true)
	w.click("pve2 does not answer")
	w.click("New incident")
	w.click("Create")
	w.until("The incident is open", true)
	w.click("Incidents")
	w.until("3 h 0 min", true)
	w.picture("incidents")
	w.click("pve2 does not answer")
	w.click("Open it")
	w.until("The incident was opened.", true)
	w.until("The node pve2 was down for 3 h 5 min and still is", true)
	w.until("Options Datacenter: migration set to insecure", true)
	w.click("Add an alert")
	w.until("dns is stopped", true)
	w.click("dns is stopped")
	w.click("Add it")
	w.until("An alert was added: dns is stopped", true)
	w.click("New task")
	w.fill("What is to be done", "Buy a battery")
	w.click("Save")
	w.until("Buy a battery", true)
	w.click("Buy a battery")
	w.until("The task is done", true)
	w.until("The task is open again", false) // nothing but a click writes
	w.click("New note")
	w.fill("What you found or did", "The power was off.")
	w.click("Save")
	w.until("The note is saved", true)
	w.until("The power was off.", true)
	w.click("Change")
	w.fill("Cause", "The power supply burnt out.")
	w.picture("incidents-change")
	w.click("Save")
	w.until("The incident is changed", true)
	w.until("The power supply burnt out.", true)
	w.click("Solved")
	w.until("The incident is solved", true)
	w.until("Open again", true)
	w.picture("incidents-one")
	all, err := c.Incidents(ctx, "solved")
	if err != nil || len(all) != 1 || all[0].Alerts != 2 || all[0].Tasks != 0 || all[0].Severity != "crit" || !strings.Contains(all[0].Cause, "burnt") {
		t.Fatalf("%+v %v", all, err)
	}
	w.click("Delete “The power was off.”")
	w.click("Go on")
	w.until("It is deleted", true)
	w.until("The power was off.", false)
	w.click("Delete")
	w.fill("Type its name to go on", all[0].Title)
	w.click("Delete it")
	w.until("The incident is deleted", true)
	w.until("No open incidents.", true)
}
