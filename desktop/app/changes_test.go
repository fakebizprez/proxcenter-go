package app

import "testing"

func TestChangesPage(t *testing.T) {
	w, _, _, cluster, db := adaDB(t)
	for _, q := range []string{
		`INSERT INTO change_log (connection_id, at, since, kind, object, name, action, fields, who) SELECT $1, now() AT TIME ZONE 'UTC' - interval '1 day', now() AT TIME ZONE 'UTC' - interval '1 day', 'pool', 'pool' || n, 'pool' || n, 'added', '[]', '{}' FROM generate_series(1, 250) n`,
		`INSERT INTO change_log (connection_id, at, since, kind, object, name, node, action, fields, who) VALUES
			($1, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC' - interval '10 minutes', 'guest', '100', 'web', 'pve1', 'changed', '[{"key":"cores","before":"2","after":"4"},{"key":"description","before":"","after":"","hidden":true},{"key":"net0","before":"virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1","after":"virtio=BC:24:11:00:00:01,bridge=vmbr1,firewall=1"}]', '{ada@pve}'),
			($1, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC' - interval '10 minutes', 'firewall-set', 'office', 'office', '', 'removed', '[{"key":"addresses","before":"10.0.0.0/8\n10.1.0.0/16","after":""}]', '{}')`,
	} {
		if _, err := db.Exec(t.Context(), q, cluster); err != nil {
			t.Fatal(err)
		}
	}
	w.click("Changes")
	w.until("cores from 2 to 4, description changed, net0 changed", true)
	w.until("Deleted", true)
	w.picture("changes")
	w.click("web (100): cores from 2 to 4, description changed, net0 changed")
	w.click("Details")
	w.until("Not shown, because it may be a secret.", true)
	w.until("Tasks of these users ran on it at that time: ada@pve.", true)
	w.picture("changes-details")
	w.click("Close")
	w.click("Older")
	w.fill("Search changes", "pool7 new")
	w.until("pool79", true)
	w.click("Show kind")
	w.click("Address set")
	w.until("pool79", false)
}
