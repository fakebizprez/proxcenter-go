package app

import "testing"

func TestWeaknessesPage(t *testing.T) {
	w, c, _, cluster, db := adaDB(t)
	if _, err := db.Exec(t.Context(), `INSERT INTO weakness_nodes (connection_id, node, at, release, packages, unjudged, problem, found) VALUES
		($1, 'pve1', now() AT TIME ZONE 'UTC', 'trixie', 812, 96, '', '[{"id":"CVE-2026-0001","source":"openssl","packages":["openssl","libssl3t64"],"installed":"3.5.4-1~deb13u1","fixed":"3.5.4-1~deb13u2","urgency":"high","note":"","description":"A hole in the handshake"},
			{"id":"CVE-2026-0004","source":"bash","packages":["bash"],"installed":"5.2-1","fixed":"","urgency":"","note":"Minor issue","description":"Odd prompts"}]'),
		($1, 'pve2', now() AT TIME ZONE 'UTC', '', 0, 0, 'The node cannot be asked over SSH: its address is not known', '[]')`, cluster); err != nil {
		t.Fatal(err)
	}
	w.click("Weaknesses")
	w.until("The node cannot be asked over SSH", true)
	w.picture("weaknesses")
	w.click("pve1")
	w.click("Show its weaknesses")
	w.until("CVE-2026-0001", true)
	w.until("CVE-2026-0004", false)
	w.click("CVE-2026-0001 in openssl")
	w.until("Packages: openssl, libssl3t64", true)
	w.picture("weaknesses-node")
	w.click("Only with a fix")
	w.until("CVE-2026-0004", true)
	w.click("Back")
	w.until("Switch off", true)
	w.click("Switch off")
	w.click("Go on")
	w.until("The daily check is off.", true)
	if v, err := c.Weaknesses(t.Context()); err != nil || v.On || len(v.Nodes) != 2 {
		t.Errorf("%+v %v", v, err)
	}
	w.click("Switch on")
	w.until("Once a day the packages", true)
}
