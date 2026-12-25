package app

import (
	"strings"
	"testing"
)

func TestUncovered(t *testing.T) {
	w, c, pve, _ := ada(t)
	job := map[string]any{"id": "nightly", "enabled": 1, "schedule": "02:00", "storage": "vault", "vmid": "100", "mode": "snapshot", "type": "vzdump"}
	pve.Answer("GET /cluster/backup", []any{job})
	pve.Answer("GET /cluster/backup/nightly", job)
	w.click("Without a backup")
	w.until("1 of 2 guests are in a backup job.", true)
	w.until("no job names it", true)
	w.click("dns")
	w.click("Add to a job")
	w.until("Add “dns” to a job", true)
	w.choose("Job", "02:00 to vault, 100")
	w.picture("uncovered-add")
	pve.Calls()
	w.click("Add")
	w.until("“dns” is in the job", true)
	if calls := strings.Join(pve.Calls(), "\n"); !strings.Contains(calls, "100,200") && !strings.Contains(calls, "100%2C200") {
		t.Errorf("the job was not changed: %s", calls)
	}
	w.until("Add “dns” to a job", false)
	w.picture("uncovered")
	w.click("Which need none")
	w.until("New ones, for so many hours", true)
	w.overwrite("New ones, for so many hours", "48")
	w.overwrite("Those with the tag", "scratch")
	w.picture("uncovered-rules")
	w.click("Save")
	w.until("Saved which guests need no backup", true)
	v, err := c.Coverage(t.Context())
	if err != nil || v.Rules.Grace != 48 || v.Rules.Tag != "scratch" {
		t.Errorf("%+v %v", v.Rules, err)
	}
	var cpu string
	if err := w.db.QueryRow(t.Context(), `SELECT value::jsonb->>'cpu_warning' FROM settings WHERE key = 'alert_thresholds'`).Scan(&cpu); err != nil || cpu != "80" {
		t.Errorf("the settings beside it are %q %v", cpu, err)
	}
	w.tracked()
}

func TestWhoIsSignedIn(t *testing.T) {
	w, c, _, _ := ada(t)
	ctx := t.Context()
	if err := c.AddAccount(ctx, "Bob", "bob@example.test", "password-of-bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.db.Exec(ctx, `INSERT INTO sessions (id, user_id, created_at, last_seen_at, ip_address, user_agent)
		SELECT 'bobs', id, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC', '10.9.8.7', 'Mozilla/5.0 (Windows NT 10.0) Firefox/140.0' FROM users WHERE email = 'bob@example.test'`); err != nil {
		t.Fatal(err)
	}
	w.click("Users")
	w.until("bob@example.test", true)
	w.click("bob@example.test")
	w.click("Demand second factor")
	w.until("Demand a second factor from Bob", true)
	w.click("Demand it")
	w.until("Bob must set up a second factor", true)
	var demanded bool
	if err := w.db.QueryRow(ctx, `SELECT require_2fa_enrollment FROM users WHERE email = 'bob@example.test'`).Scan(&demanded); err != nil || !demanded {
		t.Errorf("demanded %v %v", demanded, err)
	}
	// That ended the session, so give another.
	if _, err := w.db.Exec(ctx, `UPDATE sessions SET revoked_at = NULL WHERE id = 'bobs'`); err != nil {
		t.Fatal(err)
	}
	w.picture("users")
	w.click("Who is signed in")
	w.until("Firefox on Windows", true)
	w.until("this app", true)
	w.picture("signed-in")
	w.click("bob@example.test")
	w.click("End the session")
	w.click("Go on")
	w.until("10.9.8.7", false)
	w.click("Sign everyone out")
	w.until("also yours", true)
	w.click("Go on")
	w.until("Everyone is signed out. Sign in again.", true)
	w.tracked()
}
