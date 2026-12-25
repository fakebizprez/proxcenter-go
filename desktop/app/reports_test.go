package app

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

func TestReportsPage(t *testing.T) {
	w, c, _, _, db := adaDB(t)
	ctx := t.Context()
	letters, port := apitest.MailServer(t)
	w.click("Reports")
	w.until("No report is sent.", true)
	w.click("Make a report")
	w.picture("reports-make")
	w.click("Make it")
	w.until("is saved", true)
	if page := string(w.file); !strings.Contains(page, "<h1>Infrastructure report</h1>") || !strings.Contains(page, "pve1") || strings.Contains(page, "could not be read") {
		t.Errorf("a report of %d bytes", len(page))
	}
	w.click("New report by e-mail")
	w.until("Give the report a name.", true)
	w.fill("Name", "Weekly")
	w.fill("To", "boss@example.test, ops@example.test")
	w.choose("On", "Friday")
	w.choose("At", "06:00")
	w.picture("reports-mailing")
	w.click("Save")
	w.until("“Weekly” is saved", true)
	w.until("Every Friday at 06:00", true)
	all, err := c.Mailings(ctx)
	if err != nil || len(all) != 1 || all[0].Day != 5 || all[0].Hour != 6 || len(all[0].Recipients) != 2 || all[0].Zone != here() {
		t.Fatalf("%+v %v", all, err)
	}
	w.click("Weekly")
	w.click("Send now")
	w.click("Go on")
	w.until("no mail server is set up under Alert rules", true)
	if _, err := db.Exec(ctx, fmt.Sprintf(`INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ('alert_messages', 'default', '{"email":{"host":"127.0.0.1","port":%d,"security":"none","from":"px@example.test"}}', now())`, port)); err != nil {
		t.Fatal(err)
	}
	w.click("Send now")
	w.click("Go on")
	w.until("“Weekly” is sent", true)
	if letter := <-letters; !strings.Contains(letter, "RCPT TO:<boss@example.test>") {
		t.Errorf("%.300s", letter)
	}
	w.picture("reports")
	w.click("Delete")
	w.click("Go on")
	w.until("“Weekly” is deleted", true)
	w.until("No report is sent.", true)
}

func TestWhenSent(t *testing.T) {
	for want, m := range map[string]client.Mailing{
		"Every day at 07:00":                         {Every: "day", Day: 1, Hour: 7, Zone: here()},
		"Every Sunday at 00:00":                      {Every: "week", Day: 7, Zone: here()},
		"Day 28 of the month at 23:00 (Mars/Crater)": {Every: "month", Day: 28, Hour: 23, Zone: "Mars/Crater"},
	} {
		if got := whenSent(m); got != want {
			t.Errorf("%s, not %s", got, want)
		}
	}
}
