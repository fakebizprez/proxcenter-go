package portal_test

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
)

func TestActivityPage(t *testing.T) {
	s := portaltest.New(t)
	near := furnish(s)
	const page, log, day = "/portal/activity", "/portal/activity/audit", 24 * time.Hour

	s.Run("nothing", func(s *portaltest.Stage) {
		s.As(portaltest.Viewer).Open("/portal").Follow("Activity").Is(200).At(page).Has("Nothing runs at the moment.", "Nothing happened in this time")
	})

	runs := near.Ran("vzdump", 100, 5*time.Minute, 0, "", "")
	near.Ran("qmstart", 100, 2*time.Hour, 3*time.Second, "OK", "")
	near.Ran("qmsnapshot", 101, 3*time.Hour, 9*time.Second, "unable to reach pve1: no space left on device", "")
	near.Ran("qmigrate", 100, 4*time.Hour, 90*time.Second, "WARNINGS: 1", "")
	near.Ran("qmodd", 100, 5*time.Hour, time.Second, "OK", "")
	near.Ran("qmshutdown", 101, 20*day, time.Second, "OK", "")
	near.Ran("qmstop", 200, time.Hour, time.Second, "OK", "") // of Beta
	near.Ran("vzdump", 200, time.Minute, 0, "", "")

	s.Run("what runs and what ran", func(s *portaltest.Stage) {
		s.Exec(`INSERT INTO audit_logs (id, timestamp, user_id, user_email, action, category, status, tenant_id, details) VALUES ('r', now() AT TIME ZONE 'UTC', 'operator', 'operator@example.test', 'backup', 'vms', 'success', 'acme', '{"upid":"` + runs + `"}')`)
		for _, who := range []string{portaltest.Admin, portaltest.Operator, portaltest.Viewer, portaltest.OneVDC} {
			b := s.As(who)
			first := b.Open(page).Is(200).Has("Back up", "web-01", "Runs", "Start", "Done", "Make a snapshot", "db-01", "Failed", "There was no space left.", "Move to another host", "Done, with warnings", "1m 30s", "qmodd").
				Lacks("Nothing runs", "secret-01", "pve1", "root@pam", "Shut down")
			first.Press("Show", "result", "error").Has("Make a snapshot").Lacks("Move to another host", "qmodd")
			first.Press("Show", "q", "db-").Has("Make a snapshot").Lacks("qmodd")
			first.Press("Show", "q", "secret").Has("Nothing happened in this time").Lacks("secret-01")
			first.Press("Show", "kind", "power").Has("Start").Lacks("Make a snapshot")
			first.Press("Show", "days", "30").Has("Shut down")
			if can := strings.Contains(first.Text, "Audit log"); can != (who == portaltest.Admin) {
				s.Errorf("%s: the audit log is offered: %t", who, can)
			}
		}
		// Who started something is for administrators, and for who did it.
		by := func(who string) bool {
			text := s.As(who).Open(page).Text
			return strings.Count(text, "operator@example.test") > map[bool]int{true: 1}[who == portaltest.Operator]
		}
		if !by(portaltest.Admin) || !by(portaltest.Operator) || by(portaltest.Viewer) {
			s.Errorf("who started it: admin %t, operator %t, viewer %t", by(portaltest.Admin), by(portaltest.Operator), by(portaltest.Viewer))
		}
		s.As(portaltest.Neighbor).Open(page).Has("secret-01", "Switch off").Lacks("web-01", "db-01")
		s.As(portaltest.Owner).Open("/portal").Follow("Activity").Is(200).At(page).Lacks("web-01")
		s.As(portaltest.Provider).Open(page).At("/portal")
		s.Person("norole", "acme", "")
		s.As("norole").Open(page).Is(403).Lacks("web-01")
	})

	s.Run("what Proxmox says about hosts", func(s *portaltest.Stage) {
		// Most of its texts can name hosts and addresses, also those that are not in the
		// virtual datacenter. So people get a sentence that we know, or a number.
		const text = "command '/usr/bin/ssh -e none -o HostKeyAlias=pve7 root@10.0.0.17 pvecm mtunnel' failed: exit code 255"
		moved := near.Ran("qmigrate", 101, 30*time.Minute, time.Second, text, "")
		near.Ran("qmreboot", 101, 40*time.Minute, time.Second, "VM is locked (backup)", "")
		b := s.As(portaltest.Viewer)
		look := func() string {
			page := b.Open(page+"?kind=migration&result=error").Has("Move to another host", "Failed").Lacks("pve7", "10.0.0.17", "ssh", "exit code")
			number := regexp.MustCompile(`the number ([A-Z2-7]{8})\b`).FindStringSubmatch(page.Text)
			if number == nil {
				s.Fatalf("no number in %s", page)
			}
			return number[1]
		}
		number := look()
		if again := look(); again != number {
			s.Errorf("the same failure has the numbers %s and %s", number, again)
		}
		if n := s.Logged(number, moved, "HostKeyAlias=pve7 root@10.0.0.17"); n != 1 {
			s.Errorf("the log has the number and the text %d times", n)
		}
		b.Open(page+"?kind=power&result=error").Has("Something else was being done with the machine: backup.").Lacks("is locked", "the number")
	})

	s.Run("page by page", func(s *portaltest.Stage) {
		for i := range 60 {
			near.Ran("qmconfig", 101, time.Duration(6+i)*time.Hour, time.Second, "OK", "")
		}
		b := s.As(portaltest.Viewer)
		next := b.Open(page + "?days=7&kind=other").Has("1 to 50 of 61").Follow("Next").Is(200).Has("51 to 61 of 61")
		if !strings.Contains(next.Address, "days=7") || !strings.Contains(next.Address, "kind=other") {
			s.Errorf("the next page forgot what was looked for: %s", next.Address)
		}
		next.Follow("Previous").Has("1 to 50 of 61")
		b.Open(page + "?page=x&days=-4&kind=%3Cb%3E&result=y").Is(200)
	})

	s.Run("kept fresh", func(s *portaltest.Stage) {
		// The script reads what runs again and again. The history takes long, so it is
		// not in that answer.
		b := s.As(portaltest.Viewer)
		b.Open(page).Has("Runs now", "What ran")
		r, err := http.NewRequestWithContext(s.Context(), http.MethodGet, s.URL+page, nil)
		if err != nil {
			s.Fatal(err)
		}
		name := s.Kit.Sessions.CookieName()
		r.AddCookie(&http.Cookie{Name: name, Value: b.Cookie(name)})
		r.Header.Set("X-Portal-Live", "1")
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			s.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		if text := string(body); !strings.Contains(text, `<div id="now" data-live="3">`) || !strings.Contains(text, "Runs for") || strings.Contains(text, "What ran") {
			s.Errorf("the script gets %s", text)
		}
	})

	s.Run("a cluster that does not answer", func(s *portaltest.Stage) {
		near.refuse("GET /nodes/pve1/tasks", "pve1: no quorum")
		s.As(portaltest.Viewer).Open(page).Is(200).Has("A part of the history could not be read.").Lacks("pve1")
		near.refuse("GET /nodes/pve1/tasks", "")

		// An empty list would say that nothing goes on. A backup does.
		quiet := []string{"Nothing runs at the moment.", "Nothing happened in this time", "pve1", "Runs for"}
		for _, calls := range [][]string{{"GET /cluster/tasks", "GET /nodes"}, {"GET /cluster/tasks", "GET /nodes/pve1/tasks"}, {"GET /cluster/resources"}} {
			for _, call := range calls {
				near.refuse(call, "pve1: no quorum")
			}
			for _, who := range []string{portaltest.Admin, portaltest.Viewer, portaltest.OneVDC} {
				s.As(who).Open(page).Is(200).Has("What runs could not be read.", "A part of the history could not be read.").Lacks(quiet...)
			}
			for _, call := range calls {
				near.refuse(call, "")
			}
		}
		s.As(portaltest.Viewer).Open(page).Has("Runs for").Lacks("could not be read")
	})

	s.Run("the audit log says what people did", func(s *portaltest.Stage) {
		selfService(s, "acme")
		s.Exec(`DELETE FROM audit_logs`)
		b := s.As(portaltest.Admin)
		b.Open("/portal/networks/production/new").Press("Make it", "displayName", "Wrong Name").Is(400)
		made := b.Open("/portal/networks/production/new").Press("Make it", "displayName", "shop", "description", "").Is(200)
		made.Follow("Change").Press("Change it", "description", "For the shop").Is(200)
		made.Follow("Delete shop").Press("Delete shop", "name", "shop").Is(200)
		b.Open("/portal/backups/production/jobs/new").Press("Make it", "comment", "Nightly").Is(200)
		job := b.Open("/portal/backups").Follow("Nightly")
		job.Press("Run now").Is(200)
		job.Press("Switch it off").Is(200)
		b.Open("/portal/access-keys/accounts/new").Press("Make it", "name", "backup-bot").Is(200).Follow("Give it a role").Press("Give it", "role_id", "role_tenant_viewer").Is(200)
		got := b.Open(log).Is(200)
		want := []string{"Give the role Tenant Viewer: A service account", "Make a service account: backup-bot", "Change a backup job: Nightly", "Run a backup job: Nightly", "Make a backup job: Nightly",
			"Delete a network: shop", "Change a network: shop", "Make a network: shop", "Make a network: The request says “Wrong Name”."}
		if rows := auditRows(got); !slices.Equal(rows, want) {
			s.Errorf("the rows are\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
		}
		got.Lacks("Make a virtual datacenter", "service-account.invalid")
	})

	s.Run("the audit log knows rules, budgets and people", func(s *portaltest.Stage) {
		showsCosts(s, "acme", thisMonth(), "")
		b := s.As(portaltest.Admin)
		s.Person("leaver", "acme", "role_tenant_viewer")
		s.Exec(`DELETE FROM audit_logs`)
		b.Open(people + "/members/leaver/sign-out").Press("Sign out everywhere").Is(200)
		b.Open(costs+"/production/budget").Press("Set the budget", "amount", "150").Is(200)
		b.Open(web+"/firewall").Press("Switch the firewall on", "policy_in", "ACCEPT").Is(200)
		made := b.Open(web+"/firewall/rules/new").Press("Add the rule", "proto", "tcp", "dport", "22").Is(200)
		made.Follow("Change of rule 1").Press("Change it", "dport", "2222").Is(200).Follow("Delete of rule 1").Press("Delete the rule").Is(200)
		const machine = "100 in Production"
		want := []string{"Delete a firewall rule: " + machine, "Change a firewall rule: " + machine, "Add a firewall rule: " + machine, "Change the firewall of a machine: " + machine,
			"Change a budget: Production", "End all sessions of somebody: leaver@example.test"}
		if rows := auditRows(b.Open(log).Is(200)); !slices.Equal(rows, want) {
			s.Errorf("the rows are\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
		}
	})

	s.Run("nobody chooses what the audit log says", func(s *portaltest.Stage) {
		// Whoever sends a request can put any name into it. The log says what was done to
		// what, whatever they wrote.
		s.Exec(`DELETE FROM audit_logs`)
		b := s.As(portaltest.Admin)
		made := b.Open("/portal/networks/production/new").Press("Make it", "displayName", "prod", "description", "").Is(200)
		id := strings.TrimPrefix(made.Address, "/portal/networks/production/")
		if got := apitest.Ask(s.T, s.Kit, portaltest.Admin, "PUT", "/api/v1/vdcs/production/vnets/"+id+"?name=forged-one", `{"description":"x","name":"forged-two","displayName":"forged-three"}`).Code; got != 200 {
			s.Fatalf("the change answers %d", got)
		}
		if got := apitest.Ask(s.T, s.Kit, portaltest.Admin, "DELETE", "/api/v1/vdcs/production/vnets/"+id+"?name=forged-one", "").Code; got != 200 {
			s.Fatalf("the deletion answers %d", got)
		}
		page := b.Open(log).Has(id).Lacks("forged")
		if rows := auditRows(page); !slices.Equal(rows, []string{"Delete a network: prod", "Change a network: prod", "Make a network: prod"}) {
			s.Errorf("the rows are %q", rows)
		}
		// Some routes only log the name in the body, whether they use it or not.
		s.Exec(`DELETE FROM audit_logs`, `INSERT INTO audit_logs (id, timestamp, user_email, action, category, resource_type, resource_id, resource_name, status, tenant_id, details) VALUES
			('ct', now() AT TIME ZONE 'UTC', 'admin@example.test', 'create', 'vms', 'guest', '105', 'innocent', 'success', 'acme', '{"route":"/api/v1/connections/lab/guests/lxc/pve1","method":"POST","httpStatus":200,"request":{"vmid":105,"name":"innocent","hostname":"evil"}}')`)
		b.Open(log).Has("Make a machine 105 The request says “innocent”.")
		// Of a request that a route refused, only the id is sure.
		s.Exec(`DELETE FROM audit_logs`)
		if got := apitest.Ask(s.T, s.Kit, portaltest.Operator, "DELETE", "/api/v1/vdcs/production/vnets/front?name=forged-one", "").Code; got != 403 {
			s.Fatalf("the operator gets %d", got)
		}
		if got := apitest.Ask(s.T, s.Kit, portaltest.Operator, "PUT", "/api/v1/guests/lab:qemu:pve1:100/notes?name=forged-one", `{"name":"test-98"}`).Code; got != 400 {
			s.Fatalf("the notes answer %d", got)
		}
		b.Open(log).Has("Delete a network front", "100 in Production The request says “test-98”.").Lacks("forged", "pve1", "(host)")
	})

	s.Run("the audit log", func(s *portaltest.Stage) {
		s.Exec(`DELETE FROM audit_logs`)
		row := func(id, at, who, action, category, kind, name, status, failed, tenant string) {
			s.Exec(fmt.Sprintf(`INSERT INTO audit_logs (id, timestamp, user_id, user_email, action, category, resource_type, resource_id, resource_name, status, error_message, tenant_id, ip_address, details) VALUES
				('%s', '%s', '%s', '%s@example.test', '%s', '%s', nullif('%s', ''), '7', nullif('%s', ''), '%s', nullif('%s', ''), '%s', '192.0.2.50', '{"password":"never shown"}')`, id, at, who, who, action, category, kind, name, status, failed, tenant))
		}
		row("1", "2026-12-01 10:00:00", "admin", "create", "sdn", "vnet", "shop", "success", "", "acme")
		row("2", "2026-12-02 10:00:00", "operator", "login_failed", "auth", "", "", "failure", "", "acme")
		row("3", "2026-12-03 10:00:00", "viewer", "delete", "vms", "qemu", "old-01", "failure", "pve1 said no", "acme")
		s.Exec(`UPDATE audit_logs SET resource_type = 'backup', resource_name = NULL, resource_id = 'main/acme/vm/100/1765670400' WHERE id = '3'`)
		b := s.As(portaltest.Admin)
		b.Open(log).Has("Delete a backup", "Machine 100, 14 December 2025, 00:00 UTC")
		s.Exec(`UPDATE audit_logs SET resource_type = 'qemu', resource_name = 'old-01', resource_id = '7' WHERE id = '3'`)
		row("4", "2026-12-04 10:00:00", "neighbor", "create", "sdn", "vnet", "covert", "success", "", "beta")
		row("5", "2026-12-05 10:00:00", "admin", "some_new.thing", "odd", "odd_kind", "x", "success", "", "acme")
		all := b.Open(page).Follow("Audit log").Is(200).At(log).Has("Make a network", "shop", "admin@example.test", "Sign-in refused", "Delete a machine", "old-01", "Failed", "Some new thing", "192.0.2.50", "Rows are not deleted").Lacks("covert", "neighbor@", "pve1", "never shown")
		s.Exec(`UPDATE security_policies SET audit_auto_cleanup = true, audit_retention_days = 45`)
		b.Open(log).Has("Rows are kept for 45 days").Lacks("not deleted")
		all.Press("Show", "category", "sdn").Has("Make a network").Lacks("Delete a machine")
		all.Press("Show", "result", "failure").Has("Delete a machine", "Sign-in refused").Lacks("Make a network")
		all.Press("Show", "q", "viewer@").Has("Delete a machine").Lacks("Make a network")
		all.Press("Show", "q", "SHOP").Has("Make a network").Lacks("Delete a machine")
		all.Press("Show", "q", "delete").Has("Delete a machine").Lacks("Make a network")
		// Containers are machines too.
		row("6", "2026-12-06 10:00:00", "admin", "delete", "containers", "lxc", "ct-104", "success", "", "acme")
		all.Press("Show", "category", "vms,containers").Has("old-01", "ct-104").Lacks("Make a network")
		all.Press("Show", "from", "2026-12-02", "to", "2026-12-03").Has("Delete a machine", "Sign-in refused").Lacks("Make a network", "Some new thing")
		all.Press("Show", "q", "nobody").Has("Nothing fits")
		b.Open(log + "?from=x&to=y&page=-1").Is(200)
		for _, who := range []string{portaltest.Operator, portaltest.Viewer, portaltest.OneVDC} {
			s.As(who).Open(log).Is(403).Has("Your role does not allow this").Lacks("shop")
		}
		s.As(portaltest.Neighbor).Open(log).Has("covert").Lacks("shop")

		// What a route says itself is for people. What Proxmox said behind it is not.
		row("7", "2026-12-07 10:00:00", "admin", "start", "vms", "qemu", "web-01", "failure", "pve7 (10.0.0.17): connection refused", "acme")
		b.Open(log+"?category=vms&q=web-01").Has("web-01", "the number").Lacks("pve7", "10.0.0.17")
		s.Exec(`UPDATE audit_logs SET details = '{"httpStatus": 409, "route": "/x"}', error_message = 'The name is in use' WHERE id = '7'`)
		b.Open(log + "?category=vms&q=web-01").Has("The name is in use.").Lacks("the number")
		s.Exec(`UPDATE audit_logs SET error_message = 'Failed to create the network: PVE 500 /nodes/pve7/network: it already exists' WHERE id = '7'`)
		b.Open(log+"?category=vms&q=web-01").Has("the number").Lacks("pve7", "PVE")
		s.Exec(`UPDATE audit_logs SET details = '{"httpStatus": 500, "route": "/x"}', error_message = 'unable to reach pve7: no space left on device' WHERE id = '7'`)
		b.Open(log+"?category=vms&q=web-01").Has("There was no space left.").Lacks("pve7", "the number")
		s.Exec(`DELETE FROM audit_logs WHERE id = '7'`)
		// What other parts of the server write there has words too.
		row("8", "2026-12-08 10:00:00", "admin", "walls.update", "firewall", "guest", "web-01", "success", "", "acme")
		row("9", "2026-12-08 11:00:00", "viewer", "invite.accept", "users", "invite", "new@example.test", "failure", "The inviter may not give this role any more", "acme")
		b.Open(log).Has("Change the walls of a machine", "Accept an invitation", "The inviter may not give this role any more.").
			Press("Show", "category", "firewall").Has("Change the walls of a machine").Lacks("Accept an invitation")
		s.Exec(`DELETE FROM audit_logs WHERE id IN ('8', '9')`)
		s.As(portaltest.Owner).Open(log).Is(200).Lacks("shop")
		for i := range 60 {
			row(fmt.Sprintf("n%d", i), "2026-11-01 10:00:00", "admin", "update", "sdn", "vnet", "shop", "success", "", "acme")
		}
		b.Open(log + "?category=sdn").Has("1 to 50 of 61").Follow("Next").Has("51 to 61 of 61")
	})
}

// auditRows returns what each row of the audit log says that was done, and to what. The
// line below a name, with the id, is left out.
func auditRows(p *portaltest.Page) (rows []string) {
	tags := regexp.MustCompile(`<[^>]*>`)
	for _, line := range regexp.MustCompile(`(?s)<tr>.*?</tr>`).FindAllString(p.HTML, -1) {
		if cells := regexp.MustCompile(`(?s)<span class="name">(.*?)</span>\s*</td>\s*<td[^>]*>(.*?)</td>`).FindStringSubmatch(line); cells != nil {
			which, _, _ := strings.Cut(cells[2], "<br")
			rows = append(rows, strings.TrimSpace(cells[1])+": "+strings.TrimSpace(tags.ReplaceAllString(which, "")))
		}
	}
	return rows
}
