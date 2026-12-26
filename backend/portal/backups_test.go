package portal_test

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestBackupsPage(t *testing.T) {
	s := portaltest.New(t)
	near := furnish(s)
	near.Backups(map[string]any{"id": "theirs", "type": "vzdump", "enabled": 1, "schedule": "03:00", "storage": "vault-beta", "pool": portaltest.Beta, "comment": "Secret job"},
		map[string]any{"id": "everything", "type": "vzdump", "enabled": 1, "node": "elsewhere", "schedule": "04:00", "storage": "vault-production", "all": 1, "comment": "Job of the provider"})
	const list, day = "/portal/backups", 24 * time.Hour
	old := back(s, portaltest.Production, 100, "web-01", 9*day, lab.Archive{})
	back(s, portaltest.Production, 100, "web-01", day, lab.Archive{Check: "failed"})
	kept := back(s, portaltest.Production, 101, "db-01", 2*day, lab.Archive{Check: "none", Protected: true})
	others := back(s, portaltest.Beta, 200, "secret-01", day, lab.Archive{Check: "none"})
	provider := func(name string, value any) {
		near.Job("everything", func(j map[string]any) {
			if j[name] = value; value == nil {
				delete(j, name)
			}
		})
	}
	var id, job string // of the job that is made

	s.Run("without a job", func(s *portaltest.Stage) {
		for who, may := range map[string]bool{portaltest.Admin: true, portaltest.Operator: false, portaltest.Viewer: false, portaltest.OneVDC: false} {
			page := s.As(who).Open("/portal").Follow("Backups").Is(200).At(list).Has("web-01", "db-01", "Its job is for another place").Lacks("secret-01", "elsewhere", "Secret job", "Job of the provider", "pve1", "test-01")
			if can := strings.Contains(page.Text, "New backup job"); can != may {
				s.Errorf("%s may make a job: %t", who, can)
			}
		}
		s.As(portaltest.Admin).Open(list).Has("There is no backup job yet")
		s.As(portaltest.Neighbor).Open(list).Has("Secret job", "Every machine is in a backup job").Lacks("web-01")
		s.As(portaltest.Owner).Open(list).At("/portal")
	})

	s.Run("a job of the provider", func(s *portaltest.Stage) {
		provider("node", nil)
		// While it is off, nobody has a job. What it is called stays with the provider.
		provider("enabled", 0)
		s.As(portaltest.Admin).Open(list).Has("No job of yours backs it up").Lacks("Job of the provider")
		s.As(portaltest.Viewer).Open(list).Has("The job that has it is switched off").Lacks("Job of the provider")
		provider("enabled", 1)
		s.As(portaltest.Admin).Open(list).Has("Every machine is in a backup job", "The provider backs up your machines").Lacks("Job of the provider")
		provider("node", "elsewhere")
	})

	s.Run("a new job", func(s *portaltest.Stage) {
		page := s.As(portaltest.Admin).Open(list).Follow("New backup job").Is(200).At(list+"/production/jobs/new").Has("Production", "vault-production (Backup Server), 90 GiB free").Lacks("disks, ")
		near.Changes()
		page = page.Press("Make it", "comment", "Nightly <one>", "time", "late").Is(422).Has("Write the time like 02:30.")
		page = page.Press("Make it", "time", "21:30", "keepLast", "many").Is(422).Has("Write a whole number.")
		if near.Changes() != nil {
			s.Error("a refused form changed the cluster")
		}
		page = page.Press("Make it", "days", "sat", "keepLast", "3", "keepWeekly", "4").Is(200).At(list).Has("The backup job is there.", "Nightly <one>", "Every Saturday at 21:30", "3 latest, 4 weekly", "Every machine is in a backup job")
		sent := near.Changes()
		if len(sent) != 1 {
			s.Fatalf("%q", sent)
		}
		form, _ := url.ParseQuery(strings.TrimPrefix(sent[0], "POST /cluster/backup "))
		for name, want := range map[string]string{"pool": "production", "storage": "vault-production", "schedule": "sat 21:30", "prune-backups": "keep-last=3,keep-weekly=4", "mode": "snapshot", "enabled": "1", "comment": "Nightly <one>", "notes-template": "{{guestname}}", "all": "", "vmid": ""} {
			if form.Get(name) != want {
				s.Errorf("%s is %q, want %q", name, form.Get(name), want)
			}
		}
		id = near.Jobs()[2]["id"].(string)
		job = list + "/production/jobs/" + id
		// The same form once more, as after a double click, makes no second job.
		typed := []string{"comment", "Twice", "time", "22:00"}
		again := s.As(portaltest.Admin).Open(list + "/production/jobs/new")
		again.Press("Make it", typed...).Is(200).Has("The backup job is there.")
		again.Press("Make it", typed...).Is(200).Has("The backup job is there.")
		if len(near.Jobs()) != 4 || len(near.Changes()) != 1 {
			s.Errorf("%d jobs after the same form twice", len(near.Jobs()))
		}
		near.Backups(near.Jobs()[:3]...)
		for _, who := range []string{portaltest.Operator, portaltest.Viewer, portaltest.OneVDC} {
			b := s.As(who)
			b.Open(list).Has("Every machine is in a backup job").Lacks("Nightly")
			b.Open(list + "/production/jobs/new").Is(403)
			b.Post(list+"/production/jobs/new", "tenant", "acme", "time", "21:30", "storage", "vault-production").Is(403)
			b.Open(job).Is(403)
		}
		if near.Changes() != nil {
			s.Error("somebody made a job who may not")
		}
	})

	const command = "vzdump 100 101 --storage vault-production --mode snapshot --prune-backups keep-last=3,keep-weekly=4 --notes-template '{{guestname}}' --quiet 1"
	history := func() {
		near.Ran("vzdump", 0, 8*day, 90*time.Second, "OK", command)
		near.Ran("vzdump", 0, day, 2*time.Minute, "job errors", command)
		near.Ran("vzdump", 0, time.Hour, time.Minute, "OK", "vzdump 200 --storage vault-beta")
	}

	s.Run("what became of it", func(s *portaltest.Stage) {
		history()
		page := s.As(portaltest.Admin).Open(list).Has("Failed").Follow("Nightly <one>").Is(200).At(job)
		if !strings.Contains(page.HTML, `<div id="runs" data-live="15">`) {
			s.Error("the runs do not stay fresh")
		}
		page.Has("Every Saturday at 21:30", "3 latest, 4 weekly", "vault-production", "While they run", "Failed", "At least one machine could not be backed up.", "Done", "1m 30s", "2m 0s").Lacks("pve1", "200")
	})

	s.Run("why it failed", func(s *portaltest.Stage) {
		failed := near.Ran("vzdump", 0, 2*time.Hour, time.Minute, "could not activate storage 'vault': error fetching datastores - 500 Can't connect to 10.0.0.17:8007 on pve7", command)
		page := s.As(portaltest.Admin).Open(job).Has("Failed", "the number").Lacks("pve7", "10.0.0.17", "datastores")
		number := regexp.MustCompile(`the number ([A-Z2-7]{8})\b`).FindStringSubmatch(page.Text)
		if number == nil || s.Logged(number[1], failed, "10.0.0.17:8007") != 1 {
			s.Errorf("the number %v is not in the log", number)
		}
		near.Forget(failed)
	})

	s.Run("a run that nobody shows", func(s *portaltest.Stage) {
		// A run is not shown to a tenant when it had a machine that is gone, and neither
		// is one on a host that does not answer. A job that ran must not look like one
		// that never did.
		b := s.As(portaltest.Admin)
		never := []string{"None in 30 days", "It has not run in this time", "pve1", "102"}
		near.Forget()
		b.Open(list).Has("None in 30 days").Lacks("No run is known")
		b.Open(job).Has("It has not run in this time")
		hidden := near.Ran("vzdump", 0, 26*time.Hour, 2*time.Minute, "OK", "vzdump 100 101 102 --storage vault-production --mode snapshot --prune-backups keep-last=3,keep-weekly=4 --notes-template '{{guestname}}' --quiet 1")
		b.Open(list).Has("No run is known").Lacks(never...)
		b.Open(job).Has("No run is known", "a machine that is gone by now").Lacks(never...)
		history()
		b.Open(job).Has("1m 30s", "a machine that is gone by now").Lacks("No run is known")
		b.Open(list).Has("There may be a later one.").Lacks("No run is known")
		near.refuse("GET /nodes/pve1/tasks", "pve1: no quorum")
		b.Open(list).Has("No run is known").Lacks(never...)
		b.Open(job).Has("No run is known", "could not be read").Lacks(never...)
		near.refuse("GET /nodes/pve1/tasks", "")
		near.Forget(hidden)
		b.Open(job).Has("1m 30s").Lacks("No run is known", "gone by now", "could not be read")
		b.Open(list).Lacks("There may be")
	})

	s.Run("a run that goes on", func(s *portaltest.Stage) {
		live := func(every string) {
			s.Helper()
			if page := s.As(portaltest.Admin).Open(job); !strings.Contains(page.HTML, `<div id="runs" data-live="`+every+`">`) {
				s.Errorf("the runs are not read again every %s seconds", every)
			}
		}
		live("15")
		runs := near.Ran("vzdump", 0, time.Minute, 0, "", command)
		live("3")
		near.Forget(runs)
	})

	s.Run("by hand", func(s *portaltest.Stage) {
		near.Changes()
		b, refuses := s.As(portaltest.Admin), s.Lab.Trouble
		s.Lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Exit: "interrupted by signal"} } // so that no backup is made
		defer func() { s.Lab.Trouble = refuses }()
		b.Open(job).Press("Run now").Is(200).At(job).Has("The backup has started.")
		if sent := near.Changes(); len(sent) != 1 || !strings.HasPrefix(sent[0], "POST /nodes/pve1/vzdump ") || !strings.Contains(sent[0], "vmid=100%2C101") {
			s.Errorf("the cluster got %q", sent)
		}
		s.Exec(`UPDATE vdc_quotas SET max_backups = 1 WHERE vdc_id = 'production'`)
		b.Open(job).Press("Run now").Is(409).Has("This is more than you may have", "ask the provider for more")
		s.Exec(`UPDATE vdc_quotas SET max_backups = NULL WHERE vdc_id = 'production'`)
		if sent := near.Changes(); sent != nil {
			s.Errorf("the cluster got %q", sent)
		}
	})

	s.Run("changing it", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		page := b.Open(job).Follow("Change").At(job + "/change")
		if form := page.Form("Change it"); form.Get("days") != "sat" || form.Get("time") != "21:30" || form.Get("keepLast") != "3" || form.Get("keepWeekly") != "4" || form.Get("storage") != "vault-production" {
			s.Errorf("the form does not have what is there: %v", form)
		}
		page.Press("Change it", "keepLast", "", "keepWeekly", "").Is(422).Has("Say how many to keep.")
		page.Press("Change it", "comment", "", "days", "", "time", "05:00", "keepDaily", "7").Is(200).At(job).Has("Backup job "+id+" is changed.", "Every day at 05:00", "3 latest, 7 daily, 4 weekly")
		// A schedule that the form cannot show stays, unless somebody chooses another one.
		near.Job(id, func(j map[string]any) { j["schedule"] = "mon..wed */4:00" })
		page = b.Open(job + "/change").Has("As it is now: mon..wed */4:00")
		near.Changes()
		page.Press("Change it", "comment", "Often").Is(200)
		if sent := near.Changes(); len(sent) != 1 || strings.Contains(sent[0], "schedule") || strings.Contains(sent[0], "pool") {
			s.Errorf("the cluster got %q", sent)
		}
		// A time alone says nothing, because nobody knows for which days.
		b.Open(job+"/change").Press("Change it", "time", "05:00").Is(422).Has("Choose the days too.")
		if sent := near.Changes(); sent != nil {
			s.Errorf("the cluster got %q", sent)
		}
		b.Open(job+"/change").Press("Change it", "days", "mon", "time", "05:00").Is(200).Has("Every Monday at 05:00")
		b.Open(job).Press("Switch it off").At(job).Has("Often is switched off.", "Off")
		if near.Jobs()[2]["enabled"] != 0 {
			s.Error("the job still runs")
		}
		provider("all", 0)
		b.Open(list).Has("The job that has it is switched off")
		provider("all", 1)
		b.Open(job).Press("Switch it on").Has("Often is switched on.")
	})

	s.Run("a job that keeps everything", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		prune := near.Jobs()[2]["prune-backups"]
		keep := func(what any) { near.Job(id, func(j map[string]any) { j["prune-backups"] = what }) }
		for _, all := range []any{"keep-all=1", map[string]any{"keep-all": 1}} {
			keep(all)
			page := b.Open(job).Has("Keeps of each machine All").Follow("Change").Has("All backups are kept now.")
			near.Changes()
			page.Press("Change it", "days", "", "time", "06:00").Is(200).Has("Every day at 06:00", "Keeps of each machine All")
			if sent := near.Changes(); len(sent) != 1 || strings.Contains(sent[0], "prune") {
				s.Errorf("the cluster got %q", sent)
			}
		}
		b.Open(list).Has("Keeps all of them").Lacks("Keeps All")
		b.Open(job+"/change").Press("Change it", "keepLast", "5").Is(200).Has("Keeps of each machine 5 latest")
		if got := near.Jobs()[2]["prune-backups"]; got != "keep-last=5" {
			s.Errorf("the job keeps %v", got)
		}
		keep(prune)
		b.Open(job + "/change").Lacks("All backups are kept now.")
	})

	s.Run("who may not", func(s *portaltest.Stage) {
		near.Changes()
		for _, who := range []string{portaltest.Operator, portaltest.Viewer, portaltest.OneVDC} {
			for _, act := range []string{"run", "off", "on", "change", "delete"} {
				s.As(who).Post(job+"/"+act, "tenant", "acme", "name", "Often", "time", "05:00", "storage", "vault-production", "keepLast", "1").Is(403)
			}
		}
		// The job of another tenant, and that of the provider, are not there.
		neighbor, admin := s.As(portaltest.Neighbor), s.As(portaltest.Admin)
		for _, act := range []string{"run", "off", "on", "change", "delete"} {
			neighbor.Post(list+"/beta/jobs/"+id+"/"+act, "tenant", "beta", "name", "Often", "time", "05:00", "storage", "vault-production", "keepLast", "1").Is(404)
			admin.Post(list+"/production/jobs/everything/"+act, "tenant", "acme", "name", "Job of the provider", "time", "05:00", "storage", "vault-production", "keepLast", "1").Is(404)
		}
		neighbor.Open(job).Is(404)
		neighbor.Open(list + "/beta/jobs/" + id).Is(404).Lacks("Often")
		if sent := near.Changes(); sent != nil {
			s.Errorf("the cluster got %q", sent)
		}
	})

	s.Run("deleting it", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		page := b.Open(job).Follow("Delete the job").At(job+"/delete").Has("Delete Often?", "The backups that it made stay.", "Type Often to go on.")
		page.Press("Delete the job", "name", "often").Is(422)
		page.Press("Delete the job", "name", "Often").Is(200).At(list).Has("The backup job Often is deleted.", "Its job is for another place")
		if len(near.Jobs()) != 2 {
			s.Errorf("%d jobs are left", len(near.Jobs()))
		}
		b.Open(job).Is(404)
	})

	s.Run("the backups", func(s *portaltest.Stage) {
		// The list has a line for each machine, and its backups are a page further.
		page := s.As(portaltest.Admin).Open(list).Has("web-01", "Machine 100", "1 damaged", "db-01", "Not checked").Lacks("secret-01")
		page.Press("Show", "q", "db-").Has("db-01").Lacks("damaged")
		page.Press("Show", "q", "nothing").Has("No machine fits")
		const web = list + "/production/stored/backups/vm/100"
		if !strings.Contains(page.HTML, `href="`+web+`"`) {
			s.Error("no link leads to the backups of web-01")
		}
		s.As(portaltest.Admin).Open(web).Is(200).Has("2 backups", "3 GiB", "Checked", "Damaged").Lacks("db-01")
		s.As(portaltest.Admin).Open(list+"/production/stored/backups/vm/101").Is(200).Has("db-01", "1 backup", "Not checked", "Protected").Lacks("Delete")
		s.As(portaltest.Admin).Open(list + "/production/stored/backups/vm/200").Is(404).Lacks("secret-01")
		s.As(portaltest.Admin).Open(list + "/production/stored/nothing/vm/100").Is(404)
		s.As(portaltest.Neighbor).Open(list + "/beta/stored/backups/vm/100").Is(404).Lacks("web-01")
		s.As(portaltest.OneVDC).Open(web).Is(403).Lacks("Damaged")
		at := func(vdc, id string) string {
			return list + "/" + vdc + "/stored/backups/" + url.PathEscape(id) + "/delete"
		}
		for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
			b := s.As(who)
			b.Open(web).Is(200).Has("Damaged").Lacks("Delete")
			b.Open(at("production", old)).Is(403)
			b.Post(at("production", old), "tenant", "acme", "name", "web-01").Is(403)
		}
		s.As(portaltest.OneVDC).Open(list).Is(200).Has("The page of a machine shows its own.").Lacks("1 damaged")
		s.As(portaltest.OneVDC).Post(at("production", old), "tenant", "acme", "name", "web-01").Is(403)

		admin := s.As(portaltest.Admin)
		admin.Open(at("production", kept)).Is(200).Has("It is protected").Lacks("Type db-01")
		admin.Open(at("production", others)).Is(404).Lacks("secret-01")
		admin.Post(at("production", others), "tenant", "acme", "name", "secret-01").Is(404)
		s.As(portaltest.Neighbor).Post(at("beta", old), "tenant", "beta", "name", "web-01").Is(404)
		if n := len(s.Vaults[portaltest.Production].Archives()) + len(s.Vaults[portaltest.Beta].Archives()); n != 4 {
			s.Fatalf("%d backups are left", n)
		}
		page = admin.Open(at("production", old)).Is(200).Has("Delete a backup of web-01?", "1 other backup of web-01 stays.")
		page.Press("Delete the backup", "name", "web").Is(422)
		protect := func(on bool) {
			s.Vaults[portaltest.Production].Each(func(a *lab.Archive) { a.Protected = on || a.VMID == 101 })
		}
		protect(true) // since the server has read the list
		page.Press("Delete the backup", "name", "web-01").Has("This backup is protected.")
		protect(false)
		page.Press("Delete the backup", "name", "web-01").Is(200).At(web).Has("The backup is deleted.", "1 backup")
		if left := s.Vaults[portaltest.Production].Archives(); len(left) != 2 || slices.ContainsFunc(left, func(a lab.Archive) bool { return strings.HasSuffix(old, "/"+strconv.FormatInt(a.Time, 10)) }) {
			s.Errorf("the backups are %v", left)
		}
		admin.Open(at("production", old)).Is(404)
	})

	s.Run("two places on one server", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		b.Open(list).Has("web-01").Lacks("main/production") // nobody asks where, as long as all are in one
		s.Exec(`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('old', 'production', 'backups', 'main', 'aa-old')`)
		for vmid, name := range map[int]string{100: "web-01", 101: "db-01"} {
			back(s, "aa-old", vmid, name, 40*day, lab.Archive{})
		}
		if w := apitest.Ask(s.T, s.Kit, portaltest.Admin, "GET", "/api/v1/pbs/backups/backups?noCache=1", ""); w.Code != 200 {
			s.Fatalf("%d %s", w.Code, w.Body)
		}
		page := b.Open(list).Has("Machine 100, in main/production", "Machine 100, in main/aa-old", "Machine 101, in main/production", "Machine 101, in main/aa-old").Lacks("Next", "of 4", "main/beta")
		// Each place has its own newest one.
		for place, ago := range map[string]time.Duration{"production": day, "aa-old": 40 * day} {
			newest := time.Now().Add(-ago).UTC().Format("2 January 2006")
			if !regexp.MustCompile(`Machine 100, in main/` + place + ` \d+ ` + newest).MatchString(page.Text) {
				s.Errorf("in %s the newest is not from %s: %s", place, newest, page.Text)
			}
		}
		b.Open(list+"/production/stored/backups/vm/100").Has("2 backups", "main/production", "main/aa-old")
		s.Exec(`DELETE FROM vdc_pbs_namespaces WHERE id = 'old'`)
		b.Open(list + "/production/stored/backups/vm/100").Has("1 backup").Lacks("main/")
	})

	s.Run("what cannot be read", func(s *portaltest.Stage) {
		near.refuse("GET /cluster/backup", "pve1: no quorum")
		s.As(portaltest.Admin).Open(list).Is(200).Has("This could not be read.", "1 damaged").Lacks("pve1", "Every machine is")
		near.refuse("GET /cluster/backup", "")
		s.Exec(`DELETE FROM vdc_pbs_pve_storages`, `DELETE FROM vdc_pbs_namespaces WHERE vdc_id = 'production'`)
		s.As(portaltest.Admin).Open(list).Has("There is no list of backups here").Lacks("1 damaged")
	})
}
