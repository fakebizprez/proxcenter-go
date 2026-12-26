package databases

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
)

// window moves the times one can go back to, of which the stand-in only knows now.
func (s *stage) window(d *database, from time.Time) {
	s.Helper()
	path := barman + "/" + d.Namespace + "/objectstores/" + d.Object
	o := s.object(path)
	k8s.Map(o, "status", "serverRecoveryWindow", d.Object)["firstRecoverabilityPoint"] = from.UTC().Format(time.RFC3339)
	raw, err := json.Marshal(o)
	if err != nil {
		s.Fatal(err)
	}
	s.kube.Put(s.T, path, string(raw))
	apitest.Exec(s.T, s.k, `UPDATE k8s_runs SET finished_at = now() AT TIME ZONE 'UTC' + interval '1 hour'`) // so that it looks again
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func from(id string, at any) func(obj) {
	return func(w obj) {
		delete(w, "version")
		w["name"], w["from"] = "again", obj{"database": id, "at": at}
	}
}

func TestRestore(t *testing.T) {
	s := serving(t)
	id := s.created(set("storageGb", 30))
	d := s.row(id)
	now := time.Now().UTC().Truncate(time.Millisecond)
	s.window(d, now.Add(-48*time.Hour))
	s.pg.Wrote(d.Object, now.Add(-time.Hour))

	made := func(name string, change ...func(obj)) *database {
		t.Helper()
		status, out := s.ask("ann", "POST", mine, order(append(change, set("name", name))...))
		if status != http.StatusAccepted || out["data"].(obj)["state"] != "restoring" && out["data"].(obj)["state"] != "ready" {
			t.Fatalf("%s: %d %v", name, status, out)
		}
		again := s.done(out["data"].(obj)["id"].(string))
		if again["state"] != "ready" || again["work"].(obj)["title"] != "Restore the database" || again["restoredFrom"].(obj)["database"] != id || again["restoredFrom"].(obj)["name"] != "shop" {
			_, story := k8stest.Story(t, s.k, "")
			t.Fatalf("%s: %v\n%s", name, again, story)
		}
		return s.row(again["id"].(string))
	}
	newest := made("newest", from(id, nil), set("storageGb", 30))
	if got := s.pg.Source(newest.Object); got != "databases/"+d.Object+"/"+d.Object {
		t.Errorf("the newest state came from %q", got)
	}
	if newest.Object == d.Object || newest.Address == d.Address || newest.Address == "" || s.pg.Password(newest.Object) == s.pg.Password(d.Object) || newest.UID == d.UID || versionOf(newest.Image) != versionOf(d.Image) {
		t.Errorf("the new one is %+v", newest)
	}
	then := now.Add(-2 * time.Hour)
	timed := made("timed", from(id, stamp(then)), set("storageGb", 40), set("instances", 3), set("size", "large"))
	if got := s.pg.Source(timed.Object); got != "databases/"+d.Object+"/"+d.Object+" "+stamp(then) || timed.StorageGB != 40 || timed.Instances != 3 || !timed.SourceAt.Equal(then) {
		t.Errorf("the state of a time came from %q: %+v", got, timed)
	}
	// It writes into a folder of its own, and never cleans up in that of its source.
	for _, p := range s.kube.Paths(d.Namespace + "/objectstores/") {
		o := s.object(p)
		if k8s.Text(o, "spec", "configuration", "destinationPath") == "s3://backups/databases/"+d.Object && (k8s.Text(o, "spec", "retentionPolicy") != "") != (k8s.Name(o) == d.Object) {
			t.Errorf("%s keeps backups for %q", k8s.Name(o), k8s.Text(o, "spec", "retentionPolicy"))
		}
	}
	if keys := s.bucket.Keys(); !slices.ContainsFunc(keys, func(k string) bool {
		return strings.HasPrefix(k, "databases/"+newest.Object+"/"+newest.Object+"/base/")
	}) {
		t.Errorf("the new one is not in %v", keys)
	}
	if got := s.done(id); got["state"] != "ready" || s.pg.Restarts(d.Object) != 0 || s.row(id).UID != d.UID {
		t.Errorf("the old one is %v", got)
	}
	// Changing the new one leaves where it came from alone.
	before := fmt.Sprint(k8s.At(s.cluster(newest), "spec", "bootstrap"), k8s.At(s.cluster(newest), "spec", "externalClusters"))
	s.changed(newest.ID, obj{"storageGb": 31})
	if after := fmt.Sprint(k8s.At(s.cluster(newest), "spec", "bootstrap"), k8s.At(s.cluster(newest), "spec", "externalClusters")); after != before || !strings.Contains(before, d.Object) {
		t.Errorf("it was %s, and is %s", before, after)
	}

	// One after the last change: PostgreSQL finds nothing to stop at.
	status, out := s.ask("ann", "POST", mine, order(from(id, stamp(now.Add(-30*time.Minute))), set("storageGb", 30), set("name", "late")))
	if status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	late := s.done(out["data"].(obj)["id"].(string))
	if _, story := k8stest.Story(t, s.k, ""); late["state"] != "failed" || late["problem"] != errNothingAfter.text || !strings.Contains(story, "recovery ended before") {
		t.Errorf("a time after the last change: %v\n%s", late, story)
	}
}

// The operator does not say why a restore fails. The work reads it in the log of the jobs.
func TestRestoreFails(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	restore := func(name string) string {
		t.Helper()
		status, out := s.ask("ann", "POST", mine, order(from(id, nil), set("name", name)))
		if status != http.StatusAccepted {
			t.Fatalf("%d %v", status, out)
		}
		return out["data"].(obj)["id"].(string)
	}
	// Somebody emptied the bucket behind our back.
	for _, k := range s.bucket.Keys() {
		s.bucket.Drop(k)
	}
	if got := s.done(restore("empty")); got["state"] != "failed" || got["problem"] != errNoBackup.text {
		t.Errorf("without a backup in the bucket: %v", got)
	}
	// Something that nobody has words for, three times.
	s.pg.Rest(true)
	again := restore("odd")
	object := s.row(again).Object
	for i := range tries {
		pod := core + "/" + d.Namespace + "/pods/" + object + "-1-full-recovery-" + fmt.Sprint(i)
		s.kube.Log(pod, "something odd on leaky-node")
		s.kube.Put(t, pod, `{"kind":"Pod","apiVersion":"v1","metadata":{"labels":{"cnpg.io/cluster":"`+object+`","cnpg.io/jobRole":"full-recovery"}},"status":{"phase":"Failed"}}`)
	}
	if got := s.done(again); got["state"] != "failed" || got["problem"] != errNoRestore.text || strings.Contains(fmt.Sprint(got), "leaky") || !strings.Contains(s.story(), "something odd") {
		t.Errorf("a restore that fails: %v\n%s", got, s.story())
	}
}

func TestWrongRestores(t *testing.T) {
	s := serving(t)
	id := s.created(set("storageGb", 30))
	now := time.Now().UTC()
	s.window(s.row(id), now.Add(-48*time.Hour))
	apitest.Exec(t, s.k, aDatabase("theirs", "p", "other", "rival", "theirs", 1), aDatabase("elsewhere", "q", "shop", "acme", "elsewhere", 1), aDatabase("unready", "p", "shop", "acme", "unready", 1), aDatabase("going", "p", "shop", "acme", "going", 1),
		`UPDATE databases SET image = '`+images["18"]+`', ready_at = now() WHERE id IN ('theirs', 'elsewhere', 'going')`, `UPDATE databases SET kept_until = now(), purged_at = now() WHERE id = 'going'`)
	rows, runs := s.count(`SELECT count(*) FROM databases`), s.count(`SELECT count(*) FROM k8s_runs`)
	_, none := s.ask("ann", "POST", mine, order(from("none", nil), set("storageGb", 30)))
	for name, r := range map[string]struct {
		change []func(obj)
		status int
		what   string // the code or the field
	}{
		"one of another vDC":        {[]func(obj){from("theirs", nil)}, 404, "NOT_FOUND"},
		"one of another platform":   {[]func(obj){from("elsewhere", nil)}, 409, "OTHER_PLATFORM"},
		"one that was never ready":  {[]func(obj){from("unready", nil)}, 409, "NOT_PROTECTED"},
		"one whose backups go":      {[]func(obj){from("going", nil)}, 409, "NOT_PROTECTED"},
		"too little storage":        {[]func(obj){from(id, nil), set("storageGb", 29)}, 400, "storageGb"},
		"another version":           {[]func(obj){from(id, nil), set("version", "17")}, 400, "version"},
		"before the window":         {[]func(obj){from(id, stamp(now.Add(-49*time.Hour)))}, 400, "from"},
		"a time to come":            {[]func(obj){from(id, stamp(now.Add(time.Hour)))}, 400, "from"},
		"no time at all":            {[]func(obj){from(id, "yesterday")}, 400, ""},
		"more than there is":        {[]func(obj){from(id, nil), set("storageGb", 990)}, 409, "DATABASE_LIMIT"},
		"a name that is taken":      {[]func(obj){from(id, nil), set("name", "shop")}, 409, "NAME_TAKEN"},
		"the source of nobody":      {[]func(obj){from("", nil)}, 404, "NOT_FOUND"},
		"a platform without a name": {[]func(obj){from(id, nil), set("platform", "")}, 404, "NOT_FOUND"},
	} {
		status, out := s.ask("ann", "POST", mine, order(append([]func(obj){set("storageGb", 30)}, r.change...)...))
		if status != r.status || r.what != "" && cmpOr(out["field"], out["code"]) != r.what {
			t.Errorf("%s: %d %v", name, status, out)
		}
		if name == "one of another vDC" && fmt.Sprint(out) != fmt.Sprint(none) {
			t.Errorf("%s: %v, and one that is not there: %v", name, out, none)
		}
	}
	if s.count(`SELECT count(*) FROM databases`) != rows || s.count(`SELECT count(*) FROM k8s_runs`) != runs {
		t.Error("something of a refused restore was stored")
	}
}

// The transaction that stores the new row looks at the source once more, because it can
// have changed since the request began.
func TestSourceInTheTransaction(t *testing.T) {
	s := serving(t)
	apitest.Exec(t, s.k, aDatabase("mine", "p", "shop", "acme", "mine", 1), aDatabase("theirs", "p", "other", "rival", "theirs", 1), aDatabase("going", "p", "shop", "acme", "going", 1),
		`UPDATE databases SET image = '`+images["18"]+`', ready_at = now()`, `UPDATE databases SET purged_at = now(), kept_until = now() WHERE id = 'going'`)
	for id, want := range map[string]string{"mine": "", "theirs": "404 NOT_FOUND", "none": "404 NOT_FOUND", "going": "409 NOT_PROTECTED"} {
		d := &database{VDC: "shop"}
		err := pgx.BeginFunc(t.Context(), s.k.DB, func(tx pgx.Tx) error {
			return (&wanted{Platform: "p", StorageGB: 20, From: &origin{Database: id}}).begins(t.Context(), tx, d)
		})
		if said(err) != want || (d.SourceObject != "") != (want == "") {
			t.Errorf("%s: %v, %+v", id, err, d)
		}
	}
}

// A database has a backup from its first minute, and one more whenever somebody asks.
func TestBackups(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	list := func(user string) (obj, []string) {
		t.Helper()
		status, out := s.ask(user, "GET", mine+"/"+id+"/backups", nil)
		if status != http.StatusOK {
			t.Fatalf("%d %v", status, out)
		}
		var states []string
		for _, b := range out["data"].(obj)["backups"].([]any) {
			states = append(states, fmt.Sprint(b.(obj)["state"], " ", b.(obj)["problem"]))
			if b.(obj)["at"] == nil {
				t.Errorf("a backup without a time: %v", b)
			}
		}
		return out["data"].(obj), states
	}
	if got, states := list("ann"); !slices.Equal(states, []string{"done "}) || got["from"] == nil || got["to"] == nil {
		t.Errorf("at first: %v", got)
	}
	take := func(user string, want int) obj {
		t.Helper()
		status, out := s.ask(user, "POST", mine+"/"+id+"/backups", nil)
		if status != want {
			t.Fatalf("%d %v", status, out)
		}
		return out
	}
	take("ann", http.StatusAccepted)
	if _, states := list("ann"); !slices.Equal(states, []string{"done ", "done "}) {
		t.Errorf("after another one: %v", states)
	}
	// It goes with the database, and does not stay behind in the cluster.
	for _, p := range s.kube.Paths(cnpg + "/" + d.Namespace + "/backups/") {
		if o := s.object(p); k8s.Text(k8s.Items(o, "metadata", "ownerReferences")[0], "uid") != d.UID {
			t.Errorf("%s belongs to %v", p, k8s.At(o, "metadata", "ownerReferences"))
		}
	}
	s.pg.Rest(true)
	take("ann", http.StatusAccepted)
	if out := take("ann", http.StatusConflict); out["code"] != "BUSY" {
		t.Errorf("two at once: %v", out)
	}
	s.pg.BreakBackups("exit status 2 in the namespace " + d.Namespace)
	s.pg.Rest(false)
	if _, states := list("ann"); !slices.Contains(states, "failed The backup failed") || len(states) != 3 {
		t.Errorf("one that failed: %v", states)
	}
	if _, states := list("root"); !slices.Contains(states, "failed exit status 2 in the namespace "+d.Namespace) {
		t.Errorf("the provider reads %v", states)
	}
	apitest.Exec(t, s.k, `UPDATE k8s_runs SET finished_at = now() AT TIME ZONE 'UTC' + interval '1 hour'`)
	if got := s.done(id)["backups"].(obj); !strings.HasPrefix(got["problem"].(string), "The log does not reach the backups since ") {
		t.Errorf("the database says %v", got)
	}
	if log := s.logged("acme"); !strings.HasPrefix(log[len(log)-1], "backup ") {
		t.Errorf("the log is %q", log)
	}
	if status, out := s.ask("ann", "POST", mine+"/"+id+"/backups", nil); status != http.StatusAccepted {
		t.Errorf("another try after one that failed: %d %v", status, out)
	}
	s.kube.Put(t, cnpg+"/"+d.Namespace+"/clusters/"+d.Object, "")
	if out := take("ann", http.StatusConflict); out["code"] != "LOST" {
		t.Errorf("a database that is gone: %v", out)
	}
}
