package databases

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/vdcadmin"
)

func init() { untilGone = 100 * time.Millisecond }

// deleted sends the deletion of a database, and returns it once the work is over.
func (s *stage) deleted(id, query string) obj {
	s.Helper()
	if status, out := s.ask("ann", "DELETE", mine+"/"+id+"?"+query, nil); status != http.StatusAccepted {
		s.Fatalf("%d %v", status, out)
	}
	return s.done(id)
}

func (s *stage) story() string {
	_, story := k8stest.Story(s.T, s.k, "")
	return story
}

// base returns the backups that the bucket has of a database.
func (s *stage) base(d *database) (n int) {
	for _, k := range s.bucket.Keys() {
		if strings.HasPrefix(k, "databases/"+d.Object+"/"+d.Object+"/base/") && strings.HasSuffix(k, "backup.info") {
			n++
		}
	}
	return n
}

func TestDelete(t *testing.T) {
	s := serving(t)
	s.network("web", "shop", "10.1.0.0/24")
	id := s.created(set("instances", 3), set("allowed", obj{"networks": []string{"web"}}))
	other := s.row(s.created(set("name", "other")))
	d := s.row(id)
	besides := func() []string {
		return slices.DeleteFunc(s.things(other), func(p string) bool { return strings.Contains(p, d.Object) })
	}
	beside := besides()
	for name, query := range map[string]string{"no name": "", "another name": "name=other", "something else left out": "name=shop&without=everything"} {
		if status, out := s.ask("ann", "DELETE", mine+"/"+id+"?"+query, nil); status != http.StatusBadRequest || s.row(id).Deleted != nil {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}
	before := time.Now()
	got := s.deleted(id, "name=shop")
	if got["state"] != "kept" || got["work"].(obj)["title"] != "Delete the database" || got["host"] != "" || got["serving"] != 0.0 || got["backups"].(obj)["from"] == nil || len(got["allowed"].(obj)["networks"].([]any)) != 0 {
		t.Fatalf("%v\n%s", got, s.story())
	}
	until, err := time.Parse(time.RFC3339, got["keptUntil"].(string))
	if err != nil || until.Sub(before).Round(time.Hour) != 14*24*time.Hour {
		t.Errorf("its backups are kept until %v, %v", until, err)
	}
	// All of it is gone but the backups, with one that was taken last. The other one stays.
	for _, p := range s.kube.Paths(d.Object) {
		t.Errorf("%s is still there", p)
	}
	if left := s.kube.Paths("/persistentvolumes/"); len(left) != 1 || s.base(d) != 2 {
		t.Errorf("the volumes are %v, and there are %d backups", left, s.base(d))
	}
	if after := besides(); !slices.Equal(after, beside) || s.done(other.ID)["state"] != "ready" {
		t.Errorf("beside it was %v, and is %v", beside, after)
	}
	row := s.row(id)
	if row.Deleted == nil || row.Deleted.Before(before.Add(-time.Second)) || row.Address != "" || row.From == nil || row.To == nil || s.count(`SELECT count(*) FROM databases WHERE allowed_networks <> '{}'`) != 0 {
		t.Errorf("the row is %+v", row)
	}
	// Its name, its place and its address are free again.
	again := s.row(s.created())
	if again.Address != d.Address || again.Object == d.Object {
		t.Errorf("the next one is %+v", again)
	}
	// Nothing of it can be changed any more.
	for _, r := range [][2]string{{"PATCH", ""}, {"POST", "/password/show"}, {"POST", "/password/reset"}, {"POST", "/backups"}} {
		var body any
		if r[0] == "PATCH" {
			body = obj{"storageGb": 50}
		}
		if status, out := s.ask("ann", r[0], mine+"/"+id+r[1], body); status != http.StatusConflict || out["code"] != "NOT_READY" {
			t.Errorf("%v: %d %v", r, status, out)
		}
	}
	if _, out := s.ask("ann", "GET", mine+"/"+id+"/backups", nil); out["data"].(obj)["from"] == nil || out["data"].(obj)["to"] == nil {
		t.Errorf("its backups are %v", out)
	}
}

// What is not surely ours stays.
func TestDeleteOnlyOurs(t *testing.T) {
	for name, change := range map[string]func(string, *database) string{
		"another uid": func(text string, d *database) string {
			return strings.ReplaceAll(text, `"uid":"`+d.UID+`"`, `"uid":"another"`)
		},
		"no label of ours":         func(text string, _ *database) string { return strings.Replace(text, `"proxcenter"`, `"helm"`, 1) },
		"that of another one":      func(text string, d *database) string { return strings.ReplaceAll(text, d.ID, "other") },
		"it is gone all by itself": func(string, *database) string { return "" },
	} {
		t.Run(name, func(t *testing.T) {
			s := serving(t)
			id := s.created()
			d := s.row(id)
			path := cnpg + "/" + d.Namespace + "/clusters/" + d.Object
			text := change(s.kube.Object(path), d)
			s.pg.Rest(true)
			s.kube.Put(t, path, "", path, text)
			left := s.kube.Paths(d.Namespace)
			for _, query := range []string{"name=shop", "name=shop&without=lastBackup"} {
				got := s.deleted(id, query)
				if got["state"] != "failed" || got["problem"] != errLost.text || s.row(id).Deleted != nil || !slices.Equal(s.kube.Paths(d.Namespace), left) {
					t.Errorf("%s: %v\n%s", query, got, s.story())
				}
			}
		})
	}
	t.Run("changed right before", func(t *testing.T) {
		s := serving(t)
		id := s.created()
		d := s.row(id)
		path := cnpg + "/" + d.Namespace + "/clusters/" + d.Object
		s.kube.Break(func(call string) k8stest.Trouble {
			if call == "DELETE "+path { // somebody restores the namespace at this very moment
				s.kube.Put(t, path, "", path, `{"kind":"Cluster","metadata":{"uid":"another"}}`)
			}
			return k8stest.Fine
		})
		got := s.deleted(id, "name=shop&without=lastBackup")
		if got["state"] != "failed" || !strings.Contains(s.kube.Object(path), "another") {
			t.Errorf("%v: %s", got, s.kube.Object(path))
		}
	})
}

// An object beside the database that is not ours any more stays, and is named.
func TestClearOnlyOurs(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	policy, login := networks+"/"+d.Namespace+"/networkpolicies/"+d.Object, core+"/"+d.Namespace+"/secrets/"+d.Object+"-login"
	s.kube.Put(t, policy, "", policy, `{"kind":"NetworkPolicy","apiVersion":"networking.k8s.io/v1","metadata":{"labels":{"proxcenter.io/database":"`+d.ID+`"}}}`,
		login, "", login, `{"kind":"Secret","apiVersion":"v1","metadata":{"labels":{"app.kubernetes.io/managed-by":"proxcenter","proxcenter.io/database":"other"}}}`)
	got := s.deleted(id, "name=shop&without=lastBackup")
	if story := s.story(); got["state"] != "kept" || s.kube.Object(policy) == "" || s.kube.Object(login) == "" || !strings.Contains(story, policy) || !strings.Contains(story, login) {
		t.Errorf("%v\n%s", got, story)
	}
	if left := s.kube.Paths(d.Object); len(left) != 2 {
		t.Errorf("there is still %v", left)
	}
}

// A volume that does not go is named, and one of somebody else is not touched.
func TestVolumesThatStay(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	foreign := core + "/" + d.Namespace + "/persistentvolumeclaims/theirs"
	s.pg.Stays(d.Object + "-1")
	s.pg.Rest(true)
	s.kube.Put(t, foreign, `{"kind":"PersistentVolumeClaim","apiVersion":"v1","metadata":{"labels":{"cnpg.io/cluster":"`+d.Object+`"}}}`)
	s.kube.Calls()
	got := s.deleted(id, "name=shop&without=lastBackup")
	story := s.story()
	if volumes := s.kube.Paths("/persistentvolumes/"); got["state"] != "kept" || len(volumes) != 1 || !strings.Contains(story, k8s.Name(s.object(volumes[0]))) {
		t.Errorf("%v\n%s", got, story)
	}
	if s.kube.Object(foreign) == "" || !strings.Contains(story, "theirs") {
		t.Errorf("the claim of somebody else: %s", story)
	}
	for _, call := range s.kube.Changes() {
		if strings.Contains(call, "persistentvolume") {
			t.Errorf("the call %s", call)
		}
	}
	if strings.Contains(fmt.Sprint(got), "pvc-") {
		t.Errorf("the tenant reads the name of a volume: %v", got)
	}
}

func TestLastBackup(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	s.pg.BreakBackups("exit status 2")
	got := s.deleted(id, "name=shop")
	if got["state"] != "failed" || got["problem"] != errLastBackup.text || got["serving"] != 1.0 || s.row(id).Deleted != nil || s.kube.Object(cnpg+"/"+d.Namespace+"/clusters/"+d.Object) == "" || !strings.Contains(s.story(), "exit status 2") {
		t.Fatalf("%v\n%s", got, s.story())
	}
	// It is still a database: one can change it, and go on without the deletion.
	s.pg.BreakBackups("")
	s.changed(id, obj{"storageGb": 21})
	// The next attempt takes a backup of its own.
	s.pg.BreakBackups("exit status 2")
	s.deleted(id, "name=shop")
	s.pg.BreakBackups("")
	n := s.base(d)
	if status, out := s.ask("ann", "POST", mine+"/"+id+"/continue", nil); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	if got := s.done(id); got["state"] != "kept" || s.base(d) != n+1 {
		t.Errorf("another try: %v\n%s", got, s.story())
	}

	// Without one, the work does not ask for it.
	second := s.created(set("name", "second"))
	s.pg.BreakBackups("exit status 2")
	if got := s.deleted(second, "name=second&without=lastBackup"); got["state"] != "kept" || len(got["work"].(obj)["steps"].([]any)) != 3 {
		t.Errorf("without a last backup: %v", got)
	}
	// One that does not run can have none.
	s.pg.BreakBackups("")
	third := s.created(set("name", "third"))
	s.pg.Fill(s.row(third).Object)
	if got := s.deleted(third, "name=third"); got["state"] != "failed" || got["problem"] != errStands.text {
		t.Errorf("a database that stands still: %v", got)
	}
}

// The same deletion sent again changes nothing, whenever it comes.
func TestKept(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	s.pg.Rest(true)
	path := mine + "/" + id
	for i := range 3 {
		status, out := s.ask("ann", "DELETE", path+"?name=shop", nil)
		if status != http.StatusAccepted || out["data"].(obj)["state"] != "deleting" || s.count(`SELECT count(*) FROM k8s_runs`) != 2 {
			t.Errorf("deletion %d: %d %v", i+1, status, out)
		}
	}
	s.pg.Rest(false)
	first := s.done(id)
	keys := s.bucket.Keys()
	for range 3 {
		status, out := s.ask("ann", "DELETE", path+"?name=shop", nil)
		if status != http.StatusOK || out["data"].(obj)["state"] != "kept" || out["data"].(obj)["keptUntil"] != first["keptUntil"] {
			t.Errorf("once it is kept: %d %v", status, out)
		}
	}
	if s.count(`SELECT count(*) FROM k8s_runs`) != 2 || !slices.Equal(s.bucket.Keys(), keys) || len(keys) == 0 {
		t.Errorf("the backups were %v, and are %v", keys, s.bucket.Keys())
	}

	// Removing the backups needs the name and the day that only a kept one shows.
	running := s.created(set("name", "running"))
	purge := func(id, name, until string) (int, obj) {
		return s.ask("ann", "DELETE", mine+"/"+id+"/backups?"+url.Values{"name": {name}, "keptUntil": {until}}.Encode(), nil)
	}
	day := first["keptUntil"].(string)
	old, _ := time.Parse(time.RFC3339, day)
	for name, r := range map[string]struct {
		id, name, until string
		status          int
		code            string
	}{
		"another name":        {id, "other", day, 400, "CONFIRM"},
		"no name":             {id, "", day, 400, "CONFIRM"},
		"no day":              {id, "shop", "", 409, "KEPT_UNTIL"},
		"an old day":          {id, "shop", stamp(old.Add(-time.Second)), 409, "KEPT_UNTIL"},
		"no time at all":      {id, "shop", "tomorrow", 409, "KEPT_UNTIL"},
		"one that runs":       {running, "running", day, 409, "NOT_KEPT"},
		"one that runs, bare": {running, "running", "", 409, "NOT_KEPT"},
	} {
		if status, out := purge(r.id, r.name, r.until); status != r.status || out["code"] != r.code {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}
	// Not while a restore reads them.
	apitest.Exec(t, s.k, aDatabase("reads", "p", "shop", "acme", "reads", 1), `UPDATE databases SET source_id = '`+id+`' WHERE id = 'reads'`)
	if status, out := purge(id, "shop", day); status != http.StatusConflict || out["code"] != "IN_USE" {
		t.Errorf("during a restore: %d %v", status, out)
	}
	apitest.Exec(t, s.k, `DELETE FROM databases WHERE id = 'reads'`)
	if !slices.Equal(slices.DeleteFunc(s.bucket.Keys(), func(k string) bool { return !strings.Contains(k, d.Object) }), slices.DeleteFunc(slices.Clone(keys), func(k string) bool { return !strings.Contains(k, d.Object) })) {
		t.Errorf("a refusal deleted something: %v", s.bucket.Keys())
	}

	// A bucket that fails half way: the rest goes when somebody lets it go on, and nobody
	// begins with what is left.
	s.bucket.Refuse(http.MethodDelete, http.StatusForbidden)
	if status, out := purge(id, "shop", day); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	if got := s.done(id); got["state"] != "failed" || got["problem"] != errFiles.text {
		t.Errorf("a bucket that refuses: %v", got)
	}
	if status, out := s.ask("ann", "POST", mine, order(from(id, nil))); status != http.StatusConflict || out["code"] != "NOT_PROTECTED" {
		t.Errorf("a restore from half a backup: %d %v", status, out)
	}
	s.bucket.Refuse(http.MethodDelete, 0)
	if status, _ := s.ask("ann", "POST", path+"/continue", nil); status != http.StatusAccepted {
		t.Errorf("going on: %d", status)
	}
	s.runs.Wait()
	if status, _ := s.ask("ann", "GET", path, nil); status != http.StatusNotFound {
		t.Errorf("without its backups it is still there: %d", status)
	}
	if left := s.bucket.Keys(); slices.ContainsFunc(left, func(k string) bool { return strings.Contains(k, d.Object) }) || s.base(s.row(running)) != 1 {
		t.Errorf("the bucket has %v", left)
	}
	if log := s.logged("acme"); !strings.HasPrefix(log[len(log)-1], "work_done success database "+id+" shop") {
		t.Errorf("the log is %q", log)
	}
}

// A kept database can be restored, and a second one with the same name has nothing to do
// with it.
func TestRestoreKept(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	s.deleted(id, "name=shop")
	kept := s.row(id)
	status, out := s.ask("ann", "POST", mine, order(from(id, nil), set("name", "shop")))
	if status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	again := s.done(out["data"].(obj)["id"].(string))
	if row := s.row(again["id"].(string)); again["state"] != "ready" || s.pg.Source(row.Object) != "databases/"+d.Object+"/"+d.Object {
		t.Errorf("%v", again)
	}
	for name, at := range map[string]time.Time{"after it was deleted": kept.To.Add(time.Second), "before its first backup": kept.From.Add(-time.Second)} {
		if status, out := s.ask("ann", "POST", mine, order(from(id, stamp(at)), set("name", "x"))); status != http.StatusBadRequest || out["field"] != "from" {
			t.Errorf("a time %s: %d %v", name, status, out)
		}
	}
	// The new one outlives the backups of the old one.
	status, _ = s.ask("ann", "DELETE", mine+"/"+id+"/backups?"+url.Values{"name": {"shop"}, "keptUntil": {stamp(*kept.Kept)}}.Encode(), nil)
	s.runs.Wait()
	if got := s.changed(again["id"].(string), obj{"storageGb": 22}); status != http.StatusAccepted || got["restoredFrom"].(obj)["name"] != "" {
		t.Errorf("after its source went: %d %v", status, got)
	}
}

// A database that never served leaves nothing worth keeping.
func TestDeleteUnready(t *testing.T) {
	s := serving(t)
	for name, at := range map[string]string{"nothing was made": "/api/v1/namespaces", "without its address": "/clusters/"} {
		s.kube.Break(func(call string) k8stest.Trouble {
			if at == "/clusters/" && !strings.Contains(call, at) {
				return k8stest.Fine
			}
			return k8stest.Refused
		})
		status, out := s.ask("ann", "POST", mine, order())
		if status != http.StatusAccepted {
			t.Fatalf("%d %v", status, out)
		}
		id := out["data"].(obj)["id"].(string)
		if got := s.done(id); got["state"] != "failed" {
			t.Errorf("%s: %v", name, got)
		}
		s.kube.Break(nil)
		d := s.row(id)
		if status, out := s.ask("ann", "DELETE", mine+"/"+id+"?name=shop", nil); status != http.StatusAccepted {
			t.Fatalf("%s: %d %v", name, status, out)
		}
		s.runs.Wait()
		if status, out := s.ask("ann", "GET", mine+"/"+id, nil); status != http.StatusNotFound || len(s.kube.Paths(d.Object)) != 0 || len(s.bucket.Keys()) != 0 {
			t.Errorf("%s: %d %v, %v and %v\n%s", name, status, out, s.kube.Paths(d.Object), s.bucket.Keys(), s.story())
		}
	}
	if s.count(`SELECT count(*) FROM databases`) != 0 {
		t.Error("a row is left")
	}

	// With a backup it may have been of use, so that stays.
	id := s.created()
	apitest.Exec(t, s.k, `UPDATE databases SET ready_at = NULL`, `UPDATE k8s_runs SET status = 'failed'`)
	if got := s.deleted(id, "name=shop"); got["state"] != "kept" || got["backups"].(obj)["from"] == nil || s.base(s.row(id)) != 1 {
		t.Errorf("with a backup: %v", got)
	}
}

// One that is still being made need not be waited for: it holds nothing yet.
func TestDeleteWhileMaking(t *testing.T) {
	s := serving(t)
	s.pg.Rest(true)
	_, out := s.ask("ann", "POST", mine, order())
	id := out["data"].(obj)["id"].(string)
	d := s.row(id)
	if status, out := s.ask("ann", "DELETE", mine+"/"+id+"?name=shop", nil); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	s.runs.Wait()
	if status, out := s.ask("ann", "GET", mine+"/"+id, nil); status != http.StatusNotFound || len(s.kube.Paths(d.Object)) != 0 {
		t.Errorf("%d %v, and %v\n%s", status, out, s.kube.Paths(d.Object), s.story())
	}
	s.pg.Rest(false)
	id = s.created()
	s.pg.Rest(true)
	if status, out := s.ask("ann", "PATCH", mine+"/"+id, obj{"size": "large"}); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	if status, out := s.ask("ann", "DELETE", mine+"/"+id+"?name=shop", nil); status != http.StatusConflict || out["code"] != "BUSY" {
		t.Errorf("one that serves, during a change: %d %v", status, out)
	}
	s.pg.Rest(false)
	s.done(id)
}

// The cluster breaks at each change of a deletion. Going on ends it, and takes one last
// backup at most for each try.
func TestDeleteGoesOn(t *testing.T) {
	for _, how := range []k8stest.Trouble{k8stest.Refused, k8stest.Lost} {
		for at := 0; ; at++ {
			s := serving(t)
			id := s.created()
			d := s.row(id)
			var mu sync.Mutex
			calls := 0
			s.kube.Break(func(string) k8stest.Trouble {
				mu.Lock()
				defer mu.Unlock()
				if calls++; calls <= at {
					return k8stest.Fine
				}
				if calls == at+1 {
					return how
				}
				return k8stest.Refused
			})
			got := s.deleted(id, "name=shop")
			s.kube.Break(nil)
			if got["state"] == "kept" {
				if at < 5 {
					t.Errorf("only %d changes", at)
				}
				break
			}
			if status, out := s.ask("ann", "POST", mine+"/"+id+"/continue", nil); status != http.StatusAccepted {
				t.Fatalf("after %d changes: %d %v", at, status, out)
			}
			if got = s.done(id); got["state"] != "kept" || len(s.kube.Paths(d.Object)) != 0 || s.base(d) != 2 || s.row(id).From == nil {
				t.Errorf("after %d changes: %v, %d backups, and %v\n%s", at, got, s.base(d), s.kube.Paths(d.Object), s.story())
			}
		}
	}
}

// When the cluster refuses to delete a database, it goes on as before, and one can work
// with it. What is written afterwards is in the backups of the next deletion.
func TestDeletionRefused(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	path := cnpg + "/" + d.Namespace + "/clusters/" + d.Object
	var once sync.Once
	refuse := func(also func()) {
		once = sync.Once{}
		s.kube.Break(func(call string) (how k8stest.Trouble) {
			if call == "DELETE "+path {
				once.Do(func() { how = k8stest.Refused; also() })
			}
			return how
		})
	}
	refuse(func() {})
	got := s.deleted(id, "name=shop")
	if row := s.row(id); got["state"] != "failed" || got["serving"] != 1.0 || got["deletedAt"] != nil || row.Deleted != nil || row.From != nil || row.To != nil {
		t.Errorf("a deletion that was refused: %v\n%+v", got, row)
	}
	for _, path := range []string{"/password/show", "/password/reset", "/backups"} {
		if status, out := s.ask("ann", "POST", mine+"/"+id+path, nil); status >= 300 {
			t.Errorf("%s after it: %d %v", path, status, out)
		}
	}
	s.changed(id, obj{"allowed": obj{"shared": true}})

	// Nobody knows whether it was done: then nobody works with it, until it went on.
	refuse(func() { s.kube.Refuse("GET "+path, http.StatusInternalServerError) })
	got = s.deleted(id, "name=shop&without=lastBackup")
	first := s.row(id).To
	if got["state"] != "failed" || got["deletedAt"] == nil || first == nil || s.row(id).Deleted == nil {
		t.Fatalf("while nobody knows: %v", got)
	}
	s.kube.Refuse("GET "+path, 0)
	s.pg.BreakBackups("") // lets the operator look once more
	time.Sleep(2 * time.Millisecond)
	if status, out := s.ask("ann", "POST", mine+"/"+id+"/continue", nil); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	if got := s.done(id); got["state"] != "kept" || !s.row(id).To.After(*first) {
		t.Errorf("one can go back to %v, and not only to %v: %v", s.row(id).To, first, got)
	}
}

// Whoever does not want to wait for the last backup need not.
func TestDeleteWithoutWaiting(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	s.pg.Rest(true) // no backup is ever done
	ask := func(query string, runs int) {
		t.Helper()
		status, out := s.ask("ann", "DELETE", mine+"/"+id+"?"+query, nil)
		if n := s.count(`SELECT count(*) FROM k8s_runs`); status != http.StatusAccepted || out["data"].(obj)["state"] != "deleting" || n != runs {
			t.Errorf("%s: %d %v, and %d runs", query, status, out, n)
		}
	}
	ask("name=shop", 2)
	for s.count(`SELECT count(*) FROM k8s_run_steps WHERE key = 'backup' AND status = 'running'`) == 0 {
		time.Sleep(time.Millisecond)
	}
	ask("name=shop", 2)
	ask("name=shop&without=lastBackup", 3)
	if got := s.done(id); got["state"] != "kept" || s.base(d) != 1 || s.kube.Object(cnpg+"/"+d.Namespace+"/clusters/"+d.Object) != "" {
		t.Errorf("%v\n%s", got, s.story())
	}
}

// The provider can end what nobody else can: an import of the configuration may take the
// virtual datacenter of a database, and even its tenant.
func TestDeleteWithoutVDC(t *testing.T) {
	for name, gone := range map[string][]string{
		"with its virtual datacenter": nil,
		"without it":                  {`DELETE FROM vdcs WHERE id = 'shop'`},
		"without its tenant":          {`DELETE FROM vdcs WHERE id = 'shop'`, `DELETE FROM user_tenants WHERE tenant_id = 'acme'`, `DELETE FROM rbac_user_roles WHERE tenant_id = 'acme'`, `DELETE FROM tenants WHERE id = 'acme'`},
	} {
		t.Run(name, func(t *testing.T) {
			s := serving(t)
			id := s.created()
			d := s.row(id)
			apitest.Exec(t, s.k, gone...)
			path := base + "/p/databases/" + id
			if status, out := s.ask("root", "DELETE", path+"?name=other", nil); status != http.StatusBadRequest || out["code"] != "CONFIRM" {
				t.Errorf("another name: %d %v", status, out)
			}
			if status, out := s.ask("root", "DELETE", path+"/backups?name=shop", nil); status != http.StatusConflict || out["code"] != "NOT_KEPT" {
				t.Errorf("the backups of one that runs: %d %v", status, out)
			}
			if status, out := s.ask("root", "DELETE", path+"?name=shop", nil); status != http.StatusAccepted || out["data"].(obj)["namespace"] != d.Namespace {
				t.Fatalf("%d %v", status, out)
			}
			s.runs.Wait()
			status, out := s.ask("root", "GET", path, nil)
			if status != http.StatusOK || out["data"].(obj)["state"] != "kept" || s.base(d) != 2 || len(s.kube.Paths(d.Object)) != 0 {
				t.Fatalf("%d %v\n%s", status, out, s.story())
			}
			if status, _ := s.ask("root", "DELETE", base+"/p", nil); status != http.StatusConflict {
				t.Errorf("the platform goes with the backups: %d", status)
			}
			until := out["data"].(obj)["keptUntil"].(string)
			if status, out := s.ask("root", "DELETE", path+"/backups?"+url.Values{"name": {"shop"}, "keptUntil": {stamp(time.Now())}}.Encode(), nil); status != http.StatusConflict || out["code"] != "KEPT_UNTIL" {
				t.Errorf("another day: %d %v", status, out)
			}
			if status, out := s.ask("root", "DELETE", path+"/backups?"+url.Values{"name": {"shop"}, "keptUntil": {until}}.Encode(), nil); status != http.StatusAccepted {
				t.Fatalf("%d %v", status, out)
			}
			s.runs.Wait()
			if status, _ := s.ask("root", "GET", path, nil); status != http.StatusNotFound || s.base(d) != 0 {
				t.Errorf("its backups are still there: %d", status)
			}
			if status, out := s.ask("root", "DELETE", base+"/p", nil); status != http.StatusOK {
				t.Errorf("the platform stays: %d %v", status, out)
			}
			if gone == nil {
				if log := strings.Join(s.logged("acme"), "\n"); !strings.Contains(log, "delete success database "+id+" shop root@example.test") || !strings.Contains(log, "delete_backups success database "+id+" shop root@example.test") {
					t.Errorf("the log of the tenant is %s", log)
				}
			}
		})
	}
}

// A work that takes the row away can be over before its request has an answer. Then nobody
// hears that there is no such database: it was there, and goes as they wanted.
func TestDeleteFasterThanItsAnswer(t *testing.T) {
	for who, under := range map[string]string{"ann": mine, "root": base + "/p/databases"} {
		t.Run(who, func(t *testing.T) {
			s := serving(t)
			id, never := s.created(), s.created(set("name", "never"))
			until := s.deleted(id, "name=shop")["keptUntil"].(string)
			apitest.Exec(t, s.k, `UPDATE databases SET ready_at = NULL WHERE id = '`+never+`'`,
				`CREATE FUNCTION at_once() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN DELETE FROM databases WHERE id = NEW.id; RETURN NULL; END'`,
				`CREATE TRIGGER at_once AFTER UPDATE OF run_id ON databases FOR EACH ROW EXECUTE FUNCTION at_once()`)
			for name, path := range map[string]string{"shop": id + "/backups?" + url.Values{"name": {"shop"}, "keptUntil": {until}}.Encode(), "never": never + "?name=never"} {
				status, out := s.ask(who, "DELETE", under+"/"+path, nil)
				if status != http.StatusAccepted || out["data"].(obj)["name"] != name || out["data"].(obj)["state"] != "deleting" {
					t.Errorf("%s: %d %v", name, status, out)
				}
			}
			s.runs.Wait()
			if log := strings.Join(s.logged("acme"), "\n"); !strings.Contains(log, "delete_backups success database "+id) || !strings.Contains(log, "delete success database "+never) {
				t.Errorf("the log of the tenant is %s", log)
			}
		})
	}
}

// The address of a database that is lost may have gone to another one.
func TestAddressOfAnother(t *testing.T) {
	settle := func(s *stage, id string, more obj) obj {
		s.Helper()
		body := obj{"name": "shop", "as": "found"}
		for k, v := range more {
			body[k] = v
		}
		if status, out := s.ask("root", "POST", base+"/p/databases/"+id+"/settle", body); status != http.StatusAccepted {
			s.Fatalf("%d %v", status, out)
		}
		return s.done(id)
	}
	// lose takes a database away with its Service, and returns what brings it back, with
	// another uid or its own.
	lose := func(s *stage, d *database, uid string) (back func()) {
		path, service := cnpg+"/"+d.Namespace+"/clusters/"+d.Object, core+"/"+d.Namespace+"/services/"+d.Object+"-lb"
		o := s.object(path)
		k8s.Map(o, "metadata")["uid"] = uid
		raw, _ := json.Marshal(o)
		s.kube.Put(s.T, path, "", service, "")
		return func() { s.kube.Put(s.T, path, string(raw)) }
	}
	given := func(s *stage, d *database) string {
		in := k8s.Items(s.object(core+"/"+d.Namespace+"/services/"+d.Object+"-lb"), "status", "loadBalancer", "ingress")
		if len(in) == 0 {
			return ""
		}
		return k8s.Text(in[0], "ip")
	}
	t.Run("another database, and it has its uid", func(t *testing.T) {
		s := serving(t)
		id := s.created()
		d := s.row(id)
		back := lose(s, d, d.UID)
		s.created(set("name", "second"))
		back()
		apitest.Exec(t, s.k, `UPDATE k8s_runs SET finished_at = now() AT TIME ZONE 'UTC' + interval '1 hour'`) // so that it looks again
		if got := s.done(id); got["state"] != "lost" || !strings.HasPrefix(got["problem"].(string), "Its address belongs to something else") || got["host"] != "" {
			t.Errorf("without its address: %v", got)
		}
		if got := settle(s, id, nil); got["state"] != "ready" || got["host"] == "" || got["host"] == d.Address {
			t.Errorf("%v\n%s", got, s.story())
		}
	})
	t.Run("another database", func(t *testing.T) {
		s := serving(t)
		id := s.created()
		d := s.row(id)
		back := lose(s, d, "restored")
		second := s.row(s.created(set("name", "second")))
		if second.Address != d.Address {
			t.Fatalf("the second one has %s", second.Address)
		}
		if row := s.row(id); row.Address != "" {
			t.Errorf("both have %s", row.Address)
		}
		if status, _ := s.ask("ann", "POST", mine+"/"+id+"/password/show", nil); status != http.StatusConflict {
			t.Errorf("a password with the address of another one: %d", status)
		}
		back()
		got := settle(s, id, nil)
		if row := s.row(id); got["state"] != "ready" || row.Address == "" || row.Address == second.Address || got["host"] != row.Address || given(s, row) != row.Address {
			t.Errorf("%v at %s, and its Service has %q\n%s", got, row.Address, given(s, row), s.story())
		}
		if _, err := s.k.DB.Exec(t.Context(), `UPDATE databases SET address = '`+second.Address+`' WHERE id = '`+id+`'`); err == nil {
			t.Error("two databases have the same address")
		}
	})
	t.Run("something else", func(t *testing.T) {
		s := serving(t)
		id := s.created()
		d := s.row(id)
		back := lose(s, d, "restored")
		s.kube.Put(t, core+"/else/services/theirs", `{"kind":"Service","apiVersion":"v1","spec":{"type":"LoadBalancer"},"status":{"loadBalancer":{"ingress":[{"ip":"`+d.Address+`"}]}}}`)
		back()
		if got := settle(s, id, nil); got["state"] != "failed" || got["problem"] != "Its address belongs to something else by now. The provider has to give it another one" {
			t.Errorf("%v\n%s", got, s.story())
		}
		got := settle(s, id, obj{"newAddress": true})
		if row := s.row(id); got["state"] != "ready" || row.Address == d.Address || got["host"] != row.Address || given(s, row) != row.Address {
			t.Errorf("%v at %s, and its Service has %q\n%s", got, row.Address, given(s, row), s.story())
		}
	})
}

func TestSettle(t *testing.T) {
	settle := func(s *stage, id, name, as string) (int, obj) {
		return s.ask("root", "POST", base+"/p/databases/"+id+"/settle", obj{"name": name, "as": as})
	}
	// restored gives a database what a restore of the cluster gives it: the object of some
	// days ago, with another uid or the same.
	restored := func(s *stage, d *database, uid string) {
		path := cnpg + "/" + d.Namespace + "/clusters/" + d.Object
		o := s.object(path)
		k8s.Map(o, "metadata")["uid"] = uid
		service := k8s.Items(o, "spec", "managed", "services", "additional")[0]
		k8s.Map(service, "serviceTemplate", "spec")["loadBalancerSourceRanges"] = []any{"10.9.0.0/16"}
		raw, _ := json.Marshal(o)
		s.kube.Put(s.T, path, "", path, string(raw))
	}
	t.Run("found", func(t *testing.T) {
		s := serving(t)
		id := s.created(set("allowed", obj{"shared": true}))
		d := s.row(id)
		if status, out := settle(s, id, "shop", "gone"); status != http.StatusConflict || out["code"] != "NOT_LOST" {
			t.Errorf("one that is not lost: %d %v", status, out)
		}
		lets := func() []string {
			return k8s.Strings(s.object(core+"/"+d.Namespace+"/services/"+d.Object+"-lb"), "spec", "loadBalancerSourceRanges")
		}
		// The cluster was set back: the same database, with an old list.
		restored(s, d, d.UID)
		if status, out := settle(s, id, "shop", "found"); status != http.StatusAccepted || s.done(id)["state"] != "ready" || !slices.Equal(lets(), []string{"192.0.2.10/32"}) || s.row(id).UID != d.UID {
			t.Errorf("one with an old list lets in %v: %d %v", lets(), status, out)
		}
		restored(s, d, "restored")
		for name, r := range map[string]struct {
			name, as string
			status   int
			code     string
		}{"another name": {"other", "found", 400, "CONFIRM"}, "neither": {"shop", "new", 400, "INVALID"}, "gone, but it is there": {"shop", "gone", 409, "STILL_THERE"}} {
			if status, out := settle(s, id, r.name, r.as); status != r.status || out["code"] != r.code {
				t.Errorf("%s: %d %v", name, status, out)
			}
		}
		if status, out := settle(s, id, "shop", "found"); status != http.StatusAccepted {
			t.Fatalf("%d %v", status, out)
		}
		got, row := s.done(id), s.row(id)
		if got["state"] != "ready" || row.UID != "restored" || row.Address != d.Address || row.Deleted != nil {
			t.Errorf("%v\n%s", got, s.story())
		}
		// What it lets in is what the row says, and not what the old object said.
		if !slices.Equal(lets(), []string{"192.0.2.10/32"}) {
			t.Errorf("it lets in %v", lets())
		}
		if log := s.logged("acme"); !slices.ContainsFunc(log, func(l string) bool {
			return strings.HasPrefix(l, "settle success database "+id+" shop root@example.test")
		}) {
			t.Errorf("the log is %q", log)
		}
	})
	t.Run("gone", func(t *testing.T) {
		s := serving(t)
		id := s.created()
		d := s.row(id)
		path := cnpg + "/" + d.Namespace + "/clusters/" + d.Object
		s.kube.Put(t, path, "")
		if status, out := settle(s, id, "shop", "found"); status != http.StatusConflict || out["code"] != "NOT_THERE" {
			t.Errorf("found, but it is gone: %d %v", status, out)
		}
		s.kube.Refuse("GET "+path, http.StatusInternalServerError)
		if status, out := settle(s, id, "shop", "gone"); status != http.StatusServiceUnavailable {
			t.Errorf("while nobody knows: %d %v", status, out)
		}
		s.kube.Refuse("GET "+path, 0)
		// Somebody else has the name by now. That is not ours to delete.
		s.pg.Rest(true)
		s.kube.Put(t, path, `{"kind":"Cluster","apiVersion":"postgresql.cnpg.io/v1","metadata":{"labels":{}}}`)
		if status, out := settle(s, id, "shop", "gone"); status != http.StatusAccepted {
			t.Fatalf("%d %v", status, out)
		}
		got := s.done(id)
		if got["state"] != "kept" || got["backups"].(obj)["from"] == nil || s.base(d) != 1 || s.kube.Object(path) == "" {
			t.Errorf("%v\n%s", got, s.story())
		}
		if left := s.kube.Paths("/" + d.Object); len(left) != 1+len(s.kube.Paths(d.Object+"-1"))+len(s.kube.Paths(cnpg+"/"+d.Namespace+"/backups/")) && s.kube.Object(core+"/"+d.Namespace+"/secrets/"+d.Object+"-login") != "" {
			t.Errorf("there is still %v", left)
		}
		if status, out := settle(s, id, "shop", "gone"); status != http.StatusConflict || out["code"] != "NOT_LOST" {
			t.Errorf("again: %d %v", status, out)
		}
	})
}

// A virtual datacenter stays as long as it has a database, or the backups of one.
func TestVDCWithDatabases(t *testing.T) {
	s := serving(t)
	vdcadmin.Register(s.k)
	id := s.created()
	refused := func(what string) {
		t.Helper()
		status, out := s.ask("root", "DELETE", "/api/v1/admin/vdcs/shop", nil)
		if status != http.StatusConflict || out["code"] != "IN_USE" || !strings.Contains(fmt.Sprint(out["uses"]), "shop") || s.count(`SELECT count(*) FROM vdcs WHERE id = 'shop'`) != 1 {
			t.Errorf("%s: %d %v", what, status, out)
		}
	}
	refused("with a database")
	s.deleted(id, "name=shop")
	refused("with the backups of one")
	s.ask("ann", "DELETE", mine+"/"+id+"/backups?"+url.Values{"name": {"shop"}, "keptUntil": {stamp(*s.row(id).Kept)}}.Encode(), nil)
	s.runs.Wait()
	if err := vdc.Free(t.Context(), s.k.DB, "vdc", "shop"); err != nil {
		t.Errorf("without one: %v", err)
	}
}

// What a database lets in cannot be given back or deleted before it is off the list.
func TestHolds(t *testing.T) {
	s := serving(t)
	s.network("web", "shop", "10.1.0.0/24")
	s.publicAddress("ip1", "shop", "203.0.113.10", "NULL")
	free := func(of, id string) string { return said(vdc.Free(t.Context(), s.k.DB, of, id)) }
	id := s.created(set("allowed", obj{"networks": []string{"web"}, "addresses": []string{"ip1"}}))
	if free("network", "web") != "409 IN_USE" || free("address", "ip1") != "409 IN_USE" || free("network", "other") != "" || free("address", "ip2") != "" {
		t.Error("something that a database lets in can go")
	}
	if got := s.done(id)["allowed"].(obj)["addresses"]; fmt.Sprint(got) != "[map[address:203.0.113.10 id:ip1]]" {
		t.Errorf("it lets in %v", got)
	}
	s.changed(id, obj{"allowed": obj{"networks": []string{"web"}}})
	if free("network", "web") != "409 IN_USE" || free("address", "ip1") != "" {
		t.Error("an address that is off the list cannot go")
	}
	// Off the list is not enough: the filters in the cluster must have heard of it.
	s.kube.Break(func(string) k8stest.Trouble { return k8stest.Refused })
	if status, out := s.ask("ann", "PATCH", mine+"/"+id, obj{"allowed": obj{}}); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	if got := s.done(id); got["state"] != "failed" || len(got["allowed"].(obj)["networks"].([]any)) != 0 || free("network", "web") != "409 IN_USE" {
		t.Errorf("a network that still gets through can go: %v", got)
	}
	s.kube.Break(nil)
	s.changed(id, obj{"storageGb": 23}) // any work brings the filters along
	if free("network", "web") != "" {
		t.Error("a network that is off the list cannot go")
	}
	s.changed(id, obj{"allowed": obj{"networks": []string{"web"}}})
	if free("network", "web") != "409 IN_USE" {
		t.Error("a network can go that a database lets in again")
	}
	s.deleted(id, "name=shop")
	if free("network", "web") != "" {
		t.Error("a deleted database holds a network")
	}
}
