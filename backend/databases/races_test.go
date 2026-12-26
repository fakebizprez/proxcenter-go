package databases

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
)

// answered is what a request got.
type answered struct {
	status int
	out    obj
}

func (a answered) String() string { return fmt.Sprintf("%d %v", a.status, a.out["code"]) }

// behind sends a request that has to wait for a transaction with these statements, and
// returns what it gets once that is stored.
func (s *stage) behind(statements []string, user, method, path string, body any) (a answered) {
	s.Helper()
	_ = apitest.Behind(s.T, s.k, statements, func() error {
		a.status, a.out = s.ask(user, method, path, body)
		return nil
	})
	s.runs.Wait()
	return a
}

// A choice waits for whoever makes a network, and then sees it. It does so in an order and
// in a change, and for a network as for a public address.
func TestChoiceWaitsForNetworks(t *testing.T) {
	s := serving(t)
	s.network("web", "shop", "10.1.0.0/24")
	s.publicAddress("ip1", "shop", "10.1.0.10", "NULL")
	id := s.created()
	n := 0
	for name, choice := range map[string]obj{"a network": {"networks": []string{"web"}}, "an address": {"addresses": []string{"ip1"}}} {
		for how, ask := range map[string]func() (int, obj){
			"in an order": func() (int, obj) {
				return s.ask("ann", "POST", mine, order(set("name", fmt.Sprintf("n%d", n)), set("allowed", choice)))
			},
			"in a change": func() (int, obj) { return s.ask("ann", "PATCH", mine+"/"+id, obj{"allowed": choice}) },
		} {
			n++
			done := make(chan answered, 1)
			if err := vdcnet.Alone(t.Context(), s.k, func() error {
				go func() {
					status, out := ask()
					done <- answered{status, out}
				}()
				select {
				case a := <-done:
					t.Errorf("%s %s did not wait: %s", name, how, a)
					done <- a
				case <-time.After(300 * time.Millisecond):
				}
				s.network("theirs", "other", "10.1.0.0/16")
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if a := <-done; a.String() != "409 RANGE" {
				t.Errorf("%s %s, after another tenant got the range: %s", name, how, a)
			}
			s.runs.Wait()
			apitest.Exec(t, s.k, `DELETE FROM vdc_vnets WHERE id = 'theirs'`)
		}
	}
}

// What an order rests on stays as it is until the database is stored, or it is seen that
// it changed.
func TestOrderWaits(t *testing.T) {
	s := serving(t)
	s.network("web", "shop", "10.1.0.0/24")
	s.publicAddress("ip1", "shop", "203.0.113.10", "NULL")
	src := s.created(set("name", "source"))
	for name, c := range map[string]struct {
		before []string
		order  func(obj)
		want   string
	}{
		"for the deletion of its virtual datacenter": {[]string{`SELECT FROM vdcs WHERE id = 'shop' FOR UPDATE`}, set("name", "a"), "202 <nil>"},
		"for a change of the platform":               {[]string{`UPDATE database_platforms SET versions = '{17}'`}, set("name", "b"), "400 INVALID"},
		"for the deletion of a network":              {[]string{`DELETE FROM vdc_vnets WHERE id = 'web'`}, set("allowed", obj{"networks": []string{"web"}}), "404 NOT_FOUND"},
		"for an address that is given back":          {[]string{`UPDATE public_ips SET given_back_at = now()`}, set("allowed", obj{"addresses": []string{"ip1"}}), "404 NOT_FOUND"},
		"for the removal of the backups":             {[]string{`UPDATE databases SET purged_at = now() WHERE id = '` + src + `'`}, from(src, nil), "409 NOT_PROTECTED"},
	} {
		if a := s.behind(c.before, "ann", "POST", mine, order(c.order)); a.String() != c.want {
			t.Errorf("%s: %s", name, a)
		}
		apitest.Exec(t, s.k, `UPDATE database_platforms SET versions = '{17,18}'`, `UPDATE databases SET purged_at = NULL`, `UPDATE public_ips SET given_back_at = NULL`)
	}
	if err := vdc.Free(t.Context(), s.k.DB, "vdc", "shop"); err == nil {
		t.Error("nothing was stored for the virtual datacenter")
	}
}

// The backups of a database are not removed while a restore from them is being stored.
func TestRemovalWaitsForRestore(t *testing.T) {
	s := serving(t)
	id := s.created()
	s.deleted(id, "name=shop")
	kept := s.row(id)
	path := mine + "/" + id + "/backups?" + url.Values{"name": {"shop"}, "keptUntil": {stamp(*kept.Kept)}}.Encode()
	a := s.behind([]string{`SELECT FROM databases WHERE id = '` + id + `' FOR SHARE`, aDatabase("reads", "p", "shop", "acme", "reads", 1), `UPDATE databases SET source_id = '` + id + `' WHERE id = 'reads'`}, "ann", "DELETE", path, nil)
	if a.String() != "409 IN_USE" || s.base(kept) != 2 {
		t.Errorf("%s, and %d backups are left", a, s.base(kept))
	}
}

// A database that becomes ready right now is not one that never served: it gets a last
// backup, or none because somebody said so.
func TestReadyMeanwhile(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	apitest.Exec(t, s.k, `UPDATE databases SET ready_at = NULL`, `UPDATE k8s_runs SET status = 'failed'`)
	a := s.behind([]string{`UPDATE databases SET ready_at = now() WHERE id = '` + id + `'`}, "ann", "DELETE", mine+"/"+id+"?name=shop", nil)
	if a.String() != "409 BUSY" || s.kube.Object(cnpg+"/"+d.Namespace+"/clusters/"+d.Object) == "" {
		t.Errorf("%s, and the database is %q", a, s.kube.Object(cnpg+"/"+d.Namespace+"/clusters/"+d.Object))
	}
}

// New keys that are being stored are waited for. Otherwise a work could write the old ones
// last, and no backup would work any more.
func TestWorkWaitsForNewKeys(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	sealed, err := s.k.Keys.Encrypt("a-newer-secret")
	if err != nil {
		t.Fatal(err)
	}
	_ = apitest.Behind(t, s.k, []string{`UPDATE backup_targets SET secret_key_enc = '` + sealed + `'`}, func() error {
		s.changed(id, obj{"allowed": obj{"shared": true}})
		return nil
	})
	if keys := s.object(core + "/" + d.Namespace + "/secrets/store"); k8s.Text(keys, "data", "SECRET_ACCESS_KEY") != "YS1uZXdlci1zZWNyZXQ=" {
		t.Errorf("the work wrote old keys: %v", keys["data"])
	}
}

// Off the list is not enough: a network stays until the Service in the cluster has the new
// one, because the operator writes that later.
func TestNetworkStaysUntilTheServiceIsNew(t *testing.T) {
	s := serving(t)
	s.network("web", "shop", "10.1.0.0/24")
	id := s.created(set("allowed", obj{"networks": []string{"web"}}))
	d := s.row(id)
	free := func() string { return said(vdc.Free(t.Context(), s.k.DB, "network", "web")) }
	s.pg.Rest(true)
	if status, out := s.ask("ann", "PATCH", mine+"/"+id, obj{"allowed": obj{}}); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	// The work gets to its last step, or beyond when it does not wait there.
	for s.count(`SELECT count(*) FROM k8s_run_steps s JOIN databases d ON d.run_id = s.run_id WHERE s.key = 'filters' AND s.status <> 'waiting'`) == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if s.lets(d) != "10.1.0.0/24" || free() != "409 IN_USE" || s.count(`SELECT cardinality(ranges) FROM databases`) != 1 {
		t.Errorf("the Service lets in %s, and the network can go: %q", s.lets(d), free())
	}
	s.pg.Rest(false)
	if got := s.done(id); got["work"].(obj)["status"] != k8sruns.Done || free() != "" || s.count(`SELECT cardinality(ranges) FROM databases`) != 0 {
		t.Errorf("%v, and the network can go: %q", got, free())
	}
}

// A network that comes back, such as with another import, is let in by the next work. From
// then on it is held again.
func TestRangesAreHeldAgain(t *testing.T) {
	s := serving(t)
	s.network("web", "shop", "10.1.0.0/24")
	id := s.created(set("allowed", obj{"networks": []string{"web"}}))
	apitest.Exec(t, s.k, `UPDATE databases SET ranges = '{}'`)
	s.changed(id, obj{"storageGb": 30})
	if d := s.row(id); s.lets(d) != "10.1.0.0/24" || fmt.Sprint(d.Ranges) != "[10.1.0.0/24]" {
		t.Errorf("it lets in %s and holds %v", s.lets(d), d.Ranges)
	}
}

// The only backups stay as long as there is a database that they are of, whatever our
// table says.
func TestBackupsOfOneThatIsThere(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	day := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	apitest.Exec(t, s.k, `UPDATE databases SET deleted_at = now(), kept_until = '`+day.Format(time.DateTime)+`'`)
	if status, out := s.ask("ann", "DELETE", mine+"/"+id+"/backups?"+url.Values{"name": {"shop"}, "keptUntil": {stamp(day)}}.Encode(), nil); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	if got := s.done(id); got["state"] != "failed" || got["problem"] != errStill.text || s.base(d) != 1 {
		t.Errorf("%v, and %d backups", got, s.base(d))
	}
}

// A namespace with the same name that is another one is left alone, like a database.
func TestAnotherNamespace(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	path := core + "/" + d.Namespace
	s.kube.Put(t, path, "", path, `{"kind":"Namespace","apiVersion":"v1","metadata":{"uid":"another","labels":{"app.kubernetes.io/managed-by":"proxcenter"}}}`)
	s.kube.Calls()
	if status, out := s.ask("ann", "PATCH", mine+"/"+id, obj{"allowed": obj{"shared": true}}); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	if got := s.done(id); got["state"] != "failed" || len(s.kube.Changes()) != 0 {
		t.Errorf("%v\n%s", got, s.story())
	}
}
