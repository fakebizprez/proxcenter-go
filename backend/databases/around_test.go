package databases

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/backend/showback"
)

// What is counted is what our table says that a database has, from when it first served
// until its deletion begins, whatever its cluster does.
func TestCount(t *testing.T) {
	s := serving(t)
	counted := func() string {
		t.Helper()
		var out []string
		for _, m := range meters(s.k) {
			held, err := m.Count(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var all []string
			for _, r := range held {
				if r.VDC != "shop" || r.Item == "" || r.Since.IsZero() || time.Since(r.Since) > time.Minute {
					t.Errorf("%s: %+v", m.Name, r)
				}
				all = append(all, fmt.Sprintf("%s:%v", r.Name, r.Quantity))
			}
			slices.Sort(all)
			out = append(out, strings.Join(all, ","))
		}
		return strings.Join(out, " ")
	}
	expect := func(what, want string) {
		t.Helper()
		if got := counted(); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	expect("without databases", "  ")
	id := s.created(set("instances", 3))
	s.created(set("name", "one"))
	expect("two databases", "one:1,shop:3 one:2,shop:6 one:20,shop:60")

	// A change counts from when it was asked, and one without room does not.
	s.changed(id, obj{"storageGb": 30})
	for i := range 3 {
		s.kube.Put(t, fmt.Sprintf("/api/v1/nodes/n%d", i+1), strings.Replace(aNode(fmt.Sprintf("n%d", i+1), fmt.Sprintf("pve%d", i+1), ""), `"status":{`, `"status":{"allocatable":{"cpu":"3","memory":"64Gi"},`, 1))
	}
	s.ask("ann", "PATCH", mine+"/"+id, obj{"size": "large"})
	if got := s.done(id); got["problem"] != errNoRoom.text {
		t.Fatalf("%v", got)
	}
	expect("a size without room", "one:1,shop:3 one:2,shop:6 one:20,shop:90")

	// One that is not made yet, or that goes, costs nothing. A cluster that is away changes
	// nothing.
	s.kube.Break(func(string) k8stest.Trouble { return k8stest.Refused })
	s.ask("ann", "POST", mine, order(set("name", "new")))
	s.runs.Wait()
	expect("one that is not made", "one:1,shop:3 one:2,shop:6 one:20,shop:90")
	s.kube.Break(nil)
	s.deleted(id, "name=shop&without=lastBackup")
	s.kube.Close()
	expect("after a deletion", "one:1 one:2 one:20")
	// Nor from the moment that its deletion began, however long that takes.
	apitest.Exec(t, s.k, `UPDATE databases SET kept_until = NULL WHERE id = '`+id+`' AND deleted_at IS NOT NULL`)
	if d := s.row(id); d.Kept != nil || d.Deleted == nil {
		t.Fatalf("it is not being deleted: %+v", d)
	}
	expect("while it is being deleted", "one:1 one:2 one:20")

	// The page of the provider knows the meters.
	showback.Register(s.k)
	_, out := s.ask("root", "GET", "/api/v1/admin/showback/meters", nil)
	var units []string
	for _, m := range out["data"].(obj)["meters"].([]any) {
		units = append(units, fmt.Sprintf("%v in %v", m.(obj)["name"], m.(obj)["unit"]))
	}
	if want := []string{"database-vcpu in Core-Hours", "database-ram in GiB-Hours", "database-storage in GiB-Months"}; !slices.Equal(units, want) {
		t.Errorf("the meters are %q", units)
	}
}

// A size has a price when the tenant sees costs, and both parts of it have one.
func TestSizePrices(t *testing.T) {
	s := serving(t)
	showback.Register(s.k)
	price := func(name string, n any) {
		t.Helper()
		if status, out := s.ask("root", "PUT", "/api/v1/admin/showback/meters", obj{"meters": []obj{{"name": name, "price": n}}}); status != http.StatusOK {
			t.Fatalf("%d %v", status, out)
		}
	}
	offer := func() string {
		t.Helper()
		_, out := s.ask("ann", "GET", mine, nil)
		one := out["data"].(obj)["offers"].([]any)[0].(obj)
		raw, _ := json.Marshal([]any{one["sizes"], one["storagePrice"], one["currency"]})
		return string(raw)
	}
	const none = `[[{"memoryMb":2048,"name":"small","vcpus":1},{"memoryMb":8192,"name":"large","vcpus":4}],null,null]`
	price("database-vcpu", 0.01)
	price("database-ram", 0.002)
	price("database-storage", 0.73)
	if got := offer(); got != none {
		t.Errorf("a tenant that sees no costs reads %s", got)
	}
	if status, out := s.ask("root", "PUT", "/api/v1/admin/showback/tenants/acme", obj{"shown": true, "since": "2020-01"}); status != http.StatusOK {
		t.Fatalf("%d %v", status, out)
	}
	if got := offer(); got != `[[{"memoryMb":2048,"name":"small","price":0.014,"vcpus":1},{"memoryMb":8192,"name":"large","price":0.056,"vcpus":4}],0.001,"EUR"]` {
		t.Errorf("with prices it reads %s", got)
	}
	price("database-ram", nil)
	if got := offer(); got != strings.Replace(none, `null,null]`, `0.001,"EUR"]`, 1) {
		t.Errorf("with half a price it reads %s", got)
	}
	price("database-storage", nil)
	if got := offer(); got != none {
		t.Errorf("with the price of processors alone it reads %s", got)
	}
}

func TestAlerts(t *testing.T) {
	s := serving(t)
	var w *watch
	later := time.Duration(0)
	starts := func() { // or another server takes over
		w = watching(s.k)
		w.now = func() time.Time { return time.Now().Add(later) }
	}
	starts()
	open := map[string]bool{} // alerts, as backend/alerts has them
	// told returns the alerts that the provider and the tenant have after a look, by the
	// first part of the key.
	told := func() (provider, tenant []string) {
		t.Helper()
		found, err := w.findings(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		stay := map[string]bool{}
		for who, all := range found {
			for _, f := range all {
				if f.Unsure {
					stay[who+" "+f.Key] = open[who+" "+f.Key]
					continue
				}
				stay[who+" "+f.Key] = true
				switch who {
				case "default":
				case "acme":
					if text := f.Message + f.Source + f.Name; strings.Contains(text, "one") || strings.Contains(text, "n1") || strings.Contains(text, "Rival") || !strings.Contains(f.Message, "shop") || f.Source != "Main" {
						t.Errorf("the tenant reads %+v", f)
					}
				default:
					t.Errorf("%s hears %+v", who, f)
				}
				if f.Message == "" || f.Severity != "crit" && f.Severity != "warn" || f.ID == "" || f.Name == "" || f.Source == "" {
					t.Errorf("%+v", f)
				}
			}
		}
		open = stay
		for key, is := range open {
			who, key, _ := strings.Cut(key, " ")
			if what, _, _ := strings.Cut(key, ":"); is && who == "default" {
				provider = append(provider, what)
			} else if is {
				tenant = append(tenant, what)
			}
		}
		slices.Sort(provider)
		slices.Sort(tenant)
		return provider, tenant
	}
	expect := func(what string, provider, tenant string) {
		t.Helper()
		if p, a := told(); strings.Join(p, " ") != provider || strings.Join(a, " ") != tenant {
			t.Errorf("%s: the provider hears %q and the tenant %q", what, p, a)
		}
	}
	expect("without databases", "", "")
	s.network("web", "shop", "10.1.0.0/24")
	id := s.created(set("allowed", obj{"networks": []string{"web"}}))
	d := s.row(id)
	expect("a good one", "", "")

	// It does not answer: at first that can be a restart.
	for i := range 3 {
		s.pg.Lose(fmt.Sprintf("n%d", i+1))
	}
	expect("down since a moment", "", "")
	later = 9 * time.Minute
	expect("down for nine minutes", "", "")
	later = 11 * time.Minute
	expect("down for eleven minutes", "down", "down")
	starts()
	expect("down, after a restart", "down", "down")
	later += 9 * time.Minute
	expect("down, and nobody knows for how long", "down", "down")
	later += 2 * time.Minute
	expect("down for eleven minutes since the restart", "down", "down")
	s.kube.Refuse("GET /apis/postgresql.cnpg.io/v1/clusters", http.StatusServiceUnavailable)
	starts()
	expect("away since the restart", "down", "down")
	later += 11 * time.Minute
	expect("away for eleven minutes since the restart", "away down", "down")
	starts()
	expect("away, after another restart", "away down", "down")
	s.kube.Refuse("GET /apis/postgresql.cnpg.io/v1/clusters", 0)
	expect("down after all that", "down", "down")
	for i := range 3 {
		s.pg.Return(fmt.Sprintf("n%d", i+1))
	}
	expect("it answers", "", "")
	starts()
	expect("it answers after a restart", "", "")
	later += 9 * time.Minute
	expect("and goes on to answer", "", "")

	// The disk, at the limit and above.
	for used, want := range map[int]string{85: "", 86: "disk"} {
		for i := range 3 {
			s.kube.Answer(fmt.Sprintf("GET /api/v1/nodes/n%d/proxy/stats/summary", i+1), func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, `{"pods":[{"podRef":{"name":"%s-1","namespace":"%s"},"volume":[{"usedBytes":%d,"capacityBytes":100,"pvcRef":{"name":"x"}}]}]}`, d.Object, d.Namespace, used)
			})
		}
		expect(fmt.Sprintf("a disk with %d percent", used), want, want)
	}
	for i := range 3 {
		s.kube.Answer(fmt.Sprintf("GET /api/v1/nodes/n%d/proxy/stats/summary", i+1), nil)
	}
	open = map[string]bool{"default disk:" + id: true, "acme disk:" + id: true}
	expect("a disk that no node measures", "disk", "disk")
	open = map[string]bool{}

	// The backups, and the log.
	later = 47 * time.Hour
	expect("a backup from yesterday", "", "")
	later = 49 * time.Hour
	expect("a backup from before two days", "backup", "backup")
	later = 0
	s.pg.BreakBackups("exit status 2")
	expect("a log that fails since a moment", "", "")
	later = 11 * time.Minute
	expect("a log that fails", "log", "log")

	// A cluster that is away says nothing new, and nothing is over because of that.
	s.kube.Refuse("GET /apis/postgresql.cnpg.io/v1/clusters", http.StatusServiceUnavailable)
	s.pg.BreakBackups("")
	expect("without an answer", "log", "log")
	later = 22 * time.Minute
	expect("without an answer for long", "away log", "log")
	s.kube.Refuse("GET /apis/postgresql.cnpg.io/v1/clusters", 0)
	expect("with an answer", "", "")

	// A database that is lost does not answer either.
	path := cnpg + "/" + d.Namespace + "/clusters/" + d.Object
	object := s.kube.Object(path)
	s.kube.Put(t, path, "")
	expect("lost since a moment", "", "")
	later = 33 * time.Minute
	expect("lost", "down", "down")
	s.kube.Put(t, path, object)

	// No node has room for a small one more.
	for i := range 3 {
		s.kube.Put(t, fmt.Sprintf("/api/v1/nodes/n%d", i+1), strings.Replace(aNode(fmt.Sprintf("n%d", i+1), fmt.Sprintf("pve%d", i+1), ""), `"status":{`, `"status":{"allocatable":{"cpu":"1","memory":"64Gi"},`, 1))
	}
	expect("without room", "room", "")
	s.kube.Refuse("GET /apis/postgresql.cnpg.io/v1/clusters", http.StatusServiceUnavailable)
	starts()
	expect("away without room", "room", "")
	s.kube.Refuse("GET /apis/postgresql.cnpg.io/v1/clusters", 0)
	for i := range 3 {
		s.kube.Put(t, fmt.Sprintf("/api/v1/nodes/n%d", i+1), aNode(fmt.Sprintf("n%d", i+1), fmt.Sprintf("pve%d", i+1), ""))
	}

	// A network of another tenant that an import brought.
	s.network("mine", "shop", "10.1.0.0/16")
	expect("a network of its own tenant", "", "")
	s.network("theirs", "other", "10.1.0.128/25")
	expect("an overlap", "overlap", "")
	found, _ := w.findings(t.Context())
	if text := found["default"][0].Message; text != "The database shop of Acme lets in 10.1.0.0/24, and Rival has the network 10.1.0.128/25. Machines of both can get through" {
		t.Errorf("the provider reads %q", text)
	}
	apitest.Exec(t, s.k, `DELETE FROM vdc_vnets WHERE id = 'theirs'`)

	// Of one that goes or is gone nobody hears.
	s.deleted(id, "name=shop&without=lastBackup")
	later += time.Hour
	expect("a deleted one", "", "")

	// A platform that lost its sizes, such as in a file that somebody edited, says nothing
	// about room, and does not end the server.
	apitest.Exec(t, s.k, `DELETE FROM database_sizes`)
	expect("without sizes", "", "")
	apitest.Exec(t, s.k, `INSERT INTO database_sizes VALUES ('p', 'small', 1, 2048)`, `UPDATE database_platforms SET instances = '{}'`)
	expect("without a number of instances", "", "")
}

// A token reaches the databases of its tenant with the scopes for them, and no more than
// whoever made it. One of a super admin does not read a password.
func TestTokens(t *testing.T) {
	s := serving(t)
	id := s.created()
	apitest.Exec(t, s.k, `DELETE FROM rbac_permissions`) // those of Ann, for the real ones
	if err := seed.Run(t.Context(), s.k.DB); err != nil {
		t.Fatal(err)
	}
	s.role("admin", "acme", "role_tenant_admin", "global", "")
	s.role("viewer", "acme", "role_tenant_viewer", "global", "")
	s.role("rival", "rival", "role_tenant_admin", "global", "")
	token := func(tenant, maker, scope string, connections ...string) string {
		t.Helper()
		_, secret, err := s.k.Tokens.Create(t.Context(), tenant, apitoken.Request{Name: "t", Scopes: []string{scope}, Connections: principal.Connections{All: connections == nil, IDs: connections}, RateLimit: 1000, WriteRateLimit: 1000}, maker, "")
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + secret
	}
	const looks, changes, shows = 1, 2, 4
	for name, tc := range map[string]struct {
		secret string
		may    int
	}{
		"that reads":             {token("acme", "viewer", "databases:read"), looks},
		"that writes":            {token("acme", "admin", "databases:write"), looks | changes | shows},
		"for its cluster":        {token("acme", "admin", "databases:write", "lab"), looks | changes | shows},
		"for another cluster":    {token("acme", "admin", "databases:write", "far"), 0},
		"for something else":     {token("acme", "admin", "vdcs:read"), 0},
		"of another tenant":      {token("rival", "rival", "databases:write"), 0},
		"of a super admin there": {token("acme", "root", "databases:write"), looks | changes},
		"of the provider":        {token("default", "root", "databases:write"), looks | changes},
	} {
		for _, r := range tenantRoutes {
			raw := ""
			if r.body != nil {
				text, _ := json.Marshal(r.body)
				raw = string(text)
			}
			w := apitest.Ask(t, s.k, "", r.method, mine+strings.ReplaceAll(r.path, "DB", id), raw, "Authorization", tc.secret)
			s.runs.Wait()
			want := tc.may&looks != 0
			if r.changes {
				want = tc.may&changes != 0
			}
			if r.theirs {
				want = tc.may&shows != 0
			}
			if got := w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized && w.Code != http.StatusNotFound; got != want {
				t.Errorf("a token %s, %s %s: %d %s", name, r.method, r.path, w.Code, w.Body)
			}
		}
		// None reaches the side of the provider.
		if w := apitest.Ask(t, s.k, "", "GET", base+"/p/databases", "", "Authorization", tc.secret); w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
			t.Errorf("a token %s reads all databases: %d %s", name, w.Code, w.Body)
		}
	}
}

// A page says only what is known. So the answer has no number of instances while nobody
// could look, says whether there ever was a database to connect to, and which work it is.
func TestWhatIsKnown(t *testing.T) {
	s := serving(t)
	see := func(id string) obj {
		t.Helper()
		apitest.Exec(t, s.k, `UPDATE kubernetes_clusters SET credential_version = credential_version + 1`) // so that nobody answers from memory
		status, out := s.ask("ann", "GET", mine+"/"+id, nil)
		if status != http.StatusOK {
			t.Fatalf("%d %v", status, out)
		}
		return out["data"].(obj)
	}
	expect := func(when string, d obj, state string, serving any, ready bool, kind string) {
		t.Helper()
		got, there := d["serving"]
		if work := d["work"].(obj); d["state"] != state || got != serving || !there || (d["readyAt"] != nil) != ready || work["kind"] != kind {
			t.Errorf("%s: the state is %v with %v at work, the work %v, ready at %v", when, d["state"], got, work["kind"], d["readyAt"])
		}
	}

	s.kube.Refuse("GET /api/v1/nodes", http.StatusForbidden)
	_, out := s.ask("ann", "POST", mine, order())
	id := out["data"].(obj)["id"].(string)
	s.runs.Wait()
	expect("before it was made", see(id), "failed", 0.0, false, "create")
	s.kube.Refuse("GET /api/v1/nodes", 0)
	if status, out := s.ask("ann", "POST", mine+"/"+id+"/continue", nil); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	s.done(id)
	expect("once it is ready", see(id), "ready", 1.0, true, "create")

	const look = "GET /apis/postgresql.cnpg.io/v1/clusters"
	s.kube.Refuse(look, http.StatusServiceUnavailable)
	expect("while the cluster is away", see(id), "unknown", nil, true, "create")
	s.kube.Refuse(look, 0)

	s.pg.BreakBackups("pve1: no route to the bucket")
	s.deleted(id, "name=shop")
	expect("after a last backup that failed", see(id), "failed", 1.0, true, "delete")
	s.kube.Refuse(look, http.StatusServiceUnavailable)
	expect("the same while the cluster is away", see(id), "failed", nil, true, "delete")
	s.kube.Refuse(look, 0)
	s.deleted(id, "name=shop&without=lastBackup")
	expect("once it is deleted", see(id), "kept", 0.0, true, "deleteNow")
}
