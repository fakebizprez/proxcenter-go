package databases

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/once"
)

func init() { every = 2 * time.Millisecond }

const mine = "/api/v1/vdcs/shop/databases"

// stage is a platform that works, with the operator, for both virtual datacenters. Ann
// is the administrator of the tenant of “shop”.
type stage struct {
	*fixture
	pg *k8stest.Postgres
}

func serving(t *testing.T) *stage {
	f := setUp(t)
	f.written()
	apitest.Exec(t, f.k, `INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, updated_by, updated_at) VALUES ('d', 'default', 'one', 'databases', 'installed', '{"range": "10.0.0.64/28"}', 'root', now())`,
		`INSERT INTO database_sizes VALUES ('p', 'large', 4, 8192)`,
		`INSERT INTO database_grants VALUES ('p', 'shop', 5, 40, 100000, 1000), ('p', 'other', 5, 40, 100000, 1000)`)
	f.member("ann", "acme", mayView, manages)
	s := &stage{f, f.kube.Postgres(f.bucket, "10.0.0.64", "10.0.0.65", "10.0.0.66", "10.0.0.67")}
	f.kube.Calls()
	return s
}

// member makes a user of a tenant who holds permissions in all of it.
func (f *fixture) member(id, tenant string, permissions ...string) {
	f.Helper()
	apitest.Exec(f.T, f.k, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('`+id+`', '`+id+`@example.test', 'user', now(), now())`, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('`+id+`', '`+tenant+`', true, now())`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('r-`+id+`', 'r-`+id+`', now(), now())`, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('g-`+id+`', '`+id+`', 'r-`+id+`', 'global', '`+tenant+`', now())`)
	for _, p := range permissions {
		apitest.Exec(f.T, f.k, `INSERT INTO rbac_permissions (id, name, category) VALUES ('p-`+p+`', '`+p+`', 'test') ON CONFLICT DO NOTHING`, `INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r-`+id+`', id FROM rbac_permissions WHERE name = '`+p+`'`)
	}
}

func order(change ...func(obj)) obj {
	w := obj{"platform": "p", "name": "shop", "version": "18", "size": "small", "storageGb": 20, "instances": 1}
	for _, f := range change {
		f(w)
	}
	return w
}

// done waits until nothing is at work, and returns the database.
func (s *stage) done(id string) obj {
	s.Helper()
	s.runs.Wait()
	status, out := s.ask("ann", "GET", mine+"/"+id, nil)
	if status != http.StatusOK {
		s.Fatalf("%d %v", status, out)
	}
	return out["data"].(obj)
}

// created makes a database, and waits until it is ready.
func (s *stage) created(change ...func(obj)) string {
	s.Helper()
	status, out := s.ask("ann", "POST", mine, order(change...))
	if status != http.StatusAccepted {
		s.Fatalf("%d %v", status, out)
	}
	id := out["data"].(obj)["id"].(string)
	if d := s.done(id); d["state"] != "ready" {
		_, story := k8stest.Story(s.T, s.k, "")
		s.Fatalf("%v\n%s", d, story)
	}
	return id
}

func (s *stage) row(id string) *database {
	s.Helper()
	d, err := inVDC("shop").one(s.Context(), s.k.DB, id, "")
	if err != nil {
		s.Fatal(err)
	}
	return d
}

func (s *stage) object(path string) k8s.Object {
	s.Helper()
	o, err := k8s.Decode([]byte(s.kube.Object(path)))
	if err != nil {
		s.Fatalf("%s: %v", path, err)
	}
	return o.(k8s.Object)
}

func (s *stage) cluster(d *database) k8s.Object {
	s.Helper()
	return s.object(cnpg + "/" + d.Namespace + "/clusters/" + d.Object)
}

func TestCreate(t *testing.T) {
	for _, n := range []int{1, 3} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s := serving(t)
			s.network("web", "shop", "10.1.0.0/24")
			status, out := s.ask("ann", "POST", mine, order(set("instances", n), set("allowed", obj{"networks": []string{"web"}, "shared": true})))
			if status != http.StatusAccepted {
				t.Fatalf("%d %v", status, out)
			}
			d := out["data"].(obj)
			if d["name"] != "shop" || d["work"].(obj)["title"] != "Make the database" || len(d["work"].(obj)["steps"].([]any)) != 6 {
				t.Errorf("the answer is %v", d)
			}
			id := d["id"].(string)
			d = s.done(id)
			row := s.row(id)
			allowed, backups := d["allowed"].(obj), d["backups"].(obj)
			if d["state"] != "ready" || d["problem"] != "" || d["version"] != "18.7" || d["host"] != "10.0.0.64" || d["port"] != 5432.0 || d["user"] != "app" || d["database"] != "app" || d["ca"] != s.kube.CA() || d["serving"] != float64(n) || d["instances"] != float64(n) || d["storageGb"] != 20.0 ||
				fmt.Sprint(d["size"]) != "map[memoryMb:2048 name:small vcpus:1]" || fmt.Sprint(allowed["networks"]) != "[map[cidr:10.1.0.0/24 id:web name:web]]" || allowed["shared"] != true || backups["from"] == nil || backups["last"] == nil || backups["problem"] != "" || d["work"].(obj)["status"] != k8sruns.Done || d["restoredFrom"] != nil || d["keptUntil"] != nil {
				_, story := k8stest.Story(t, s.k, "")
				t.Fatalf("%v\n%s", d, story)
			}
			c := s.cluster(row)
			if row.UID == "" || row.UID != uidOf(c) || row.Ready == nil || row.Tenant != "acme" || !row.Spread || !regexp.MustCompile(`^pxc-db-[0-9a-z]{10}$`).MatchString(row.Namespace) || !regexp.MustCompile(`^db-[0-9a-z]{12}$`).MatchString(row.Object) {
				t.Errorf("the row is %+v", row)
			}
			service := k8s.Items(c, "spec", "managed", "services", "additional")[0]
			if fmt.Sprint(k8s.At(service, "serviceTemplate", "spec", "loadBalancerSourceRanges")) != "[10.1.0.0/24 192.0.2.10/32]" || k8s.Text(service, "serviceTemplate", "metadata", "annotations", "metallb.io/loadBalancerIPs") != "10.0.0.64" || s.pg.Restarts(row.Object) != 0 {
				t.Errorf("the Service is %v, after %d restarts", service, s.pg.Restarts(row.Object))
			}
			if p := s.pg.Password(row.Object); !regexp.MustCompile(`^[0-9a-z]{32}$`).MatchString(p) {
				t.Errorf("the password is %q", p)
			}
			var uid string
			if err := s.k.DB.QueryRow(t.Context(), `SELECT uid FROM database_spaces WHERE vdc_id = 'shop'`).Scan(&uid); err != nil || uid != uidOf(s.object("/api/v1/namespaces/"+row.Namespace)) {
				t.Errorf("the uid of the namespace is %q, %v", uid, err)
			}
			if keys := s.object("/api/v1/namespaces/" + row.Namespace + "/secrets/store"); !k8s.Ours(keys) || k8s.Text(keys, "data", "SECRET_ACCESS_KEY") == "" {
				t.Error("the keys of the bucket are not there")
			}

			// A second one is beside it.
			second := s.row(s.created(set("name", "second")))
			if second.Namespace != row.Namespace || second.Address != "10.0.0.65" || second.Object == row.Object {
				t.Errorf("the second one is %+v", second)
			}
			if _, out := s.ask("ann", "GET", mine, nil); len(out["data"].(obj)["databases"].([]any)) != 2 {
				t.Errorf("the list is %v", out)
			}
			if q := s.object("/api/v1/namespaces/" + row.Namespace + "/resourcequotas/databases"); k8s.Text(q, "spec", "hard", "services.loadbalancers") != "5" {
				t.Errorf("the quota is %v", q["spec"])
			}
		})
	}
}

func TestWrongOrders(t *testing.T) {
	s := serving(t)
	many := make([]string, mostLetIn+1)
	for i := range many {
		many[i] = fmt.Sprint(i)
	}
	for field, change := range map[string][]func(obj){
		"name": {set("name", ""), set("name", "Shop"), set("name", "a b"), set("name", "-a"), set("name", strings.Repeat("a", 41))}, "storageGb": {set("storageGb", 4), set("storageGb", 1<<20)},
		"version": {set("version", "19"), set("version", "")}, "size": {set("size", "huge")}, "instances": {set("instances", 2), set("instances", 0)}, "allowed": {set("allowed", obj{"networks": many})},
		"": {set("nonsense", 1)},
	} {
		for _, one := range change {
			if status, out := s.ask("ann", "POST", mine, order(one)); status != http.StatusBadRequest || out["field"] != field {
				t.Errorf("%s: %d %v", field, status, out)
			}
		}
	}
	// Whoever has no grant hears the same as for a platform that is not there.
	apitest.Exec(t, s.k, `DELETE FROM database_grants WHERE vdc_id = 'shop'`)
	_, none := s.ask("ann", "POST", mine, order(set("platform", "none")))
	status, out := s.ask("ann", "POST", mine, order())
	if status != http.StatusNotFound || fmt.Sprint(out) != fmt.Sprint(none) {
		t.Errorf("without a grant: %d %v, and %v", status, out, none)
	}
	// Also when something else is wrong, which only somebody with a grant may hear.
	for _, change := range []func(obj){set("version", "19"), set("size", "huge"), set("instances", 7), set("allowed", obj{"networks": []string{"x"}})} {
		if status, out := s.ask("ann", "POST", mine, order(change)); status != http.StatusNotFound || fmt.Sprint(out) != fmt.Sprint(none) {
			t.Errorf("without a grant: %d %v", status, out)
		}
	}
	if _, out := s.ask("ann", "GET", mine, nil); len(out["data"].(obj)["offers"].([]any)) != 0 {
		t.Errorf("without a grant there is an offer: %v", out)
	}
	apitest.Exec(t, s.k, `INSERT INTO database_grants VALUES ('p', 'shop', 1, 40, 100000, 1000)`, `UPDATE k8s_infra_bricks SET status = 'failed' WHERE brick = 'databases'`)
	if status, out := s.ask("ann", "POST", mine, order()); status != http.StatusConflict || out["code"] != "NOT_READY" {
		t.Errorf("without the operator: %d %v", status, out)
	}
	apitest.Exec(t, s.k, `UPDATE k8s_infra_bricks SET status = 'installed'`)
	s.created()
	for code, change := range map[string]func(obj){"DATABASE_LIMIT": set("name", "more")} {
		if status, out := s.ask("ann", "POST", mine, order(change)); status != http.StatusConflict || out["code"] != code {
			t.Errorf("%s: %d %v", code, status, out)
		}
	}
	apitest.Exec(t, s.k, `UPDATE database_grants SET databases = 5`)
	if status, out := s.ask("ann", "POST", mine, order()); status != http.StatusConflict || out["code"] != "NAME_TAKEN" {
		t.Errorf("the same name: %d %v", status, out)
	}
	if n := s.count(`SELECT (SELECT count(*) FROM databases) + (SELECT count(*) FROM k8s_runs)`); n != 2 {
		t.Errorf("something of a refused order was stored: %d", n)
	}
}

func TestOffers(t *testing.T) {
	s := serving(t)
	s.created(set("instances", 3))
	_, out := s.ask("ann", "GET", mine, nil)
	all := out["data"].(obj)["offers"].([]any)
	raw, _ := json.Marshal(all)
	want := `[{"allow":{"addresses":true,"networks":true,"shared":true},"days":7,"instances":[1,3],"keepDays":14,"limits":{"databases":5,"memoryMb":100000,"storageGb":1000,"vcpus":40},"name":"Main","platform":"p","ready":true,"sizes":[{"memoryMb":2048,"name":"small","vcpus":1},{"memoryMb":8192,"name":"large","vcpus":4}],"used":{"databases":1,"memoryMb":6144,"storageGb":60,"vcpus":3},"versions":["17","18"]}]`
	if string(raw) != want {
		t.Errorf("the offers are %s", raw)
	}
}

// things returns what is in the cluster of a database, but for what changes with time.
func (s *stage) things(d *database) (out []string) {
	for _, p := range s.kube.Paths(d.Namespace) {
		p = strings.ReplaceAll(strings.ReplaceAll(p, d.Namespace, "SPACE"), d.Object, "NAME")
		if i := strings.Index(p, "/backups/NAME-"); i > 0 {
			p = p[:i] + "/backups/NAME"
		}
		out = append(out, p)
	}
	return out
}

// The cluster breaks at each change, before or after it was done, and nothing more gets
// through. Going on makes what is missing, and nothing twice.
func TestCreateGoesOn(t *testing.T) {
	good := serving(t)
	want := good.things(good.row(good.created(set("instances", 3))))
	if len(want) < 20 {
		t.Fatalf("a database has %v", want)
	}
	for _, how := range []k8stest.Trouble{k8stest.Refused, k8stest.Lost} {
		for at := 0; ; at++ {
			s := serving(t)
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
			status, out := s.ask("ann", "POST", mine, order(set("instances", 3)))
			if status != http.StatusAccepted {
				t.Fatalf("%d %v", status, out)
			}
			id := out["data"].(obj)["id"].(string)
			d := s.done(id)
			s.kube.Break(nil)
			if d["state"] == "ready" {
				if at < 8 {
					t.Errorf("only %d changes were made", at)
				}
				break
			}
			if d["state"] != "failed" || d["work"].(obj)["canContinue"] != true || d["problem"] == "" {
				t.Fatalf("after %d changes: %v", at, d)
			}
			password := s.pg.Password(s.row(id).Object)
			if status, out := s.ask("ann", "POST", mine+"/"+id+"/continue", nil); status != http.StatusAccepted {
				t.Fatalf("going on: %d %v", status, out)
			}
			d = s.done(id)
			row := s.row(id)
			if got := s.things(row); d["state"] != "ready" || d["problem"] != "" || !slices.Equal(got, want) || row.UID != uidOf(s.cluster(row)) || row.Address == "" || row.Ready == nil || password != "" && password != s.pg.Password(row.Object) || s.pg.Restarts(row.Object) != 0 {
				t.Errorf("after %d changes: %v\n%+v\n%v", at, d, row, got)
			}
		}
	}
}

// A server that stops after a step has done its work leaves it to be done again.
func TestCreateAfterACrash(t *testing.T) {
	s := serving(t)
	id := s.created(set("instances", 3))
	before, things := s.row(id), s.things(s.row(id))
	password := s.pg.Password(before.Object)
	for i := range works["create"].steps {
		apitest.Exec(t, s.k, fmt.Sprintf(`UPDATE k8s_run_steps SET status = CASE WHEN position < %d THEN 'done' WHEN position = %d THEN 'interrupted' ELSE 'waiting' END`, i, i), `UPDATE k8s_runs SET status = 'interrupted', error = 'the server one stopped'`)
		if d := s.done(id); d["state"] != "failed" || d["problem"] != "The server stopped while it was at work" {
			t.Errorf("step %d: %v", i, d)
		}
		if status, out := s.ask("ann", "POST", mine+"/"+id+"/continue", nil); status != http.StatusAccepted {
			t.Fatalf("step %d: %d %v", i, status, out)
		}
		d, after := s.done(id), s.row(id)
		if d["state"] != "ready" || after.UID != before.UID || after.Address != before.Address || !after.Ready.Equal(*before.Ready) || s.pg.Password(after.Object) != password || !slices.Equal(s.things(after), things) || s.pg.Restarts(after.Object) != 0 {
			t.Errorf("step %d: %v\n%+v", i, d, after)
		}
	}
	if status, out := s.ask("ann", "POST", mine+"/"+id+"/continue", nil); status != http.StatusConflict || out["code"] != "NOTHING_STOPPED" {
		t.Errorf("going on with what is done: %d %v", status, out)
	}
}

// Something that ProxCenter did not make stops the work, and stays as it is.
func TestForeignObjects(t *testing.T) {
	for name, at := range map[string]func(d *database) string{
		"a namespace": func(d *database) string { return "/api/v1/namespaces/" + d.Namespace },
		"a database":  func(d *database) string { return cnpg + "/" + d.Namespace + "/clusters/" + d.Object },
		"a policy":    func(d *database) string { return networks + "/" + d.Namespace + "/networkpolicies/" + d.Object },
		"a password":  func(d *database) string { return core + "/" + d.Namespace + "/secrets/" + d.Object + "-login" },
		"the keys":    func(d *database) string { return core + "/" + d.Namespace + "/secrets/store" },
	} {
		for what, meta := range map[string]string{"nobody's": `{}`, "of another database": `{"labels":{"app.kubernetes.io/managed-by":"proxcenter","proxcenter.io/database":"other"}}`} {
			if name == "the keys" && what == "of another database" {
				continue // they are for all databases of a namespace
			}
			t.Run(name+" "+what, func(t *testing.T) {
				s := serving(t)
				s.kube.Break(func(string) k8stest.Trouble { return k8stest.Refused })
				_, out := s.ask("ann", "POST", mine, order())
				id := out["data"].(obj)["id"].(string)
				s.done(id)
				s.kube.Break(nil)
				d := s.row(id)
				path := at(d)
				s.kube.Put(t, path, `{"kind":"Foreign","apiVersion":"v1","metadata":`+meta+`,"spec":{"theirs":true}}`)
				theirs := s.kube.Object(path)
				if status, out := s.ask("ann", "POST", mine+"/"+id+"/continue", nil); status != http.StatusAccepted {
					t.Fatalf("%d %v", status, out)
				}
				got := s.done(id)
				_, story := k8stest.Story(t, s.k, "")
				if got["state"] != "failed" || s.kube.Object(path) != theirs || s.row(id).UID != "" && name != "a database" {
					t.Errorf("%v\n%s", got, s.kube.Object(path))
				}
				if name != "the keys" && !strings.Contains(story, path) || strings.Contains(fmt.Sprint(got), d.Namespace) {
					t.Errorf("the provider reads %s, and the tenant %v", story, got)
				}
			})
		}
	}
}

// Without a node for each instance nothing is made.
func TestNoRoom(t *testing.T) {
	node := func(i int, zone, cpu, memory string) string {
		return strings.Replace(aNode(fmt.Sprintf("n%d", i), zone, ""), `"status":{`, `"status":{"allocatable":{"cpu":"`+cpu+`","memory":"`+memory+`"},`, 1)
	}
	pod := func(node, cpu string) string {
		return `{"kind":"Pod","apiVersion":"v1","spec":{"nodeName":"` + node + `","containers":[{"resources":{"requests":{"cpu":"` + cpu + `"}}}],"initContainers":[{"resources":{"requests":{"cpu":"64"}}},{"restartPolicy":"Always","resources":{"requests":{"cpu":"100m"}}}]},"status":{"phase":"Running"}}`
	}
	for name, c := range map[string]struct {
		nodes     []string
		pods      []string
		instances int
		fits      bool
	}{
		"three with just enough":     {[]string{node(1, "a", "1100m", "2304Mi"), node(2, "b", "1100m", "2304Mi"), node(3, "c", "1100m", "2304Mi")}, nil, 3, true},
		"one with too little memory": {[]string{node(1, "a", "4", "8Gi"), node(2, "b", "4", "8Gi"), node(3, "c", "4", "2303Mi")}, nil, 3, false},
		"one instance finds a node":  {[]string{node(1, "a", "1", "8Gi"), node(2, "b", "1", "8Gi"), node(3, "c", "4", "8Gi")}, nil, 1, true},
		"no node with enough":        {[]string{node(1, "a", "1", "8Gi"), node(2, "b", "1", "8Gi"), node(3, "c", "1", "8Gi")}, nil, 1, false},
		"others take it":             {[]string{node(1, "a", "4", "8Gi"), node(2, "b", "1", "8Gi"), node(3, "c", "1", "8Gi")}, []string{pod("n1", "2900m")}, 1, false},
		"others leave enough":        {[]string{node(1, "a", "4", "8Gi"), node(2, "b", "1", "8Gi"), node(3, "c", "1", "8Gi")}, []string{pod("n1", "2800m")}, 1, true},
		"two of three on one host":   {[]string{node(1, "a", "4", "8Gi"), node(2, "a", "4", "8Gi"), node(3, "b", "1", "8Gi"), node(4, "c", "4", "8Gi")}, nil, 3, false},
		"two hosts":                  {[]string{node(1, "a", "4", "8Gi"), node(2, "a", "4", "8Gi"), node(3, "b", "4", "8Gi")}, nil, 3, true},
	} {
		t.Run(name, func(t *testing.T) {
			s := serving(t)
			for i := range 3 {
				s.kube.Put(t, fmt.Sprintf("/api/v1/nodes/n%d", i+1), "")
			}
			for i, n := range c.nodes {
				s.kube.Put(t, fmt.Sprintf("/api/v1/nodes/n%d", i+1), n)
			}
			for i, p := range c.pods {
				s.kube.Put(t, fmt.Sprintf("/api/v1/namespaces/else/pods/p%d", i), p)
			}
			s.kube.Calls()
			status, out := s.ask("ann", "POST", mine, order(set("instances", c.instances)))
			if status != http.StatusAccepted {
				t.Fatalf("%d %v", status, out)
			}
			d := s.done(out["data"].(obj)["id"].(string))
			if c.fits {
				if d["state"] != "ready" {
					t.Errorf("%v", d)
				}
				return
			}
			if d["state"] != "failed" || d["problem"] != errNoRoom.text || len(s.kube.Changes()) != 0 {
				t.Errorf("%v", d)
			}
		})
	}
}

// The same order twice makes one database.
func TestDatabaseOnce(t *testing.T) {
	s := serving(t)
	raw, _ := json.Marshal(order())
	first := apitest.Ask(t, s.k, "ann", "POST", mine, string(raw), once.Header, "one")
	again := apitest.Ask(t, s.k, "ann", "POST", mine, string(raw), once.Header, "one")
	s.runs.Wait()
	if first.Code != http.StatusAccepted || again.Code != http.StatusAccepted || again.Header().Get(once.Replayed) != "true" || first.Body.String() != again.Body.String() || s.count(`SELECT count(*) FROM databases`) != 1 {
		t.Errorf("%d %s, then %d %s", first.Code, first.Body, again.Code, again.Body)
	}
}

// A MetalLB of others may not know how a database asks for its pool. What it gives instead
// may be an address on the internet, so it is not taken.
func TestAddressOfAnotherPool(t *testing.T) {
	s := serving(t)
	others("quay.io/metallb/controller:v0.14.9")(s.fixture)
	apitest.Exec(t, s.k, `UPDATE database_platforms SET pool = 'public'`)
	s.kube.Postgres(s.bucket, "192.0.2.77")
	status, out := s.ask("ann", "POST", mine, order())
	if status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	id := out["data"].(obj)["id"].(string)
	d := s.done(id)
	if problem := fmt.Sprint(d["problem"]); d["state"] == "ready" || !strings.Contains(problem, "wrong pool") || !strings.Contains(problem, "provider") || s.row(id).Address != "" {
		t.Errorf("with an address of another pool: %v", d)
	}
	if _, story := k8stest.Story(t, s.k, ""); !strings.Contains(story, "192.0.2.77") || !strings.Contains(story, "public") {
		t.Errorf("the provider reads\n%s", story)
	}

	good := serving(t)
	others("quay.io/metallb/controller:v0.14.9")(good.fixture)
	apitest.Exec(t, good.k, `UPDATE database_platforms SET pool = 'public'`)
	good.kube.Postgres(good.bucket, "10.0.0.67")
	if got := good.row(good.created()).Address; got != "10.0.0.67" {
		t.Errorf("it has the address %q", got)
	}
}
