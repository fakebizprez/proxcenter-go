package databases

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/showback"
)

// prices sets what the three meters cost, and shows it to the tenant.
func (s *stage) prices(cpu, ram, storage any) {
	s.Helper()
	apitest.Exec(s.T, s.k, `DELETE FROM meter_prices`)
	for name, price := range map[string]any{"database-vcpu": cpu, "database-ram": ram, "database-storage": storage} {
		if status, out := s.ask("root", "PUT", "/api/v1/admin/showback/meters", obj{"meters": []obj{{"name": name, "price": price}}}); status != http.StatusOK {
			s.Fatalf("%d %v", status, out)
		}
	}
	if status, out := s.ask("root", "PUT", "/api/v1/admin/showback/tenants/acme", obj{"shown": true, "since": "2020-01"}); status != http.StatusOK {
		s.Fatalf("%d %v", status, out)
	}
}

// ahead asks what an order, or a change of a database, would do.
func (s *stage) ahead(user, id string, fields ...string) (int, obj) {
	s.Helper()
	q := url.Values{}
	for i := 0; i < len(fields); i += 2 {
		q.Set(fields[i], fields[i+1])
	}
	path := mine
	if id != "" {
		path += "/" + id
	}
	status, out := s.ask(user, "GET", path+"?"+q.Encode(), nil)
	if status != http.StatusOK {
		return status, out
	}
	return status, out["data"].(obj)
}

// narrow leaves no node with room for the size large.
func (s *stage) narrow() {
	s.Helper()
	for i := range 3 {
		s.kube.Put(s.T, fmt.Sprintf("/api/v1/nodes/n%d", i+1), strings.Replace(aNode(fmt.Sprintf("n%d", i+1), fmt.Sprintf("pve%d", i+1), ""), `"status":{`, `"status":{"allocatable":{"cpu":"3","memory":"64Gi"},`, 1))
	}
}

// Whoever is asked before an order hears where it goes and what it costs. What the order
// would be refused for is refused before anybody is asked.
func TestOrderInWords(t *testing.T) {
	s := serving(t)
	showback.Register(s.k)
	s.member("vic", "acme", mayView)
	s.network("n1", "shop", "10.1.0.0/24")
	with := func(change ...string) []string {
		all := []string{"platform", "p", "name", "shop", "version", "18", "size", "small", "storageGb", "20", "instances", "3", "allowed", `{"networks":["n1"]}`}
		return append(all, change...) // the last one counts
	}
	if status, out := s.ahead("ann", "", with()...); status != http.StatusOK || fmt.Sprint(out["order"]) != "map[platform:Main]" || fmt.Sprint(out["letsIn"]) != "[the network n1 (10.1.0.0/24)]" {
		t.Errorf("without prices: %d %v", status, out)
	}
	for _, tt := range []struct {
		cpu, ram, storage any
		change            []string
		costs             string
	}{
		{0.01, 0.002, 0.73, nil, "74.46 EUR for a month of 730 hours"}, // 3 × (0.014 + 20 × 0.001) × 730
		{0.01, 0.002, 0.73, []string{"instances", "1"}, "24.82 EUR for a month of 730 hours"},
		{0.01, 0.002, 0.73, []string{"storageGb", "3000", "size", "large"}, "6692.64 EUR for a month of 730 hours"}, // 3 × (0.056 + 3000 × 0.001) × 730
		{0.000001, 0, 0, nil, "less than 0.01 EUR for a month of 730 hours"},
		{0, 0, 0, nil, "0.00 EUR for a month of 730 hours"},
		{0.01, nil, 0.73, nil, "<nil>"}, // half a price misleads
		{0.01, 0.002, nil, nil, "<nil>"},
	} {
		s.prices(tt.cpu, tt.ram, tt.storage)
		if status, out := s.ahead("ann", "", with(tt.change...)...); status != http.StatusOK || out["order"] == nil || fmt.Sprint(out["order"].(obj)["costs"]) != tt.costs {
			t.Errorf("%v: %d %v", tt, status, out["order"])
		}
	}
	for name, tt := range map[string]struct {
		change []string
		status int
	}{
		"a platform that is not there": {[]string{"platform", "x"}, http.StatusNotFound}, "a size": {[]string{"size", "huge"}, http.StatusBadRequest},
		"a version": {[]string{"version", "19"}, http.StatusBadRequest}, "a number of instances": {[]string{"instances", "2"}, http.StatusBadRequest}, "too much storage": {[]string{"storageGb", "20000"}, http.StatusBadRequest},
		"no number": {[]string{"storageGb", "x"}, http.StatusBadRequest}, "a name": {[]string{"name", "Shop!"}, http.StatusBadRequest}, "a network of nobody": {[]string{"allowed", `{"networks":["x"]}`}, http.StatusNotFound},
	} {
		if status, out := s.ahead("ann", "", with(tt.change...)...); status != tt.status {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}
	if status, out := s.ahead("vic", "", with()...); status != http.StatusForbidden {
		t.Errorf("somebody who only looks: %d %v", status, out)
	}
	apitest.Exec(t, s.k, `DELETE FROM database_grants WHERE vdc_id = 'shop'`)
	if status, out := s.ahead("ann", "", with()...); status != http.StatusNotFound || strings.Contains(fmt.Sprint(out), "Main") {
		t.Errorf("a platform that it may not use: %d %v", status, out)
	}
	if s.count(`SELECT count(*) FROM databases`)+s.count(`SELECT count(*) FROM k8s_runs`) != 0 {
		t.Error("looking made something")
	}
}

// Whoever is asked before a change hears who is taken off the list, what is left of a change
// that stopped, and what it costs.
func TestChangeInWords(t *testing.T) {
	s := serving(t)
	showback.Register(s.k)
	s.member("vic", "acme", mayView)
	s.network("n1", "shop", "10.1.0.0/24")
	s.network("n2", "shop", "10.2.0.0/24")
	s.publicAddress("a1", "shop", "203.0.113.10", "NULL")
	id := s.created(set("allowed", obj{"networks": []string{"n1", "n2"}, "addresses": []string{"a1"}, "shared": true}))
	expect := func(what, letsIn, change string, fields ...string) {
		t.Helper()
		if status, out := s.ahead("ann", id, fields...); status != http.StatusOK || fmt.Sprint(out["letsIn"]) != letsIn || fmt.Sprint(out["change"]) != change {
			t.Errorf("%s: %d\n%v %v\nwant\n%s %s", what, status, out["letsIn"], out["change"], letsIn, change)
		}
	}
	const all = "every machine behind a shared address of the provider, also those of other tenants"
	expect("without a change", "<nil>", "<nil>")
	expect("one network less", "[the public address 203.0.113.10 the network n2 (10.2.0.0/24) "+all+"]", "map[costs:as before takenOff:[the network n1 (10.1.0.0/24)]]", "allowed", `{"networks":["n2"],"addresses":["a1"],"shared":true}`)
	expect("nobody", "[nobody]", "map[costs:as before takenOff:[the public address 203.0.113.10 the network n1 (10.1.0.0/24) the network n2 (10.2.0.0/24) "+all+"]]", "allowed", `{}`)
	expect("the same", "[the public address 203.0.113.10 the network n1 (10.1.0.0/24) the network n2 (10.2.0.0/24) "+all+"]", "map[costs:as before]", "allowed", `{"networks":["n1","n2"],"addresses":["a1"],"shared":true}`)
	expect("without prices", "<nil>", "map[]", "storageGb", "30")
	s.prices(0.01, 0.002, 0.73)
	expect("more storage", "<nil>", "map[costs:32.12 EUR for a month of 730 hours, and 24.82 EUR before]", "storageGb", "30")
	expect("more instances", "<nil>", "map[costs:74.46 EUR for a month of 730 hours, and 24.82 EUR before]", "instances", "3")
	expect("the size it has", "<nil>", "map[costs:as before]", "size", "small")

	// A size that found no room is given up with the next change, unless it is asked for again.
	s.narrow()
	try := func(change obj) obj {
		t.Helper()
		if status, out := s.ask("ann", "PATCH", mine+"/"+id, change); status != http.StatusAccepted {
			t.Fatalf("%d %v", status, out)
		}
		return s.done(id)
	}
	has := func(got obj, size string, instances int) {
		t.Helper()
		if h, _ := got["has"].(obj); h == nil || h["size"].(obj)["name"] != size || h["instances"] != float64(instances) {
			t.Errorf("it has %v, want %s and %d", got["has"], size, instances)
		}
	}
	got := try(obj{"size": "large"})
	if has(got, "small", 1); got["size"].(obj)["name"] != "large" || got["state"] != "failed" {
		t.Errorf("without room: %v", got)
	}
	expect("more storage without room", "<nil>", "map[costs:32.12 EUR for a month of 730 hours, and 24.82 EUR before left:[the size large found no room, and is given up]]", "storageGb", "30")
	expect("the size again", "<nil>", "map[costs:55.48 EUR for a month of 730 hours, and 24.82 EUR before]", "size", "large")
	apitest.Exec(t, s.k, `UPDATE databases SET instances = 3`) // as if both had been tried
	expect("both", "<nil>", "map[costs:32.12 EUR for a month of 730 hours, and 24.82 EUR before left:[the size large found no room, and is given up 3 instances found no room, and are given up]]", "storageGb", "30")
	apitest.Exec(t, s.k, `UPDATE databases SET instances = 1`)
	got = try(obj{"storageGb": 30})
	if has(got, "small", 1); got["size"].(obj)["name"] != "small" || got["storageGb"] != 30.0 || got["state"] != "ready" {
		t.Errorf("after the next change: %v", got)
	}
	expect("nothing is left", "<nil>", "map[costs:39.42 EUR for a month of 730 hours, and 32.12 EUR before]", "storageGb", "40")

	// What stopped for another reason comes along.
	s.kube.Break(func(string) k8stest.Trouble { return k8stest.Refused })
	if got := try(obj{"storageGb": 40}); got["state"] != "failed" {
		t.Fatalf("%v", got)
	}
	s.kube.Break(nil)
	expect("another change", "[nobody]", "map[costs:as before left:[“Give it more storage” stopped, and is done with this change] takenOff:[the public address 203.0.113.10 the network n1 (10.1.0.0/24) the network n2 (10.2.0.0/24) "+all+"]]", "allowed", `{}`)
	expect("the same change", "<nil>", "map[costs:46.72 EUR for a month of 730 hours, and 39.42 EUR before]", "storageGb", "50")

	// What the change would be refused for.
	for name, tt := range map[string]struct {
		fields []string
		status int
	}{
		"two things": {[]string{"size", "small", "storageGb", "50"}, http.StatusBadRequest}, "less storage": {[]string{"storageGb", "10"}, http.StatusBadRequest}, "a size": {[]string{"size", "huge"}, http.StatusBadRequest},
		"a version": {[]string{"image", "99.1"}, http.StatusBadRequest}, "no number": {[]string{"instances", "three"}, http.StatusBadRequest}, "a network of nobody": {[]string{"allowed", `{"networks":["x"]}`}, http.StatusNotFound},
	} {
		if status, out := s.ahead("ann", id, tt.fields...); status != tt.status {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}
	for _, fields := range [][]string{{"size", "large"}, {"allowed", `{}`}} {
		if status, out := s.ahead("vic", id, fields...); status != http.StatusForbidden {
			t.Errorf("somebody who only looks, with %q: %d %v", fields, status, out)
		}
	}
	apitest.Exec(t, s.k, `UPDATE databases SET ready_at = NULL`)
	if status, out := s.ahead("ann", id, "size", "large"); status != http.StatusConflict {
		t.Errorf("one that is not ready: %d %v", status, out)
	}
}

// Before a deletion a person reads what becomes of the data.
func TestDeletionInWords(t *testing.T) {
	s := serving(t)
	expect := func(what, id string, want ...string) {
		t.Helper()
		if got := s.done(id); fmt.Sprint(got["deletion"]) != fmt.Sprint(want) {
			t.Errorf("%s: %v\nwant %v", what, got["deletion"], want)
		}
	}
	const stay = "Its backups stay for 14 days, and until then a person can make a new database from them."
	id := s.created()
	expect("one that runs", id, "It takes a last backup first. When that fails, nothing is deleted.", stay)
	apitest.Exec(t, s.k, `UPDATE database_platforms SET keep_days = 1`)
	expect("for one day", id, "It takes a last backup first. When that fails, nothing is deleted.", "Its backups stay for 1 day, and until then a person can make a new database from them.")
	apitest.Exec(t, s.k, `UPDATE database_platforms SET keep_days = 14`)

	// One that never ran leaves nothing, and this is what happens.
	s.kube.Break(func(string) k8stest.Trouble { return k8stest.Refused })
	_, out := s.ask("ann", "POST", mine, order(set("name", "new")))
	never := out["data"].(obj)["id"].(string)
	s.runs.Wait()
	s.kube.Break(nil)
	expect("one that never ran", never, "It was never ready, so nothing of it stays, also no backup.")
	if status, out := s.ask("ann", "DELETE", mine+"/"+never+"?name=new", nil); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	s.runs.Wait()
	if status, _ := s.ask("ann", "GET", mine+"/"+never, nil); status != http.StatusNotFound {
		t.Errorf("one that never ran is still there: %d", status)
	}

	// A deletion that began, and one that is over.
	apitest.Exec(t, s.k, `UPDATE databases SET deleted_at = now(), recover_from = now(), recover_to = now()`)
	expect("one whose deletion stopped", id, "Its deletion has begun already, so it takes no last backup.", stay)
	apitest.Exec(t, s.k, `UPDATE databases SET recover_from = NULL, recover_to = NULL`)
	expect("one without a backup", id, "Its deletion has begun already, so it takes no last backup.", "It has no backup, so nothing of its data stays.")
	apitest.Exec(t, s.k, `UPDATE databases SET deleted_at = NULL`)
	s.deleted(id, "name=shop&without=lastBackup")
	expect("one that is deleted", id, "It is deleted already. Nothing more happens, and its backups stay as they are.")
}

// What something costs is for those who see the costs, and for those who order it.
func TestWhoSeesPrices(t *testing.T) {
	s := serving(t)
	showback.Register(s.k)
	s.prices(0.01, 0.002, 0.73)
	s.member("looks", "acme", mayView)
	s.member("pays", "acme", mayView, "costs.view")
	token := func(scope string) string {
		t.Helper()
		_, secret, err := s.k.Tokens.Create(t.Context(), "acme", apitoken.Request{Name: scope, Scopes: []string{scope}, Connections: principal.Connections{All: true}, RateLimit: 1000, WriteRateLimit: 1000}, "ann", "")
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + secret
	}
	for name, tt := range map[string]struct {
		user, token string
		sees        bool
	}{
		"who orders": {user: "ann", sees: true}, "who only looks": {user: "looks"}, "who sees the costs": {user: "pays", sees: true},
		"a token that writes": {token: token("databases:write"), sees: true}, "a token that reads": {token: token("databases:read")},
	} {
		var headers []string
		if tt.token != "" {
			headers = []string{"Authorization", tt.token}
		}
		w := apitest.Ask(t, s.k, tt.user, "GET", mine, "", headers...)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"sizes":[{"name":"small"`) {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
		if text := w.Body.String(); strings.Contains(text, "rice") != tt.sees || strings.Contains(text, "currency") != tt.sees {
			t.Errorf("%s reads %s", name, text)
		}
	}
}
