package databases

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
)

// changed sends a change, and returns the database once it is done.
func (s *stage) changed(id string, body obj) obj {
	s.Helper()
	if status, out := s.ask("ann", "PATCH", mine+"/"+id, body); status != http.StatusAccepted {
		s.Fatalf("%v: %d %v", body, status, out)
	}
	d := s.done(id)
	if d["state"] != "ready" {
		_, story := k8stest.Story(s.T, s.k, "")
		s.Fatalf("%v: %v\n%s", body, d, story)
	}
	return d
}

func (s *stage) claims(d *database) (out []string) {
	for _, p := range s.kube.Paths(core + "/" + d.Namespace + "/persistentvolumeclaims/" + d.Object) {
		out = append(out, k8s.Text(s.object(p), "spec", "resources", "requests", "storage"))
	}
	return out
}

func TestChange(t *testing.T) {
	s := serving(t)
	s.network("web", "shop", "10.1.0.0/24")
	s.network("theirs", "other", "10.3.0.0/24")
	id := s.created()
	d := s.row(id)
	lets := func() string {
		service := s.object(core + "/" + d.Namespace + "/services/" + d.Object + "-lb")
		policy := s.object(networks + "/" + d.Namespace + "/networkpolicies/" + d.Object)
		var out []string
		for _, from := range k8s.Items(k8s.Items(policy, "spec", "ingress")[0], "from") {
			out = append(out, k8s.Text(from, "ipBlock", "cidr"))
		}
		return strings.Join(k8s.Strings(service, "spec", "loadBalancerSourceRanges"), " ") + " and " + strings.Join(out, " ")
	}
	const nobodyIn = "255.255.255.255/32 and 255.255.255.255/32"
	if got := lets(); got != nobodyIn {
		t.Errorf("at first it lets in %s", got)
	}

	// Who may connect: at once.
	got := s.changed(id, obj{"allowed": obj{"networks": []string{"web"}, "shared": true}})
	if lets() != "10.1.0.0/24 192.0.2.10/32 and 10.1.0.0/24 192.0.2.10/32" || len(got["allowed"].(obj)["networks"].([]any)) != 1 || got["work"].(obj)["title"] != "Change who may connect" {
		t.Errorf("it lets in %s, and is %v", lets(), got)
	}
	if status, out := s.ask("ann", "PATCH", mine+"/"+id, obj{"allowed": obj{"networks": []string{"web", "theirs"}}}); status != http.StatusNotFound || !slices.Equal(s.row(id).Allowed.Networks, []string{"web"}) {
		t.Errorf("a network of another vDC: %d %v", status, out)
	}
	s.changed(id, obj{"allowed": obj{}})
	if lets() != nobodyIn {
		t.Errorf("an empty list lets in %s", lets())
	}
	if s.pg.Restarts(d.Object) != 0 {
		t.Error("another list restarted the database")
	}

	// Another size: one restart.
	got = s.changed(id, obj{"size": "large"})
	c := s.cluster(d)
	if got["size"].(obj)["vcpus"] != 4.0 || k8s.String(c, "spec", "resources", "limits", "cpu") != "4" || s.pg.Restarts(d.Object) != 1 {
		t.Errorf("another size, after %d restarts: %v", s.pg.Restarts(d.Object), got)
	}

	// More instances, and fewer: no restart.
	got = s.changed(id, obj{"instances": 3})
	if got["serving"] != 3.0 || len(s.claims(d)) != 3 || k8s.At(s.cluster(d), "spec", "postgresql", "synchronous") == nil {
		t.Errorf("three instances: %v", got)
	}
	got = s.changed(id, obj{"instances": 1})
	if got["serving"] != 1.0 || len(s.claims(d)) != 1 || k8s.At(s.cluster(d), "spec", "postgresql", "synchronous") != nil {
		t.Errorf("one instance: %v", got)
	}

	// More storage.
	got = s.changed(id, obj{"storageGb": 30})
	if got["storageGb"] != 30.0 || !slices.Equal(s.claims(d), []string{"30Gi"}) || s.pg.Restarts(d.Object) != 1 {
		t.Errorf("more storage: %v", got)
	}

	// A newer image of the same version.
	apitest.Exec(t, s.k, `UPDATE databases SET image = 'ghcr.io/cloudnative-pg/postgresql:18.5-standard-trixie@sha256:x'`)
	if _, out := s.ask("ann", "GET", mine+"/"+id, nil); out["data"].(obj)["version"] != "18.5" || out["data"].(obj)["newer"] != "18.7" {
		t.Errorf("an old image: %v", out)
	}
	if status, _ := s.ask("ann", "PATCH", mine+"/"+id, obj{"image": "19.0"}); status != http.StatusBadRequest {
		t.Errorf("an image that is not offered: %d", status)
	}
	got = s.changed(id, obj{"image": "18.7"})
	if got["version"] != "18.7" || got["newer"] != "" || s.row(id).Image != images["18"] || s.pg.Restarts(d.Object) != 1 { // the cluster had it before
		t.Errorf("a newer image: %v", got)
	}

	// What is refused changes nothing.
	was, runs := s.row(id), s.count(`SELECT count(*) FROM k8s_runs`)
	for name, r := range map[string]struct {
		body   obj
		status int
		what   string // the field, or the code
	}{
		"less storage":             {obj{"storageGb": 29}, 400, "storageGb"},
		"too much storage":         {obj{"storageGb": mostStorage + 1}, 400, "storageGb"},
		"more storage than there":  {obj{"storageGb": 1001}, 409, "DATABASE_LIMIT"},
		"a size that is not there": {obj{"size": "huge"}, 400, "size"},
		"two instances":            {obj{"instances": 2}, 400, "instances"},
		"nothing":                  {obj{}, 400, ""},
		"two things":               {obj{"instances": 3, "size": "small"}, 400, ""},
		"another name":             {obj{"name": "other"}, 400, ""},
		"no newer image":           {obj{"image": "18.7"}, 400, "image"},
	} {
		status, out := s.ask("ann", "PATCH", mine+"/"+id, r.body)
		if what := cmpOr(out["field"], out["code"]); status != r.status || r.what != "" && what != r.what {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}
	// What is so already is no work.
	for _, body := range []obj{{"storageGb": 30}, {"size": "large"}, {"instances": 1}, {"allowed": obj{}}} {
		if status, out := s.ask("ann", "PATCH", mine+"/"+id, body); status != http.StatusOK {
			t.Errorf("%v: %d %v", body, status, out)
		}
	}
	if now := s.row(id); fmt.Sprint(*now) != fmt.Sprint(*was) || s.count(`SELECT count(*) FROM k8s_runs`) != runs {
		t.Errorf("the row was %v, and is %v", *was, *now)
	}
}

func cmpOr(a, b any) any {
	if a != nil && a != "" {
		return a
	}
	return b
}

// One work at a time. A second one hears so, and stores nothing.
func TestTwoChanges(t *testing.T) {
	s := serving(t)
	id := s.created()
	s.pg.Rest(true)
	if status, out := s.ask("ann", "PATCH", mine+"/"+id, obj{"size": "large"}); status != http.StatusAccepted || out["data"].(obj)["state"] != "changing" {
		t.Fatalf("%d %v", status, out)
	}
	for _, body := range []obj{{"instances": 3}, {"storageGb": 100}, {"allowed": obj{"shared": true}}} {
		if status, out := s.ask("ann", "PATCH", mine+"/"+id, body); status != http.StatusConflict || out["code"] != "BUSY" {
			t.Errorf("%v meanwhile: %d %v", body, status, out)
		}
	}
	// Nobody is asked about a change that would be refused.
	if status, out := s.ahead("ann", id, "storageGb", "100"); status != http.StatusConflict || out["code"] != "BUSY" {
		t.Errorf("a look at a change meanwhile: %d %v", status, out)
	}
	if status, out := s.ask("ann", "POST", mine+"/"+id+"/password/reset", nil); status != http.StatusConflict || out["code"] != "BUSY" {
		t.Errorf("a new password meanwhile: %d %v", status, out)
	}
	if d := s.row(id); d.Instances != 1 || d.StorageGB != 20 || d.Allowed.Shared || d.Size.Name != "large" {
		t.Errorf("the row is %+v", d)
	}
	s.pg.Rest(false)
	if d := s.done(id); d["state"] != "ready" || d["size"].(obj)["name"] != "large" {
		t.Errorf("%v", d)
	}
}

// A change that finds no room can be taken back.
func TestChangeWithoutRoom(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	for i := range 3 {
		path := fmt.Sprintf("/api/v1/nodes/n%d", i+1)
		s.kube.Put(t, path, strings.Replace(aNode(fmt.Sprintf("n%d", i+1), fmt.Sprintf("pve%d", i+1), ""), `"status":{`, `"status":{"allocatable":{"cpu":"3","memory":"64Gi"},`, 1))
	}
	if status, out := s.ask("ann", "PATCH", mine+"/"+id, obj{"size": "large"}); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	if got := s.done(id); got["state"] != "failed" || got["problem"] != errNoRoom.text || got["serving"] != 1.0 || s.pg.Restarts(d.Object) != 0 {
		t.Errorf("without room: %v", got)
	}
	// Another change does not bring the size along that has no room. It gives it up.
	if got := s.changed(id, obj{"storageGb": 21}); got["size"].(obj)["name"] != "small" || got["storageGb"] != 21.0 || s.pg.Restarts(d.Object) != 0 {
		t.Errorf("another change after it: %v", got)
	}
	// The same again is not taken for done.
	for range 2 {
		if status, _ := s.ask("ann", "PATCH", mine+"/"+id, obj{"size": "large"}); status != http.StatusAccepted || s.done(id)["state"] != "failed" {
			t.Errorf("again: %d", status)
		}
	}
	if got := s.changed(id, obj{"size": "small"}); got["size"].(obj)["vcpus"] != 1.0 || s.pg.Restarts(d.Object) != 0 {
		t.Errorf("taken back: %v", got)
	}
	// Its own instances do not stand in the way of a change.
	s.kube.Put(t, core+"/else/pods/p", `{"kind":"Pod","apiVersion":"v1","spec":{"nodeName":"n2","containers":[{"resources":{"requests":{"cpu":"2"}}}]}}`, core+"/else/pods/q", `{"kind":"Pod","apiVersion":"v1","spec":{"nodeName":"n3","containers":[{"resources":{"requests":{"cpu":"2"}}}]}}`)
	apitest.Exec(t, s.k, `INSERT INTO database_sizes VALUES ('p', 'medium', 2, 2048)`)
	s.changed(id, obj{"size": "medium"})

	// Who asks for no more than there is needs no room, also while a node is away.
	s.kube.Put(t, core+"/else/pods/p", "", core+"/else/pods/q", "", "/api/v1/nodes/n1", aNode("n1", "pve1", ""))
	three := s.created(set("name", "three"), set("instances", 3))
	s.kube.Put(t, "/api/v1/nodes/n3", aNode("n3", "pve3", `"unschedulable":true`))
	if status, _ := s.ask("ann", "PATCH", mine+"/"+three, obj{"size": "medium"}); status != http.StatusAccepted || s.done(three)["problem"] != errNoRoom.text {
		t.Errorf("without a third node: %d", status)
	}
	s.changed(three, obj{"size": "small"})
	s.changed(three, obj{"allowed": obj{"shared": true}})
	if n := s.pg.Restarts(s.row(three).Object); n != 0 {
		t.Errorf("%d restarts", n)
	}
}

// Access can be taken away at any time, also after a change of the size that found no room
// and while the size that the database has is not offered any more.
func TestAccessWithoutRoom(t *testing.T) {
	for name, big := range map[string]obj{"a larger size": {"size": "large"}, "more instances": {"instances": 3}} {
		t.Run(name, func(t *testing.T) {
			s := serving(t)
			id := s.created(set("allowed", obj{"shared": true}))
			d := s.row(id)
			for i := range 3 {
				cpu := "3"
				if i == 2 {
					cpu = "1"
				}
				s.kube.Put(t, fmt.Sprintf("/api/v1/nodes/n%d", i+1), strings.Replace(aNode(fmt.Sprintf("n%d", i+1), fmt.Sprintf("pve%d", i+1), ""), `"status":{`, `"status":{"allocatable":{"cpu":"`+cpu+`","memory":"64Gi"},`, 1))
			}
			fails := func() {
				t.Helper()
				if status, out := s.ask("ann", "PATCH", mine+"/"+id, big); status != http.StatusAccepted || s.done(id)["problem"] != errNoRoom.text {
					t.Fatalf("%d %v", status, out)
				}
			}
			fails()
			// Neither what it has nor its number of instances is offered any more.
			apitest.Exec(t, s.k, `DELETE FROM database_sizes WHERE name = 'small'`, `UPDATE database_platforms SET instances = '{3}'`)
			got := s.changed(id, obj{"allowed": obj{}})
			if s.lets(d) != nobody.String() || got["size"].(obj)["name"] != "small" || got["instances"] != 1.0 || s.pg.Restarts(d.Object) != 0 {
				t.Errorf("it lets in %s, and is %v", s.lets(d), got)
			}
			fails()
			back := obj{"size": "small"}
			if big["instances"] != nil {
				back = obj{"instances": 1}
			}
			if got := s.changed(id, back); got["size"].(obj)["vcpus"] != 1.0 || got["instances"] != 1.0 || s.pg.Restarts(d.Object) != 0 {
				t.Errorf("taken back: %v", got)
			}
			// Nor does the provider wait for a node to take it over with the right list.
			fails()
			if status, out := s.ask("root", "POST", base+"/p/databases/"+id+"/settle", obj{"name": "shop", "as": "found"}); status != http.StatusAccepted {
				t.Fatalf("%d %v", status, out)
			}
			if got := s.done(id); got["state"] != "ready" || got["size"].(obj)["name"] != "small" || got["instances"] != 1.0 {
				t.Errorf("settled: %v", got)
			}
			// Once there is room, the work goes on where it stopped.
			fails()
			for i := range 3 {
				s.kube.Put(t, fmt.Sprintf("/api/v1/nodes/n%d", i+1), aNode(fmt.Sprintf("n%d", i+1), fmt.Sprintf("pve%d", i+1), ""))
			}
			if status, out := s.ask("ann", "POST", mine+"/"+id+"/continue", nil); status != http.StatusAccepted {
				t.Fatalf("%d %v", status, out)
			}
			if got := s.done(id); got["state"] != "ready" || got["size"].(obj)["name"] == "small" && got["serving"] != 3.0 {
				t.Errorf("with room: %v", got)
			}
		})
	}
}

// While what left the list may still get through, the answer says so.
func TestLeavingShows(t *testing.T) {
	s := serving(t)
	s.network("web", "shop", "10.1.0.0/24")
	id := s.created()
	leaving := func(d obj) any { return d["allowed"].(obj)["leaving"] }
	if got := s.done(id); leaving(got) != false {
		t.Errorf("a new one: %v", got["allowed"])
	}
	for name, choice := range map[string]obj{"a network": {"networks": []string{"web"}}, "the shared address": {"shared": true}} {
		if got := s.changed(id, obj{"allowed": choice}); leaving(got) != false {
			t.Errorf("%s, let in: %v", name, got["allowed"])
		}
		s.kube.Break(func(string) k8stest.Trouble { return k8stest.Refused })
		s.ask("ann", "PATCH", mine+"/"+id, obj{"allowed": obj{}})
		if got := s.done(id); leaving(got) != true || got["allowed"].(obj)["shared"] != false || len(got["allowed"].(obj)["networks"].([]any)) != 0 {
			t.Errorf("%s, after a change that stopped: %v", name, got["allowed"])
		}
		s.kube.Break(nil)
		if got := s.changed(id, obj{"allowed": obj{}}); leaving(got) != false {
			t.Errorf("%s, once it is out: %v", name, got["allowed"])
		}
	}
}

// Nothing is made in place of a database that is gone, or that is another one.
func TestLost(t *testing.T) {
	for name, lose := range map[string]func(s *stage, path string){
		"it is gone": func(s *stage, path string) { s.kube.Put(s.T, path, "") },
		"it is another one": func(s *stage, path string) {
			text := s.kube.Object(path)
			s.kube.Put(s.T, path, "", path, strings.Replace(text, `"uid":"`+k8s.Text(s.object(path), "metadata", "uid")+`"`, `"uid":"restored"`, 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := serving(t)
			id := s.created()
			d := s.row(id)
			path := cnpg + "/" + d.Namespace + "/clusters/" + d.Object
			lose(s, path)
			left := s.kube.Object(path)
			apitest.Exec(t, s.k, `UPDATE k8s_runs SET finished_at = now() AT TIME ZONE 'UTC' + interval '1 hour'`) // so that it looks again
			if got := s.done(id); got["state"] != "lost" || got["problem"] != errLost.text {
				t.Errorf("%v", got)
			}
			for _, body := range []obj{{"size": "large"}, {"storageGb": 30}, {"allowed": obj{"shared": true}}, {"instances": 3}} {
				if status, out := s.ask("ann", "PATCH", mine+"/"+id, body); status != http.StatusAccepted {
					t.Fatalf("%v: %d %v", body, status, out)
				}
				if got := s.done(id); got["state"] != "failed" || got["problem"] != errLost.text {
					t.Errorf("%v: %v", body, got)
				}
			}
			if now := s.kube.Object(path); now != left {
				t.Errorf("it was %s, and is %s", left, now)
			}
		})
	}
}

// PostgreSQL stops when its disk is full, and the operator then grows nothing. The claims
// of this database grow all the same, and no other.
func TestFullDisk(t *testing.T) {
	s := serving(t)
	id, other := s.created(set("instances", 3)), s.created(set("name", "second"))
	d, o := s.row(id), s.row(other)
	s.pg.Fill(d.Object)
	s.pg.Fill(o.Object)
	s.pg.Rest(true)
	foreign := core + "/" + d.Namespace + "/persistentvolumeclaims/" + d.Object + "-old"
	s.kube.Put(t, foreign, `{"kind":"PersistentVolumeClaim","apiVersion":"v1","metadata":{"labels":{"cnpg.io/cluster":"`+d.Object+`"},"ownerReferences":[{"kind":"Cluster","name":"`+d.Object+`","uid":"another"}]},"spec":{"resources":{"requests":{"storage":"1Gi"}}}}`)
	apitest.Exec(t, s.k, `UPDATE k8s_runs SET finished_at = now() AT TIME ZONE 'UTC' + interval '1 hour'`)
	if got := s.done(id); got["state"] != "full" || got["serving"] != 0.0 {
		t.Errorf("with a full disk: %v", got)
	}
	s.kube.Calls()
	if status, out := s.ask("ann", "PATCH", mine+"/"+id, obj{"storageGb": 40}); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	var grew []string
	for len(grew) < 3 {
		for _, c := range s.kube.Changes() {
			if strings.Contains(c, "/persistentvolumeclaims/") {
				grew = append(grew, c)
			}
		}
	}
	s.kube.Put(t, foreign, "") // the stand-in would take it for one of the database
	s.pg.Rest(false)
	got := s.done(id)
	for _, c := range append(grew, s.kube.Changes()...) {
		if strings.Contains(c, "/persistentvolumeclaims/") && !slices.Contains([]string{"-1", "-2", "-3"}, strings.TrimPrefix(c, "PATCH "+core+"/"+d.Namespace+"/persistentvolumeclaims/"+d.Object)) {
			t.Errorf("the call %s", c)
		}
	}
	if got["state"] != "ready" || got["storageGb"] != 40.0 || !slices.Equal(s.claims(d), []string{"40Gi", "40Gi", "40Gi"}) || !slices.Equal(s.claims(o), []string{"20Gi"}) {
		t.Errorf("after growing: %v, %v and %v", got, s.claims(d), s.claims(o))
	}
}

// How full a disk is comes from the nodes, when they say it.
func TestDiskPercent(t *testing.T) {
	s := serving(t)
	id := s.created(set("instances", 3))
	d := s.row(id)
	if got := s.done(id); got["diskPercent"] != nil {
		t.Errorf("nobody measured it: %v", got["diskPercent"])
	}
	for node, used := range map[string]int{"n1": 40, "n2": 91, "n3": 41} {
		instance := d.Object + "-" + node[1:]
		s.kube.Answer("GET /api/v1/nodes/"+node+"/proxy/stats/summary", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"pods":[{"podRef":{"name":"%s","namespace":"%s"},"volume":[{"name":"pgdata","usedBytes":%d,"capacityBytes":100,"pvcRef":{"name":"%s"}},{"name":"scratch","usedBytes":99,"capacityBytes":100}]},{"podRef":{"name":"x","namespace":"else"},"volume":[{"usedBytes":99,"capacityBytes":100,"pvcRef":{"name":"x"}}]}]}`, instance, d.Namespace, used, instance)
		})
	}
	apitest.Exec(t, s.k, `UPDATE k8s_runs SET finished_at = now() AT TIME ZONE 'UTC' + interval '1 hour'`)
	if got := s.done(id); got["diskPercent"] != 91.0 {
		t.Errorf("the fullest one has %v", got["diskPercent"])
	}
}
