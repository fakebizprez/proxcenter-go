package k8sbuild

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
)

// pod puts a pod on a node, that a kind of owner looks after.
func (f *fixture) pod(name, node, owner string) string {
	at := "/api/v1/namespaces/shop/pods/" + name
	o := obj{"kind": "Pod", "metadata": obj{"name": name, "namespace": "shop"}, "spec": obj{"nodeName": node}, "status": obj{"phase": "Running"}}
	if owner != "" {
		o["metadata"].(obj)["ownerReferences"] = []obj{{"kind": owner, "name": "x", "controller": true}}
	}
	raw, _ := json.Marshal(o)
	f.kube.Put(f.t, at, string(raw))
	return at
}

func (f *fixture) cordoned(node string) bool {
	return strings.Contains(f.kube.Object("/api/v1/nodes/"+node), `"unschedulable":true`)
}

func TestWorkers(t *testing.T) {
	f := setUp(t)
	f.works(build, wish(1, 1))
	want := obj{"machines": []obj{{"node": "b", "address": "10.0.0.30"}, {"node": "a", "address": "10.0.0.31"}}, "size": obj{"cores": 8, "memory": 8192, "disk": 80}}
	story := f.works(addWorkers, want)
	if got := strings.Join(f.vms(), ", "); got != "100 one-cp-1, 101 one-worker-1, 102 one-worker-2, 103 one-worker-3" {
		t.Fatalf("the machines are %s", got)
	}
	if vm := f.pve.VMs[102].Config; vm["cores"] != "8" || vm["memory"] != "8192" || !strings.Contains(story, "The node one-worker-3 is ready.") {
		t.Errorf("%v\n%s", vm, story)
	}
	if n := f.count(`SELECT count(*) FROM kubernetes_cluster_nodes`); n != 4 {
		t.Errorf("%d nodes are known", n)
	}
	for name, c := range map[string]struct {
		body obj
		want string
	}{
		"an address of the cluster": {obj{"machines": []obj{{"node": "a", "address": "10.0.0.31"}}}, `"address":"10.0.0.31"`},
		"no machine":                {obj{"machines": []obj{}}, `"field":"machines"`},
		"too many":                  {obj{"machines": slices.Repeat([]obj{{"node": "a", "address": "10.0.0.40"}}, 6)}, `"field":"machines"`},
		"an unknown node":           {obj{"machines": []obj{{"node": "z", "address": "10.0.0.40"}}}, `node_offline`},
	} {
		if _, _, err := f.ask("root", addWorkers, c.body); err == nil || !strings.Contains(said(err), c.want) {
			t.Errorf("%s: %v", name, said(err))
		}
	}

	// Looking changes nothing, in the cluster, in Proxmox or in the database.
	pve, kube := len(f.pve.Calls()), len(f.kube.Changes())
	k8stest.Person(t, f.k, "looks", "k8s.view")
	_, answer, err := f.ask("looks", showWorkers, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(answer, `"role":"worker"`) != 3 || !strings.Contains(answer, `"canChange":false`) || len(f.pve.Calls()) != pve || len(f.kube.Changes()) != kube {
		t.Errorf("%s", answer)
	}
	for what, do := range map[string]func(*api.Call) error{"add": addWorkers, "remove": removeWorker, "upgrade": upgrade, "snapshot": takeSnapshot, "restore": restoreSnapshot, "rebuild": rebuild, "settings": saveEtcd, "delete": deleteSnapshot} {
		if _, _, err := f.ask("looks", do, want); err == nil || !strings.Contains(err.Error(), "Permission denied: k8s.manage") {
			t.Errorf("%s as someone who may only look: %v", what, err)
		}
	}

	// Removing one moves its pods first.
	web, agent := f.pod("web", "one-worker-2", "ReplicaSet"), f.pod("agent", "one-worker-2", "DaemonSet")
	if _, _, err := f.ask("root", removeWorker, nil, "name", "one-worker-2", "confirm", "one"); said(err) != `{"error":"confirm_mismatch"}` {
		t.Errorf("without the name: %v", err)
	}
	if _, _, err := f.ask("root", removeWorker, nil, "name", "one-cp-1", "confirm", "one-cp-1"); said(err) != `{"error":"worker_not_found"}` {
		t.Errorf("a server: %v", err)
	}
	f.works(removeWorker, nil, "name", "one-worker-2", "confirm", "one-worker-2")
	if f.kube.Object(web) != "" || f.kube.Object(agent) == "" || f.kube.Object("/api/v1/nodes/one-worker-2") != "" {
		t.Error("the pods or the node are not as they should be")
	}
	if got := strings.Join(f.vms(), ", "); got != "100 one-cp-1, 101 one-worker-1, 103 one-worker-3" {
		t.Errorf("the machines are %s", got)
	}
	if n := f.count(`SELECT (SELECT count(*) FROM kubernetes_cluster_nodes) * 10 + (SELECT count(*) FROM k8s_machines)`); n != 33 {
		t.Errorf("%d nodes and machines are known", n)
	}

	// The next one does not take a number that was used by a machine still there.
	f.works(addWorkers, obj{"machines": []obj{{"node": "a", "address": "10.0.0.30"}}, "size": obj{}})
	if got := f.vms(); !slices.Contains(got, "102 one-worker-4") {
		t.Errorf("the machines are %v", got)
	}
}

// Undo of new workers leaves the machines of the cluster alone.
func TestUndoWorkers(t *testing.T) {
	f := setUp(t)
	f.works(build, wish(1, 1))
	f.lab.Fail("pxc-fetch one-worker-3", "no")
	run, _ := f.fails(addWorkers, obj{"machines": []obj{{"node": "b", "address": "10.0.0.30"}, {"node": "a", "address": "10.0.0.31"}}})
	k8stest.Person(t, f.k, "half", "k8s.view", "k8s.manage", "k8s.provision", "vm.create", "connection.view")
	if _, _, err := f.ask("half", func(c *api.Call) error { c.R.SetPathValue("run", run); return f.runs.Resume(c, true) }, nil); err == nil || !strings.Contains(err.Error(), "vm.delete") {
		t.Errorf("undo by someone who may not delete machines: %v", err)
	}
	status, story := f.resume(run, true)
	if got := strings.Join(f.vms(), ", "); status != k8sruns.Undone || got != "100 one-cp-1, 101 one-worker-1" || f.kube.Object("/api/v1/nodes/one-worker-2") != "" {
		t.Errorf("%s: %s\n%s", status, got, story)
	}
}

func TestDrain(t *testing.T) {
	f := setUp(t)
	f.works(build, wish(1, 2))
	lonely := f.pod("lonely", "one-worker-1", "")
	run, story := f.fails(removeWorker, nil, "name", "one-worker-1", "confirm", "one-worker-1")
	if !strings.Contains(story, "shop/lonely") || f.kube.Object(lonely) == "" || len(f.vms()) != 3 {
		t.Errorf("a pod that nothing starts again: %s", story)
	}
	f.pod("lonely", "one-worker-1", "ReplicaSet")
	refused := 0 // by a disruption budget
	f.kube.Answer("POST "+lonely+"/eviction", func(w http.ResponseWriter, _ *http.Request) {
		if refused++; refused < 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		f.kube.Put(f.t, lonely, "")
		_, _ = w.Write([]byte(`{}`))
	})
	if status, story := f.resume(run, false); status != k8sruns.Done || refused != 3 {
		t.Errorf("%s after %d tries: %s", status, refused, story)
	}
}

func TestUpgrade(t *testing.T) {
	f := setUp(t)
	first := wish(3, 2)
	first["version"] = "v1.36.7+k3s1"
	f.works(build, first)
	_, answer, err := f.ask("root", showUpgrade, nil)
	if err != nil || !strings.Contains(answer, `"current":"v1.36.7+k3s1"`) || !strings.Contains(answer, `"versions":["v1.37.4+k3s1"]`) {
		t.Fatalf("%v: %s", err, answer)
	}
	for version, reason := range map[string]string{"v1.38.1+k3s1": "skips_minor", "v1.36.7+k3s1": "not_newer", "v1.35.1+k3s1": "not_newer", "1.37": "format"} {
		if _, _, err := f.ask("root", upgrade, obj{"version": version}); err == nil || !strings.Contains(said(err), reason) {
			t.Errorf("%s: %v", version, said(err))
		}
	}

	// Someone keeps a node free for a reason, and it stays so.
	f.kube.Put(t, "/api/v1/nodes/one-worker-2", strings.Replace(f.kube.Object("/api/v1/nodes/one-worker-2"), `"spec":{}`, `"spec":{"unschedulable":true}`, 1))
	before := len(f.lab.Heard())
	f.lab.Fail("pxc-fetch one-cp-3", "no way to github.com")
	run, story := f.fails(upgrade, obj{"version": "v1.37.4+k3s1"})
	versions := func() (all []string) {
		for _, name := range []string{"one-cp-1", "one-cp-2", "one-cp-3", "one-worker-1", "one-worker-2"} {
			all = append(all, f.lab.Machine(name).Version[:5])
		}
		return all
	}
	if got := strings.Join(versions(), " "); got != "v1.37 v1.37 v1.36 v1.36 v1.36" || !f.cordoned("one-cp-3") || f.cordoned("one-cp-1") || f.cordoned("one-worker-1") {
		t.Fatalf("after the failure: %s\n%s", got, story)
	}
	if heard := f.lab.Heard()[before:]; heard[0] != "one-cp-1 pxc-snapshot pxc-before-upgrade" {
		t.Errorf("it began with %v", heard)
	}
	f.lab.Fail("pxc-fetch one-cp-3", "")
	before = len(f.lab.Heard())
	if status, story := f.resume(run, false); status != k8sruns.Done || strings.Join(versions(), " ") != strings.Repeat("v1.37 ", 4)+"v1.37" {
		t.Fatalf("%s: %v\n%s", status, versions(), story)
	}
	if slices.ContainsFunc(f.lab.Heard()[before:], func(s string) bool { return strings.HasPrefix(s, "one-cp-1") || strings.HasPrefix(s, "one-cp-2") }) {
		t.Errorf("it did more than was left: %v", f.lab.Heard()[before:])
	}
	if !f.cordoned("one-worker-2") || f.cordoned("one-cp-3") || f.cordoned("one-worker-1") {
		t.Error("the nodes are not open as they were")
	}
	if n := f.count(`SELECT count(*) FROM kubernetes_clusters c JOIN k8s_builds b ON b.cluster_id = c.id WHERE c.version = 'v1.37.4+k3s1' AND b.layout->>'version' = c.version`); n != 1 {
		t.Error("the new version is not noted")
	}
	f.works(addWorkers, obj{"machines": []obj{{"node": "a", "address": "10.0.0.30"}}})
	if m := f.lab.Machine("one-worker-3"); m.Version != "v1.37.4+k3s1" {
		t.Errorf("a new worker has %s", m.Version)
	}
}

func TestEtcd(t *testing.T) {
	f := setUp(t)
	f.works(build, wish(3, 1))
	bucket := k8stest.NewBucket(t)
	bucket.Register(t, f.k, "far")
	before := len(f.lab.Heard())
	settings := obj{"scheduleCron": "0 */6 * * *", "retention": 5, "s3Retention": 7, "targetId": "far"}
	f.works(saveEtcd, settings)
	heard := strings.Join(f.lab.Heard()[before:], "\n")
	if strings.Count(heard, "pxc-write "+etcdFile) != 3 || strings.Count(heard, "pxc-restart k3s") != 3 || strings.Index(heard, "one-cp-1 pxc-running") > strings.Index(heard, "one-cp-2 pxc-write") {
		t.Errorf("the servers did not change one after another:\n%s", heard)
	}
	if got := f.lab.Machine("one-cp-2").Files[etcdFile]; !strings.Contains(got, `"etcd-s3-config-secret":"pxc-etcd-s3"`) || !strings.Contains(got, `"etcd-snapshot-retention":5`) || strings.Contains(got, k8stest.BucketKey) {
		t.Errorf("its settings are %s", got)
	}
	if !strings.Contains(f.kube.Object("/api/v1/namespaces/kube-system/secrets/pxc-etcd-s3"), "etcd-s3-secret-key") {
		t.Error("the keys are not in the cluster")
	}
	for name, change := range map[string]obj{"a cron with more": {"scheduleCron": "0 0 * * *\n- x"}, "a cron of words": {"scheduleCron": "@daily"}, "none kept": {"retention": 0}, "half of one": {"s3Retention": 1.5}} {
		wrong := maps.Clone(settings)
		maps.Copy(wrong, change)
		if _, _, err := f.ask("root", saveEtcd, wrong); said(err) != `{"error":"invalid_settings"}` {
			t.Errorf("%s: %v", name, err)
		}
	}
	f.works(takeSnapshot, nil)

	const kind = "/apis/k3s.cattle.io/v1/etcdsnapshotfiles/"
	f.kube.Put(t, kind+"here", `{"metadata": {"name": "here"}, "spec": {"snapshotName": "daily-1", "nodeName": "one-cp-1", "location": "file:///x"}, "status": {"readyToUse": true}}`,
		kind+"there", `{"metadata": {"name": "there"}, "spec": {"snapshotName": "daily-2", "nodeName": "one-cp-2", "location": "file:///x"}, "status": {"readyToUse": true}}`,
		kind+"evil", `{"metadata": {"name": "evil"}, "spec": {"snapshotName": "../../x", "nodeName": "one-cp-1", "location": "file:///x"}, "status": {"readyToUse": true}}`)
	f.works(deleteSnapshot, nil, "snapshot", "there", "confirm", "daily-2")
	if h := f.lab.Heard(); h[len(h)-1] != "one-cp-2 pxc-unsnapshot daily-2" {
		t.Errorf("deleting ran %s", h[len(h)-1])
	}

	typed := func(change obj) obj {
		body := obj{"confirm": "one", "password": "open sesame", "totpCode": "000000"}
		maps.Copy(body, change)
		return body
	}
	for _, do := range []func(*api.Call) error{restoreSnapshot, rebuild} {
		if _, _, err := f.ask("root", do, typed(obj{"snapshot": "here"})); said(err) != `{"error":"two_factor_required"}` {
			t.Errorf("without a second factor: %v", err)
		}
	}
	factor := k8stest.Factor(t, f.k, "root")
	for name, c := range map[string]struct {
		change obj
		want   string
	}{
		"another name":          {obj{"confirm": "two"}, "confirm_mismatch"},
		"a wrong code":          {obj{"totpCode": "nope"}, "reauth_failed"},
		"a wrong password":      {obj{"password": "x"}, "reauth_failed"},
		"no such snapshot":      {obj{"snapshot": "gone"}, "snapshot_not_found"},
		"one on another server": {obj{"snapshot": "there"}, "snapshot_not_on_first_server"},
		"a name that is a path": {obj{"snapshot": "evil"}, "snapshot_not_found"},
	} {
		body := typed(factor())
		body["snapshot"] = "here"
		maps.Copy(body, c.change)
		if _, _, err := f.ask("root", restoreSnapshot, body); err == nil || !strings.Contains(said(err), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := f.count(`SELECT count(*) FROM audit_logs WHERE status = 'failure' AND action = 'restore'`); n != 4 {
		t.Errorf("%d refusals were recorded", n)
	}

	before = len(f.lab.Heard())
	body := typed(factor())
	body["snapshot"] = "here"
	f.works(restoreSnapshot, body)
	want := []string{
		"one-cp-3 pxc-stop k3s", "one-cp-2 pxc-stop k3s", "one-cp-1 pxc-stop k3s", "one-cp-1 pxc-reset /var/lib/rancher/k3s/server/db/snapshots/daily-1", "one-cp-1 pxc-restart k3s",
		"one-cp-2 pxc-forget", "one-cp-2 pxc-restart k3s", "one-cp-3 pxc-forget", "one-cp-3 pxc-restart k3s",
	}
	got := slices.DeleteFunc(f.lab.Heard()[before:], func(s string) bool { return strings.Contains(s, "pxc-kubectl") || strings.Contains(s, "pxc-running") })
	if !slices.Equal(got, want) {
		t.Errorf("a restore ran\n%s", strings.Join(got, "\n"))
	}
}

func TestRebuild(t *testing.T) {
	f := setUp(t)
	f.works(build, wish(1, 1))
	bucket := k8stest.NewBucket(t)
	bucket.Register(t, f.k, "far")
	f.works(saveEtcd, obj{"scheduleCron": "0 0 * * *", "retention": 5, "s3Retention": 7, "targetId": "far"})
	factor := k8stest.Factor(t, f.k, "root")
	id := f.cluster()
	folder := "one-" + id[len(id)-8:] + "/"
	for _, name := range []string{"good", "bad"} {
		text := strings.Repeat("\x00", 16) + "\xED\xDA\x0C\xED" + strings.Repeat("x", 4000)
		if name == "bad" {
			text = "<html>not found</html>"
		}
		bucket.Put(folder+name, text)
	}
	body := func(snapshot string) obj {
		b := factor()
		b["confirm"], b["snapshot"] = "one", snapshot
		return b
	}
	_, story := f.fails(rebuild, body("s3obj-bad"))
	if !strings.Contains(story, "is not a snapshot of etcd") || strings.Contains(strings.Join(f.pve.Calls(), "\n"), "DELETE /nodes") {
		t.Fatalf("a file that is no snapshot: %s", story)
	}
	uuids := func() (all string) {
		if err := f.k.DB.QueryRow(t.Context(), `SELECT string_agg(uuid || ' ' || coalesce(host_key, ''), ' ' ORDER BY name) FROM k8s_machines`).Scan(&all); err != nil {
			t.Fatal(err)
		}
		return all
	}
	// One machine that cannot be proved ours keeps all others from going.
	rename := func(name string) { f.pve.Look(func() { f.pve.VMs[100].Config["name"] = name }) }
	rename("mine")
	if _, story := f.fails(rebuild, body("s3obj-good")); !strings.Contains(story, "Nothing was destroyed") || strings.Contains(strings.Join(f.pve.Calls(), "\n"), "DELETE /nodes") {
		t.Fatalf("with a machine that has another name: %s", story)
	}
	rename("one-cp-1")
	old := uuids()
	f.lab.Fail("pxc-reset", "no")
	run, _ := f.fails(rebuild, body("s3obj-good"))
	f.lab.Fail("pxc-reset", "")
	status, story := f.resume(run, false)
	if got := strings.Join(f.vms(), ", "); status != k8sruns.Done || got != "100 one-cp-1, 101 one-worker-1" {
		t.Fatalf("%s: %s\n%s", status, got, story)
	}
	for part := range strings.FieldsSeq(old) {
		if strings.Contains(uuids(), part) {
			t.Error("a new machine has the identifier or the host key of an old one")
		}
	}
	calls := strings.Join(f.pve.Calls(), "\n")
	if strings.Count(calls, "DELETE /nodes/a/qemu/100") != 1 || strings.Count(calls, "DELETE /nodes/b/qemu/101") != 1 || strings.Count(calls, "POST /nodes/a/qemu ") != 2 {
		t.Errorf("Proxmox got\n%s", calls)
	}
	first := f.lab.Machine("one-cp-1")
	if !strings.Contains(first.Files["reset"], k8stest.BucketKey) || !strings.Contains(f.lab.Inputs(), k8stest.BucketKey) {
		t.Error("the snapshot was read without the keys")
	}
	for what, text := range map[string]string{"the commands": f.lab.Commands(), "the run": story} {
		if strings.Contains(text, k8stest.BucketKey) || strings.Contains(text, f.kept().Token) || strings.Contains(text, "open sesame") {
			t.Errorf("%s have a secret", what)
		}
	}
}

// A worker gets no address that MetalLB hands out, neither to any Service nor to a
// database.
func TestAllRanges(t *testing.T) {
	f := setUp(t)
	f.works(build, wish(1, 1))
	apitest.Exec(t, f.k, `INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, updated_by, updated_at) SELECT b, 'default', id, b, 'installed', o::jsonb, 'root', now()
		FROM kubernetes_clusters, (VALUES ('metallb', '{"range": "10.0.0.50-10.0.0.60"}'), ('databases', '{"range": "10.0.0.64/28"}')) v (b, o)`)
	for address, want := range map[string]string{"10.0.0.55": "address_of_balancer", "10.0.0.64": "address_of_balancer", "10.0.0.79": "address_of_balancer", "10.0.0.80": ""} {
		_, _, err := f.ask("root", addWorkers, obj{"machines": []obj{{"node": "a", "address": address}}})
		if want == "" && err != nil || want != "" && !strings.Contains(said(err), want) {
			t.Errorf("%s: %s", address, said(err))
		}
	}
	_, answer, err := f.ask("root", showWorkers, nil)
	if err != nil || !strings.Contains(answer, `"balancerRange":"10.0.0.50-10.0.0.60, 10.0.0.64-10.0.0.79"`) {
		t.Errorf("shown is %v %s", err, answer)
	}
}
