package k8stest_test

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
)

const (
	db       = "db-abcdefghijkl"
	shop     = "/api/v1/namespaces/shop"
	postgres = "/apis/postgresql.cnpg.io/v1/namespaces/shop"
	stores   = "/apis/barmancloud.cnpg.io/v1/namespaces/shop/objectstores"
)

type stage struct {
	*testing.T
	s  *k8stest.Server
	b  *k8stest.Bucket
	p  *k8stest.Postgres
	cl *k8s.Client
}

func newStage(t *testing.T) *stage {
	f := &stage{T: t, s: k8stest.New(t), b: k8stest.NewBucket(t)}
	f.s.Live()
	f.p = f.s.Postgres(f.b, "10.20.0.10", "10.20.0.11")
	for _, n := range []string{"n1", "n2", "n3"} {
		f.s.Put(t, "/api/v1/nodes/"+n, `{"kind":"Node","apiVersion":"v1","metadata":{"labels":{"topology.kubernetes.io/zone":"pve-`+n+`"}},"status":{"conditions":[{"type":"Ready","status":"True"}]}}`)
	}
	var err error
	if f.cl, err = k8s.Connect(k8s.Credential{Server: f.s.URL, CA: f.s.CA(), ServerName: "example.com", Kind: k8s.Token, Secret: k8stest.Token}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *stage) send(method, path string, body k8s.Object, kind string) k8s.Object {
	f.Helper()
	o, err := f.cl.Send(f.Context(), method, path, body, kind)
	if err != nil {
		f.Fatalf("%s %s: %v", method, path, err)
	}
	return o
}

func (f *stage) apply(path, text string) {
	f.Helper()
	docs, err := k8s.ParseYAML(text)
	if err != nil || len(docs) != 1 {
		f.Fatal(err, len(docs))
	}
	f.send(http.MethodPatch, path, docs[0].(k8s.Object), k8s.ApplyPatch)
}

func (f *stage) get(path string) k8s.Object {
	f.Helper()
	o, err := f.cl.Get(f.Context(), path)
	if err != nil {
		f.Fatalf("%s: %v", path, err)
	}
	return o
}

func (f *stage) secret(name, password string, labels string) {
	f.apply(shop+"/secrets/"+name, `{apiVersion: v1, kind: Secret, metadata: {name: `+name+`, labels: {`+labels+`}}, data: {username: YXBw, password: `+base64.StdEncoding.EncodeToString([]byte(password))+`}}`)
}

// order makes what a database needs, and the database.
func (f *stage) order(instances string) {
	f.secret(db+"-login", "first", "")
	f.apply(stores+"/"+db, `{apiVersion: barmancloud.cnpg.io/v1, kind: ObjectStore, metadata: {name: `+db+`}, spec: {configuration: {destinationPath: "s3://backups/far/databases/`+db+`"}}}`)
	f.cluster(instances, "20Gi")
}

func (f *stage) cluster(instances, size string) {
	f.apply(postgres+"/clusters/"+db, `
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata: {name: `+db+`}
spec:
  instances: `+instances+`
  imageName: ghcr.io/cloudnative-pg/postgresql:18.7-standard-trixie
  bootstrap: {initdb: {database: app, owner: app, secret: {name: `+db+`-login}}}
  storage: {size: `+size+`, storageClass: fast}
  inheritedMetadata: {labels: {of: me}}
  plugins: [{name: barman-cloud.cloudnative-pg.io, isWALArchiver: true, parameters: {barmanObjectName: `+db+`}}]
  managed: {services: {additional: [{selectorType: rw, serviceTemplate: {metadata: {name: `+db+`-lb}, spec: {type: LoadBalancer, loadBalancerSourceRanges: [192.0.2.1/32]}}}]}}`)
}

func (f *stage) status(path ...string) string {
	return k8s.String(f.get(postgres+"/clusters/"+db), append([]string{"status"}, path...)...)
}

func (f *stage) claims() (out []string) {
	for _, p := range f.s.Paths(shop + "/persistentvolumeclaims/") {
		c := f.get(p)
		out = append(out, k8s.Name(c)+" "+k8s.Text(c, "spec", "resources", "requests", "storage"))
	}
	return out
}

// TestStandIn shows that the stand-in does what the code for databases relies on.
// Otherwise its tests would prove nothing.
func TestStandIn(t *testing.T) {
	t.Run("another uid", func(t *testing.T) {
		f := newStage(t)
		make := func() string {
			return k8s.Text(f.send(http.MethodPost, shop+"/configmaps", k8s.Object{"kind": "ConfigMap", "metadata": k8s.Object{"name": "a"}}, ""), "metadata", "uid")
		}
		uid := make()
		only := func(uid string) k8s.Object { return k8s.Object{"preconditions": k8s.Object{"uid": uid}} }
		if _, err := f.cl.Send(t.Context(), http.MethodDelete, shop+"/configmaps/a", only("other"), ""); k8s.Code(err) != k8s.Conflict || len(f.s.Paths("configmaps/a")) != 1 {
			t.Errorf("a deletion with another uid: %v", err)
		}
		if again := k8s.Text(f.send(http.MethodPut, shop+"/configmaps/a", k8s.Object{"kind": "ConfigMap"}, ""), "metadata", "uid"); again != uid {
			t.Errorf("a change made %q of the uid %q", again, uid)
		}
		f.send(http.MethodDelete, shop+"/configmaps/a", only(uid), "")
		if again := make(); again == uid || uid == "" {
			t.Errorf("the uid %q came twice", uid)
		}
	})
	t.Run("applied for another uid", func(t *testing.T) {
		f := newStage(t)
		apply := func(uid string) error {
			_, err := f.cl.Send(t.Context(), http.MethodPatch, shop+"/configmaps/a", k8s.Object{"kind": "ConfigMap", "metadata": k8s.Object{"name": "a", "uid": uid}}, k8s.ApplyPatch)
			return err
		}
		if err := apply("gone"); k8s.Code(err) != k8s.Conflict || len(f.s.Paths("configmaps/a")) != 0 {
			t.Errorf("one that is gone was made again: %v", err)
		}
		uid := k8s.Text(f.send(http.MethodPost, shop+"/configmaps", k8s.Object{"kind": "ConfigMap", "metadata": k8s.Object{"name": "a"}}, ""), "metadata", "uid")
		if err := apply("other"); k8s.Code(err) != k8s.Conflict {
			t.Errorf("another one was changed: %v", err)
		}
		if err := apply(uid); err != nil {
			t.Error(err)
		}
	})
	t.Run("a cluster in trouble", func(t *testing.T) {
		f := newStage(t)
		order := func(name string) error {
			_, err := f.cl.Send(t.Context(), http.MethodPost, shop+"/configmaps", k8s.Object{"kind": "ConfigMap", "metadata": k8s.Object{"name": name}}, "")
			return err
		}
		f.s.Break(func(call string) k8stest.Trouble {
			if call != "POST "+shop+"/configmaps" {
				t.Errorf("the call %s", call)
			}
			return k8stest.Refused
		})
		if order("a") == nil || len(f.s.Paths("configmaps/a")) != 0 {
			t.Error("a refused change was done")
		}
		f.s.Break(func(string) k8stest.Trouble { return k8stest.Lost })
		if order("b") == nil || len(f.s.Paths("configmaps/b")) != 1 {
			t.Error("a change without an answer was not done")
		}
		f.s.Break(nil)
		if err := order("c"); err != nil {
			t.Error(err)
		}
	})
	t.Run("another version", func(t *testing.T) {
		f := newStage(t)
		was := f.send(http.MethodPost, shop+"/configmaps", k8s.Object{"kind": "ConfigMap", "metadata": k8s.Object{"name": "a"}}, "")
		f.send(http.MethodPut, shop+"/configmaps/a", was, "")
		if _, err := f.cl.Send(t.Context(), http.MethodPut, shop+"/configmaps/a", was, ""); k8s.Code(err) != k8s.Conflict {
			t.Errorf("a change of an old version: %v", err)
		}
	})
	t.Run("owners", func(t *testing.T) {
		f := newStage(t)
		child := func(name, owner string) string {
			return k8s.Text(f.send(http.MethodPost, shop+"/configmaps", k8s.Object{"kind": "ConfigMap", "metadata": k8s.Object{"name": name, "ownerReferences": []any{k8s.Object{"name": "a", "uid": owner}}}}, ""), "metadata", "uid")
		}
		a := child("a", "nobody")
		child("grandchild", child("child", a))
		child("stranger", "of another a")
		f.send(http.MethodDelete, shop+"/configmaps/a", nil, "")
		if left := f.s.Paths("configmaps/"); !slices.Equal(left, []string{shop + "/configmaps/stranger"}) {
			t.Errorf("after the owner went, there is %v", left)
		}
	})
	t.Run("apply", func(t *testing.T) {
		f := newStage(t)
		f.apply(shop+"/configmaps/a", `{kind: ConfigMap, data: {one: "1", two: "2"}}`)
		f.send(http.MethodPatch, shop+"/configmaps/a", k8s.Object{"data": k8s.Object{"three": "3"}}, k8s.MergePatch)
		f.apply(shop+"/configmaps/a", `{kind: ConfigMap, data: {two: "4"}}`)
		if got := k8s.Texts(f.get(shop+"/configmaps/a"), "data"); len(got) != 2 || got["two"] != "4" || got["three"] != "3" {
			t.Errorf("what is not sent any more goes, and what others wrote stays: %v", got)
		}
	})
	t.Run("a database", func(t *testing.T) {
		f := newStage(t)
		f.p.Rest(true)
		f.order("3")
		if f.status("phase") != "" || len(f.claims()) > 0 {
			t.Error("the operator worked while it rested")
		}
		f.p.Rest(false)
		if f.status("phase") != k8stest.Healthy || f.status("readyInstances") != "3" || f.status("currentPrimary") != db+"-1" {
			t.Errorf("the status is %v", f.get(postgres + "/clusters/" + db)["status"])
		}
		if got := f.claims(); !slices.Equal(got, []string{db + "-1 20Gi", db + "-2 20Gi", db + "-3 20Gi"}) || len(f.s.Paths("/api/v1/persistentvolumes/")) != 3 {
			t.Errorf("the volumes are %v and %v", got, f.s.Paths("/api/v1/persistentvolumes/"))
		}
		if claim := f.get(shop + "/persistentvolumeclaims/" + db + "-1"); k8s.Text(claim, "metadata", "labels", "of") != "me" || k8s.Text(claim, "metadata", "labels", "cnpg.io/cluster") != db {
			t.Errorf("a claim does not say whose it is: %v", claim["metadata"])
		}
		nodes := map[string]bool{}
		for _, p := range f.s.Paths(shop + "/pods/") {
			nodes[k8s.Text(f.get(p), "spec", "nodeName")] = true
		}
		if len(nodes) != 3 {
			t.Errorf("the instances are on %v", nodes)
		}
		ip := func() string {
			all := k8s.Items(f.get(shop+"/services/"+db+"-lb"), "status", "loadBalancer", "ingress")
			if len(all) != 1 {
				t.Fatalf("the addresses are %v", all)
			}
			return k8s.Text(all[0], "ip")
		}
		if ip() != "10.20.0.10" {
			t.Errorf("the address is %s", ip())
		}
		if ca, err := base64.StdEncoding.DecodeString(k8s.Text(f.get(shop+"/secrets/"+db+"-ca"), "data", "ca.crt")); err != nil || !strings.HasPrefix(string(ca), "-----BEGIN CERTIFICATE") {
			t.Errorf("the authority is %q, %v", ca, err)
		}

		// The operator misses a Secret without its label.
		if f.p.Password(db) != "first" {
			t.Errorf("the password is %q", f.p.Password(db))
		}
		f.secret(db+"-login", "second", "")
		if f.p.Password(db) != "first" {
			t.Error("a Secret without the label was read")
		}
		f.secret(db+"-login", "third", `cnpg.io/reload: "true"`)
		if f.p.Password(db) != "third" {
			t.Errorf("the password is %q", f.p.Password(db))
		}

		// Fewer instances leave the primary, and storage never shrinks.
		starts := f.p.Restarts(db)
		f.cluster("1", "20Gi")
		if got := f.claims(); !slices.Equal(got, []string{db + "-1 20Gi"}) || f.p.Restarts(db) != starts || ip() != "10.20.0.10" {
			t.Errorf("with one instance: %v, %d restarts", got, f.p.Restarts(db)-starts)
		}
		f.cluster("1", "30Gi")
		if got := f.claims(); !slices.Equal(got, []string{db + "-1 30Gi"}) {
			t.Errorf("after growing: %v", got)
		}
		small := k8s.Object{"spec": k8s.Object{"storage": k8s.Object{"size": "10Gi"}}}
		if _, err := f.cl.Send(t.Context(), http.MethodPatch, postgres+"/clusters/"+db, small, k8s.MergePatch); err == nil {
			t.Error("the storage shrank")
		}
		f.send(http.MethodPatch, postgres+"/clusters/"+db, k8s.Object{"spec": k8s.Object{"resources": k8s.Object{"limits": k8s.Object{"cpu": "2"}}}}, k8s.MergePatch)
		if f.p.Restarts(db) != starts+1 {
			t.Errorf("another size: %d restarts", f.p.Restarts(db)-starts)
		}

		// All of it goes with the database, but for a volume that is told to stay.
		f.p.Stays(db + "-1")
		f.send(http.MethodDelete, postgres+"/clusters/"+db, nil, "")
		if left := f.s.Paths("/namespaces/shop/"); !slices.Equal(left, []string{shop + "/secrets/" + db + "-login", stores + "/" + db}) {
			t.Errorf("there is still %v", left)
		}
		if got := f.s.Paths("/api/v1/persistentvolumes/"); len(got) != 1 {
			t.Errorf("the volumes are %v", got)
		}
	})
	t.Run("backups", func(t *testing.T) {
		f := newStage(t)
		f.order("1")
		if keys := f.b.Keys(); len(keys) != 1 || !strings.HasPrefix(keys[0], "far/databases/"+db+"/"+db+"/wals/") {
			t.Errorf("the log is in %v", keys)
		}
		order := func(name string) k8s.Object {
			f.apply(postgres+"/backups/"+name, `{apiVersion: postgresql.cnpg.io/v1, kind: Backup, metadata: {name: `+name+`}, spec: {cluster: {name: `+db+`}, method: plugin, pluginConfiguration: {name: barman-cloud.cloudnative-pg.io}}}`)
			return f.get(postgres + "/backups/" + name)
		}
		if b := order("one"); k8s.Text(b, "status", "phase") != "completed" || k8s.Time(k8s.At(b, "status", "stoppedAt")) == "" {
			t.Errorf("the backup is %v", b["status"])
		}
		window := func() k8s.Object { return k8s.Map(f.get(stores+"/"+db), "status", "serverRecoveryWindow", db) }
		if w := window(); k8s.Text(w, "firstRecoverabilityPoint") == "" || k8s.Text(w, "lastSuccessfulBackupTime") == "" || w["lastFailedBackupTime"] != nil {
			t.Errorf("one can go back in %v", w)
		}
		f.p.BreakBackups("exit status 2")
		if b := order("two"); k8s.Text(b, "status", "phase") != "failed" || k8s.Text(b, "status", "error") != "exit status 2" || window()["lastFailedBackupTime"] == nil {
			t.Errorf("the failed backup is %v", b["status"])
		}
		f.p.BreakBackups("")
		f.apply(postgres+"/scheduledbackups/"+db, `{apiVersion: postgresql.cnpg.io/v1, kind: ScheduledBackup, metadata: {name: `+db+`}, spec: {schedule: "0 7 3 * * *", immediate: true, backupOwnerReference: cluster, cluster: {name: `+db+`}, method: plugin, pluginConfiguration: {name: barman-cloud.cloudnative-pg.io}}}`)
		if all := f.s.Paths(postgres + "/backups/" + db); len(all) != 1 || k8s.Text(f.get(all[0]), "status", "phase") != "completed" {
			t.Errorf("the first backup of the schedule is %v", all)
		}
		// The files outlive the database.
		f.send(http.MethodDelete, postgres+"/clusters/"+db, nil, "")
		if len(f.s.Paths(postgres+"/backups/"+db)) != 0 || !slices.ContainsFunc(f.b.Keys(), func(k string) bool { return strings.Contains(k, "/base/") }) {
			t.Errorf("after the deletion there is %v and %v", f.s.Paths(postgres), f.b.Keys())
		}
	})
	t.Run("a restore", func(t *testing.T) {
		f := newStage(t)
		f.order("1")
		restore := func(name, target string) string {
			f.apply(stores+"/"+name, `{apiVersion: barmancloud.cnpg.io/v1, kind: ObjectStore, metadata: {name: `+name+`}, spec: {configuration: {destinationPath: "s3://backups/far/databases/`+name+`"}}}`)
			f.apply(postgres+"/clusters/"+name, `
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata: {name: `+name+`}
spec:
  instances: 1
  bootstrap: {recovery: {source: `+db+`, secret: {name: `+db+`-login}`+target+`}}
  storage: {size: 20Gi}
  externalClusters: [{name: `+db+`, plugin: {name: barman-cloud.cloudnative-pg.io, parameters: {barmanObjectName: `+db+`}}}]
  plugins: [{name: barman-cloud.cloudnative-pg.io, parameters: {barmanObjectName: `+name+`}}]`)
			return k8s.String(f.get(postgres+"/clusters/"+name), "status", "readyInstances")
		}
		log := func(name string) string {
			raw, err := f.cl.Raw(t.Context(), k8s.Request{Path: shop + "/pods/" + name + "-1-full-recovery-x/log"}, 1000)
			if err != nil {
				t.Fatal(err)
			}
			return string(raw)
		}
		if got := restore("early", ""); got != "" || !strings.Contains(log("early"), "no target backup found") {
			t.Errorf("without a backup %s run, and the log is %s", got, log("early"))
		}
		f.apply(postgres+"/backups/one", `{apiVersion: postgresql.cnpg.io/v1, kind: Backup, metadata: {name: one}, spec: {cluster: {name: `+db+`}, method: plugin}}`)
		f.p.Wrote(db, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
		if got := restore("newest", ""); got != "1" || f.p.Source("newest") != "far/databases/"+db+"/"+db {
			t.Errorf("the newest state: %s run, from %q", got, f.p.Source("newest"))
		}
		if got := restore("before", `, recoveryTarget: {targetTime: "2026-11-30T00:00:00Z"}`); got != "1" || f.p.Source("before") != "far/databases/"+db+"/"+db+" 2026-11-30T00:00:00Z" {
			t.Errorf("a time: %s run, from %q", got, f.p.Source("before"))
		}
		if got := restore("after", `, recoveryTarget: {targetTime: "2026-12-01T00:00:01Z"}`); got != "" || !strings.Contains(log("after"), "recovery ended before configured recovery target was reached") {
			t.Errorf("a time after the last change: %s run, and the log is %s", got, log("after"))
		}
	})
	t.Run("a full disk", func(t *testing.T) {
		f := newStage(t)
		f.order("3")
		f.p.Fill(db)
		if f.status("phase") != "Not enough disk space" || f.status("readyInstances") != "0" {
			t.Errorf("the status is %s", f.status("phase"))
		}
		f.cluster("3", "40Gi")
		if got := f.claims(); !slices.Equal(got, []string{db + "-1 20Gi", db + "-2 20Gi", db + "-3 20Gi"}) {
			t.Errorf("the operator grew %v by itself", got)
		}
		for _, p := range f.s.Paths(shop + "/persistentvolumeclaims/") {
			if f.status("phase") == k8stest.Healthy {
				t.Error("healthy before every claim grew")
			}
			f.send(http.MethodPatch, p, k8s.Object{"spec": k8s.Object{"resources": k8s.Object{"requests": k8s.Object{"storage": "40Gi"}}}}, k8s.MergePatch)
		}
		if f.status("phase") != k8stest.Healthy || f.status("readyInstances") != "3" {
			t.Errorf("after growing: %s", f.status("phase"))
		}
	})
	t.Run("a lost node", func(t *testing.T) {
		f := newStage(t)
		f.order("3")
		f.p.Lose("n1")
		if f.status("currentPrimary") != db+"-2" || f.status("readyInstances") != "2" || f.status("phase") == k8stest.Healthy {
			t.Errorf("without its node: %v", f.get(postgres + "/clusters/" + db)["status"])
		}
		f.p.Return("n1")
		if f.status("currentPrimary") != db+"-2" || f.status("readyInstances") != "3" || f.status("phase") != k8stest.Healthy {
			t.Errorf("with its node again: %v", f.get(postgres + "/clusters/" + db)["status"])
		}
		f.cluster("1", "20Gi")
		if got := f.claims(); !slices.Equal(got, []string{db + "-2 20Gi"}) {
			t.Errorf("the primary went: %v", got)
		}
		f.p.Lose("n2")
		if f.status("readyInstances") != "0" || f.status("currentPrimary") != db+"-2" {
			t.Errorf("one instance without its node: %v", f.get(postgres + "/clusters/" + db)["status"])
		}
	})
	t.Run("no more addresses", func(t *testing.T) {
		f := newStage(t)
		balancer := func(name string) string {
			f.apply(shop+"/services/"+name, `{apiVersion: v1, kind: Service, metadata: {name: `+name+`}, spec: {type: LoadBalancer}}`)
			return strings.Join(k8s.Strings(k8s.Object{"a": func() (out []any) {
				for _, i := range k8s.Items(f.get(shop+"/services/"+name), "status", "loadBalancer", "ingress") {
					out = append(out, k8s.Text(i, "ip"))
				}
				return out
			}()}, "a"), " ")
		}
		if a, b, c := balancer("a"), balancer("b"), balancer("c"); a != "10.20.0.10" || b != "10.20.0.11" || c != "" {
			t.Errorf("the addresses are %q, %q and %q", a, b, c)
		}
		f.send(http.MethodDelete, shop+"/services/a", nil, "")
		if c := balancer("c"); c != "10.20.0.10" {
			t.Errorf("the free address went to nobody: %q", c)
		}
	})
}
