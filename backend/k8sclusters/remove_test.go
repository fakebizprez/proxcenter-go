package k8sclusters

import (
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
)

// Two requests to remove a cluster do the work once.
func TestRemoveOnce(t *testing.T) {
	k := apitest.New(t)
	k8stest.New(t).Register(t, k, "c1")
	errs := make([]error, 5)
	var all sync.WaitGroup
	for i := range errs {
		all.Go(func() { errs[i] = remove(apitest.Call(t, k, "", "id", "c1")) })
	}
	all.Wait()
	removed := 0
	for _, err := range errs {
		if err == nil {
			removed++
		} else if err != k8s.ErrNoCluster {
			t.Error(err)
		}
	}
	var rows int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_logs WHERE action = 'delete'`).Scan(&rows); err != nil || removed != 1 || rows != 1 {
		t.Errorf("removed %d times with %d rows, %v", removed, rows, err)
	}
}

// A cluster that ProxCenter built goes with its machines, also those that a failed
// run left, and only when each of them has the identifier it was given. A run that
// works on it comes first.
func TestRemoveMachines(t *testing.T) {
	k := apitest.New(t)
	k8stest.New(t).Register(t, k, "c1")
	pve := k8stest.NewPVE(t)
	pve.Register(t, k, "lab")
	apitest.Exec(t, k, `UPDATE kubernetes_clusters SET source = 'deployed', name = 'one' WHERE id = 'c1'`,
		`INSERT INTO k8s_runs (id, tenant_id, cluster_id, kind, title, target, works_on, status, plan, instance, started_by, started_name) VALUES ('r1', 'default', 'c1', 'workers', 'x', 'x', 'cluster:c1', 'running', '{}', 'i', 'root', 'x')`,
		`INSERT INTO k8s_builds (id, tenant_id, cluster_id, connection_id, name, layout, secret_enc) VALUES ('r1', 'default', 'c1', 'lab', 'one', '{}', 'x')`)
	for i, name := range []string{"one-cp-1", "one-worker-1", "one-worker-2"} {
		uuid := strconv.Itoa(i) + "1111111-1111-4111-8111-111111111111"
		pve.VMs[100+i] = &k8stest.VM{Node: "a", Running: true, Config: map[string]string{"name": name, "tags": "proxcenter;one", "smbios1": "uuid=" + uuid}}
		if _, err := k.DB.Exec(t.Context(), `INSERT INTO k8s_machines (id, build_id, run_id, connection_id, node, vmid, name, role, address, uuid, state) VALUES ($1, 'r1', 'r1', 'lab', 'a', $2, $1, 'worker', $1, $3, 'made')`, name, 100+i, uuid); err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			if _, err := k.DB.Exec(t.Context(), `INSERT INTO kubernetes_cluster_nodes (id, cluster_id, node_name, connection_id, vmid) VALUES ($1, 'c1', $1, 'lab', $2)`, name, 100+i); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The number of a machine that never was made, which someone else has by now.
	pve.VMs[200] = &k8stest.VM{Node: "a", Config: map[string]string{"name": "one-worker-3", "tags": "proxcenter;one", "smbios1": "uuid=51111111-1111-4111-8111-111111111111"}}
	apitest.Exec(t, k, `INSERT INTO k8s_machines (id, build_id, run_id, connection_id, node, vmid, name, role, address, uuid) VALUES ('w3', 'r1', 'r1', 'lab', 'a', 200, 'one-worker-3', 'worker', 'x', '91111111-1111-4111-8111-111111111111')`)
	try := func() (string, error) {
		c := apitest.Call(t, k, "", "id", "c1")
		c.R.URL.RawQuery = "destroyNodes=true"
		err := remove(c)
		return c.W.(*httptest.ResponseRecorder).Body.String(), err
	}
	left := func() (n int) { pve.Look(func() { n = len(pve.VMs) }); return n }
	if _, err := try(); err != k8sruns.ErrBusy || left() != 4 {
		t.Fatalf("during a run: %v", err)
	}
	apitest.Exec(t, k, `UPDATE k8s_runs SET status = 'failed'`)
	was := pve.VMs[101].Config["smbios1"]
	pve.VMs[101].Config["smbios1"] = "uuid=71111111-1111-4111-8111-111111111111"
	if body, err := try(); err != nil || !strings.Contains(body, "is no longer node one-worker-1") || left() != 4 {
		t.Fatalf("a machine that is another one: %v %s", err, body)
	}
	pve.VMs[101].Config["smbios1"] = was
	if body, err := try(); err != nil || left() != 1 || pve.VMs[200] == nil {
		t.Errorf("%v %s: %d machines are left", err, body, left())
	}
}

// A cluster that serves databases stays, and so does one that still has a row of a
// database, even when nothing knows its platform any more.
func TestPlatformGuards(t *testing.T) {
	k := apitest.New(t)
	k8stest.New(t).Register(t, k, "c1")
	apitest.Exec(t, k, `INSERT INTO backup_targets (id, tenant_id, name, endpoint, bucket, access_key, secret_key_enc, updated_at) VALUES ('b', 'default', 'b', 'x', 'x', 'x', 'x', now())`,
		`INSERT INTO database_platforms (id, cluster_id, name, storage_class, target_id, versions, instances, days, keep_days, created_at, updated_at) VALUES ('p', 'c1', 'Main', 'x', 'b', '{18}', '{1}', 7, 14, now(), now())`)
	try := func(what string) {
		t.Helper()
		if err := remove(apitest.Call(t, k, "", "id", "c1")); err == nil || err.Error() != "database_platform" {
			t.Errorf("%s: %v", what, err)
		}
	}
	try("a platform")
	apitest.Exec(t, k, `DELETE FROM database_platforms`, `INSERT INTO databases (id, vdc_id, tenant_id, platform_id, cluster_id, namespace, name, object, image, size, vcpus, memory_mb, storage_gb, storage_class, instances, created_at, kept_until)
		VALUES ('d', 'v', 't', 'p', 'c1', 'pxc-db-x', 'shop', 'db-x', 'x', 'small', 1, 1024, 10, 'x', 1, now(), now())`)
	try("a database without its platform")
	apitest.Exec(t, k, `DELETE FROM databases`)
	if err := remove(apitest.Call(t, k, "", "id", "c1")); err != nil {
		t.Errorf("without databases: %v", err)
	}
}
