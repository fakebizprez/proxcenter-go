package migrations

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// reads returns what a request comes to be: the config, or the refusal.
func reads(t *testing.T, body, kind, sub string) (*wish, string) {
	t.Helper()
	o, err := loose.Read(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	w := &wish{Object: o, storage: "s", config: object{}}
	for _, do := range []func() error{w.read, w.readRun, func() error { return w.fits(kind, sub) }} {
		if err := do(); err != nil {
			return w, err.Error()
		}
	}
	return w, ""
}

func TestChoices(t *testing.T) {
	const usual = `"convertDisksToQcow2":false,"convertGuest":true,"cpuType":"x86-64-v2-AES","migrationType":"cold","networkBridge":"vmbr0","sourceType":"vmware","startAfterMigration":false,"transferMode":"auto"`
	for body, want := range map[string]string{
		`{}`: "{" + usual + "}",
		`{"vlanTag": " 12abc", "tempStorage": "", "hardware": {"cores": ""}, "nics": [], "networkMap": [], "diskOptions": {}, "macPolicy": "keep", "copyRateLimit": {"mbps": 5}, "copyVmk": ""}`: "{" + usual + `,"vlanTag":12}`,
		`{"diskPaths": ["/a b/c.vhdx"], "vddkLibdir": "", "v2vRoot": " ", "nfcConcurrency": 8, "zeroRateLimitMBps": " 5 "}`:                                                                      `{"convertDisksToQcow2":false,"convertGuest":true,"cpuType":"x86-64-v2-AES","diskPaths":["/a b/c.vhdx"],"migrationType":"cold","networkBridge":"vmbr0","nfcConcurrency":8,"sourceType":"vmware","startAfterMigration":false,"transferMode":"auto","zeroRateLimitMBps":5}`,
	} {
		w, refused := reads(t, body, "vmware", "")
		if got, _ := json.Marshal(w.config); string(got) != want || refused != "" || w.limit != nil {
			t.Errorf("%s: %s %s", body, got, refused)
		}
	}
	for body, want := range map[string]string{
		`{"networkBridge": "vmbr0,tag=5"}`: "networkBridge must", `{"networkBridge": null}`: "networkBridge must", `{"migrationType": "hot"}`: "migrationType must", `{"migrationType": null}`: "migrationType must",
		`{"transferMode": 5}`: "transferMode must", `{"vddkLibdir": "lib"}`: "vddkLibdir must", `{"vddkLibdir": ["/a"]}`: "vddkLibdir must", `{"diskPaths": ["/a", 5]}`: "diskPaths must", `{"diskPaths": ["/mnt/hyperv/../../etc/shadow"]}`: "diskPaths must", `{"diskPaths": ["/a\n"]}`: "diskPaths must",
		`{"vlanTag": true}`: "vlanTag must", `{"vlanTag": "x5"}`: "vlanTag must", `{"cpuType": "custom-a b"}`: "cpuType must", `{"zeroRateLimitMBps": "1e2"}`: "zeroRateLimitMBps must", `{"nfcConcurrency": true}`: "nfcConcurrency must",
		`{"nics": [[]]}`: "nics[].index must", `{"nics": {}}`: "nics must be an array", `{"copyVmk": ["vmk0"]}`: "copyVmk must", `{"tempStorage": ["/tmp"]}`: "Invalid tempStorage", `{"macPolicy": 5}`: "macPolicy must",
	} {
		if _, refused := reads(t, body, "vmware", ""); !strings.HasPrefix(refused, want) {
			t.Errorf("%s: %q", body, refused)
		}
	}
	for body, want := range map[string]bool{
		`{}`: false, `{"vlanTag": 5}`: true, `{"nics": [{"index": 0, "bridge": "a"}]}`: false, `{"nics": [{"index": 0, "bridge": "a", "vlanTag": 5}]}`: true, `{"networkMap": [{"source": "a", "bridge": "b", "vlanTag": 5}]}`: true,
	} {
		if w, _ := reads(t, body, "vmware", ""); w.tagged != want {
			t.Errorf("%s has a VLAN: %t", body, w.tagged)
		}
	}
	if w, refused := reads(t, `{"migrationType": "warm", "copyRateLimit": {"mbps": 5}}`, "xcpng", "xapi"); w.limit == nil || refused != "" {
		t.Errorf("the limit of a warm batch is lost: %s", refused)
	}
}

const (
	twoEnds = `WITH c AS (INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('source0001', 'default', 's', 'nutanix', 'https://127.0.0.1:1', 'x', now()), ('target0001', 'default', 't', 'pve', 'https://127.0.0.1:1', 'x', now()) RETURNING id, type)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c WHERE type = 'pve'`
	oneJob = `INSERT INTO migration_jobs (id, tenant_id, source_connection_id, source_vm_id, target_connection_id, target_node, target_storage, status, created_at, updated_at)
		VALUES ('other', 'default', 'source0001', 'b', 'target0001', 'pve1', 's', 'queued', now(), now())`
)

// idle runs nothing.
type idle struct{}

func (idle) Instance() string            { return "here" }
func (idle) Start(*http.Request, string) {}
func (idle) Cancelled(string)            {}
func (idle) Pump(string)                 {}

func batchBody(vms string) string {
	return `{"sourceConnectionId": "source0001", "targetConnectionId": "target0001", "targetStorage": "s", "vms": [` + vms + `]}`
}

// A machine that another request takes at the same moment gets no second job,
// and the machines before it get none either.
func TestSameMachineAtOnce(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k, twoEnds, `UPDATE "Connection" SET "apiTokenEnc" = '`+sealed(t, k)+`'`)
	err := apitest.Behind(t, k, []string{`SELECT pg_advisory_xact_lock(hashtext('migration-create:source0001'))`, oneJob}, func() error {
		return routes{idle{}}.create(apitest.Call(t, k, batchBody(`{"sourceVmId": "a", "targetNode": "pve1"}, {"sourceVmId": "b", "targetNode": "pve1"}`)))
	})
	var refused *api.Refusal
	if !errors.As(err, &refused) || refused.Status != 409 || fmt.Sprintf("%v %v", refused.Body.(object)["sourceVmId"], refused.Body.(object)["jobId"]) != "b other" {
		t.Errorf("%v", err)
	}
	var jobs, batches int
	if err := k.DB.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM migration_jobs), (SELECT count(*) FROM migration_batches)`).Scan(&jobs, &batches); err != nil || jobs != 1 || batches != 0 {
		t.Errorf("%d jobs, %d batches, %v", jobs, batches, err)
	}
}

func sealed(t *testing.T, k *api.Kit) string {
	s, err := k.Keys.Encrypt("root@pam!a=b")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestOddMachines(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k, twoEnds, `UPDATE "Connection" SET "apiTokenEnc" = '`+sealed(t, k)+`'`)
	for vm, want := range map[string]string{
		`{"sourceVmId": "a", "targetNode": "pve1;id"}`: "Invalid targetNode", `{"sourceVmId": "a", "targetNode": "../a"}`: "Invalid targetNode", `{"sourceVmId": 5, "targetNode": "a"}`: "Invalid sourceVmId", `{"sourceVmId": "a", "targetNode": ["a"]}`: "Missing required fields",
		`{"sourceVmId": "a", "targetNode": "a", "sourceVmName": 5}`: "sourceVmName must", `{"sourceVmId": "a", "targetNode": "a", "vcenterHost": "a\nb"}`: "vcenterHost must", `{"sourceVmId": "a", "targetNode": "a", "vcenterCluster": {}}`: "vcenterCluster must",
	} {
		err := routes{idle{}}.create(apitest.Call(t, k, batchBody(vm)))
		var refused *api.Refusal
		if !errors.As(err, &refused) || refused.Status != 400 || !strings.HasPrefix(fmt.Sprint(refused.Body.(object)["error"]), want) {
			t.Errorf("%s: %v", vm, err)
		}
	}
	if err := (routes{idle{}}).create(apitest.Call(t, k, batchBody(`{"sourceVmId": "a", "targetNode": "pve1", "sourceVmName": null}`))); err != nil {
		t.Errorf("a machine without a name: %v", err)
	}
}

// Someone who may only migrate installs nothing, and the refusal is on record.
func TestInstallNeedsTheNode(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k, twoEnds, `UPDATE "Connection" SET "apiTokenEnc" = '`+sealed(t, k)+`'`,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('p1', 'vm.migrate', 'vm') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r1', 'Move', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r1', id FROM rbac_permissions WHERE name = 'vm.migrate'`,
		`UPDATE rbac_user_roles SET role_id = 'r1' WHERE user_id = 'root'`)
	for _, action := range []string{"install", "install-virt-v2v-backport", "install-virtio-win"} {
		err := preflight(apitest.Call(t, k, `{"targetConnectionId": "target0001", "targetNode": "pve1", "action": "`+action+`"}`))
		if err == nil || err.Error() != "Permission denied: node.manage" {
			t.Errorf("%s: %v", action, err)
		}
	}
	if err := setUp(apitest.Call(t, k, `{"targetConnectionId": "target0001", "targetNode": "pve1"}`)); err == nil || err.Error() != "Permission denied: node.manage" {
		t.Errorf("setup: %v", err)
	}
	var n int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_logs WHERE resource_id = 'target0001:pve1' AND status = 'failure' AND error_message = 'Permission denied: node.manage'`).Scan(&n); err != nil || n != 3 {
		t.Errorf("%d rows, %v", n, err)
	}
}

// What a copy may read at is the lowest of its limits, shared by the copies that
// go on at the moment.
func TestSpeedOf(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k, twoEnds)
	apitest.Exec(t, k, oneJob)
	apitest.Exec(t, k, `INSERT INTO migration_jobs (id, tenant_id, source_connection_id, source_vm_id, target_connection_id, target_node, target_storage, status, config, created_at, updated_at)
		VALUES ('one', 'default', 'source0001', 'a', 'target0001', 'pve1', 's', 'full_copy', '{"copyRateLimit": {"mbps": 60}}', now(), now())`)
	for _, c := range []struct {
		change string
		rate   int
		reason string
	}{
		{`UPDATE "Connection" SET "migrationCopyRateLimitPerHostMBps" = 0 WHERE id = 'source0001'`, 60, "migration cap 60 MB/s"},
		{`UPDATE "Connection" SET "migrationCopyRateLimitPerHostMBps" = 100 WHERE id = 'source0001'`, 60, "migration cap 60 MB/s"},
		{`UPDATE migration_jobs SET copy_active_at = now() AT TIME ZONE 'UTC' WHERE id = 'other'`, 50, "source host cap 100 MB/s shared by 2 copies"},
		{`UPDATE migration_jobs SET copy_active_at = copy_active_at - interval '1 minute' WHERE id = 'other'`, 60, "migration cap 60 MB/s"},
		{`UPDATE migration_jobs SET config = '{}' WHERE id = 'one'`, 100, "source host cap 100 MB/s shared by 1 copy"},
	} {
		apitest.Exec(t, k, c.change)
		if rate, reason, err := SpeedOf(t.Context(), k.DB, "one"); err != nil || rate != c.rate || reason != c.reason {
			t.Errorf("%s: %d, %s, %v", c.change, rate, reason, err)
		}
	}
}
