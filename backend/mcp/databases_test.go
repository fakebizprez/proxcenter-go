package mcp

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/databases"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
)

func init() {
	elsewhere["TestDatabaseTools"] = []string{"create_database", "change_database", "delete_database"}
}

// An agent orders a database, changes it and deletes it, through the real routes and a
// stand-in cluster with the operator. A person reads in the question who may connect, by
// name. No answer ever has the password.
func TestDatabaseTools(t *testing.T) {
	w := newWorld(t, databases.Register)
	kube, bucket := k8stest.New(t), k8stest.NewPlainBucket(t)
	kube.Live()
	kube.Register(t, w.Kit, "k1")
	bucket.Register(t, w.Kit, "store")
	for i := range 3 {
		kube.Put(t, fmt.Sprintf("/api/v1/nodes/n%d", i+1), fmt.Sprintf(`{"kind":"Node","apiVersion":"v1","metadata":{"labels":{"topology.kubernetes.io/zone":"pve%d"}},"spec":{},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.1%d"}],"conditions":[{"type":"Ready","status":"True"}]}}`, i+1, i+1))
	}
	pg := kube.Postgres(bucket, "10.0.0.64", "10.0.0.65")
	runs := k8sruns.Of(w.Kit)
	t.Cleanup(runs.Wait)
	apitest.Exec(t, w.Kit, `INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, updated_by, updated_at) VALUES ('d', 'default', 'k1', 'databases', 'installed', '{}', 'root', now())`,
		`INSERT INTO database_platforms (id, cluster_id, name, storage_class, target_id, versions, instances, days, keep_days, lets_addresses, lets_networks, nat_addresses, created_at, updated_at)
			VALUES ('main', 'k1', 'Main', 'fast', 'store', '{17,18}', '{1,3}', 7, 14, true, true, '{192.0.2.10}', now(), now())`,
		`INSERT INTO database_sizes VALUES ('main', 'small', 1, 2048), ('main', 'large', 4, 8192)`, `INSERT INTO database_grants VALUES ('main', 'v', 5, 40, 100000, 1000)`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('n', 'v', 'front', 'Front', 1)`, `INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s', 'n', '10.1.0.0/24', '10.1.0.1')`)

	id, secret := w.token("acme", "ann", nil, "databases:write")
	w.open(id, askDangerous)
	a := w.agent(secret)
	left := map[string]bool{}
	for _, name := range elsewhere["TestDatabaseTools"] {
		allOf(find(name).args, name, left)
	}
	var heard []string // everything that an agent read
	use := func(tool string, args map[string]any) *sdk.CallToolResult {
		t.Helper()
		r := w.use(a, tool, args)
		heard = append(heard, textOf(r))
		return r
	}
	try := func(tool string, args map[string]any, asks string) map[string]any {
		t.Helper()
		usedOf(args, tool, left)
		was := w.count(`SELECT count(*) FROM k8s_runs`)
		q := question(t, use(tool, args))
		if q.Will != asks {
			t.Errorf("%s asks\n%s\nwant\n%s", tool, q.Will, asks)
		}
		if n := w.count(`SELECT count(*) FROM k8s_runs`); n != was {
			t.Fatalf("the question of %s began %d works", tool, n-was)
		}
		args["confirm"] = q.Confirm
		answer := jsonOf(t, use(tool, args))["data"].(map[string]any)
		delete(args, "confirm")
		return answer
	}

	list := jsonOf(t, use("list_databases", map[string]any{"vdc": "v"}))
	if offers := list["data"].(map[string]any)["offers"].([]any); list["total"] != 0.0 || len(offers) != 1 || offers[0].(map[string]any)["platform"] != "main" {
		t.Errorf("the list is %v", list)
	}
	order := map[string]any{"vdc": "v", "platform": "main", "name": "shop", "version": "18", "size": "small", "storage_gb": 20, "instances": 1, "request_id": "r1",
		"allowed": map[string]any{"networks": []any{"n"}, "addresses": []any{}, "shared": true}}
	const wantOrder = `Make the PostgreSQL 18 database "shop" on the platform main, with the size small, 20 GiB of storage and this number of instances: 1. ` +
		`Who may connect: ["the network Front (10.1.0.0/24)","every machine behind a shared address of the provider, also those of other tenants"].`
	made := try("create_database", order, wantOrder)
	which := map[string]any{"vdc": "v", "database": made["id"]}
	with := func(more map[string]any) map[string]any { out := maps.Clone(which); maps.Copy(out, more); return out }
	now := func() map[string]any {
		t.Helper()
		runs.Wait()
		return jsonOf(t, use("get_database", which))["data"].(map[string]any)
	}
	if d := now(); d["state"] != "ready" || d["host"] != "10.0.0.64" || d["storageGb"] != 20.0 || fmt.Sprint(d["allowed"].(map[string]any)["networks"]) != "[map[cidr:10.1.0.0/24 id:n name:Front]]" || !strings.HasPrefix(fmt.Sprint(d["ca"]), "-----BEGIN CERTIFICATE") {
		t.Fatalf("the database is %v", d)
	}
	// The same call after a lost answer makes nothing twice.
	if again := try("create_database", order, wantOrder); again["id"] != made["id"] || w.count(`SELECT count(*) FROM databases`) != 1 {
		t.Errorf("the same call again made %v", again)
	}
	if text := textOf(use("list_databases", map[string]any{"vdc": "v"})); strings.Contains(text, "CERTIFICATE") || !strings.Contains(text, `"total":1`) {
		t.Errorf("the list is %s", text)
	}

	has := func(gib, instances int, size string) string {
		return fmt.Sprintf(`Change the database "shop" (%v). It has the size %s, %d GiB of storage, the version 18.7, and this number of instances: %d. `, made["id"], size, gib, instances)
	}
	const restarts = " Another size or version restarts it."
	try("change_database", with(map[string]any{"allowed": map[string]any{"networks": []any{}, "addresses": []any{}, "shared": false}}),
		has(20, 1, "small")+`Size: as it is. Storage in GiB: as it is. Version: as it is. Instances: as it is. Who may connect: ["nobody"].`+restarts)
	if d := now(); fmt.Sprint(d["allowed"]) != "map[addresses:[] leaving:false networks:[] shared:false]" {
		t.Errorf("these may connect: %v", d["allowed"])
	}
	for _, change := range []struct {
		args        map[string]any
		asks, field string
		want        any
	}{
		{map[string]any{"storage_gb": 30}, has(20, 1, "small") + `Size: as it is. Storage in GiB: 30. Version: as it is. Instances: as it is.`, "storageGb", 30.0},
		{map[string]any{"instances": 3}, has(30, 1, "small") + `Size: as it is. Storage in GiB: as it is. Version: as it is. Instances: 3.`, "instances", 3.0},
		{map[string]any{"size": "large"}, has(30, 3, "small") + `Size: large. Storage in GiB: as it is. Version: as it is. Instances: as it is.`, "size", map[string]any{"name": "large", "vcpus": 4.0, "memoryMb": 8192.0}},
	} {
		try("change_database", with(change.args), change.asks+" Who may connect: as it is."+restarts)
		if d := now(); fmt.Sprint(d[change.field]) != fmt.Sprint(change.want) || d["state"] != "ready" {
			t.Errorf("after %v it is %v", change.args, d)
		}
	}
	// What the route refuses changes nothing: a version that is not there, two things at
	// once, a list that is not whole, and the network of nobody.
	refused := func(args map[string]any, want string) {
		t.Helper()
		args = with(args)
		usedOf(args, "change_database", left)
		r := use("change_database", args)
		if !r.IsError {
			args["confirm"] = question(t, r).Confirm
			r = use("change_database", args)
		}
		if !r.IsError || !strings.Contains(textOf(r), want) {
			t.Errorf("%v: %s\nwant %s", args, textOf(r), want)
		}
	}
	refused(map[string]any{"newer_version": "99.1"}, "HTTP 400: There is no such newer version")
	refused(map[string]any{"size": "small", "storage_gb": 40}, "allowed, size, storageGb, instances or image")
	refused(map[string]any{"allowed": map[string]any{"networks": []any{"n"}}}, `"addresses" in allowed is missing`)
	refused(map[string]any{"allowed": map[string]any{"networks": []any{"x"}, "addresses": []any{}, "shared": false}}, "HTTP 404: There is no such network")

	// The network becomes another one between the question and the answer.
	args := with(map[string]any{"allowed": map[string]any{"networks": []any{"n"}, "addresses": []any{}, "shared": false}})
	args["confirm"] = question(t, use("change_database", args)).Confirm
	apitest.Exec(t, w.Kit, `UPDATE vdc_subnets SET cidr = '10.0.0.0/8' WHERE id = 's'`)
	if r := use("change_database", args); !r.IsError || !strings.Contains(textOf(r), "the target has changed") {
		t.Errorf("another range: %s", textOf(r))
	}

	// Another tenant finds nothing, and who only reads has no tool that changes anything.
	apitest.Exec(t, w.Kit, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('rival', 'rival', 'Rival', 'iaas', now(), now())`)
	w.member("rob", "rival", "role_tenant_admin")
	other, others := w.token("rival", "rob", nil, "databases:write")
	w.open(other, askDangerous)
	rob := w.agent(others)
	for _, tool := range []string{"get_database", "delete_database"} {
		if r := w.use(rob, tool, which); !r.IsError || !strings.HasPrefix(textOf(r), fmt.Sprintf("HTTP %d: ", http.StatusNotFound)) {
			t.Errorf("another tenant uses %s: %s", tool, textOf(r))
		}
	}
	reader, reads := w.token("acme", "ann", nil, "databases:read")
	w.open(reader, askDangerous)
	if got := names(t, w.agent(reads)); !slices.Equal(got, []string{"get_database", "list_databases"}) {
		t.Errorf("a token that reads has %v", got)
	}

	var object string
	if err := w.DB.QueryRow(t.Context(), `SELECT object FROM databases`).Scan(&object); err != nil {
		t.Fatal(err)
	}
	password := pg.Password(object)
	if password == "" {
		t.Fatal("the database has no password")
	}

	// A deletion keeps the backups, also when it is sent again.
	files := len(bucket.Keys())
	const wantDelete = ` with its disks. Nobody can connect any more. It takes a last backup first, unless it never ran. Its backups stay for some days, and until then a person can make a new database from them.`
	for range 2 {
		try("delete_database", with(nil), fmt.Sprintf(`Delete the database "shop" (%v)`, made["id"])+wantDelete)
		if d := now(); d["state"] != "kept" || d["keptUntil"] == nil || files == 0 || len(bucket.Keys()) < files {
			t.Errorf("deleted it is %v, with %d files of %d", d, len(bucket.Keys()), files)
		}
	}
	if len(left) > 0 {
		t.Errorf("not tried: %v", slices.Sorted(maps.Keys(left)))
	}

	// The password was in the cluster and never here.
	if strings.Contains(strings.Join(heard, "\n"), password) || strings.Contains(w.log.String(), password) {
		t.Error("an agent read the password, or it is in the log")
	}
	for _, name := range names(t, a) {
		if strings.Contains(name, "password") {
			t.Errorf("there is a tool %s", name)
		}
	}
}
