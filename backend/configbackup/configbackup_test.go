package configbackup

import (
	"bytes"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
)

const pass = "correct horse battery"

// send makes a request with a file in a form.
func send(t *testing.T, k *api.Kit, file []byte) *api.Call {
	t.Helper()
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	part, err := w.CreateFormFile("file", "x.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write(file)
	_ = w.WriteField("passphrase", pass)
	_ = w.Close()
	c := apitest.Call(t, k, b.String())
	c.R.Header.Set("Content-Type", w.FormDataContentType())
	return c
}

func sealed(t *testing.T, tables map[string]any) []byte {
	t.Helper()
	file, err := seal(map[string]any{"tables": tables}, pass, "1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func code(err error) string {
	var r *api.Refusal
	if !errors.As(err, &r) {
		return ""
	}
	body, _ := r.Body.(map[string]string)
	return body["code"]
}

func one[T any](t *testing.T, k *api.Kit, sql string) (v T) {
	t.Helper()
	if err := k.DB.QueryRow(t.Context(), sql).Scan(&v); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}

// The file was written by config-backup/envelope.ts of Node.
func TestFileOfNode(t *testing.T) {
	k := apitest.New(t)
	file, err := os.ReadFile("testdata/node.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := restore(send(t, k, file)); err != nil {
		t.Fatal(err)
	}
	if text := one[string](t, k, `SELECT value->>'text' FROM settings WHERE key = 'note'`); text != "é <&> \u2028" {
		t.Errorf("%q", text)
	}
	if plain, err := k.Keys.Decrypt(one[string](t, k, `SELECT value->>'token' FROM settings WHERE key = 'note'`)); err != nil || plain != "from node" {
		t.Errorf("%q, %v", plain, err)
	}
}

func TestRoundTrip(t *testing.T) {
	k := apitest.New(t)
	token, err := k.Keys.Encrypt("secret é")
	if err != nil {
		t.Fatal(err)
	}
	apitest.Connect(t, k, "c1", "https://192.0.2.1:8006", "x")
	apitest.Exec(t, k,
		`INSERT INTO settings (key, tenant_id, value) VALUES ('a', 'default', '{"big": 12345678901234567, "token": "`+token+`", "looks": "AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA==.AAAA"}')`,
		`CREATE TABLE replication_jobs (n bigserial PRIMARY KEY, status text)`, `INSERT INTO replication_jobs VALUES (41, 'active')`,
		`INSERT INTO sessions (id, user_id, created_at, last_seen_at) VALUES ('here', 'root', now(), now())`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v1', 'acme', 'c1', 'Shop', 'shop', 'shop')`,
		`INSERT INTO tenant_cost_settings (tenant_id, shown, since, note, updated_at, updated_by) VALUES ('acme', true, '2026-10', 'Without VAT', now(), 'root')`,
		`INSERT INTO vdc_budgets (vdc_id, amount, currency, warned_month, warned_level, updated_at) VALUES ('v1', 150, 'EUR', '2026-12', 80, now())`,
		`INSERT INTO meter_prices (meter, vdc_id, price, monthly, updated_at) VALUES ('public-ip', '', 0.5, false, now()), ('public-ip', 'gone', 0.25, false, now())`)
	c := apitest.Call(t, k, `{"passphrase": "`+pass+`"}`)
	if err := export(c); err != nil {
		t.Fatal(err)
	}
	file := c.W.(*httptest.ResponseRecorder).Body.Bytes()
	for _, clear := range []string{"secret", "root@example.test"} {
		if bytes.Contains(file, []byte(clear)) {
			t.Errorf("the file shows %q", clear)
		}
	}
	o, err := open(file, pass)
	if err != nil {
		t.Fatal(err)
	}
	if text := walkText(map[string]any(o.payload)); strings.Contains(text, token) || !strings.Contains(text, "{{pcx-secret:") {
		t.Error("the secret would not open elsewhere")
	}
	apitest.Exec(t, k, `DELETE FROM settings`, `INSERT INTO settings (key, tenant_id, value) VALUES ('later', 'default', '1'), ('syslog_orchestrator_cursor', 'default', '5')`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('later', 'later@example.test', 'user', now(), now())`,
		`INSERT INTO sessions (id, user_id, created_at, last_seen_at) VALUES ('gone', 'later', now(), now())`, `DELETE FROM replication_jobs`,
		`DELETE FROM tenant_cost_settings`, `DELETE FROM vdc_budgets`, `UPDATE meter_prices SET price = 9`)
	if err := restore(send(t, k, file)); err != nil {
		t.Fatal(err)
	}
	if got := one[string](t, k, `SELECT string_agg(key, ' ' ORDER BY key) FROM settings WHERE key IN ('a', 'later', 'syslog_orchestrator_cursor')`); got != "a syslog_orchestrator_cursor" {
		t.Errorf("settings: %s", got)
	}
	if got := one[string](t, k, `SELECT value->>'big' FROM settings WHERE key = 'a'`); got != "12345678901234567" {
		t.Errorf("a large number: %s", got)
	}
	again := one[string](t, k, `SELECT value->>'token' FROM settings WHERE key = 'a'`)
	if plain, err := k.Keys.Decrypt(again); err != nil || plain != "secret é" || again == token {
		t.Errorf("the secret: %q, %v", plain, err)
	}
	if got := one[string](t, k, `SELECT string_agg(id, ' ') FROM sessions`); got != "here" {
		t.Errorf("sessions: %s", got)
	}
	if got := one[string](t, k, `SELECT status || nextval('replication_jobs_n_seq') FROM replication_jobs`); got != "paused42" {
		t.Errorf("replication: %s", got)
	}
	for sql, want := range map[string]string{
		`SELECT concat_ws(' ', shown, since, note) FROM tenant_cost_settings WHERE tenant_id = 'acme'`:             "t 2026-10 Without VAT",
		`SELECT concat_ws(' ', amount, currency, warned_month, warned_level) FROM vdc_budgets WHERE vdc_id = 'v1'`: "150 EUR 2026-12 80",
		`SELECT string_agg(concat_ws(' ', meter, vdc_id, price), ', ' ORDER BY vdc_id) FROM meter_prices`:          "public-ip  0.5, public-ip gone 0.25",
	} {
		if got := one[string](t, k, `SELECT coalesce((`+sql+`), 'nothing')`); got != want {
			t.Errorf("%s: %q, not %q", sql, got, want)
		}
	}
	t.Run("walls", testWalls)
}

// Walls come along, and rest until somebody has looked: the addresses in a file
// may be old, also when the file brings only those that were given out.
func testWalls(t *testing.T) {
	k := apitest.New(t)
	apitest.Connect(t, k, "a", "https://a.example.test:8006", "x")
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v', 't', 'a', 'v', 'v', 'p')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, vxlan_tag) VALUES ('n', 'v', 'front', 1)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s', 'n', '10.0.0.0/28', '10.0.0.1')`,
		`INSERT INTO vdc_walls (vdc_id, automatic) VALUES ('v', false)`,
		`INSERT INTO guest_walls (connection_id, vmid, kind, name, identity, spoofing, state, lists, switched, up_at, created_at, updated_at) VALUES ('a', 100, 'qemu', 'web', 'aa', true, 'held', '{"net0": {"how": "held"}}', '{"cards": ["net0"]}', now(), now(), now())`,
		`INSERT INTO guest_wall_addresses (id, connection_id, vmid, card, address, subnet_id, who_kind, note, created_at) VALUES ('x', 'a', 100, 'net0', '10.0.0.9/32', 's', 'person', 'shared', now())`)
	const all = `SELECT concat_ws(' ', w.vmid, w.name, w.state, w.lists->'net0'->>'how', w.switched->'cards'->>0, w.up_at IS NOT NULL, a.address, a.note, (SELECT automatic FROM vdc_walls)) FROM guest_walls w JOIN guest_wall_addresses a USING (connection_id, vmid)`
	c := apitest.Call(t, k, `{"passphrase": "`+pass+`"}`)
	if err := export(c); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, `DELETE FROM guest_walls`, `DELETE FROM vdc_walls`)
	if err := restore(send(t, k, c.W.(*httptest.ResponseRecorder).Body.Bytes())); err != nil {
		t.Fatal(err)
	}
	const want = "100 web paused held net0 t 10.0.0.9/32 shared f"
	if got := one[string](t, k, all); got != want {
		t.Errorf("the wall is %q, not %q", got, want)
	}
	apitest.Exec(t, k, `UPDATE guest_walls SET state = 'held'`)
	if err := restore(send(t, k, sealed(t, map[string]any{"settings": []any{}}))); err != nil {
		t.Fatal(err)
	}
	if got := one[string](t, k, `SELECT state FROM guest_walls`); got != "held" {
		t.Errorf("a file without addresses made it %s", got)
	}
	if err := restore(send(t, k, sealed(t, map[string]any{"vdc_ipam_allocations": []any{}}))); err != nil {
		t.Fatal(err)
	}
	if got := one[string](t, k, all); got != want {
		t.Errorf("after a file with only addresses the wall is %q, not %q", got, want)
	}
}

// Platforms of databases come back with their sizes and grants. Without their cluster
// they are left out, and one that has databases is never taken away.
func TestRoundTripDatabases(t *testing.T) {
	k := apitest.New(t)
	platform := func(id, cluster, name string) string {
		return `INSERT INTO database_platforms (id, cluster_id, name, storage_class, target_id, versions, instances, days, keep_days, created_at, updated_at) VALUES ('` + id + `', '` + cluster + `', '` + name + `', 'fast', 'b', '{18}', '{1,3}', 7, 14, now(), now())`
	}
	cluster := func(id string) string {
		return `INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at) VALUES ('` + id + `', 'default', '` + id + `', 'https://x', 'x', 'token', now())`
	}
	apitest.Exec(t, k, cluster("k1"), cluster("k2"), `INSERT INTO backup_targets (id, tenant_id, name, endpoint, bucket, access_key, secret_key_enc, updated_at) VALUES ('b', 'default', 'b', 'x', 'x', 'x', 'x', now())`,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c', 'c', 'pve', 'https://x', '', now()) RETURNING id) INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, enabled, created_at, updated_at) VALUES ('v', 'default', 'c', 'V', 'v', 'p', true, now(), now())`,
		platform("p1", "k1", "One"), platform("p2", "k2", "Two"), `INSERT INTO database_sizes VALUES ('p1', 'small', 1, 1024), ('p2', 'small', 1, 1024)`, `INSERT INTO database_grants VALUES ('p1', 'v', 5, 10, 20480, 100), ('p2', 'v', 1, 1, 1, 1)`)
	c := apitest.Call(t, k, `{"passphrase": "`+pass+`"}`)
	if err := export(c); err != nil {
		t.Fatal(err)
	}
	file := c.W.(*httptest.ResponseRecorder).Body.Bytes()
	all := func() string {
		return one[string](t, k, `SELECT concat_ws(' | ', (SELECT string_agg(id || ' ' || cluster_id || ' ' || name, ', ' ORDER BY id) FROM database_platforms), (SELECT string_agg(platform_id || ' ' || name, ', ' ORDER BY platform_id, name) FROM database_sizes),
			(SELECT string_agg(platform_id || ' ' || databases, ', ' ORDER BY platform_id) FROM database_grants), (SELECT string_agg(id, ', ') FROM databases))`)
	}
	back := func(what, want string) {
		t.Helper()
		if err := restore(send(t, k, file)); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got := all(); got != want {
			t.Errorf("%s: %s", what, got)
		}
	}
	apitest.Exec(t, k, `DELETE FROM database_platforms WHERE id = 'p1'`, `UPDATE database_grants SET databases = 9`)
	back("one that was deleted", "p1 k1 One, p2 k2 Two | p1 small, p2 small | p1 5, p2 1")
	apitest.Exec(t, k, `DELETE FROM database_platforms WHERE id = 'p1'`, `DELETE FROM kubernetes_clusters WHERE id = 'k1'`)
	back("without its cluster", "p2 k2 Two | p2 small | p2 1")

	// The cluster is another platform by now, with a database that the file does not know.
	apitest.Exec(t, k, `DELETE FROM database_platforms`, platform("p3", "k2", "Two"), `INSERT INTO database_sizes VALUES ('p3', 'large', 4, 4096)`,
		`INSERT INTO databases (id, vdc_id, tenant_id, platform_id, cluster_id, namespace, name, object, image, size, vcpus, memory_mb, storage_gb, storage_class, instances, created_at)
			VALUES ('d', 'v', 'default', 'p3', 'k2', 'pxc-db-x', 'shop', 'db-x', 'x', 'large', 4, 4096, 10, 'x', 1, now())`)
	back("a newer platform with a database", "p3 k2 Two | p3 large | d")
}

// Restored plans copy and delete nothing until a person turns them on, and a copy
// that the database does not know is none.
func TestPlansRest(t *testing.T) {
	k := apitest.New(t)
	apitest.Connect(t, k, "a", "https://a.example.test:8006", "x")
	apitest.Connect(t, k, "b", "https://b.example.test:8006", "x")
	apitest.Exec(t, k,
		`INSERT INTO replication_plans (id, tenant_id, name, source_id, source_storage, target_id, target_node, target_storage, fetch_storage, first_number, limit_minutes, schedule, leaving, next_at, created_at, updated_at)
			VALUES ('rp', 'default', 'x', 'a', 's', 'b', 'n', 's', 's', 900, 60, '{"every":60}', true, now(), now(), now())`,
		`INSERT INTO replication_runs (id, plan_id, vmid, status, created_at) VALUES ('known', 'rp', 100, 'done', now()), ('lost', 'rp', 101, 'done', now())`,
		`INSERT INTO replication_guests (plan_id, vmid, source_id, target_id, kind, name, state, since, copy_id) VALUES ('rp', 100, 'a', 'b', 'qemu', 'x', 'leaving', now(), 'known'), ('rp', 101, 'a', 'b', 'qemu', 'y', 'moved', now(), 'lost')`,
		`INSERT INTO site_plans (id, tenant_id, name, source_id, target_id, groups, networks, settle, shutdown, created_at, updated_at) VALUES ('sp', 'default', 'x', 'a', 'b', '[{"name":"g","wait":0,"guests":[100]}]', '[]', 60, 60, now(), now())`,
		`INSERT INTO drill_plans (id, name, connection_id, storage, node, target_storage, guests, first_number, settle, schedule, next_at, created_at, updated_at) VALUES ('dp', 'x', 'a', 's', 'n', 's', '{100,101}', 900, 60, '{"every":60}', now(), now(), now())`)
	c := apitest.Call(t, k, `{"passphrase": "`+pass+`"}`)
	if err := export(c); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, `DELETE FROM replication_runs WHERE id = 'lost'`, `UPDATE drill_plans SET guests = NULL`)
	if err := restore(send(t, k, c.W.(*httptest.ResponseRecorder).Body.Bytes())); err != nil {
		t.Fatal(err)
	}
	for sql, want := range map[string]string{
		`SELECT concat_ws(' ', enabled, leaving, next_at) FROM replication_plans`:                             "f f",
		`SELECT string_agg(concat_ws(' ', vmid, state, copy_id), ', ' ORDER BY vmid) FROM replication_guests`: "100 copying known, 101 moved",
		`SELECT groups->0->>'name' FROM site_plans`:                                                           "g",
		`SELECT concat_ws(' ', enabled, next_at, guests::text) FROM drill_plans`:                              "f {100,101}",
	} {
		if got := one[string](t, k, sql); got != want {
			t.Errorf("%s: %q, not %q", sql, got, want)
		}
	}
}

// A file from before a permission, or from Node, does not have it. The roles of
// the program get it back at once, and not only at the next start. Roles that
// people made are as they are in the file.
func TestOlderFile(t *testing.T) {
	k := apitest.New(t)
	start := func() {
		t.Helper()
		if err := seed.Run(t.Context(), k.DB); err != nil {
			t.Fatal(err)
		}
	}
	const (
		// The role that the file lacks is made anew. The others keep their time.
		roles = `SELECT string_agg(concat_ws(' ', id, name, description, is_system, CASE WHEN id <> 'role_tenant_operator' THEN updated_at END), ', ' ORDER BY id) FROM rbac_roles`
		all   = `SELECT string_agg(role_id || ' ' || permission_id, ', ' ORDER BY role_id, permission_id) FROM rbac_role_permissions`
	)
	start()
	apitest.Exec(t, k,
		`INSERT INTO rbac_roles (id, name, tenant_id, created_at, updated_at) VALUES ('copy', 'Our administrators', 'default', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'copy', permission_id FROM rbac_role_permissions WHERE role_id = 'role_tenant_admin' AND permission_id NOT LIKE 'costs.%'`)
	want, wantRoles := one[string](t, k, all), one[string](t, k, roles)

	// The viewer once had a right that was taken off since.
	apitest.Exec(t, k,
		`DELETE FROM rbac_role_permissions WHERE role_id <> 'copy' AND (permission_id LIKE 'costs.%' OR permission_id = 'vm.walls')`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('role_tenant_viewer', 'vm.delete')`,
		`DELETE FROM rbac_roles WHERE id = 'role_tenant_operator'`)
	c := apitest.Call(t, k, `{"passphrase": "`+pass+`"}`)
	if err := export(c); err != nil {
		t.Fatal(err)
	}
	start()
	if err := restore(send(t, k, c.W.(*httptest.ResponseRecorder).Body.Bytes())); err != nil {
		t.Fatal(err)
	}
	if got := one[string](t, k, all); got != want {
		t.Errorf("the roles have\n%s\nwant\n%s", got, want)
	}
	if got := one[string](t, k, roles); got != wantRoles {
		t.Errorf("the roles are\n%s\nwant\n%s", got, wantRoles)
	}
}

// Without roles in the file, nothing happens to those that are there.
func TestFileWithoutRoles(t *testing.T) {
	k := apitest.New(t)
	if err := restore(send(t, k, sealed(t, map[string]any{"settings": []any{}}))); err != nil {
		t.Fatal(err)
	}
	if n := one[int](t, k, `SELECT count(*) FROM rbac_roles`); n != 1 {
		t.Errorf("%d roles, want the one that was there", n)
	}
}

func walkText(v any) string {
	var out strings.Builder
	walk(v, func(text string) string { out.WriteString(text + "\n"); return text })
	return out.String()
}

// Without a super admin the first visitor could set the server up as his.
func TestNobodyInCharge(t *testing.T) {
	k := apitest.New(t)
	for _, tables := range []map[string]any{
		{"users": []any{}},
		{"rbac_user_roles": []any{}},
		{"users": []any{map[string]any{"id": "root", "email": "x", "enabled": false, "created_at": "2025-01-01", "updated_at": "2025-01-01"}}},
	} {
		if err := restore(send(t, k, sealed(t, tables))); code(err) != "invalid-file" {
			t.Errorf("%v: %v", tables, err)
		}
	}
	if n := one[int](t, k, `SELECT count(*) FROM users u JOIN rbac_user_roles r ON r.user_id = u.id WHERE u.enabled`); n != 1 {
		t.Errorf("%d administrators", n)
	}
}

// A change on its way comes before the restore, not in the middle of it.
func TestRestoreWaits(t *testing.T) {
	k := apitest.New(t)
	file := sealed(t, map[string]any{"settings": []any{map[string]any{"key": "a", "tenant_id": "default", "value": 1}}})
	err := apitest.Behind(t, k, []string{`INSERT INTO settings (key, tenant_id, value) VALUES ('a', 'default', '2'), ('b', 'default', '2')`}, func() error { return restore(send(t, k, file)) })
	if err != nil {
		t.Fatal(err)
	}
	if got := one[string](t, k, `SELECT string_agg(key || value, ' ') FROM settings`); got != "a1" {
		t.Errorf("settings: %s", got)
	}
}

func TestLimits(t *testing.T) {
	k := apitest.New(t)
	file := sealed(t, map[string]any{"settings": []any{}})
	was, wasPayload := maxFile, maxPayload
	defer func() { maxFile, maxPayload = was, wasPayload }()
	maxPayload = 10
	if err := restore(send(t, k, file)); code(err) != "invalid-file" {
		t.Errorf("a file that unpacks to too much: %v", err)
	}
	maxFile = 10
	err := restore(send(t, k, file))
	var r *api.Refusal
	if !errors.As(err, &r) || r.Status != http.StatusRequestEntityTooLarge || code(err) != "file-too-large" {
		t.Errorf("a large file: %v", err)
	}
	maxFile = was
	c := send(t, k, file)
	c.R.Body = http.MaxBytesReader(c.W, c.R.Body, 200)
	if err := restore(c); code(err) != "file-too-large" {
		t.Errorf("a large request: %v", err)
	}
	c = send(t, k, file)
	c.R.Body = io.NopCloser(io.LimitReader(c.R.Body, 200))
	if err := restore(c); code(err) != "missing-file" {
		t.Errorf("a request that was cut: %v", err)
	}
}

func TestForgedEffort(t *testing.T) {
	for _, how := range []string{`"N": 1048576, "r": 16, "p": 1`, `"N": 1024, "r": 0, "p": 1`, `"N": 1024, "r": 8, "p": 0`, `"N": 0, "r": 8, "p": 1`, `"N": -2, "r": 8, "p": 1`, `"N": 1, "r": 8, "p": 1`} {
		if _, err := open([]byte(`{"format": "proxcenter-config-backup", "version": 1, "kdf": {"name": "scrypt", "salt": "AAAA", `+how+`}, "iv": "AAAA", "tag": "AAAA", "data": "AAAA"}`), pass); !errors.Is(err, errInvalid) {
			t.Errorf("%s: %v", how, err)
		}
	}
}

func TestOrder(t *testing.T) {
	parents := map[string][]string{"a": {"c", "x"}, "b": {"b", "a"}, "c": {"b"}}
	if got := ordered([]string{"a", "b", "c", "d"}, parents); !slices.Equal(got, []string{"b", "c", "a", "d"}) {
		t.Errorf("%q", got) // a loop ends somewhere
	}
	for text, want := range map[string]string{"YQ==": "a", "YQ": "a", "YWI=": "ab", "YWJj": "abc", "YWJjZ": "abc", "": "", "/w==": "\uFFFD"} {
		if got := unpad(text); got != want {
			t.Errorf("%q: %q", text, got)
		}
	}
}
