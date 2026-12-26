package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

var ctx = context.Background()

func ptr[T any](v T) *T { return &v }

// refused checks the status and text of a refusal. Status 0 means allowed.
func refused(t *testing.T, err error, status int, message string) {
	t.Helper()
	if status == 0 {
		if err != nil {
			t.Fatalf("refused: %v", err)
		}
		return
	}
	var r *Refusal
	if !errors.As(err, &r) {
		t.Fatalf("got %v, want a refusal with status %d", err, status)
	}
	if r.Status != status || !strings.Contains(r.Message, message) {
		t.Fatalf("got %d %q, want %d %q", r.Status, r.Message, status, message)
	}
}

func must(t *testing.T, db *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := db.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("%v\n%s", err, sql)
	}
}

func count(t *testing.T, db *pgxpool.Pool, sql string, args ...any) (n int) {
	t.Helper()
	if err := db.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// seed makes a provider with clusters c1, c2 and Backup Server pbs1, an MSP
// tenant with its own cluster, an IaaS tenant with vDCs on c1 and c2, and an
// IaaS tenant without any.
func seed(t *testing.T) (*Store, *pgxpool.Pool) {
	t.Helper()
	db := pgtest.New(t)
	must(t, db, `
		INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES
			('default', 'default', 'Provider', NULL, now(), now()), ('msp', 'msp', 'Msp', 'msp', now(), now()),
			('acme', 'acme', 'Acme', 'iaas', now(), now()), ('none', 'none', 'None', 'iaas', now(), now()) ON CONFLICT DO NOTHING;
		INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES
			('c1', 'default', 'alpha', 'pve', 'https://c1', 'x', now()), ('c2', 'default', 'beta', 'pve', 'https://c2', 'x', now()),
			('c3', 'default', 'gamma', 'pve', 'https://c3', 'x', now()), ('pbs1', 'default', 'backup', 'pbs', 'https://p1', 'x', now()),
			('m1', 'msp', 'delta', 'pve', 'https://m1', 'x', now());
		INSERT INTO provider_connections (connection_id) VALUES ('c1'), ('c2'), ('c3') ON CONFLICT DO NOTHING;
		INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, primary_storage, enabled) VALUES
			('v1', 'acme', 'c1', 'v1', 'v1', 'pool-1', 'local-zfs', true), ('v2', 'acme', 'c2', 'v2', 'v2', 'pool-2', NULL, true),
			('v3', 'acme', 'c3', 'v3', 'v3', 'pool-3', 'local', false);
		INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n1', 'v1', 'pve1'), ('n2', 'v1', 'pve2'), ('n3', 'v2', 'pve9');
		INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ('s1', 'v1', 'pbs-acme');
		INSERT INTO vdc_iso_libraries (id, vdc_id, storage_id, allow_uploads) VALUES ('l1', 'v1', 'iso-ro', false), ('l2', 'v1', 'iso-rw', true);
		INSERT INTO storage_policies (id, connection_id, name, storage_id, iops_rd) VALUES ('p1', 'c1', 'Gold', 'ceph-gold', 500);
		INSERT INTO vdc_storage_policies (id, vdc_id, policy_id) VALUES ('vp1', 'v1', 'p1');
		INSERT INTO vdc_vnets (id, vdc_id, pve_name, vxlan_tag) VALUES ('vn1', 'v1', 'net1', 10);
		INSERT INTO vdc_shared_bridges (id, vdc_id, bridge) VALUES ('b1', 'v1', 'vmbr5');
		INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('ns1', 'v1', 'pbs1', 'ds', 'acme')`)
	return New(db), db
}

func addUser(t *testing.T, db *pgxpool.Pool, id string, defaultTenant string, others ...string) {
	t.Helper()
	must(t, db, `INSERT INTO users (id, email, name, created_at, updated_at) VALUES ($1, $1 || '@example.test', $1, now(), now())`, id)
	if defaultTenant != "" {
		must(t, db, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, $2, true, now())`, id, defaultTenant)
	}
	for _, other := range others {
		must(t, db, `INSERT INTO user_tenants (user_id, tenant_id, joined_at) VALUES ($1, $2, now())`, id, other)
	}
}

func assign(t *testing.T, db *pgxpool.Pool, user, role, tenantID string, expires any) {
	t.Helper()
	must(t, db, `INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ($1, $1, now(), now()) ON CONFLICT DO NOTHING`, role)
	must(t, db, `INSERT INTO rbac_user_roles (id, user_id, role_id, tenant_id, granted_at, expires_at) VALUES ($1 || $2 || $3, $1, $2, $3, now(), $4)`, user, role, tenantID, expires)
}

func TestScope(t *testing.T) {
	s, db := seed(t)
	infra := func(tenantID, vdc string) Infra {
		t.Helper()
		i, err := s.Infra(ctx, tenantID, vdc)
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	if i := infra("default", "v1"); i.Kind != Provider {
		t.Errorf("provider: %+v", i)
	}
	if i := infra("msp", ""); i.Kind != MSP || !reflect.DeepEqual(i.Owned.Sorted(), []string{"m1"}) {
		t.Errorf("msp: %+v", i)
	}
	i := infra("acme", "")
	if ids, all := i.Connections(); i.Kind != IaaS || all || !reflect.DeepEqual(ids.Sorted(), []string{"c1", "c2"}) {
		t.Errorf("a disabled vDC must not count: %v %v", ids, all)
	}
	c := i.VDC.On("c1")
	for name, got := range map[string]struct {
		set  Set
		want string
	}{
		"nodes": {c.Nodes, "pve1 pve2"}, "pools": {c.Pools, "pool-1"}, "networks": {c.VNets, "net1"}, "bridges": {c.SharedBridges, "vmbr5"},
		"storages": {c.Storages, "ceph-gold iso-ro iso-rw local-zfs pbs-acme"}, "writable": {c.Writable, "ceph-gold local-zfs pbs-acme"},
		"libraries": {c.Libraries, "iso-ro iso-rw"}, "upload libraries": {c.UploadLibraries, "iso-rw"}, "namespaces": {c.Namespaces, "acme"},
		"staging for the provider": {c.Staging(true), "ceph-gold iso-ro iso-rw local-zfs pbs-acme"},
		"staging for the tenant":   {c.Staging(false), "ceph-gold iso-rw local-zfs pbs-acme"},
	} {
		if s := strings.Join(got.set.Sorted(), " "); s != got.want {
			t.Errorf("%s: %q, want %q", name, s, got.want)
		}
	}
	if want := (StoragePolicy{ID: "p1", Name: "Gold", IOPSRd: ptr(500)}); !reflect.DeepEqual(c.Policies["ceph-gold"], want) {
		t.Errorf("policy: %+v", c.Policies)
	}
	if !c.LibraryOnly("iso-ro") || c.LibraryOnly("local-zfs") || c.LibraryOnly("nope") {
		t.Error("library only")
	}
	allowed, all, err := i.CheckBackupServer("pbs1")
	if err != nil || all || !reflect.DeepEqual(allowed, []Namespace{{"ds", "acme"}}) {
		t.Errorf("backup server: %v %v %v", allowed, all, err)
	}

	// The chosen vDC narrows; one that is foreign, disabled or unknown does not.
	if ids, _ := infra("acme", "v2").Connections(); !reflect.DeepEqual(ids.Sorted(), []string{"c2"}) {
		t.Errorf("chosen: %v", ids)
	}
	for _, vdc := range []string{"v3", "junk"} {
		if ids, _ := infra("acme", vdc).Connections(); len(ids) != 2 {
			t.Errorf("%s: %v", vdc, ids)
		}
	}
	// No vDC, or no such tenant: nothing.
	for _, id := range []string{"none", "ghost"} {
		i := infra(id, "v1")
		if ids, all := i.Connections(); i.Kind != IaaS || all || len(ids) != 0 {
			t.Errorf("%s: %v %v", id, ids, all)
		}
	}
	if _, err := s.Infra(ctx, "", ""); err == nil {
		t.Error("an empty tenant was accepted")
	}

	for id, want := range map[string]string{"default": "c1 c2 c3 m1 pbs1", "msp": "m1", "acme": "c1 c2 pbs1", "none": ""} {
		ids, err := s.ConnectionIDs(ctx, id)
		if err != nil || strings.Join(ids.Sorted(), " ") != want {
			t.Errorf("connections of %s: %v %v", id, ids.Sorted(), err)
		}
	}
	refused(t, s.CheckConnection(ctx, "acme", "pbs1"), 0, "")
	refused(t, s.CheckConnection(ctx, "acme", "c3"), 404, "Connection not found")

	// A lookup that fails must not look like an answer.
	db.Close()
	for _, id := range []string{"acme", "msp"} {
		if i, err := s.Infra(ctx, id, ""); err == nil || i.Kind != "" {
			t.Errorf("%s without a database: %+v %v", id, i, err)
		}
		if ids, err := s.ConnectionIDs(ctx, id); err == nil || ids != nil {
			t.Errorf("%s without a database: %v %v", id, ids, err)
		}
	}
	refused(t, s.CheckGuests(ctx, &cluster{}, "acme", GuestCheck{Connection: "c1", Type: "qemu", Node: "pve1", VMIDs: []string{"100"}}), 503, "Unable to verify guest vDC scope")
	refused(t, s.DenyIaaS(ctx, Caller{Tenant: "msp", Token: true}), 404, "Not found")
}

func TestGuards(t *testing.T) {
	s, db := seed(t)
	addUser(t, db, "pat", "default")
	addUser(t, db, "mia", "msp")
	addUser(t, db, "ida", "acme")
	addUser(t, db, "root", "")
	assign(t, db, "root", authz.SuperAdminRole, "default", nil)
	addUser(t, db, "old", "")
	assign(t, db, "old", authz.SuperAdminRole, "default", now().Add(-time.Minute))

	const provider = "This operation is only available from the provider tenant"
	for _, tt := range []struct {
		name             string
		c                Caller
		tenant, prov, ia int
	}{
		{"nobody", Caller{}, 401, 401, 401},
		{"provider user", Caller{UserID: "pat", Tenant: "default"}, 0, 0, 0},
		{"provider token", Caller{Tenant: "default", Token: true}, 0, 0, 0},
		{"super admin anywhere", Caller{UserID: "root", Tenant: "msp"}, 0, 403, 0},
		{"super admin", Caller{UserID: "root", Tenant: "default"}, 0, 0, 0},
		{"expired super admin", Caller{UserID: "old", Tenant: "default"}, 500, 403, 404},
		{"msp user", Caller{UserID: "mia", Tenant: "msp"}, 0, 403, 0},
		{"msp token", Caller{Tenant: "msp", Token: true}, 0, 403, 0},
		{"iaas user", Caller{UserID: "ida", Tenant: "acme"}, 0, 403, 404},
		{"iaas token", Caller{Tenant: "acme", Token: true}, 0, 403, 404},
		{"no longer a member", Caller{UserID: "ida", Tenant: "default"}, 500, 403, 404},
		{"no user", Caller{Tenant: "default"}, 500, 403, 404},
		{"token without a tenant", Caller{Token: true}, 500, 403, 404},
		{"user without a tenant", Caller{UserID: "pat"}, 500, 403, 404},
	} {
		t.Run(tt.name, func(t *testing.T) {
			message := map[int]string{401: "Not authenticated", 403: provider, 404: "Not found", 500: "Tenant not available for this session"}
			refused(t, s.CheckTenant(ctx, tt.c), tt.tenant, message[tt.tenant])
			refused(t, s.RequireProvider(ctx, tt.c), tt.prov, message[tt.prov])
			refused(t, s.DenyIaaS(ctx, tt.c), tt.ia, message[tt.ia])
		})
	}

	var g authz.Grants
	g.Add(authz.Scope{Type: authz.ScopeConnection, Target: "c1"}, "admin.settings")
	pat := Caller{UserID: "pat", Tenant: "default"}
	refused(t, s.RequireProviderAdmin(ctx, pat, g, "admin.settings"), 403, "Permission denied: admin.settings")
	g.Add(authz.Scope{Type: authz.ScopeGlobal}, "admin.settings")
	refused(t, s.RequireProviderAdmin(ctx, pat, g, "admin.settings"), 0, "")
	refused(t, s.RequireProviderAdmin(ctx, Caller{UserID: "ida", Tenant: "acme"}, g, "admin.settings"), 403, provider)

	must(t, db, `UPDATE tenants SET enabled = false WHERE id = 'msp'`)
	mia := Caller{UserID: "mia", Tenant: "msp"}
	refused(t, s.DenyIaaS(ctx, mia), 404, "Not found")
	refused(t, s.CheckTenant(ctx, mia), 500, "Tenant not available for this session")

	db.Close()
	refused(t, s.DenyIaaS(ctx, pat), 404, "Not found")
	var r *Refusal
	if err := s.RequireProvider(ctx, pat); err == nil || errors.As(err, &r) {
		t.Errorf("without a database: %v", err)
	}
	if err := s.CheckTenant(ctx, pat); err == nil {
		t.Error("passed without a database")
	}
}

func TestTenants(t *testing.T) {
	s, db := seed(t)
	addUser(t, db, "root", "default")
	assign(t, db, "root", authz.SuperAdminRole, "default", nil)
	assign(t, db, "root", authz.SuperAdminRole, "msp", nil) // twice, one membership
	addUser(t, db, "ann", "", "acme", "msp")

	made, err := s.Create(ctx, Draft{Slug: "zed", Name: "Zed", VMIDs: &VMIDRange{200, 300}})
	if err != nil {
		t.Fatal(err)
	}
	if *made.OperatingModel != "iaas" || !made.Enabled || !made.BuiltInCatalog || made.Description != nil || *made.VMIDRangeStart != 200 {
		t.Errorf("created %+v", made)
	}
	if yes, err := s.HasAccess(ctx, "root", made.ID); !yes || err != nil || count(t, db, `SELECT count(*) FROM user_tenants WHERE tenant_id = $1 AND user_id = 'root' AND NOT is_default`, made.ID) != 1 {
		t.Error("the super admin is not a member of the new tenant")
	}
	_, err = s.Create(ctx, Draft{Slug: "zed", Name: "Again"})
	refused(t, err, 409, "A tenant with this slug already exists")

	must(t, db, `UPDATE tenants SET settings = '{"b": 1}', created_at = '2026-01-02 03:04:05.6' WHERE id = $1`, made.ID)
	got, err := s.Get(ctx, made.ID)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(got)
	if err != nil || !strings.Contains(string(body), `"settings":{"b":1},"createdBy":null,"createdAt":"2026-01-02T03:04:05.600Z"`) {
		t.Errorf("%s %v", body, err)
	}
	must(t, db, `UPDATE tenants SET settings = '[1]' WHERE id = $1`, made.ID)
	if got, _ = s.Get(ctx, made.ID); got.Settings != nil {
		t.Errorf("settings that are not an object: %s", got.Settings)
	}
	if _, err := s.Get(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if _, err := s.Update(ctx, "ghost", Change{}); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	_, err = s.Update(ctx, made.ID, Change{Slug: ptr("acme")})
	refused(t, err, 409, "A tenant with this slug already exists")
	if got, err = s.Update(ctx, made.ID, Change{Name: ptr("Zeta"), APISelfService: ptr(true)}); err != nil || got.Name != "Zeta" || !got.APISelfService || *got.VMIDRangeEnd != 300 || got.Slug != "zed" {
		t.Errorf("%+v %v", got, err)
	}
	if got, err = s.Update(ctx, made.ID, Change{SetVMIDs: true}); err != nil || got.VMIDRangeStart != nil || got.VMIDRangeEnd != nil {
		t.Errorf("%+v %v", got, err)
	}

	names := func(userID string) string {
		t.Helper()
		found, err := s.ForUser(ctx, userID)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, x := range found {
			out = append(out, x.Name)
		}
		return strings.Join(out, " ")
	}
	if got := names("root"); got != "Provider Acme Msp None Zeta" {
		t.Error(got)
	}
	must(t, db, `UPDATE user_tenants SET is_default = true WHERE user_id = 'ann' AND tenant_id = 'msp'`)
	if got := names("ann"); got != "Msp Acme" {
		t.Error(got)
	}
	if id, err := s.DefaultFor(ctx, "ann"); id != "msp" || err != nil {
		t.Error(id, err)
	}
	if id, err := s.DefaultFor(ctx, "nobody"); id != "default" || err != nil {
		t.Error(id, err)
	}
	if all, err := s.List(ctx); err != nil || len(all) != 5 {
		t.Error(all, err)
	}

	// Whether a tenant sees its costs, which begins with a month.
	shown := func(sql string, args ...any) string {
		t.Helper()
		must(t, db, `DELETE FROM tenant_cost_settings`)
		must(t, db, `INSERT INTO tenant_cost_settings (tenant_id, shown, since, updated_at, updated_by) VALUES ('acme', `+sql+`, now(), 'root')`, args...)
		found, err := s.ForUser(ctx, "ann")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, x := range found {
			if x.CostsShown {
				out = append(out, x.ID)
			}
		}
		return strings.Join(out, " ")
	}
	month := time.Now().UTC()
	first := time.Date(month.Year(), month.Month(), 1, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct{ sql, since, want string }{
		{`true, $1`, first.Format("2006-01"), "acme"}, {`true, $1`, "2020-01", "acme"}, {`false, $1`, "2020-01", ""}, {`true, $1`, first.AddDate(0, 1, 0).Format("2006-01"), ""},
	} {
		if got := shown(tt.sql, tt.since); got != tt.want {
			t.Errorf("%s from %s: %q see their costs", tt.sql, tt.since, got)
		}
	}
	if body, err := json.Marshal(made); err != nil || strings.Contains(string(body), "costs") { // the recordings of Node have no such field
		t.Errorf("%s %v", body, err)
	}

	// Disabling signs out only those who work there.
	session := func(id, user string) {
		must(t, db, `INSERT INTO sessions (id, user_id, created_at, last_seen_at) VALUES ($1, $2, now(), now())`, id, user)
	}
	session("s-ann", "ann")
	session("s-root", "root")
	if _, err := s.Update(ctx, "msp", Change{Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM sessions WHERE revoked_at IS NOT NULL AND id = 's-ann'`); n != 1 || count(t, db, `SELECT count(*) FROM sessions WHERE revoked_at IS NULL`) != 1 {
		t.Error("the wrong sessions were ended")
	}
	if got := names("ann"); got != "Acme" {
		t.Errorf("a disabled tenant is listed: %s", got)
	}

	assign(t, db, "ann", "viewer", made.ID, nil)
	if gone, err := s.Delete(ctx, "default"); gone || err != nil {
		t.Error("the provider was deleted", err)
	}
	if gone, err := s.Delete(ctx, made.ID); !gone || err != nil || count(t, db, `SELECT count(*) FROM rbac_user_roles WHERE tenant_id = $1`, made.ID) != 0 {
		t.Error(gone, err)
	}
	if gone, err := s.Delete(ctx, made.ID); gone || err != nil {
		t.Error(gone, err)
	}
	// Its vDCs keep a tenant in place, with its role assignments.
	assign(t, db, "ann", "viewer", "acme", nil)
	if gone, err := s.Delete(ctx, "acme"); gone || err == nil || count(t, db, `SELECT count(*) FROM rbac_user_roles WHERE tenant_id = 'acme'`) != 1 {
		t.Error(gone, err)
	}
}

// The order is the one Node's localeCompare gives.
func TestNameOrder(t *testing.T) {
	db := pgtest.New(t)
	rows, err := db.Query(ctx, `SELECT string_agg(x, '|' ORDER BY x COLLATE "und-x-icu") FROM unnest($1::text[]) x`,
		[]string{"zeta", "Acme", "acme", "Éclair", "eclair", "_x", "10", "9", "Zed", "a-b", "ab"})
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got string
	for rows.Next() {
		if err := rows.Scan(&got); err != nil {
			t.Fatal(err)
		}
	}
	if want := "_x|10|9|a-b|ab|acme|Acme|eclair|Éclair|Zed|zeta"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

func TestMembers(t *testing.T) {
	s, db := seed(t)
	addUser(t, db, "new", "")
	addUser(t, db, "prov", "default")
	addUser(t, db, "msp-user", "msp")
	addUser(t, db, "root", "default")
	assign(t, db, "root", authz.SuperAdminRole, "default", nil)

	isDefault := func(user, tenantID string) bool {
		t.Helper()
		id, err := s.DefaultFor(ctx, user)
		if err != nil {
			t.Fatal(err)
		}
		return id == tenantID
	}
	for _, tt := range []struct {
		user        string
		makeDefault bool
		want        string
	}{
		{"new", false, "acme"}, {"prov", false, "acme"}, {"msp-user", false, "msp"}, {"root", false, "default"},
		{"msp-user", true, "acme"}, // promotes the membership it has
	} {
		if err := s.AddMember(ctx, tt.user, "acme", tt.makeDefault); err != nil {
			t.Fatal(err)
		}
		if !isDefault(tt.user, tt.want) || count(t, db, `SELECT count(*) FROM user_tenants WHERE user_id = $1 AND is_default`, tt.user) != 1 {
			t.Errorf("%+v: wrong default", tt)
		}
	}

	assign(t, db, "prov", "viewer", "acme", nil)
	assign(t, db, "prov", "gone", "acme", now().Add(-time.Minute))
	assign(t, db, "prov", "elsewhere", "default", nil)
	addUser(t, db, "robot", "acme")
	must(t, db, `UPDATE users SET service_account = true WHERE id = 'robot'`)
	members, err := s.Members(ctx, "acme")
	if err != nil || len(members) != 4 {
		t.Fatalf("%+v %v", members, err)
	}
	for _, m := range members {
		want := []MemberRole{}
		if m.ID == "prov" {
			want = []MemberRole{{ID: "viewer", Name: "viewer"}}
		}
		if !reflect.DeepEqual(m.Roles, want) || m.IsSuperAdmin != (m.ID == "root") {
			t.Errorf("%+v", m)
		}
	}

	refused(t, s.RemoveMember(ctx, "prov", "none"), 404, "User is not a member of this tenant")
	refused(t, s.RemoveMember(ctx, "root", "acme"), 403, "Super admins are members of every tenant by design and cannot be removed")
	refused(t, s.RemoveMember(ctx, "new", "acme"), 409, "Cannot remove the user's last tenant membership")
	if err := s.RemoveMember(ctx, "prov", "acme"); err != nil {
		t.Fatal(err)
	}
	if !isDefault("prov", "default") || count(t, db, `SELECT count(*) FROM user_tenants WHERE user_id = 'prov' AND is_default`) != 1 {
		t.Error("the other membership did not become the default")
	}
	if n := count(t, db, `SELECT count(*) FROM rbac_user_roles WHERE user_id = 'prov'`); n != 1 {
		t.Errorf("%d roles left, want the one of the other tenant", n)
	}
	w := httptest.NewRecorder()
	var r *Refusal
	if errors.As(s.RemoveMember(ctx, "new", "acme"), &r) {
		r.Write(w)
	}
	if w.Code != http.StatusConflict || w.Body.String() != `{"error":"Cannot remove the user's last tenant membership","code":"LAST_TENANT"}` {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestChosen(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if Chosen(r) != "" {
		t.Error("no cookie")
	}
	r.Header.Set("Cookie", "a=b; pc_vdc_context=v%201")
	if got := Chosen(r); got != "v 1" {
		t.Error(got)
	}
}
