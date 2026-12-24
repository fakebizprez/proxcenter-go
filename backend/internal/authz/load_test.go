package authz

import (
	"context"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/internal/pgtest"
)

func TestLoad(t *testing.T) {
	ctx, db, now := context.Background(), pgtest.New(t), time.Now()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
	}
	exec(`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t1','t1','One','msp',now(),now()),('t2','t2','Two','msp',now(),now()) ON CONFLICT DO NOTHING`)
	exec(`INSERT INTO rbac_permissions (id, name, category) VALUES ('p-view','vm.view','vm'),('p-start','vm.start','vm'),('p-k8s','k8s.view','k8s')
	      ON CONFLICT (name) DO NOTHING`)
	user := func(id string) {
		exec(`INSERT INTO users (id, email, created_at, updated_at) VALUES ($1, $1 || '@example.test', now(), now())`, id)
	}
	addRole := func(id string, tenant, audience any, publishAll bool, defaults any) {
		exec(`INSERT INTO rbac_roles (id, name, tenant_id, audience, publish_all, default_scopes, created_at, updated_at) VALUES ($1,$1,$2,$3,$4,$5::text::jsonb,now(),now())`, id, tenant, audience, publishAll, defaults)
		exec(`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT $1, id FROM rbac_permissions WHERE name IN ('vm.view','k8s.view')`, id)
	}
	n := 0
	assign := func(user, role, scopeType string, target any, tenant string, expires any) {
		n++
		exec(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at, expires_at) VALUES ('a' || $1::int, $2,$3,$4,$5,$6,now(),$7)`, n, user, role, scopeType, target, tenant, expires)
	}

	addRole("shared", nil, nil, false, nil)
	addRole("tagged", nil, nil, false, `[{"scopeType":"tag","scopeTarget":"db"}]`)
	addRole("broken", nil, nil, false, `[{"scopeTarget":"db"}]`)
	addRole("private", "t2", nil, false, nil)
	addRole("provider", "default", "provider", false, nil)
	addRole("everyone", "default", "tenant", true, nil)
	addRole("unpublished", "default", "tenant", false, nil)
	addRole("published", "default", "tenant", false, nil)
	exec(`INSERT INTO rbac_role_publications (role_id, tenant_id) VALUES ('published','t1')`)
	exec(`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('role_super_admin','Super',true,now(),now()) ON CONFLICT DO NOTHING`)

	vm := VM("c1", "pve1", "qemu", "1")
	dbVM := vm
	dbVM.Tags = []string{"db"}
	for _, tt := range []struct {
		name, role, scope string
		target            any
		tenant            string
		expires           any
		allowed           []Resource
		refused           []Resource
	}{
		{name: "connection grant", role: "shared", scope: "connection", target: "c1", tenant: "t1", allowed: []Resource{vm}, refused: []Resource{VM("c2", "pve1", "qemu", "1")}},
		{name: "another tenant", role: "shared", scope: "global", tenant: "t2", refused: []Resource{vm}},
		{name: "expired", role: "shared", scope: "global", tenant: "t1", expires: now.UTC().Add(-time.Minute), refused: []Resource{vm}},
		{name: "not yet expired", role: "shared", scope: "global", tenant: "t1", expires: now.UTC().Add(time.Minute), allowed: []Resource{vm}},
		{name: "inherits a tag", role: "tagged", scope: "inherit", tenant: "t1", allowed: []Resource{dbVM}, refused: []Resource{vm}},
		{name: "inherits damaged defaults", role: "broken", scope: "inherit", tenant: "t1", refused: []Resource{vm, dbVM}},
		{name: "role of another tenant", role: "private", scope: "global", tenant: "t1", refused: []Resource{vm}},
		{name: "provider role in a customer tenant", role: "provider", scope: "global", tenant: "t1", refused: []Resource{vm}},
		{name: "role published to all", role: "everyone", scope: "global", tenant: "t1", allowed: []Resource{vm}},
		{name: "role published to this tenant", role: "published", scope: "global", tenant: "t1", allowed: []Resource{vm}},
		{name: "role no longer published", role: "unpublished", scope: "global", tenant: "t1", refused: []Resource{vm}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			user(tt.name)
			assign(tt.name, tt.role, tt.scope, tt.target, tt.tenant, tt.expires)
			g, err := Load(ctx, db, tt.name, "t1", now)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range tt.allowed {
				if !g.Can("vm.view", r) || g.Can("vm.start", r) {
					t.Errorf("wrong access to %+v", r)
				}
			}
			for _, r := range tt.refused {
				if g.Can("vm.view", r) {
					t.Errorf("allowed %+v", r)
				}
			}
		})
	}

	t.Run("super admin in every tenant until it expires", func(t *testing.T) {
		user("root")
		user("former")
		assign("root", "role_super_admin", "global", nil, "default", nil)
		assign("former", "role_super_admin", "global", nil, "t1", now.UTC().Add(-time.Minute))
		if g, err := Load(ctx, db, "root", "t2", now); err != nil || !g.IsSuperAdmin() {
			t.Errorf("super admin refused: %v", err)
		}
		if g, err := Load(ctx, db, "former", "t1", now); err != nil || g.IsSuperAdmin() {
			t.Errorf("expired super admin accepted: %v", err)
		}
	})
	t.Run("direct grant", func(t *testing.T) {
		user("direct")
		exec(`INSERT INTO rbac_user_permissions (id, user_id, permission_id, scope_type, scope_target, tenant_id, granted_at) SELECT 'd1','direct',id,'node','c1:pve1','t1',now() FROM rbac_permissions WHERE name='vm.start'`)
		g, err := Load(ctx, db, "direct", "t1", now)
		if err != nil || !g.Can("vm.start", vm) || g.Can("vm.start", VM("c1", "pve2", "qemu", "1")) {
			t.Errorf("wrong direct grant: %v", err)
		}
	})
	t.Run("failure grants nothing", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if g, err := Load(cancelled, db, "root", "t1", now); err == nil || g.CanGlobally("vm.view") {
			t.Errorf("a failed lookup gave access (%v)", err)
		}
		if _, err := Load(ctx, db, "", "t1", now); err == nil {
			t.Error("an empty user was accepted")
		}
	})
}
