package tenants

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

func TestAssignable(t *testing.T) {
	for _, tt := range []struct {
		audience, tenant       string
		global, own, published bool
		want                   bool
	}{
		{"", "acme", true, false, false, true}, {"", "acme", false, true, false, true}, {"", "acme", false, false, true, false},
		{"provider", "default", false, false, false, true}, {"provider", "acme", false, false, true, false},
		{"tenant", "acme", false, false, true, true}, {"tenant", "acme", false, false, false, false}, {"tenant", "default", false, true, true, false},
		{"service_desk", "acme", false, false, true, false},
	} {
		if got := assignable(tt.audience, tt.tenant, tt.global, tt.own, tt.published); got != tt.want {
			t.Errorf("%+v: %v", tt, got)
		}
	}
}

func TestChanged(t *testing.T) {
	c, ok := changed(loose.Object{"name": "x", "slug": nil, "enabled": false, "apiSelfService": "yes"})
	if !ok || *c.Name != "x" || c.Slug != nil || *c.Enabled || c.APISelfService != nil {
		t.Errorf("%+v %v", c, ok)
	}
	for _, bad := range []loose.Object{{"name": 5.0}, {"enabled": nil}, {"enabled": "no"}} {
		if _, ok := changed(bad); ok {
			t.Errorf("%v passed", bad)
		}
	}
}

// An assignment that ended loses its places, and the account goes back to the
// provider's tenant when nothing else holds it.
func TestServiceDeskEnds(t *testing.T) {
	db, ctx := pgtest.New(t), context.Background()
	for _, q := range []string{
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('globex', 'globex', 'Globex', 'iaas', now(), now())`,
		`INSERT INTO tenants (id, slug, name, created_at, updated_at) VALUES ('default', 'default', 'Default', now(), now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO users (id, email, created_at, updated_at) VALUES ('u', 'u@example.test', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('u', 'default', true, now())`,
		`INSERT INTO rbac_roles (id, name, tenant_id, audience, publish_all, created_at, updated_at) VALUES ('desk', 'Desk', 'default', 'service_desk', true, now(), now())`,
		`INSERT INTO rbac_service_desk_assignments (id, user_id, role_id, granted_at) VALUES ('a', 'u', 'desk', now())`,
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	places := func() (out string) {
		t.Helper()
		if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error { return syncServiceDesk(ctx, tx) }); err != nil {
			t.Fatal(err)
		}
		err := db.QueryRow(ctx, `SELECT (SELECT string_agg(tenant_id || CASE WHEN is_default THEN '*' ELSE '' END, ' ' ORDER BY tenant_id) FROM user_tenants) || ', ' ||
			(SELECT count(*) FROM rbac_user_roles)`).Scan(&out)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := places(); got != "acme* globex, 2" {
		t.Errorf("working: %s", got)
	}
	if got := places(); got != "acme* globex, 2" {
		t.Errorf("a second time: %s", got)
	}
	if _, err := db.Exec(ctx, `UPDATE rbac_service_desk_assignments SET expires_at = now() - interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	if got := places(); got != "default*, 0" {
		t.Errorf("ended: %s", got)
	}
}
