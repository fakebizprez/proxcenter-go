package tenants

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

func TestParseMapping(t *testing.T) {
	for in, want := range map[string]string{
		`null`:              `[]`,
		`"{"`:               `[]`,
		`5`:                 `[]`,
		`{" a ": "viewer"}`: `[{"group":"a","tenantId":"default","vdcId":null,"role":"viewer"}]`,
		`"{\"a\": null}"`:   `[]`,
		`[{"group": 7, "tenantId": "t", "vdcId": "v", "role": "r"}, {"group": "__proto__", "role": "r"}, {"group": "a"}, [], null]`: `[{"group":"7","tenantId":"t","vdcId":"v","role":"r"}]`,
		`[{"group": "a", "tenant": "t", "tenantId": "u", "vdc": "", "vdcId": "v", "role": "r"}]`:                                    `[{"group":"a","tenantId":"t","vdcId":null,"role":"r"}]`,
	} {
		var v any
		if err := json.Unmarshal([]byte(in), &v); err != nil {
			t.Fatal(err)
		}
		if got, _ := json.Marshal(parseMapping(v)); string(got) != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestParseDomains(t *testing.T) {
	in := []any{"@@Acme.Example", "acme.example", "one", "-a.example", "a..b", strings.Repeat("a", 64) + ".example", 5.0, nil, " sub.acme.example "}
	if got := strings.Join(parseDomains(in), " "); got != "acme.example sub.acme.example" {
		t.Errorf("%q", got)
	}
}

// The provider takes a domain away while a tenant saves. The tenant must not
// write the old list back.
func TestDomainsTakenAway(t *testing.T) {
	db, ctx := pgtest.New(t), context.Background()
	for _, q := range []string{
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO oidc_config (id, tenant_id, allowed_domains, created_at, updated_at) VALUES ('acme', 'acme', '["a.example", "b.example"]', now(), now())`,
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	provider, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = provider.Rollback(ctx) }()
	if _, err := provider.Exec(ctx, `UPDATE oidc_config SET allowed_domains = '["a.example"]' WHERE id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	type result struct {
		domains string
		err     error
	}
	done := make(chan result, 1)
	go func() {
		var r result
		r.err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			i, err := lockIdentity(ctx, tx, "acme")
			r.domains = strings.Join(i.Domains, " ")
			return err
		})
		done <- r
	}()
	select {
	case r := <-done:
		t.Fatalf("the tenant did not wait: %+v", r)
	case <-time.After(200 * time.Millisecond):
	}
	if err := provider.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.err != nil || r.domains != "a.example" {
		t.Errorf("%+v", r)
	}
}
