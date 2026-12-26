package invites

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
)

func TestOldInvites(t *testing.T) {
	_, k := stage(t)
	for id, days := range map[string][2]string{
		"open": {"1", ""}, "ran out": {"-29", ""}, "ran out long ago": {"-31", ""}, "ended": {"-40", "-29"}, "ended long ago": {"1", "-31"},
	} {
		end := "NULL"
		if days[1] != "" {
			end = `now() AT TIME ZONE 'UTC' + interval '` + days[1] + ` days'`
		}
		apitest.Exec(t, k, fmt.Sprintf(`INSERT INTO invites (id, tenant_id, email, role_id, role_name, role_print, scope_type, inviter_id, inviter_email, inviter_tenant, created_at, expires_at, ended_at)
			VALUES ('%s', 'acme', '%[1]s', 'r', 'r', '', 'inherit', 'boss', '', 'acme', now(), now() AT TIME ZONE 'UTC' + interval '%s days', %s)`, id, days[0], end))
	}
	apitest.Exec(t, k, `INSERT INTO password_resets (user_id, token_hash, password_print, created_at, expires_at) VALUES
		('boss', 'a', '', now(), now() AT TIME ZONE 'UTC' + interval '1 minute'), ('carl', 'b', '', now(), now() AT TIME ZONE 'UTC' - interval '1 minute')`,
		`INSERT INTO own_passwords (user_id, password_print, set_at, mailed) VALUES ('carl', 'x', '2020-01-01', false)`)
	left := func() string {
		return one[string](t, k, `SELECT (SELECT string_agg(id, ', ' ORDER BY id) FROM invites) || '; ' || (SELECT string_agg(user_id, ', ' ORDER BY user_id) FROM password_resets) || '; ' || (SELECT count(*) FROM own_passwords)`)
	}
	all := left()

	other := lease.New(k.DB, func(string) string { return "" }, leaseName, time.Minute)
	if held, err := other.Take(t.Context()); err != nil || !held {
		t.Fatal(held, err)
	}
	if err := sweep(t.Context(), k, func(context.Context) (bool, error) { return false, nil }); err != nil || left() != all {
		t.Errorf("without the lease: %s, %v", left(), err)
	}
	if err := sweep(t.Context(), k, other.Take); err != nil || left() != "ended, open, ran out; boss; 1" {
		t.Errorf("with it: %s, %v", left(), err)
	}
}
