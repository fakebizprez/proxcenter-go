package upkeep

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/secret"
)

func list(t *testing.T, k *api.Kit, sql string) []string {
	t.Helper()
	var out []string
	if err := k.DB.QueryRow(t.Context(), `SELECT coalesce(array_agg(x::text ORDER BY x), '{}') FROM (`+sql+`) q(x)`).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSessions(t *testing.T) {
	k := apitest.New(t)
	for id, row := range map[string]string{
		"live": "u, u, NULL", "revoked": "u, u, u", "unused": "u - interval '13 hours', u - interval '13 hours', NULL",
		"quiet": "u - interval '3 days', u - interval '11 hours', NULL", "old": "u - interval '8 days', u, NULL",
	} {
		apitest.Exec(t, k, `INSERT INTO sessions (id, user_id, created_at, last_seen_at, revoked_at) SELECT '`+id+`', 'root', `+row+` FROM (SELECT now() AT TIME ZONE 'UTC') n(u)`)
	}
	if err := sessions(t.Context(), k); err != nil {
		t.Fatal(err)
	}
	if left := list(t, k, `SELECT id FROM sessions`); !slices.Equal(left, []string{"live", "quiet"}) {
		t.Errorf("left: %v", left)
	}
}

func TestRetention(t *testing.T) {
	k := apitest.New(t)
	mine := true
	r := &retention{kit: k, take: func(context.Context) (bool, error) { return mine, nil }, rows: 2, times: 2}
	fill := func() {
		t.Helper()
		apitest.Exec(t, k, `DELETE FROM audit_logs`,
			`INSERT INTO audit_logs (id, tenant_id, timestamp, action, category, status, source) SELECT 'app' || d, 'default', now() AT TIME ZONE 'UTC' - make_interval(days => d), 'a', 'auth', 'success', 'app' FROM unnest(ARRAY[10, 29, 31, 40, 95]) d`,
			`INSERT INTO audit_logs (id, tenant_id, timestamp, action, category, status, source) SELECT 'orc' || d, 'default', now() AT TIME ZONE 'UTC' - make_interval(days => d), 'a', 'auth', 'success', 'orchestrator' FROM unnest(ARRAY[31, 95]) d`)
	}
	left := func() string {
		t.Helper()
		fill()
		if err := r.pass(t.Context()); err != nil {
			t.Fatal(err)
		}
		return strings.Join(list(t, k, `SELECT id FROM audit_logs WHERE action = 'a'`), " ")
	}
	const all = "app10 app29 app31 app40 app95 orc31 orc95"
	if got := left(); got != all {
		t.Errorf("without a policy: %s", got)
	}
	apitest.Exec(t, k, `INSERT INTO security_policies (id, tenant_id, audit_retention_days, audit_auto_cleanup, updated_at) VALUES ('default', 'default', 90, false, now())
		ON CONFLICT (id) DO UPDATE SET audit_retention_days = 90, audit_auto_cleanup = false`)
	if got := left(); got != all {
		t.Errorf("turned off: %s", got)
	}
	apitest.Exec(t, k, `UPDATE security_policies SET audit_auto_cleanup = true`)
	if got := left(); got != "app10 app29 app31 app40 orc31" {
		t.Errorf("after 90 days: %s", got)
	}
	if rows := list(t, k, `SELECT details::jsonb->>'deleted' FROM audit_logs WHERE action = 'audit_purge' AND tenant_id = 'default' AND user_id IS NULL`); !slices.Equal(rows, []string{"2"}) {
		t.Errorf("the trace: %v", rows)
	}
	mine = false
	if got := left(); got != all {
		t.Errorf("another process has the lease: %s", got)
	}
	mine = true
	// No less than a month, two at once and at most four in a pass.
	apitest.Exec(t, k, `UPDATE security_policies SET audit_retention_days = 1`)
	if got := left(); got != "app10 app29 orc31" && got != "app10 app29 app31" {
		t.Errorf("after a day, in one pass: %s", got)
	}
	r.rows = 100
	apitest.Exec(t, k, `INSERT INTO settings (key, tenant_id, value) VALUES ('syslog_destinations', 'default', '{"version": 1, "destinations": [{"id": "d", "name": "d", "enabled": true, "host": "log", "port": 514, "transport": "udp", "format": "rfc5424"}]}')`)
	if got := left(); got != "app10 app29 orc31 orc95" {
		t.Errorf("nothing sent to syslog yet: %s", got)
	}
	apitest.Exec(t, k, `INSERT INTO settings (key, tenant_id, value) VALUES ('syslog_orchestrator_cursor', 'default', jsonb_build_object('ts', to_char(now() AT TIME ZONE 'UTC' - interval '50 days', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'), 'id', 'x'))`)
	if got := left(); got != "app10 app29 orc31" {
		t.Errorf("rows not sent to syslog yet: %s", got)
	}
}

// keysOf gives an install an old and an active data key.
func keysOf(t *testing.T, k *api.Kit) (old, active string, sealUnderOld func(string) string) {
	t.Helper()
	kek, err := secret.AppSecretKEK("unit-secret")
	if err != nil {
		t.Fatal(err)
	}
	clear := map[string][]byte{}
	for _, state := range []string{"retiring", "active"} {
		id, key := make([]byte, 4), make([]byte, 32)
		_, _ = rand.Read(id)
		_, _ = rand.Read(key)
		kid := hex.EncodeToString(id)
		wrapped, err := secret.Wrap(kek, key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.DB.Exec(t.Context(), `INSERT INTO encryption_keys (kid, purpose, wrapped, kek_ref, state) VALUES ($1, 'dek', $2, $3, $4)`, kid, wrapped, secret.AppSecretKEKRef, state); err != nil {
			t.Fatal(err)
		}
		if clear[kid] = key; state == "active" {
			active = kid
		} else {
			old = kid
		}
	}
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	return old, active, func(text string) string { return seal(t, clear, old, text) }
}

func seal(t *testing.T, keys map[string][]byte, kid, text string) string {
	t.Helper()
	ring, err := secret.NewKeyring("unit-secret", keys, kid)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := ring.Encrypt(text)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func TestSecretsMove(t *testing.T) {
	k := apitest.New(t)
	old, active, underOld := keysOf(t, k)
	appSecret := func(text string) string { return seal(t, nil, "", text) }
	foreign := seal(t, map[string][]byte{"cccccccc": make([]byte, 32)}, "cccccccc", "x")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := k.DB.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	m := &mover{kit: k}
	_, before, err := m.pass(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('msp', 'msp', 'MSP', 'msp', now(), now())`)
	for id, value := range map[string]string{"c1": appSecret("token-1"), "c2": underOld("token-2"), "c3": foreign} {
		exec(`INSERT INTO "Connection" (id, tenant_id, name, "baseUrl", "apiTokenEnc", "sshPassEnc", "createdAt", "updatedAt") VALUES ($1, 'msp', $1, 'https://' || $1, $2, $2, now(), now())`, id, value)
	}
	exec(`INSERT INTO settings (key, tenant_id, value) VALUES ('ai', 'default', jsonb_build_object('provider', 'openai', 'openaiKey', 'enc:' || $1::text, 'note', 'a "quote" \ é'))`, appSecret("sk-live"))
	exec(`INSERT INTO sessions (id, user_id, created_at, last_seen_at, id_token) VALUES ('s1', 'root', now(), now(), 'eyJ.payload.sig'), ('s2', 'root', now(), now(), ''), ('s3', 'root', now(), now(), NULL)`)
	exec(`INSERT INTO tls_acme_accounts (id, directory_url, email, key_encrypted, terms_agreed_at) VALUES ('a', 'https://ca', '', $1, now())`, underOld("account key"))

	_, left, err := m.pass(t.Context(), 0)
	if err != nil || left[underAppSecret] != before[underAppSecret]+4 || left[old] != before[old]+3 || left[unreadable] != before[unreadable]+2 {
		t.Fatalf("left %v after %v, %v", left, before, err)
	}
	// A few at a time, and from where it stopped.
	total := 0
	for range 20 {
		moved, _, err := m.pass(t.Context(), 2)
		if err != nil || moved > 2 {
			t.Fatalf("moved %d, %v", moved, err)
		}
		total += moved
	}
	if want := left[underAppSecret] + left[old]; total != want {
		t.Errorf("moved %d of %d", total, want)
	}
	open := func(value string) string {
		t.Helper()
		if !strings.HasPrefix(value, "v2:"+active+":") {
			t.Errorf("not under the active key: %s", value)
		}
		clear, err := k.Keys.Decrypt(value)
		if err != nil {
			t.Error(err)
		}
		return clear
	}
	for sql, want := range map[string]string{
		`SELECT "apiTokenEnc" FROM "Connection" WHERE id = 'c1'`: "token-1", `SELECT "sshPassEnc" FROM "Connection" WHERE id = 'c2'`: "token-2",
		`SELECT substr(value->>'openaiKey', 5) FROM settings WHERE key = 'ai'`: "sk-live", `SELECT id_token FROM sessions WHERE id = 's1'`: "eyJ.payload.sig",
		`SELECT key_encrypted FROM tls_acme_accounts`: "account key",
	} {
		if got := open(list(t, k, sql)[0]); got != want {
			t.Errorf("%s: %q", sql, got)
		}
	}
	if got := list(t, k, `SELECT value->>'note' FROM settings WHERE key = 'ai'`)[0]; got != `a "quote" \ é` {
		t.Errorf("the text around it: %q", got)
	}
	if got := list(t, k, `SELECT "apiTokenEnc" FROM "Connection" WHERE id = 'c3'`)[0]; got != foreign {
		t.Error("a value nobody opens was changed")
	}
	if got := list(t, k, `SELECT id FROM sessions WHERE id_token = ''`); !slices.Equal(got, []string{"s2"}) {
		t.Error("an empty value was sealed")
	}
	_, left, err = m.pass(t.Context(), 100)
	stored := list(t, k, `SELECT kid || ' ' || remaining FROM encryption_key_usage WHERE side = 'frontend'`)
	var want []string
	for kid, n := range left {
		want = append(want, fmt.Sprint(kid, " ", n))
	}
	slices.Sort(stored)
	if slices.Sort(want); err != nil || !slices.Equal(stored, want) || left[old] != 0 || left[underAppSecret] != 0 || !slices.Contains(slices.Collect(maps.Keys(left)), old) {
		t.Errorf("stored %v, want %v, %v", stored, want, err)
	}
}

// A value that changes while it moves keeps what it has now.
func TestSecretChangesMeanwhile(t *testing.T) {
	k := apitest.New(t)
	_, active, underOld := keysOf(t, k)
	if _, err := k.DB.Exec(t.Context(), `INSERT INTO sessions (id, user_id, created_at, last_seen_at, id_token) VALUES ('s', 'root', now(), now(), $1)`, underOld("before")); err != nil {
		t.Fatal(err)
	}
	err := apitest.Behind(t, k, []string{`UPDATE sessions SET id_token = 'after'`}, func() error {
		_, _, err := (&mover{kit: k}).pass(t.Context(), 100)
		return err
	})
	if got := list(t, k, `SELECT id_token FROM sessions`)[0]; err != nil || got != "after" {
		t.Errorf("%q, %v", got, err)
	}
	if _, _, err := (&mover{kit: k}).pass(t.Context(), 100); err != nil {
		t.Fatal(err)
	}
	if got := list(t, k, `SELECT id_token FROM sessions`)[0]; !strings.HasPrefix(got, "v2:"+active) {
		t.Errorf("the next pass does not take it: %q", got)
	}
}

func TestTicks(t *testing.T) {
	k := apitest.New(t)
	keysOf(t, k)
	m := &mover{kit: k}
	passes := 0
	for range 23 {
		apitest.Exec(t, k, `DELETE FROM encryption_key_usage`)
		if err := m.tick(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(list(t, k, `SELECT kid FROM encryption_key_usage`)) > 0 {
			passes++
		}
	}
	if passes != 3 {
		t.Errorf("%d passes in 23 minutes with nothing to do", passes)
	}
	m.active = "other" // a rotation
	apitest.Exec(t, k, `DELETE FROM encryption_key_usage`)
	if err := m.tick(t.Context()); err != nil || len(list(t, k, `SELECT kid FROM encryption_key_usage`)) == 0 {
		t.Errorf("a new key waits: %v", err)
	}
}

// A column nobody looks at would keep values under a key that retires.
func TestKnowsEveryColumn(t *testing.T) {
	k := apitest.New(t)
	places, err := (&mover{kit: k}).places(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, table := range places {
		for _, p := range table {
			known[p.table+"."+p.column] = true
		}
	}
	for _, p := range more {
		if !known[p.table+"."+p.column] {
			t.Errorf("%s.%s does not exist", p.table, p.column)
		}
	}
	for _, column := range list(t, k, `SELECT table_name || '.' || column_name FROM information_schema.columns WHERE table_schema = current_schema() AND (column_name ~ '(_enc|Enc|_encrypted)$')`) {
		if !known[column] {
			t.Errorf("nobody moves %s", column)
		}
	}
}

func TestOnceRows(t *testing.T) {
	k := apitest.New(t)
	for id, row := range map[string]string{
		"done, old": "'done', u - interval '1 second'", "unknown, old": "'unknown', u - interval '1 hour'", "running, old": "'running', u - interval '1 day'",
		"done": "'done', u + interval '1 minute'", "unknown": "'unknown', u + interval '6 days'", "running": "'running', u + interval '7 days'",
	} {
		apitest.Exec(t, k, `INSERT INTO once_requests (id, tenant_id, route, request_mac, made, holder, beat, created_at, state, expires_at)
			SELECT '`+id+`', 'default', 'POST /x', 'm', '{}', 'h', u, u, `+row+` FROM (SELECT now() AT TIME ZONE 'UTC') n(u)`)
	}
	mine := false
	take := func(context.Context) (bool, error) { return mine, nil }
	left := func() string {
		t.Helper()
		if err := requests(t.Context(), k, take); err != nil {
			t.Fatal(err)
		}
		return strings.Join(list(t, k, `SELECT id FROM once_requests`), " | ")
	}
	if got := left(); got != "done | done, old | running | running, old | unknown | unknown, old" {
		t.Errorf("another process has the lease: %s", got)
	}
	mine = true
	if got := left(); got != "done | running | unknown" {
		t.Errorf("left: %s", got)
	}
}
