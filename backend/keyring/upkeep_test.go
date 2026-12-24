package keyring

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// recorded keeps the audit rows of an install.
func (i *install) recorded(k *Keys) *[]string {
	var rows []string
	k.Record = func(_ context.Context, _ pgx.Tx, action, kid string, _ map[string]any) error {
		rows = append(rows, strings.TrimSpace(action+" "+kid))
		return nil
	}
	return &rows
}

func (i *install) state(kid string) (state, ref string) {
	i.t.Helper()
	if err := i.db.QueryRow(context.Background(), `SELECT state, kek_ref FROM encryption_keys WHERE kid = $1`, kid).Scan(&state, &ref); err != nil {
		i.t.Fatal(err)
	}
	return state, ref
}

func (i *install) rotate(k *Keys) string {
	i.t.Helper()
	kid, err := k.Rotate(context.Background(), "root", done[string])
	if err != nil {
		i.t.Fatal(err)
	}
	return kid
}

// A rotation goes from start to end without Node.
func TestRotationEnds(t *testing.T) {
	i := newInstall(t)
	i.addKeys()
	k, late := i.process(), i.process()
	rows := i.recorded(k)
	i.beat(k)
	i.beat(late)
	kid := i.rotate(k)
	i.beat(k)
	if state, _ := i.state(kid); state != "pending" {
		t.Fatalf("the new key is %s while another process does not hold it", state)
	}
	i.refresh(late)
	if err := late.heartbeat(t.Context()); err != nil {
		t.Fatal(err)
	}
	i.beat(k)
	if state, _ := i.state(kid); state != "active" || k.Keyring().Active() != kid {
		t.Fatalf("the new key is %s, and %s seals", state, k.Keyring().Active())
	}
	if state, _ := i.state(i.Kid); state != "retiring" {
		t.Fatalf("the old key is %s", state)
	}
	count := func(side string, left int, at time.Time) {
		i.exec(`INSERT INTO encryption_key_usage (side, kid, remaining, checked_at) VALUES ($1, $2, $3, $4) ON CONFLICT (side, kid) DO UPDATE SET remaining = $3, checked_at = $4`, side, i.Kid, left, at)
	}
	now := timestamp()
	for name, set := range map[string]func(){
		"no count":                         func() {},
		"a count from before the rotation": func() { count("frontend", 0, now.Add(-time.Hour)) },
		"values are left":                  func() { count("frontend", 1, now.Add(time.Hour)) },
		"an orchestrator that did not count": func() {
			count("frontend", 0, now.Add(time.Hour))
			i.exec(`INSERT INTO encryption_key_holders (process_id, role, node, kids, kek_refs, writes_v2, seen_at) VALUES ('o', 'orchestrator', 'n', $1, $2, true, $3)`, []string{kid, i.Kid}, []string{i.AppsecretKekRef}, now.Add(-time.Hour))
		},
	} {
		i.exec(`DELETE FROM encryption_key_usage`)
		set()
		i.beat(k)
		if state, _ := i.state(i.Kid); state != "retiring" {
			t.Errorf("%s: the old key is %s", name, state)
		}
		i.exec(`DELETE FROM encryption_key_holders WHERE role = 'orchestrator'`)
	}
	count("frontend", 0, now.Add(time.Hour))
	i.beat(k)
	if state, _ := i.state(i.Kid); state != "retired" {
		t.Errorf("the old key is %s", state)
	}
	i.opens(k, i.V2Ciphertext) // a late value still opens
	if !slices.Equal(*rows, []string{"encryption.retire_dek " + i.Kid}) {
		t.Errorf("rows: %v", *rows)
	}
}

// A process that is gone is not waited for.
func TestPromotionWaitsForTheLiving(t *testing.T) {
	i := newInstall(t)
	i.addKeys()
	k := i.process()
	i.beat(k)
	kid := i.rotate(k)
	i.exec(`INSERT INTO encryption_key_holders (process_id, role, node, seen_at) VALUES ('old', 'frontend', 'n', $1)`, timestamp())
	i.beat(k)
	if state, _ := i.state(kid); state != "pending" {
		t.Errorf("a process without any key does not count: %s", state)
	}
	i.exec(`UPDATE encryption_key_holders SET seen_at = $1 WHERE process_id = 'old'`, timestamp().Add(-3*time.Minute))
	i.beat(k)
	if state, _ := i.state(kid); state != "active" {
		t.Errorf("the new key is %s", state)
	}
}

// The change to a key service, which Node leaves waiting for a license.
func TestKeysMove(t *testing.T) {
	i := newInstall(t)
	i.addKeys()
	vault, _, _ := fakeVault(t)
	k := i.process()
	rows := i.recorded(k)
	i.beat(k)
	if _, err := k.CreateRecoveryKey(t.Context(), "root", false, func(context.Context, pgx.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	input := map[string]any{"PROXCENTER_KEK_VAULT_SECRET_ID": "secret-1"}
	for name, value := range vault {
		if name != kindSetting && name != "APP_SECRET" {
			input[name] = value
		}
	}
	change, err := k.SetKEK(t.Context(), "vault", input, "root", done[Change])
	if err != nil {
		t.Fatal(err)
	}
	other := i.process()
	i.exec(`INSERT INTO encryption_key_holders (process_id, role, node, kids, kek_refs, writes_v2, seen_at) VALUES ('late', 'frontend', 'n', $1, $2, true, $3)`, []string{i.Kid}, []string{i.AppsecretKekRef}, timestamp())
	i.beat(k)
	if _, ref := i.state(i.Kid); ref != i.AppsecretKekRef {
		t.Fatal("the key moved although a process cannot use the key service")
	}
	i.exec(`DELETE FROM encryption_key_holders WHERE process_id = 'late'`)
	i.exec(`DELETE FROM encryption_keys WHERE purpose = 'recovery-public'`)
	i.beat(k)
	if _, ref := i.state(i.Kid); ref != i.AppsecretKekRef {
		t.Fatal("the key moved without a recovery key")
	}
	if _, err := k.CreateRecoveryKey(t.Context(), "root", true, func(context.Context, pgx.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	i.beat(k)
	for _, kid := range []string{i.Kid, "pepper"} {
		if _, ref := i.state(kid); ref != change.To {
			t.Errorf("%s is under %s", kid, ref)
		}
	}
	if !slices.Equal(*rows, []string{"encryption.change_kek"}) {
		t.Errorf("rows: %v", *rows)
	}
	i.refresh(other)
	i.opens(other, i.V2Ciphertext)
	// The previous one is forgotten, and who made the change is not.
	card, err := k.openCard(k.sealed)
	var by string
	if err := i.db.QueryRow(t.Context(), `SELECT updated_by FROM encryption_kek_settings`).Scan(&by); err != nil || by != "root" {
		t.Errorf("changed by %q, %v", by, err)
	}
	if previous, _ := card.previous(k.env); err != nil || previous != nil || card.Current == nil {
		t.Errorf("%+v, %v", card, err)
	}
	// And back again.
	if _, err := k.SetKEK(t.Context(), Configured, nil, "root", done[Change]); err != nil {
		t.Fatal(err)
	}
	i.beat(k)
	if _, ref := i.state(i.Kid); ref != i.AppsecretKekRef {
		t.Errorf("the key is under %s", ref)
	}
	if n := i.count("encryption_kek_settings"); n != 0 {
		t.Errorf("the card still has settings")
	}
}

// Without its audit row, nothing changes.
func TestNoChangeWithoutRow(t *testing.T) {
	i := newInstall(t)
	i.addKeys()
	k := i.process()
	i.beat(k)
	i.rotate(k)
	i.beat(k)
	i.exec(`INSERT INTO encryption_key_usage (side, kid, remaining, checked_at) VALUES ('frontend', $1, 0, $2)`, i.Kid, timestamp().Add(time.Hour))
	k.Record = func(context.Context, pgx.Tx, string, string, map[string]any) error { return errors.New("no room") }
	if err := k.beat(t.Context()); err == nil {
		t.Error("a missing row is no problem")
	}
	if state, _ := i.state(i.Kid); state != "retiring" {
		t.Errorf("the old key is %s", state)
	}
}
