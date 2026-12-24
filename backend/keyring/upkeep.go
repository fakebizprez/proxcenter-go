package keyring

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// An orchestrator nobody has seen for this long is not there.
const orchestratorGone = 24 * time.Hour

// Recorder writes an audit row in a transaction. kid is empty for a row about
// all keys.
type Recorder func(ctx context.Context, tx pgx.Tx, action, kid string, details map[string]any) error

func (k *Keys) record(ctx context.Context, tx pgx.Tx, action, kid string, details map[string]any) error {
	if k.Record == nil {
		return nil
	}
	return k.Record(ctx, tx, action, kid, details)
}

// upkeep takes the next step of whatever an administrator started, or a new
// install needs. It tells whether the keys changed.
//
// Node and Go can both do this: each step looks again under the lock.
//
// Intended differences from Node: keys move to a key service without a
// license, and the settings of the key-encrypting key that a change left are
// forgotten only once every key is under the current one.
func (k *Keys) upkeep(ctx context.Context) (changed bool, err error) {
	for _, step := range []struct {
		name string
		do   func(context.Context) (bool, error)
	}{{"use the new data key", k.promote}, {"move the keys to another key-encrypting key", k.rewrap}, {"forget the previous key-encrypting key", k.settle}, {"retire the old data key", k.retire}} {
		did, err := step.do(ctx)
		if err != nil {
			return changed, fmt.Errorf("%s: %w", step.name, err)
		}
		changed = changed || did
	}
	return changed, nil
}

// promote makes the waiting data key the active one, once every live process
// holds it. So no process meets a value it cannot open.
func (k *Keys) promote(ctx context.Context) (done bool, err error) {
	err = k.locked(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var kid string
		err := tx.QueryRow(ctx, `SELECT kid FROM encryption_keys WHERE purpose = 'dek' AND state = 'pending' ORDER BY created_at LIMIT 1`).Scan(&kid)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var ready bool
		if err := tx.QueryRow(ctx, `SELECT coalesce(bool_and(coalesce($1 = ANY(kids), false)), false) FROM encryption_key_holders WHERE seen_at >= $2`, kid, timestamp().Add(-liveFor)).Scan(&ready); err != nil || !ready {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE encryption_keys SET state = 'retiring' WHERE purpose = 'dek' AND state = 'active'`); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE encryption_keys SET state = 'active', activated_at = $2 WHERE kid = $1`, kid, timestamp())
		done = err == nil
		return err
	})
	return done, err
}

// remote reports whether a key service holds a key-encrypting key. Losing it
// loses every key under it.
func remote(ref string) bool {
	kind, _, _ := strings.Cut(ref, ":")
	return kmsFields[kind] != nil
}

// rewrap moves every key to the current key-encrypting key, once every live
// process can use that one, and each only after it came back whole. Nothing
// moves to a key service before there is a recovery key.
func (k *Keys) rewrap(ctx context.Context) (bool, error) {
	to := k.kek.current
	rows, err := k.db.Query(ctx, `SELECT kid, purpose, wrapped, kek_ref, state FROM encryption_keys WHERE purpose IN ('dek', 'pepper') AND kek_ref <> $1`, to.ref())
	if err != nil {
		return false, err
	}
	old, err := pgx.CollectRows(rows, pgx.RowToStructByPos[keyRow])
	if err != nil || len(old) == 0 {
		return false, err
	}
	var ready bool
	if err := k.db.QueryRow(ctx, `SELECT coalesce(bool_and(coalesce($1 = ANY(kek_refs), false)), false) FROM encryption_key_holders WHERE seen_at >= $2`, to.ref(), timestamp().Add(-liveFor)).Scan(&ready); err != nil || !ready {
		return false, err
	}
	if remote(to.ref()) {
		if has, err := hasRecoveryKey(ctx, k.db); err != nil {
			return false, err
		} else if !has {
			if !k.saidWaiting {
				k.log.Warn("the keys wait for a recovery key before they move to the key service", "kek", to.ref())
				k.saidWaiting = true
			}
			return false, nil
		}
	}
	wrapped := map[string]string{}
	for _, row := range old {
		from := k.kek.byRef(row.KEKRef)
		if from == nil {
			continue // for a process that can use it
		}
		clear, err := from.unwrap(ctx, row.Wrapped)
		if err == nil {
			// One that this process holds and that differs is not the same key.
			if held := k.held[row.KID]; held.clear != nil && !bytes.Equal(held.clear, clear) {
				err = errNotGivenBack
			}
		}
		if err != nil {
			return false, fmt.Errorf("open the key %s: %w", row.KID, err)
		}
		if wrapped[row.KID], err = proven(ctx, to, clear); err != nil {
			return false, fmt.Errorf("wrap the key %s: %w", row.KID, err)
		}
	}
	var left []string
	err = k.locked(ctx, func(ctx context.Context, tx pgx.Tx) error {
		left = nil
		for _, row := range old {
			next, ok := wrapped[row.KID]
			if !ok {
				continue
			}
			tag, err := tx.Exec(ctx, `UPDATE encryption_keys SET wrapped = $2, kek_ref = $3 WHERE kid = $1 AND wrapped = $4 AND kek_ref = $5`, row.KID, next, to.ref(), row.Wrapped, row.KEKRef)
			if err != nil {
				return err
			}
			if tag.RowsAffected() > 0 && !slices.Contains(left, row.KEKRef) {
				left = append(left, row.KEKRef)
			}
		}
		if left == nil {
			return nil
		}
		return k.record(ctx, tx, "encryption.change_kek", "", map[string]any{"from": left, "to": to.ref()})
	})
	return left != nil && err == nil, err
}

// settle forgets the settings of a key-encrypting key that no key needs any
// more.
func (k *Keys) settle(ctx context.Context) (bool, error) {
	card, err := k.openCard(k.sealed)
	if err != nil || len(card.Previous) == 0 || string(card.Previous) == "null" || string(card.Previous) == `""` {
		return false, err
	}
	done := false
	err = k.locked(ctx, func(ctx context.Context, tx pgx.Tx) error {
		now, err := readSealed(ctx, tx)
		if err != nil || now != k.sealed {
			return err
		}
		var left int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM encryption_keys WHERE purpose IN ('dek', 'pepper') AND kek_ref <> $1`, k.kek.current.ref()).Scan(&left); err != nil || left > 0 {
			return err
		}
		var by *string // it keeps the name of who made the change
		if err := tx.QueryRow(ctx, `SELECT updated_by FROM encryption_kek_settings WHERE id = 'kek'`).Scan(&by); err != nil {
			return err
		}
		done = true
		return k.storeCard(ctx, tx, &record{Current: card.Current}, by)
	})
	return done && err == nil, err
}

// retire retires a data key that nothing is left under. It still opens values,
// because a process that was late may have sealed one more.
func (k *Keys) retire(ctx context.Context) (done bool, err error) {
	err = k.locked(ctx, func(ctx context.Context, tx pgx.Tx) error {
		// Each side counts its own tables. A count from before the key was
		// replaced says nothing.
		rows, err := tx.Query(ctx, `SELECT o.kid FROM encryption_keys o WHERE o.purpose = 'dek' AND o.state = 'retiring' AND NOT EXISTS (
				SELECT FROM unnest(CASE WHEN EXISTS (SELECT FROM encryption_key_holders WHERE role = 'orchestrator' AND seen_at >= $1) THEN ARRAY['frontend', 'orchestrator'] ELSE ARRAY['frontend'] END) side
				WHERE NOT EXISTS (SELECT FROM encryption_key_usage u WHERE u.kid = o.kid AND u.side = side.side AND u.remaining = 0
					AND u.checked_at >= coalesce((SELECT max(activated_at) FROM encryption_keys WHERE purpose = 'dek' AND state = 'active'), '-infinity')))`, timestamp().Add(-orchestratorGone))
		if err != nil {
			return err
		}
		unused, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, kid := range unused {
			if _, err := tx.Exec(ctx, `UPDATE encryption_keys SET state = 'retired', retired_at = $2 WHERE kid = $1`, kid, timestamp()); err != nil {
				return err
			}
			if err := k.record(ctx, tx, "encryption.retire_dek", kid, map[string]any{"kid": kid}); err != nil {
				return err
			}
		}
		done = len(unused) > 0
		return nil
	})
	return done, err
}
