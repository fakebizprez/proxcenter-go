package keyring

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/secret"
)

// The recovery key opens a copy of every key of the install, for when the
// key-encrypting key is lost. The database has the public half and the copies.
// The private half is shown once: a raw X25519 key and an ML-KEM-1024 seed, in
// base32 and in groups of four.

var (
	// ErrRecoveryKeyExists means that a recovery key was not asked to be replaced.
	ErrRecoveryKeyExists = errors.New("a recovery key already exists")
	// ErrBadRecoveryKey means that a recovery key opens nothing.
	ErrBadRecoveryKey = errors.New("this recovery key opens none of the keys")
)

const (
	xSize        = 32
	recoverySize = xSize + mlkem.SeedSize
	publicKID    = "recovery-public"
)

func newRecoveryKey() (public string, private []byte, err error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	kem, err := mlkem.GenerateKey1024()
	if err != nil {
		return "", nil, err
	}
	public = base64.StdEncoding.EncodeToString(append(x.PublicKey().Bytes(), kem.EncapsulationKey().Bytes()...))
	return public, append(x.Bytes(), kem.Bytes()...), nil
}

var unpadded = base32.StdEncoding.WithPadding(base32.NoPadding)

func showRecoveryKey(private []byte) string {
	text := unpadded.EncodeToString(private)
	var groups []string
	for len(text) > 4 {
		groups, text = append(groups, text[:4]), text[4:]
	}
	return strings.Join(append(groups, text), "-")
}

// parseRecoveryKey reads a recovery key as someone typed it.
func parseRecoveryKey(text string) ([]byte, error) {
	clean := strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' || r >= '2' && r <= '7' {
			return r
		}
		return -1
	}, strings.ToUpper(text))
	if len(clean) != unpadded.EncodedLen(recoverySize) {
		return nil, ErrBadRecoveryKey
	}
	private, err := unpadded.DecodeString(clean)
	if err != nil {
		return nil, ErrBadRecoveryKey
	}
	return private, nil
}

// openEscrow opens what escrow sealed.
func openEscrow(private []byte, sealed string) ([]byte, error) {
	parts := strings.SplitN(sealed, ".", 3)
	if len(parts) != 3 {
		return nil, errors.New("not a sealed key")
	}
	raw, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	ephemeral, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().NewPrivateKey(private[:xSize])
	if err != nil {
		return nil, err
	}
	xShared, err := x.ECDH(ephemeral)
	if err != nil {
		return nil, err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	kem, err := mlkem.NewDecapsulationKey1024(private[xSize:])
	if err != nil {
		return nil, err
	}
	kemShared, err := kem.Decapsulate(ciphertext)
	if err != nil {
		return nil, err
	}
	key, err := escrowKey(xShared, kemShared)
	if err != nil {
		return nil, err
	}
	return secret.Unwrap(key, parts[2])
}

func (k *Keys) storedKeys(ctx context.Context, purposes ...string) ([]keyRow, error) {
	rows, err := k.db.Query(ctx, `SELECT kid, purpose, wrapped, kek_ref, state FROM encryption_keys WHERE purpose = ANY($1) ORDER BY kid`, purposes)
	if err != nil {
		return nil, fmt.Errorf("read the encryption keys: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[keyRow])
	if err != nil {
		return nil, fmt.Errorf("read the encryption keys: %w", err)
	}
	return found, nil
}

func hasRecoveryKey(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (has bool, err error) {
	err = q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM encryption_keys WHERE purpose = 'recovery-public')`).Scan(&has)
	return has, err
}

// CreateRecoveryKey makes a recovery key with a copy of every key under it, and
// returns it. It is stored nowhere. With replace it takes the place of the one
// there is, which then opens nothing.
func (k *Keys) CreateRecoveryKey(ctx context.Context, by string, replace bool, audit func(context.Context, pgx.Tx) error) (string, error) {
	if has, err := hasRecoveryKey(ctx, k.db); err != nil {
		return "", fmt.Errorf("look for a recovery key: %w", err)
	} else if has && !replace {
		return "", ErrRecoveryKeyExists
	}
	p, _, err := k.providers(ctx)
	if err != nil {
		return "", err
	}
	stored, err := k.storedKeys(ctx, "dek", "pepper")
	if err != nil {
		return "", err
	}
	clear := map[string][]byte{}
	for _, row := range stored {
		from := p.byRef(row.KEKRef)
		if from == nil {
			if row.State == "retired" {
				continue // nothing is sealed under it any more
			}
			return "", fmt.Errorf("key %s is wrapped by %s, which this process is not configured for", row.KID, row.KEKRef)
		}
		if clear[row.KID], err = from.unwrap(ctx, row.Wrapped); err != nil {
			return "", fmt.Errorf("unwrap key %s: %w", row.KID, err)
		}
	}
	public, private, err := newRecoveryKey()
	if err != nil {
		return "", fmt.Errorf("make a recovery key: %w", err)
	}
	err = k.locked(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if has, err := hasRecoveryKey(ctx, tx); err != nil {
			return err
		} else if has {
			if !replace {
				return ErrRecoveryKeyExists
			}
			if _, err := tx.Exec(ctx, `DELETE FROM encryption_keys WHERE purpose IN ('recovery', 'recovery-public')`); err != nil {
				return err
			}
		}
		var now int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM encryption_keys WHERE purpose IN ('dek', 'pepper')`).Scan(&now); err != nil {
			return err
		}
		if now != len(stored) {
			return errors.New("the keys changed meanwhile, try again") // one would have no copy
		}
		if _, err := tx.Exec(ctx, `INSERT INTO encryption_keys (kid, purpose, wrapped, kek_ref, state, created_at, created_by) VALUES ($1, $1, $2, $3, 'escrow', $4, $5)`,
			publicKID, public, recoveryRef, timestamp(), by); err != nil {
			return err
		}
		for kid, key := range clear {
			if err := insertCopy(ctx, tx, public, kid, key); err != nil {
				return err
			}
		}
		return audit(ctx, tx)
	})
	if err != nil {
		return "", fmt.Errorf("create a recovery key: %w", err)
	}
	return showRecoveryKey(private), nil
}

// Recovery is what Recover did.
type Recovery struct {
	Moved int
	To    string // the key-encrypting key the keys are under now
	// Lost names the key service from the settings card that did not answer. The
	// configuration of the install has taken over from it.
	Lost string
}

// Recover puts every key back under the key-encrypting key with the recovery
// key, after the previous key-encrypting key was lost.
//
// Node answers that all is well when there is nothing to recover from. Here
// the recovery key is refused then.
func (k *Keys) Recover(ctx context.Context, recoveryKey, by string, audit func(context.Context, pgx.Tx, Recovery) error) (Recovery, error) {
	private, err := parseRecoveryKey(recoveryKey)
	if err != nil {
		return Recovery{}, err
	}
	copies, err := k.storedKeys(ctx, "recovery")
	if err != nil {
		return Recovery{}, err
	}
	if len(copies) == 0 {
		return Recovery{}, ErrBadRecoveryKey
	}
	clear := map[string][]byte{}
	for _, row := range copies {
		if clear[strings.TrimPrefix(row.KID, "rec-")], err = openEscrow(private, row.Wrapped); err != nil {
			return Recovery{}, ErrBadRecoveryKey
		}
	}

	p, sealed, err := k.providers(ctx)
	if err != nil {
		return Recovery{}, err
	}
	result := Recovery{To: p.current.ref()}
	wrapped, err := wrapAll(ctx, p.current, clear)
	if err != nil {
		card, openErr := k.openCard(sealed)
		if openErr != nil || card.Current == nil {
			return Recovery{}, err
		}
		base, baseErr := resolve(k.env, &record{})
		if baseErr != nil {
			return Recovery{}, baseErr
		}
		result.Lost, result.To = result.To, base.current.ref()
		if wrapped, err = wrapAll(ctx, base.current, clear); err != nil {
			return Recovery{}, err
		}
	}
	err = k.locked(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if result.Lost != "" {
			if err := k.storeCard(ctx, tx, &record{}, &by); err != nil {
				return err
			}
		}
		for kid, w := range wrapped {
			tag, err := tx.Exec(ctx, `UPDATE encryption_keys SET wrapped = $2, kek_ref = $3 WHERE kid = $1`, kid, w, result.To)
			if err != nil {
				return err
			}
			result.Moved += int(tag.RowsAffected())
		}
		return audit(ctx, tx, result)
	})
	if err != nil {
		return Recovery{}, fmt.Errorf("recover the keys: %w", err)
	}
	k.reload(ctx)
	return result, nil
}

// wrapAll wraps keys and proves that each one opens again, before anything is
// written.
func wrapAll(ctx context.Context, p provider, clear map[string][]byte) (map[string]string, error) {
	out := map[string]string{}
	for kid, key := range clear {
		wrapped, err := proven(ctx, p, key)
		if err != nil {
			return nil, fmt.Errorf("the key-encrypting key %s does not give the keys back: %w", p.ref(), err)
		}
		out[kid] = wrapped
	}
	return out, nil
}
