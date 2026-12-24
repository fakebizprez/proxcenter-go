package keyring

import (
	"context"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/secret"
)

const (
	pepperKID   = "pepper"
	recoveryRef = "recovery:v1"

	needSQL = `
SELECT NOT EXISTS (SELECT 1 FROM encryption_keys WHERE kid = 'pepper'),
       NOT EXISTS (SELECT 1 FROM encryption_keys WHERE purpose = 'dek' AND state IN ('active', 'pending'))`
)

type newKey struct {
	kid, purpose, state string
	clear               []byte
	wrapped             string
}

// ensure creates the pepper and a first data key when there are none. The
// pepper is APP_SECRET, so the tokens of an existing install keep working.
// The data key waits for Node to promote it.
func (k *Keys) ensure(ctx context.Context) error {
	var needPepper, needData bool
	if err := k.db.QueryRow(ctx, needSQL).Scan(&needPepper, &needData); err != nil {
		return fmt.Errorf("look for the encryption keys: %w", err)
	}
	if !needPepper && !needData {
		return nil
	}
	id, dek := make([]byte, 4), make([]byte, 32)
	_, _ = rand.Read(id) // never fails
	_, _ = rand.Read(dek)
	pepper := newKey{kid: pepperKID, purpose: "pepper", state: "active", clear: []byte(k.appSecret)}
	data := newKey{kid: hex.EncodeToString(id), purpose: "dek", state: "pending", clear: dek}

	// Wrapped before the transaction: a key service can take seconds.
	for _, key := range []struct {
		*newKey
		need bool
	}{{&pepper, needPepper}, {&data, needData}} {
		if !key.need {
			continue
		}
		var err error
		if key.wrapped, err = k.kek.current.wrap(ctx, key.clear); err != nil {
			return fmt.Errorf("wrap a new key: %w", err)
		}
	}
	// Prisma's limit for a transaction. Without one, a process stuck with the
	// lock would stop the beat, and Node would count this process as gone.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := pgx.BeginFunc(ctx, k.db, func(tx pgx.Tx) error {
		// The lock Node takes, so processes starting together make one key.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('pxc-keyring'))`); err != nil {
			return err
		}
		var stillPepper, stillData bool
		if err := tx.QueryRow(ctx, needSQL).Scan(&stillPepper, &stillData); err != nil {
			return err
		}
		if needPepper && stillPepper {
			if err := k.insert(ctx, tx, pepper); err != nil {
				return err
			}
		}
		if needData && stillData {
			return k.insert(ctx, tx, data)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("create the encryption keys: %w", err)
	}
	return nil
}

// insert stores a key, and a copy under the recovery key when there is one.
// Without that copy the recovery key would not open what the new key seals.
func (k *Keys) insert(ctx context.Context, tx pgx.Tx, key newKey) error {
	now := timestamp()
	_, err := tx.Exec(ctx, `
INSERT INTO encryption_keys (kid, purpose, wrapped, kek_ref, state, created_at, activated_at)
VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $5 = 'active' THEN $6::timestamp END)`,
		key.kid, key.purpose, key.wrapped, k.kek.current.ref(), key.state, now)
	if err != nil {
		return err
	}
	var public string
	err = tx.QueryRow(ctx, `SELECT wrapped FROM encryption_keys WHERE kid = 'recovery-public'`).Scan(&public)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	sealed, err := escrow(public, key.clear)
	if err != nil {
		return fmt.Errorf("seal a key under the recovery key: %w", err)
	}
	_, err = tx.Exec(ctx, `
INSERT INTO encryption_keys (kid, purpose, wrapped, kek_ref, state, created_at)
VALUES ($1, 'recovery', $2, $3, 'escrow', $4)
ON CONFLICT (kid) DO UPDATE SET purpose = 'recovery', wrapped = $2, kek_ref = $3, state = 'escrow'`,
		"rec-"+key.kid, sealed, recoveryRef, now)
	return err
}

// escrow seals a key under the recovery public key: a raw X25519 key and a raw
// ML-KEM-1024 key, in base64. The result is
//
//	ephemeral X25519 key . ML-KEM ciphertext . iv.tag.data
func escrow(public string, clear []byte) (string, error) {
	const xSize = 32
	raw, err := base64.StdEncoding.DecodeString(public)
	if err != nil || len(raw) != xSize+mlkem.EncapsulationKeySize1024 {
		return "", errors.New("invalid recovery public key")
	}
	x, err := ecdh.X25519().NewPublicKey(raw[:xSize])
	if err != nil {
		return "", err
	}
	kem, err := mlkem.NewEncapsulationKey1024(raw[xSize:])
	if err != nil {
		return "", err
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	xShared, err := ephemeral.ECDH(x)
	if err != nil {
		return "", err
	}
	kemShared, ciphertext := kem.Encapsulate()
	key, err := escrowKey(xShared, kemShared)
	if err != nil {
		return "", err
	}
	payload, err := secret.Wrap(key, clear)
	if err != nil {
		return "", err
	}
	b64 := base64.StdEncoding.EncodeToString
	return b64(ephemeral.PublicKey().Bytes()) + "." + b64(ciphertext) + "." + payload, nil
}

func escrowKey(xShared, kemShared []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, append(xShared, kemShared...), nil, "proxcenter/recovery/v1", 32)
}
