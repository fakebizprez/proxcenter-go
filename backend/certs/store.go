package certs

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/edge"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// summary is a stored certificate as the pages show it, without its key.
type summary struct {
	ID          string   `json:"id"`
	Source      string   `json:"source"`
	Name        string   `json:"commonName"`
	Names       []string `json:"sanNames"`
	Issuer      string   `json:"issuer"`
	Serial      string   `json:"serial"`
	Fingerprint string   `json:"fingerprint"`
	From        web.Time `json:"notBefore"`
	Until       web.Time `json:"notAfter"`
	Active      bool     `json:"isActive"`
	Created     web.Time `json:"createdAt"`
}

const columns = `id, source, common_name, coalesce(san_names, '{}'), issuer, serial, fingerprint, not_before, not_after, is_active, created_at`

// brought is a certificate to store: PEM texts, with the key in clear.
type brought struct{ cert, chain, key string }

// save checks a certificate, stores it and makes it the active one.
func (m *Manager) save(ctx context.Context, tx pgx.Tx, source string, b brought) (*summary, error) {
	cert, err := clean(b.cert, "certificate")
	if err != nil {
		return nil, err
	}
	var chain *string
	if trimmed(b.chain) != "" {
		text, err := clean(b.chain, "chain")
		if err != nil {
			return nil, err
		}
		chain = &text
		b.chain = text
	} else {
		b.chain = ""
	}
	leaf, err := check(cert, b.chain, b.key)
	if err != nil {
		return nil, err
	}
	sealed, err := m.kit.Keys.Encrypt(b.key)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE tls_certificates SET is_active = false WHERE is_active`); err != nil {
		return nil, fmt.Errorf("store a certificate: %w", err)
	}
	return one(tx.Query(ctx, `INSERT INTO tls_certificates (id, source, common_name, san_names, cert_pem, chain_pem, key_encrypted, issuer, serial, fingerprint, not_before, not_after, is_active, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, true, $13) RETURNING `+columns,
		ids.CUID(), source, commonName(leaf), altNames(leaf), cert, chain, sealed, lines(leaf.RawIssuer), serial(leaf), fingerprint(leaf), leaf.NotBefore.UTC(), leaf.NotAfter.UTC(), time.Now().UTC().Truncate(time.Millisecond)))
}

func one(rows pgx.Rows, err error) (*summary, error) {
	if err != nil {
		return nil, fmt.Errorf("a certificate: %w", err)
	}
	found, err := pgx.CollectExactlyOneRow(rows, pgx.RowToAddrOfStructByPos[summary])
	if err != nil {
		return nil, fmt.Errorf("a certificate: %w", err)
	}
	return found, nil
}

// active returns the certificate HTTPS shows, or nil.
func (m *Manager) active(ctx context.Context) (*summary, error) {
	found, err := one(m.kit.DB.Query(ctx, `SELECT `+columns+` FROM tls_certificates WHERE is_active LIMIT 1`))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return found, err
}

// activate makes a stored certificate the active one.
func (m *Manager) activate(ctx context.Context, tx pgx.Tx, id string) (*summary, error) {
	var found string
	err := tx.QueryRow(ctx, `SELECT id FROM tls_certificates WHERE id = $1 FOR UPDATE`, id).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errUnknown(id)
	}
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE tls_certificates SET is_active = false WHERE is_active AND id <> $1`, id)
	}
	if err != nil {
		return nil, fmt.Errorf("activate a certificate: %w", err)
	}
	return one(tx.Query(ctx, `UPDATE tls_certificates SET is_active = true WHERE id = $1 RETURNING `+columns, id))
}

type errUnknown string

func (e errUnknown) Error() string { return "unknown certificate " + string(e) }

// material returns what HTTPS shows, or nil when nothing is stored. While the
// stored secrets cannot be read, or the certificate cannot be used, it is a
// temporary one, so that an administrator never has to type a recovery key or
// a password over plain HTTP.
func (m *Manager) material(ctx context.Context) (*edge.Certificate, error) {
	var broken error
	if broken = m.kit.Keys.Err(); broken == nil {
		var cert, chain, sealed string
		err := m.kit.DB.QueryRow(ctx, `SELECT cert_pem, coalesce(chain_pem, ''), key_encrypted FROM tls_certificates WHERE is_active LIMIT 1`).Scan(&cert, &chain, &sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read the certificate: %w", err)
		}
		var key string
		if key, broken = m.kit.Keys.Decrypt(sealed); broken == nil {
			var c *edge.Certificate
			if c, broken = usable(cert, chain, key); broken == nil {
				m.temporary = nil
				return c, nil
			}
		}
	}
	if m.temporary == nil || m.renewTemporary.Before(time.Now()) {
		cert, key, err := selfSigned(append(ownNames(m.kit.Getenv), hostAddresses()...), 30)
		if err != nil {
			return nil, err
		}
		if m.temporary, err = usable(cert, "", key); err != nil {
			return nil, err
		}
		m.renewTemporary = time.Now().Add(29 * 24 * time.Hour)
	}
	// Whoever enters the recovery key can compare the fingerprint.
	leaf, _ := x509.ParseCertificate(m.temporary.Pair.Certificate[0])
	m.kit.Log.Warn("the stored certificate cannot be used, so HTTPS shows a temporary one", "error", broken, "sha256", fingerprint(leaf))
	return m.temporary, nil
}

func usable(cert, chain, key string) (*edge.Certificate, error) {
	if chain != "" {
		cert += "\n" + chain
	}
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(cert))
	return &edge.Certificate{Pair: pair, Served: hex.EncodeToString(sum[:])}, nil
}
