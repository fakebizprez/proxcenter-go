package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/ids"
)

// newAccount makes the key of an account and stores it. When another server
// was faster, its key counts.
func (m *Manager) newAccount(ctx context.Context, a acmeConfig) (sealed string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	if sealed, err = m.kit.Keys.Encrypt(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))); err != nil {
		return "", err
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	err = m.kit.DB.QueryRow(ctx, `INSERT INTO tls_acme_accounts (id, directory_url, email, key_encrypted, terms_agreed_at, created_at) VALUES ($5, $1, $2, $3, $4, $4)
		ON CONFLICT (directory_url) DO UPDATE SET directory_url = excluded.directory_url RETURNING key_encrypted`, a.Directory, a.Email, sealed, now, ids.CUID()).Scan(&sealed)
	return sealed, err
}

// The lease for orders is a row of its own table, as Node has it. The clock is
// the one of the database, so that a server whose clock is fast takes nothing
// from another.
const (
	leaseTime    = 15 * time.Minute
	leaseRefresh = time.Minute
	// leaseLongest is far more than an order takes.
	leaseLongest = 30 * time.Minute
)

var errLease = errors.New("the renewal lease was lost to another replica while the order was running")

// claim takes the lease. It is false while another order runs, on this server
// or another.
func (m *Manager) claim(ctx context.Context) (bool, error) {
	tag, err := m.kit.DB.Exec(ctx, `INSERT INTO tls_renew_leases AS l (id, holder, held_until, updated_at)
		VALUES ('acme-renew', $1, now() AT TIME ZONE 'UTC' + $2::interval, now() AT TIME ZONE 'UTC')
		ON CONFLICT (id) DO UPDATE SET holder = excluded.holder, held_until = excluded.held_until, updated_at = excluded.updated_at
		WHERE l.held_until < now() AT TIME ZONE 'UTC'`, m.holder, leaseTime)
	return err == nil && tag.RowsAffected() == 1, err
}

type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// keep holds a claimed lease for longer. One that ran out is not taken back:
// another server may have it at any moment.
func (m *Manager) keep(ctx context.Context, db execer) error {
	tag, err := db.Exec(ctx, `UPDATE tls_renew_leases SET held_until = now() AT TIME ZONE 'UTC' + $2::interval, updated_at = now() AT TIME ZONE 'UTC'
		WHERE id = 'acme-renew' AND holder = $1 AND held_until > now() AT TIME ZONE 'UTC'`, m.holder, leaseTime)
	if err == nil && tag.RowsAffected() == 0 {
		return errLease
	}
	return err
}

func (m *Manager) stillHeld(ctx context.Context, tx pgx.Tx) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	return m.keep(ctx, tx)
}

// underLease does work under a claimed lease and gives it back. The context of
// the work ends when the lease is lost.
func (m *Manager) underLease(ctx context.Context, work func(context.Context)) {
	ctx, lose := context.WithCancelCause(ctx)
	ctx, cancel := context.WithTimeoutCause(ctx, leaseLongest, errLease)
	var wg sync.WaitGroup
	wg.Go(func() {
		t := time.NewTicker(leaseRefresh)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				// A database that is away takes the lease from nobody.
				if err := m.keep(ctx, m.kit.DB); errors.Is(err, errLease) {
					lose(errLease)
				}
			}
		}
	})
	work(ctx)
	cancel()
	lose(nil)
	wg.Wait()
	after, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer done()
	if _, err := m.kit.DB.Exec(after, `UPDATE tls_renew_leases SET held_until = now() AT TIME ZONE 'UTC', updated_at = now() AT TIME ZONE 'UTC'
		WHERE id = 'acme-renew' AND holder = $1`, m.holder); err != nil {
		m.kit.Log.Error("cannot give back the lease for orders, it will end by itself", "error", err)
	}
}

// due reports whether the timer should order a certificate.
func (c config) due(active *summary, now time.Time) bool {
	if !c.Enabled || c.Source != "acme" || len(c.ACME.Domains) == 0 {
		return false
	}
	if c.Next != nil {
		if next, err := time.Parse(time.RFC3339, *c.Next); err == nil && next.After(now) {
			return false
		}
	}
	if active == nil {
		return true
	}
	// Only an administrator replaces a certificate that came another way.
	return active.Source == "acme" && active.Until.Sub(now) <= time.Duration(c.ACME.RenewBefore)*24*time.Hour
}

// running reports whether an order is under way. One that is older than any
// lease was on a server that has stopped.
func (c config) running(now time.Time) bool {
	if c.Order.Status != "pending" || c.Order.Started == nil {
		return false
	}
	started, err := time.Parse(time.RFC3339, *c.Order.Started)
	return err == nil && now.Sub(started) < leaseLongest
}

// renew orders a new certificate when the active one ends soon.
func (m *Manager) renew(ctx context.Context) error {
	c, active, err := m.now(ctx)
	if err != nil || !c.due(active, time.Now()) {
		return err
	}
	mine, err := m.claim(ctx)
	if err != nil {
		return fmt.Errorf("claim the lease for orders: %w", err)
	}
	if !mine {
		return nil
	}
	m.underLease(ctx, func(ctx context.Context) {
		// Another server may have renewed it a moment ago.
		if c, active, err := m.now(ctx); err == nil && c.due(active, time.Now()) {
			m.runOrder(ctx, "renewal")
		}
	})
	return nil
}

func (m *Manager) now(ctx context.Context) (config, *summary, error) {
	c, err := m.load(ctx, m.kit.DB)
	if err != nil {
		return c, nil, err
	}
	active, err := m.active(ctx)
	return c, active, err
}
