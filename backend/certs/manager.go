// Package certs serves HTTPS: its settings, the certificates an administrator
// brings or that this server makes, and those a certificate authority gives by
// ACME and that are renewed in time. Ported from legacy/frontend/src/lib/tls
// and the routes below settings/tls.
//
// Intended differences from Node:
//
//   - A stored certificate that cannot be used is replaced by a temporary one,
//     as when the encryption keys are lost. In Node, HTTPS stays closed.
//   - A private key or certificate that Node's cryptography library reads and
//     Go's does not is refused when it is brought.
//   - Certificates that a private authority signs are trusted through
//     NODE_EXTRA_CA_CERTS, as in Node, but only for orders.
//   - The progress of an order and the settings are changed one at a time.
package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/edge"
	s "github.com/fakebizprez/proxcenter-go/backend/settings/schema"
)

// Listener is what serves HTTPS.
type Listener interface {
	State() edge.State
	OpenSecure(port int, minVersion uint16, c edge.Certificate) error
	ChangeCertificate(edge.Certificate)
	CloseSecure()
	SetPolicy(edge.Policy)
}

// Manager keeps HTTPS as the settings say.
type Manager struct {
	kit      *api.Kit
	listener Listener
	holder   string // of the lease for renewals

	mu             sync.Mutex // for one apply at a time, and what follows
	temporary      *edge.Certificate
	renewTemporary time.Time

	background sync.WaitGroup // orders and changes of the listener
	alive      context.Context
	stop       context.CancelFunc

	// These replace the world outside in a test.
	order orderer
}

func trimmed(text string) string { return s.Trim(text) }

func lines(raw []byte) string { return strings.Join(names(raw), "\n") }

// Register adds the routes and the work beside them.
func Register(k *api.Kit, listener Listener) {
	m := newManager(k, listener)
	k.Background(m.run)
	const base = "/api/v1/settings/tls"
	row := func(action, resource string) *audit.Route {
		return &audit.Route{Category: "security", Action: action, ResourceType: resource}
	}
	k.Path(base, map[string]api.Route{"GET": {Do: m.show}, "PUT": {Do: m.update, Audit: row("update", "tls_settings")}})
	k.Path(base+"/self-signed", map[string]api.Route{"POST": {Do: m.makeOwn, Audit: row("create", "tls_certificate")}})
	k.Path(base+"/upload", map[string]api.Route{"POST": {Do: m.bring, Audit: row("create", "tls_certificate")}})
	change := row("update", "tls_certificate")
	change.ResourceParam = "id"
	k.Path(base+"/certificates/{id}/activate", map[string]api.Route{"POST": {Do: m.choose, Audit: change}})
	k.Path(base+"/acme/order", map[string]api.Route{"POST": {Do: m.startOrder, Audit: row("create", "tls_certificate")}})
	k.Path(base+"/acme/dns-test", map[string]api.Route{"POST": {Do: m.testDNS, NoAudit: "only reads the zones"}})
	public := api.Route{Do: m.answerChallenge, Public: "the certificate authority asks for it", NoKeys: true}
	for _, path := range []string{"/.well-known/acme-challenge/{token}", "/api/acme/challenge/{token}"} {
		k.Path(path, map[string]api.Route{"GET": public})
	}
}

func newManager(k *api.Kit, listener Listener) *Manager {
	m := &Manager{kit: k, listener: listener, holder: k.Getenv("PROXCENTER_INSTANCE_ID")}
	if m.holder == "" {
		m.holder, _ = os.Hostname()
	}
	m.alive, m.stop = context.WithCancel(context.Background())
	m.order = m.newOrderer()
	return m
}

const (
	renewEvery = time.Hour
	keysEvery  = 5 * time.Second
)

// run opens HTTPS, and looks every hour whether another server has renewed the
// certificate or this one should.
func (m *Manager) run(ctx context.Context) {
	defer func() { m.stop(); m.background.Wait() }()
	if err := m.first(ctx); err != nil {
		m.kit.Log.Error("cannot make the first certificate", "error", err)
	}
	m.tick(ctx)
	lost := m.kit.Keys.Err() != nil
	keys, hour := time.NewTicker(keysEvery), time.NewTicker(renewEvery)
	defer keys.Stop()
	defer hour.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-hour.C:
			m.tick(ctx)
		case <-keys.C:
			// The stored certificate comes back with the keys.
			now := m.kit.Keys.Err() != nil
			if lost && !now {
				if err := m.first(ctx); err != nil {
					m.kit.Log.Error("cannot make the first certificate", "error", err)
				}
				m.applyLogged(ctx)
			}
			lost = now
		}
	}
}

func (m *Manager) tick(ctx context.Context) {
	m.applyLogged(ctx)
	if err := m.renew(ctx); err != nil && ctx.Err() == nil {
		m.kit.Log.Error("cannot look after the certificate", "error", err)
	}
	if _, err := m.kit.DB.Exec(ctx, `DELETE FROM tls_acme_challenges WHERE expires_at < now() AT TIME ZONE 'UTC'`); err != nil && ctx.Err() == nil {
		m.kit.Log.Error("cannot remove old challenges", "error", err)
	}
}

func (m *Manager) applyLogged(ctx context.Context) {
	if err := m.apply(ctx); err != nil && ctx.Err() == nil {
		m.kit.Log.Error("cannot bring HTTPS in line with its settings", "error", err)
	}
}

// first makes a certificate on a new install, so that HTTPS can be turned on
// at once. Of several servers that start together, one makes it.
func (m *Manager) first(ctx context.Context) error {
	return pgx.BeginFunc(ctx, m.kit.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('tls:first certificate', 0))`); err != nil {
			return err
		}
		var some bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM tls_certificates)`).Scan(&some); err != nil || some {
			return err
		}
		made, err := m.own()
		if err != nil {
			return err
		}
		found, err := m.save(ctx, tx, "self_signed", made)
		if err == nil {
			m.kit.Log.Info("made a self-signed certificate", "name", found.Name)
		}
		return err
	})
}

// own makes a certificate for the names of this server.
func (m *Manager) own() (brought, error) {
	cert, key, err := selfSigned(ownNames(m.kit.Getenv), 825)
	return brought{cert: cert, key: key}, err
}

var versions = map[string]uint16{"TLSv1.2": tls.VersionTLS12, "TLSv1.3": tls.VersionTLS13}

// apply brings the listener in line with the database.
//
// Plain HTTP is sent to HTTPS only while HTTPS is open. Otherwise it is the way
// back in.
func (m *Manager) apply(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.load(ctx, m.kit.DB)
	if err != nil {
		return err
	}
	policy := edge.Policy{Redirect: c.Redirect, Port: edge.PublicPort(m.kit.Getenv("APP_URL")), HSTS: c.hsts()}
	grounded := edge.Policy{Port: policy.Port}
	state := m.listener.State()
	if !c.Enabled {
		m.listener.SetPolicy(grounded)
		if state.Listening {
			m.listener.CloseSecure()
		}
		return nil
	}
	now, err := m.material(ctx)
	if err != nil {
		return err // what is open stays open
	}
	if now == nil {
		m.listener.SetPolicy(grounded)
		return nil
	}
	if state.Listening && state.MinVersion != versions[c.MinVersion] {
		m.listener.SetPolicy(grounded)
		m.listener.CloseSecure()
		state = edge.State{}
	}
	if !state.Listening {
		if err := m.listener.OpenSecure(port(m.kit), versions[c.MinVersion], *now); err != nil {
			m.listener.SetPolicy(grounded)
			return &openError{err}
		}
	} else if state.Served != now.Served {
		m.listener.ChangeCertificate(*now)
	}
	m.listener.SetPolicy(policy)
	return nil
}

// openError is why HTTPS does not open. It holds nothing secret.
type openError struct{ error }

func (e *openError) Error() string { return "HTTPS does not open: " + e.error.Error() }

// joined returns a context with the values of ctx that also ends with other.
func joined(ctx, other context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	stop := context.AfterFunc(other, func() { cancel(errStopped) })
	return ctx, func() { stop(); cancel(nil) }
}

var errStopped = errors.New("the server stopped while the order was running")

func (c config) hsts() string {
	if !c.HSTS.Enabled {
		return ""
	}
	value := "max-age=" + strconv.Itoa(c.HSTS.MaxAge)
	if c.HSTS.SubDomains {
		value += "; includeSubDomains"
	}
	if c.HSTS.Preload {
		value += "; preload"
	}
	return value
}

// roots are the authorities that may vouch for a certificate authority.
func roots(getenv func(string) string) (*x509.CertPool, error) {
	file := getenv("NODE_EXTRA_CA_CERTS")
	if file == "" {
		return nil, nil // those of the system
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	extra, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	pool.AppendCertsFromPEM(extra)
	return pool, nil
}
