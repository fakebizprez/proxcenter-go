package certs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	s "github.com/fakebizprez/proxcenter-go/backend/settings/schema"
)

// answer is what every route about the settings says.
type answer struct {
	Settings config   `json:"settings"`
	Binding  bool     `json:"eabConfigured"`
	Secrets  []string `json:"dnsSecretsConfigured"`
}

func answerOf(c config) answer { return answer{c.shown(), c.ACME.Binding != nil, c.secretsSet()} }

func (m *Manager) show(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	now, active, err := m.now(c.Context())
	if err != nil {
		return err
	}
	type listening struct {
		Listening bool `json:"listening"`
		Port      *int `json:"port"`
	}
	type urls struct {
		OK     bool     `json:"ok"`
		Issues []string `json:"issues"`
	}
	state := m.listener.State()
	l := listening{Listening: state.Listening}
	if state.Listening {
		l.Port = &state.Port
	}
	wrong := m.wrongURLs()
	return c.JSON(http.StatusOK, struct {
		answer
		Active   *summary  `json:"active"`
		Listener listening `json:"listener"`
		Port     int       `json:"tlsPort"`
		URLs     urls      `json:"urlCoherence"`
	}{answerOf(now), active, l, port(m.kit), urls{len(wrong) == 0, wrong}})
}

func (m *Manager) update(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	body, err := settings.Body(c)
	if err != nil {
		return err
	}
	saved, err := m.change(c.Context(), func(now *config) error {
		sealed, err := seal(m.kit.Keys, body, *now)
		if err != nil {
			return err
		}
		var next config
		issues, err := form.Decode(sealed, &next)
		if err != nil {
			return err
		}
		if len(issues) > 0 {
			return &api.Refusal{Status: http.StatusBadRequest, Body: struct {
				Error   string `json:"error"`
				Details s.Flat `json:"details"`
			}{"Invalid payload", s.Flatten(issues)}}
		}
		// The outcome of an order belongs to the order, not to the form. It says
		// nothing any more once another certificate is wanted.
		next.orderState = now.orderState
		a, b := now.ACME, next.ACME
		if now.Order.Status != "pending" && (a.Directory != b.Directory || a.Challenge != b.Challenge || !slices.Equal(a.Domains, b.Domains)) {
			next.orderState = defaults().orderState
		}
		*now = next
		return nil
	})
	if err != nil {
		return err
	}
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "tls.settings", Category: "security", ResourceType: "tls_settings", Details: map[string]any{
		"enabled": saved.Enabled, "source": saved.Source, "redirectHttp": saved.Redirect, "hsts": saved.HSTS.Enabled, "minVersion": saved.MinVersion,
		"directoryUrl": saved.ACME.Directory, "domains": saved.ACME.Domains, "challenge": saved.ACME.Challenge, "dnsProvider": saved.usedProvider(),
	}}); err != nil {
		return err
	}
	// This answer may travel over the very listener that has to close.
	if state := m.listener.State(); state.Listening && (!saved.Enabled || state.MinVersion != versions[saved.MinVersion]) {
		m.background.Go(func() { m.applyLogged(m.alive) })
	} else if err := m.applyFor(c); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, answerOf(saved))
}

// applyFor brings HTTPS in line after a change that is stored.
func (m *Manager) applyFor(c *api.Call) error {
	err := m.apply(c.Context())
	if closed := (*openError)(nil); errors.As(err, &closed) {
		m.kit.Log.Error("HTTPS does not open", "error", err)
		return api.Refuse(http.StatusInternalServerError, "the change is saved, but "+err.Error())
	}
	return err
}

// store saves a certificate, shows it and answers with it.
func (m *Manager) store(c *api.Call, source, action string, b brought) error {
	var saved *summary
	err := c.Tx(func(tx pgx.Tx) (err error) {
		if saved, err = m.save(c.Context(), tx, source, b); err != nil {
			return err
		}
		details := map[string]any{"sanNames": saved.Names, "fingerprint": saved.Fingerprint}
		if source == "uploaded" {
			details["notAfter"] = saved.Until
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: action, Category: "security", ResourceType: "tls_certificate", ResourceID: saved.ID, ResourceName: saved.Name, Details: details})
		return err
	})
	if err != nil {
		return err
	}
	return m.shows(c, saved)
}

func (m *Manager) shows(c *api.Call, now *summary) error {
	if err := m.applyFor(c); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"certificate": now})
}

func (m *Manager) makeOwn(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	made, err := m.own()
	if err != nil {
		return err
	}
	return m.store(c, "self_signed", "tls.selfsign", made)
}

var uploadForm = s.Object(
	s.Field{Name: "certPem", Type: s.String().Min(1).Max(100_000)},
	s.Field{Name: "chainPem", Type: s.String().Max(500_000).Nullable().Optional()},
	s.Field{Name: "keyPem", Type: s.String().Min(1).Max(100_000)},
)

func (m *Manager) bring(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	body, err := settings.Body(c)
	if err != nil {
		return err
	}
	var in struct {
		Cert  string  `json:"certPem"`
		Chain *string `json:"chainPem"`
		Key   string  `json:"keyPem"`
	}
	issues, err := uploadForm.Decode(body, &in)
	if err != nil {
		return err
	}
	if len(issues) > 0 {
		return api.Refuse(http.StatusBadRequest, "Invalid payload")
	}
	b := brought{cert: in.Cert, key: in.Key}
	if in.Chain != nil {
		b.chain = *in.Chain
	}
	err = m.store(c, "uploaded", "tls.import", b)
	if p := (*Problem)(nil); errors.As(err, &p) {
		return &api.Refusal{Status: http.StatusBadRequest, Body: struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}{p.Message, p.Code}}
	}
	return err
}

func (m *Manager) choose(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	var now *summary
	err := c.Tx(func(tx pgx.Tx) (err error) {
		if now, err = m.activate(c.Context(), tx, c.Param("id")); err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: "tls.activate", Category: "security", ResourceType: "tls_certificate", ResourceID: now.ID, ResourceName: now.Name,
			Details: map[string]any{"fingerprint": now.Fingerprint, "source": now.Source}})
		return err
	})
	if gone := errUnknown(""); errors.As(err, &gone) {
		return api.Refuse(http.StatusBadRequest, gone.Error())
	}
	if err != nil {
		return err
	}
	return m.shows(c, now)
}

func (m *Manager) testDNS(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	now, err := m.load(c.Context(), c.DB)
	if err != nil {
		return err
	}
	if len(now.ACME.Domains) == 0 {
		return api.Refuse(http.StatusBadRequest, "no domain configured")
	}
	zone, err := m.zone(now)
	wrong := checkZone(c.Context(), zone, err, now.ACME.Domains)
	return c.JSON(http.StatusOK, struct {
		OK       bool      `json:"ok"`
		Failures []failure `json:"failures"`
	}{len(wrong) == 0, wrong})
}

// startOrder starts an order. It takes minutes, so the page looks at the
// settings for its progress.
func (m *Manager) startOrder(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	now, err := m.load(c.Context(), c.DB)
	if err != nil {
		return err
	}
	if now.running(time.Now()) {
		return api.Refuse(http.StatusConflict, "an order is already running")
	}
	if len(now.ACME.Domains) == 0 {
		return api.Refuse(http.StatusBadRequest, "no domain configured")
	}
	mine, err := m.claim(c.Context())
	if err != nil {
		m.kit.Log.Error("cannot start an order", "error", err)
		return api.Refuse(http.StatusInternalServerError, "could not start the order")
	}
	if !mine {
		return api.Refuse(http.StatusConflict, "an order is already running")
	}
	later := audit.Later(c.R).Context()
	m.background.Go(func() {
		ctx, cancel := joined(later, m.alive)
		defer cancel()
		m.underLease(ctx, func(ctx context.Context) { m.runOrder(ctx, "manual") })
	})
	return c.JSON(http.StatusAccepted, map[string]bool{"accepted": true})
}

func (m *Manager) answerChallenge(c *api.Call) error {
	var text string
	err := c.DB.QueryRow(c.Context(), `SELECT key_authorization FROM tls_acme_challenges WHERE token = $1 AND expires_at > $2`, c.Param("token"), time.Now().UTC()).Scan(&text)
	if errors.Is(err, pgx.ErrNoRows) {
		c.W.Header().Set("Content-Type", "text/plain;charset=UTF-8")
		c.W.WriteHeader(http.StatusNotFound)
		_, err = io.WriteString(c.W, "Not found")
		return err
	}
	if err != nil {
		return fmt.Errorf("look for the answer to an authority: %w", err)
	}
	c.W.Header().Set("Content-Type", "text/plain; charset=utf-8")
	c.W.Header().Set("Cache-Control", "no-store")
	_, err = io.WriteString(c.W, text)
	return err
}
