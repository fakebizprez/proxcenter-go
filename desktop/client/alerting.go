package client

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// AlertRule makes an alert when a number of a node or a guest reaches a limit.
type AlertRule struct {
	ID        string  `json:"id,omitempty"`
	Name      string  `json:"name"`
	On        bool    `json:"enabled"`
	Metric    string  `json:"metric"`   // "cpu", "memory", "disk", "uptime", "node_offline" or "vm_stopped"
	Operator  string  `json:"operator"` // "gt", "gte", "lt", "lte", "eq" or "neq"
	Threshold float64 `json:"threshold"`
	Minutes   int     `json:"duration"`
	Severity  string  `json:"severity"`  // "info", "warning" or "critical"
	Scope     string  `json:"scopeType"` // "all", "connection", "node" or "vm"
	// Target is a connection, "connection/node" or "connection/number".
	Target string `json:"scopeTarget"`
}

const alertRules = "/api/v1/alert-rules"

// AlertRules lists the rules, newest first.
func (c *Client) AlertRules(ctx context.Context) ([]AlertRule, error) {
	return read[[]AlertRule](ctx, c, alertRules)
}

// SaveAlertRule changes a rule, or makes one that has no id.
func (c *Client) SaveAlertRule(ctx context.Context, r AlertRule) error {
	method, path := http.MethodPost, alertRules
	if r.ID != "" {
		method, path = http.MethodPut, path+"/"+url.PathEscape(r.ID)
	}
	_, err := Send[struct{}](ctx, c, method, path, r)
	return err
}

// DeleteAlertRule deletes a rule. Its alerts end.
func (c *Client) DeleteAlertRule(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, alertRules+"/"+url.PathEscape(id), nil)
	return err
}

// Silence keeps an alert from sending messages. Until is nil for ever.
type Silence struct {
	Fingerprint string     `json:"fingerprint"`
	Since       time.Time  `json:"silencedAt"`
	Until       *time.Time `json:"silencedUntil"`
	Reason      string     `json:"reason"`
}

// Silences lists them. Some may be over.
func (c *Client) Silences(ctx context.Context) ([]Silence, error) {
	return read[[]Silence](ctx, c, "/api/v1/alerts/silence")
}

// Mute silences an alert for "1h", "6h", "24h", "7d" or "indefinite".
func (c *Client) Mute(ctx context.Context, fingerprint, long, reason string) error {
	body := map[string]string{"fingerprint": fingerprint, "duration": long}
	if reason != "" {
		body["reason"] = reason
	}
	_, err := Send[struct{}](ctx, c, http.MethodPost, "/api/v1/alerts/silence", body)
	return err
}

// Unmute ends a silence.
func (c *Client) Unmute(ctx context.Context, fingerprint string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, "/api/v1/alerts/silence?fingerprint="+url.QueryEscape(fingerprint), nil)
	return err
}

// Hook is a web address that gets messages. The server shows only its host. URL
// is empty for one that stays as it is.
type Hook struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
	Host string `json:"-"`
}

// Mail is how messages are sent by e-mail. Password is empty for one that stays.
type Mail struct {
	On       bool     `json:"enabled"`
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Security string   `json:"security"` // "tls", "starttls" or "none"
	User     string   `json:"user"`
	Password string   `json:"password,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

// Messages is where alerts are sent.
type Messages struct {
	Mail        Mail   `json:"email"`
	Hooks       []Hook `json:"webhooks"`
	Severity    string `json:"severity"` // the least one that is sent
	Ended       bool   `json:"resolved"`
	HasPassword bool   `json:"-"`
}

const alertMessages = "/api/v1/alerts/messages"

// Messages reads where alerts are sent. Only a super admin of the provider may.
func (c *Client) Messages(ctx context.Context) (Messages, error) {
	a, err := read[struct {
		Messages
		HasPassword bool `json:"hasPassword"`
		Hooks       []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			Host string `json:"host"`
		} `json:"webhooks"`
	}](ctx, c, alertMessages)
	out := a.Messages
	out.HasPassword = a.HasPassword
	for _, h := range a.Hooks {
		out.Hooks = append(out.Hooks, Hook{ID: h.ID, Name: h.Name, Host: h.Host})
	}
	return out, err
}

// SetMessages changes where alerts are sent.
func (c *Client) SetMessages(ctx context.Context, m Messages) error {
	if m.Hooks == nil {
		m.Hooks = []Hook{}
	}
	_, err := Send[struct{}](ctx, c, http.MethodPut, alertMessages, m)
	return err
}

// Tried says how a test message to one place went. Error is "" when it arrived.
type Tried struct {
	Name  string `json:"name"`
	Error string `json:"error"`
}

// TryMessages sends a test message to every place.
func (c *Client) TryMessages(ctx context.Context) ([]Tried, error) {
	a, err := Send[data[[]Tried]](ctx, c, http.MethodPost, alertMessages+"/test", nil)
	return a.Data, err
}
