package client

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Alert is something ProxCenter found wrong.
type Alert struct {
	ID          string    `json:"id"`
	Fingerprint string    `json:"fingerprint"` // the same each time it comes back
	Severity    string    `json:"severity"`    // crit, warn or info
	Message     string    `json:"message"`
	Source      string    `json:"source"`
	Entity      string    `json:"entityName"`
	Status      string    `json:"status"` // active, acknowledged or resolved
	By          string    `json:"acknowledgedBy"`
	First       time.Time `json:"firstSeenAt"`
	Last        time.Time `json:"lastSeenAt"`
	Times       int       `json:"occurrences"`
}

// The states of an alert. An empty one asks for all.
const (
	Active       = "active"
	Acknowledged = "acknowledged"
	Resolved     = "resolved"
)

// Alerts lists the newest alerts in a state.
func (c *Client) Alerts(ctx context.Context, status string) ([]Alert, error) {
	q := url.Values{"limit": {"500"}}
	if status != "" {
		q.Set("status", status)
	}
	return read[[]Alert](ctx, c, "/api/v1/alerts?"+q.Encode())
}

// What can be done with an alert.
const (
	Acknowledge = "acknowledge"
	Resolve     = "resolve"
	Reopen      = "reopen"
)

// MarkAlert does something with an alert.
func (c *Client) MarkAlert(ctx context.Context, id, action string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPatch, "/api/v1/alerts", map[string]any{"ids": []string{id}, "action": action})
	return err
}

// Entry is a task or a line of the log of a cluster.
type Entry struct {
	ID          string    `json:"id"`
	Time        time.Time `json:"ts"`
	Level       string    `json:"level"`    // info, warning or error
	Category    string    `json:"category"` // task or log
	Type        string    `json:"type"`
	Entity      string    `json:"entity"`
	Name        string    `json:"entityName"`
	Node        string    `json:"node"`
	User        string    `json:"user"`
	Message     string    `json:"message"`
	Cluster     string    `json:"connectionId"`
	ClusterName string    `json:"connectionName"`
	Initiator   *struct {
		Email string `json:"email"`
	} `json:"initiatedBy"`
}

// Who is the person behind an entry, or the account in Proxmox.
func (e Entry) Who() string {
	if e.Initiator != nil && e.Initiator.Email != "" {
		return e.Initiator.Email
	}
	return e.User
}

// History lists the last entries of every cluster, newest first.
func (c *Client) History(ctx context.Context) ([]Entry, error) {
	return read[[]Entry](ctx, c, "/api/v1/events?limit=500")
}

// Deed is a row of the audit log.
type Deed struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"timestamp"`
	Email    string    `json:"user_email"`
	Account  string    `json:"service_account_name"`
	Token    string    `json:"api_token_name"`
	Action   string    `json:"action"`
	Category string    `json:"category"`
	Kind     string    `json:"resource_type"`
	Target   string    `json:"resource_id"`
	Name     string    `json:"resource_name"`
	Details  string    `json:"details"` // JSON
	IP       string    `json:"ip_address"`
	Status   string    `json:"status"` // success, warning or failure
	Error    string    `json:"error_message"`
}

// Audit returns rows of the audit log, newest first, and how many there are.
// search is a part of who did it, of the action or of the name, and may be empty.
func (c *Client) Audit(ctx context.Context, search string, limit, offset int) ([]Deed, int, error) {
	q := url.Values{"limit": {strconv.Itoa(limit)}, "offset": {strconv.Itoa(offset)}}
	if search != "" {
		q.Set("search", search)
	}
	a, err := Get[struct {
		Data []Deed `json:"data"`
		Meta struct {
			Total int `json:"total"`
		} `json:"meta"`
	}](ctx, c, "/api/v1/audit?"+q.Encode())
	return a.Data, a.Meta.Total, err
}
