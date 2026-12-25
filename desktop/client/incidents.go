package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Incident is the record of something that went wrong.
type Incident struct {
	ID       string     `json:"id"`
	Title    string     `json:"title"`
	Severity string     `json:"severity"` // crit, warn or info
	Started  time.Time  `json:"started"`
	Ended    *time.Time `json:"ended"` // nil while it is open
	Cause    string     `json:"cause"`
	Effect   string     `json:"effect"`
	By       string     `json:"by"`
	Alerts   int        `json:"alerts"`
	Tasks    int        `json:"tasks"` // that are not done
}

// IncidentAlert is a copy of an alert.
type IncidentAlert struct {
	ID       string    `json:"id"`
	Severity string    `json:"severity"`
	Message  string    `json:"message"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Status   string    `json:"status"` // as of an alert, or "deleted"
}

// IncidentEntry is a note, a task or what happened to the incident.
type IncidentEntry struct {
	ID       string     `json:"id"`
	Kind     string     `json:"kind"` // note, task, or event for what the server wrote
	Text     string     `json:"text"`
	At       time.Time  `json:"at"`
	AuthorID string     `json:"authorId"`
	Author   string     `json:"author"`
	Edited   *time.Time `json:"edited"`
	Done     *time.Time `json:"done"`
	DoneBy   string     `json:"doneBy"`
}

// IncidentRecord is an incident with everything that was written.
type IncidentRecord struct {
	Incident Incident        `json:"incident"`
	Alerts   []IncidentAlert `json:"alerts"`
	Entries  []IncidentEntry `json:"entries"`
}

// Outage is something that was down while an incident went on.
type Outage struct {
	Cluster string    `json:"cluster"`
	Kind    string    `json:"kind"` // cluster, node or guest
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Still   bool      `json:"still"`
}

// AuditedDeed is a change somebody made.
type AuditedDeed struct {
	At     time.Time `json:"at"`
	Who    string    `json:"who"`
	Action string    `json:"action"`
	Kind   string    `json:"kind"`
	Name   string    `json:"name"`
	Failed bool      `json:"failed"`
}

// Around is what else happened during an incident.
type Around struct {
	Outages []Outage       `json:"outages"`
	Changes []AuditedDeed  `json:"changes"`
	Hidden  bool           `json:"changesHidden"` // the caller may not read the audit log
	Found   []ConfigChange `json:"found"`         // in the clusters, also by hand
}

const incidents = "/api/v1/incidents"

func incident(id string, more ...string) string {
	path := incidents + "/" + url.PathEscape(id)
	for _, m := range more {
		path += "/" + url.PathEscape(m)
	}
	return path
}

// Incidents lists them, the open ones first. state is "open", "solved" or
// "all".
func (c *Client) Incidents(ctx context.Context, state string) ([]Incident, error) {
	return read[[]Incident](ctx, c, incidents+"?state="+url.QueryEscape(state))
}

// Incident reads one.
func (c *Client) Incident(ctx context.Context, id string) (IncidentRecord, error) {
	return read[IncidentRecord](ctx, c, incident(id))
}

// Around tells what else happened.
func (c *Client) Around(ctx context.Context, id string) (Around, error) {
	return read[Around](ctx, c, incident(id, "around"))
}

// IncidentReport is a PDF of an incident.
func (c *Client) IncidentReport(ctx context.Context, id string) ([]byte, error) {
	pdf, err := c.file(ctx, incident(id, "report"))
	var refused *Error
	if errors.As(err, &refused) && strings.Contains(refused.Message, "PROXCENTER_REPORTING_URL") {
		return nil, errNoPrinter
	}
	return pdf, err
}

// OpenIncident makes one, from alerts or from nothing, and returns its id.
func (c *Client) OpenIncident(ctx context.Context, title string, alerts ...string) (string, error) {
	out, err := Send[struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}](ctx, c, http.MethodPost, incidents, map[string]any{"title": title, "alerts": append([]string{}, alerts...)})
	return out.Data.ID, err
}

// SaveIncident changes the text, the severity and the times. An end that is
// nil opens it again.
func (c *Client) SaveIncident(ctx context.Context, i Incident) error {
	_, err := Send[struct{}](ctx, c, http.MethodPatch, incident(i.ID), map[string]any{
		"title": i.Title, "severity": i.Severity, "cause": i.Cause, "effect": i.Effect, "started": i.Started, "ended": i.Ended, "open": i.Ended == nil})
	return err
}

// SolveIncident says that it is over, or that it is not.
func (c *Client) SolveIncident(ctx context.Context, id string, solved bool) error {
	_, err := Send[struct{}](ctx, c, http.MethodPatch, incident(id), map[string]bool{"open": !solved})
	return err
}

// DeleteIncident deletes it with its notes. Its alerts stay.
func (c *Client) DeleteIncident(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, incident(id), nil)
	return err
}

// AddToIncident adds alerts.
func (c *Client) AddToIncident(ctx context.Context, id string, alerts ...string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, incident(id, "alerts"), map[string][]string{"alerts": alerts})
	return err
}

// TakeFromIncident takes an alert out.
func (c *Client) TakeFromIncident(ctx context.Context, id, alert string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, incident(id, "alerts", alert), nil)
	return err
}

// WriteEntry adds a note or a task, or changes the text of one that has an id.
func (c *Client) WriteEntry(ctx context.Context, id string, e IncidentEntry) error {
	if e.ID != "" {
		_, err := Send[struct{}](ctx, c, http.MethodPatch, incident(id, "entries", e.ID), map[string]string{"text": e.Text})
		return err
	}
	_, err := Send[struct{}](ctx, c, http.MethodPost, incident(id, "entries"), map[string]string{"kind": e.Kind, "text": e.Text})
	return err
}

// TickEntry says that a task is done, or that it is not.
func (c *Client) TickEntry(ctx context.Context, id, entry string, done bool) error {
	_, err := Send[struct{}](ctx, c, http.MethodPatch, incident(id, "entries", entry), map[string]bool{"done": done})
	return err
}

// DeleteEntry deletes a note or a task.
func (c *Client) DeleteEntry(ctx context.Context, id, entry string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, incident(id, "entries", entry), nil)
	return err
}
