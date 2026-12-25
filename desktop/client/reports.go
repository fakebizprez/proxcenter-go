package client

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Mailing is a report that is sent by e-mail again and again.
type Mailing struct {
	ID         string     `json:"id,omitempty"`
	Name       string     `json:"name"`
	Parts      []string   `json:"parts"` // clusters, availability, load, backups or alerts
	Recipients []string   `json:"recipients"`
	Every      string     `json:"every"` // day, week or month
	Day        int        `json:"day"`   // of the week from Monday, 1, or of the month
	Hour       int        `json:"hour"`
	Zone       string     `json:"zone"`
	On         bool       `json:"enabled"`
	Owner      string     `json:"owner,omitempty"` // whose rights it is made with
	Next       *time.Time `json:"next,omitempty"`
	Last       *time.Time `json:"last,omitempty"`
	Error      string     `json:"error,omitempty"` // of the last time
}

const mailings = "/api/v1/reports/mailings"

// InfrastructureReport makes a report over the last "day", "week" or "month". name ends in
// .pdf, or in .html when the server cannot make PDF files.
func (c *Client) InfrastructureReport(ctx context.Context, parts []string, period, zone string) (name string, content []byte, err error) {
	q := url.Values{"parts": {strings.Join(parts, ",")}, "period": {period}, "zone": {zone}}
	content, err = c.fileIn(ctx, "/api/v1/reports/file?"+q.Encode(), 5*time.Minute)
	name = "Report " + time.Now().Format(time.DateOnly)
	if strings.HasPrefix(string(content), "%PDF") {
		return name + ".pdf", content, err
	}
	return name + ".html", content, err
}

// Mailings lists the reports that are sent.
func (c *Client) Mailings(ctx context.Context) ([]Mailing, error) {
	return read[[]Mailing](ctx, c, mailings)
}

// SaveMailing changes one, or makes one that has no id. The caller becomes its
// owner.
func (c *Client) SaveMailing(ctx context.Context, m Mailing) error {
	id := m.ID
	m.ID, m.Owner, m.Next, m.Last, m.Error = "", "", nil, nil, ""
	if id != "" {
		return c.tell(ctx, http.MethodPut, mailings+"/"+url.PathEscape(id), m)
	}
	return c.tell(ctx, http.MethodPost, mailings, m)
}

// DeleteMailing ends it.
func (c *Client) DeleteMailing(ctx context.Context, id string) error {
	return c.tell(ctx, http.MethodDelete, mailings+"/"+url.PathEscape(id), nil)
}

// SendMailing sends it at once.
func (c *Client) SendMailing(ctx context.Context, id string) error {
	_, err := sendWithin[struct{}](ctx, c, 5*time.Minute, http.MethodPost, mailings+"/"+url.PathEscape(id)+"/send", nil)
	return err
}
