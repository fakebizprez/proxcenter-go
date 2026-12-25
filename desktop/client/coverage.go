package client

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
)

// Uncovered is a guest that no backup job takes.
type Uncovered struct {
	Cluster     string   `json:"connId"`
	ClusterName string   `json:"connectionName"`
	Node        string   `json:"node"`
	VMID        string   `json:"vmid"`
	Type        string   `json:"type"`
	Name        string   `json:"name"`
	Reason      string   `json:"reason"` // excluded, other_node, disabled_job, not_selected or no_job
	Jobs        []string `json:"jobIds"` // the jobs behind that
}

// Coverage is which guests have a backup job. It does not say that a backup
// succeeded.
type Coverage struct {
	Guests  []Uncovered `json:"guests"`
	Summary struct {
		Total   int            `json:"total"`
		Covered int            `json:"covered"`
		Ignored map[string]int `json:"ignored"` // template, tag and grace
	} `json:"summary"`
	Rules  CoverageRules `json:"settings"`
	Errors []struct {
		Name  string `json:"connectionName"`
		Error string `json:"error"`
	} `json:"errors"`
}

// CoverageRules say which guests need no job.
type CoverageRules struct {
	Grace float64 `json:"graceHours"` // for new ones
	Tag   string  `json:"excludeTag"`
}

// Coverage reads which guests no backup job takes.
func (c *Client) Coverage(ctx context.Context) (Coverage, error) {
	return read[Coverage](ctx, c, "/api/v1/backups/coverage")
}

const thresholds = "/api/v1/settings/alerts/thresholds"

// SetCoverage changes which guests need no job. The settings beside these stay.
func (c *Client) SetCoverage(ctx context.Context, r CoverageRules) error {
	all, err := Get[map[string]any](ctx, c, thresholds)
	if err != nil {
		return err
	}
	all = maps.Clone(all)
	if all == nil {
		return errors.New("the server sent no settings")
	}
	all["backup_coverage_grace_hours"], all["backup_coverage_exclude_tag"] = r.Grace, r.Tag
	return c.tell(ctx, http.MethodPut, thresholds, all)
}

var cannotTake = map[string]string{
	"pool":       "This job backs up a pool. Put the guest in that pool instead.",
	"other_node": "This job backs up another node only.",
	"already":    "This job backs up the guest already.",
}

// TakeInto adds a guest to a backup job.
func (c *Client) TakeInto(ctx context.Context, j Job, vmid string) error {
	err := c.tell(ctx, http.MethodPost, j.path()+"/guests", map[string]any{"vmid": vmid})
	var refused *Error
	if errors.As(err, &refused) {
		var body struct{ Reason string }
		_ = json.Unmarshal(refused.Body, &body)
		if why := cannotTake[body.Reason]; why != "" {
			return errors.New(why)
		}
	}
	return err
}
