package client

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Uptime is the seconds something spent in each state.
type Uptime struct {
	Up           int64    `json:"up"`
	Down         int64    `json:"down"`
	Maintenance  int64    `json:"maintenance"`
	Unmeasured   int64    `json:"unmeasured"`
	Outages      int      `json:"outages"`
	Availability *float64 `json:"availability"` // in percent, nil when nothing was measured
	Coverage     *float64 `json:"coverage"`
}

// UptimeSpan is a time in which something was not up: "down", "maintenance" or
// "unmeasured".
type UptimeSpan struct {
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
	State string    `json:"state"`
}

// Measured is a cluster, a node or a guest over a time.
type Measured struct {
	Cluster string `json:"connection"` // its id
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Name    string `json:"name"`
	Now     string `json:"now"`
	Uptime
	Spans []UptimeSpan `json:"spans"`
}

// ClusterUptime is a cluster with its nodes.
type ClusterUptime struct {
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Cluster *Measured  `json:"cluster"`
	Nodes   []Measured `json:"nodes"`
}

// Uptimes measures the clusters over "24h", "7d", "30d" or "1y".
func (c *Client) Uptimes(ctx context.Context, period string) ([]ClusterUptime, error) {
	return read[[]ClusterUptime](ctx, c, "/api/v1/availability/overview?period="+url.QueryEscape(period))
}

// PolicyGuest is a guest that a policy names.
type PolicyGuest struct {
	Cluster string `json:"connectionId"`
	VMID    int    `json:"vmid"`
}

// Level is a policy: guests that should be up for a share of the time.
type Level struct {
	ID      string        `json:"id"`
	Name    string        `json:"name"`
	Target  float64       `json:"target"`
	Guests  []PolicyGuest `json:"guests"`
	Tags    []string      `json:"tags"`
	Pools   []string      `json:"pools"`
	Enabled bool          `json:"enabled"`
	Figures LevelFigures  `json:"figures"`
}

// LevelFigures are the figures of all guests of a policy.
type LevelFigures struct {
	Uptime
	Guests int `json:"guests"`
	Below  int `json:"below"` // guests under the target
	Budget struct {
		Allowed int64 `json:"allowed"` // seconds
		Left    int64 `json:"left"`    // below 0 when the policy is missed
	} `json:"budget"`
}

const levels = "/api/v1/sla/policies"

// Levels lists the policies with their figures over a period. It reads all
// pages. target is what a new policy starts with.
func (c *Client) Levels(ctx context.Context, period string) (all []Level, target float64, err error) {
	for page := 1; ; page++ {
		v, err := Get[struct {
			Data   []Level `json:"data"`
			Total  int     `json:"total"`
			Target float64 `json:"defaultTarget"`
		}](ctx, c, levels+"?period="+url.QueryEscape(period)+"&page="+strconv.Itoa(page))
		if err != nil {
			return nil, 0, err
		}
		all, target = append(all, v.Data...), v.Target
		if len(v.Data) == 0 || len(all) >= v.Total {
			return all, target, nil
		}
	}
}

// LevelGuests returns the guests of a policy with their figures, the worst
// first, and the names of the clusters.
func (c *Client) LevelGuests(ctx context.Context, id, period string) ([]Measured, map[string]string, error) {
	v, err := Get[struct {
		Results     []Measured        `json:"results"`
		Connections map[string]string `json:"connections"`
	}](ctx, c, levels+"/"+url.PathEscape(id)+"?period="+url.QueryEscape(period))
	return v.Results, v.Connections, err
}

// SaveLevel makes a policy, or changes the one with the id.
func (c *Client) SaveLevel(ctx context.Context, l Level) error {
	body := map[string]any{"name": l.Name, "target": l.Target, "guests": append([]PolicyGuest{}, l.Guests...), "tags": append([]string{}, l.Tags...), "pools": append([]string{}, l.Pools...), "enabled": l.Enabled}
	if l.ID != "" {
		return c.tell(ctx, http.MethodPut, levels+"/"+url.PathEscape(l.ID), body)
	}
	return c.tell(ctx, http.MethodPost, levels, body)
}

// DeleteLevel deletes a policy with its planned work.
func (c *Client) DeleteLevel(ctx context.Context, id string) error {
	return c.tell(ctx, http.MethodDelete, levels+"/"+url.PathEscape(id), nil)
}

// Planned is a time of planned work that does not count against anybody.
type Planned struct {
	ID      string    `json:"id"`
	Scope   string    `json:"scope"` // connection, node, guest or policy
	Cluster string    `json:"connectionId"`
	Node    string    `json:"node"`
	VMID    int       `json:"vmid"`
	Level   string    `json:"policyId"`
	Starts  time.Time `json:"startsAt"`
	Ends    time.Time `json:"endsAt"`
	Reason  string    `json:"reason"`
	By      string    `json:"createdBy"`
}

const planned = "/api/v1/sla/maintenance-windows"

// Planned lists the newest planned work.
func (c *Client) Planned(ctx context.Context) (all []Planned, err error) {
	for page := 1; page <= 10; page++ {
		v, err := Get[struct {
			Data  []Planned `json:"data"`
			Total int       `json:"total"`
		}](ctx, c, planned+"?page="+strconv.Itoa(page))
		if err != nil {
			return nil, err
		}
		if all = append(all, v.Data...); len(v.Data) == 0 || len(all) >= v.Total {
			break
		}
	}
	return all, nil
}

// Plan adds planned work.
func (c *Client) Plan(ctx context.Context, p Planned) error {
	body := map[string]any{"scope": p.Scope, "startsAt": p.Starts.UTC().Format(time.RFC3339), "endsAt": p.Ends.UTC().Format(time.RFC3339), "reason": p.Reason}
	switch p.Scope {
	case "policy":
		body["policyId"] = p.Level
	case "guest":
		body["connectionId"], body["vmid"] = p.Cluster, p.VMID
	case "node":
		body["connectionId"], body["node"] = p.Cluster, p.Node
	default:
		body["connectionId"] = p.Cluster
	}
	return c.tell(ctx, http.MethodPost, planned, body)
}

// Unplan deletes planned work.
func (c *Client) Unplan(ctx context.Context, id string) error {
	return c.tell(ctx, http.MethodDelete, planned+"/"+url.PathEscape(id), nil)
}

// LevelSettings say how long figures are kept and what new policies aim at.
type LevelSettings struct {
	Days   int     `json:"retentionDays"`
	Target float64 `json:"defaultTarget"`
}

// LevelSettings reads the settings.
func (c *Client) LevelSettings(ctx context.Context) (LevelSettings, error) {
	return Get[LevelSettings](ctx, c, "/api/v1/availability/settings")
}

// SetLevelSettings stores the settings.
func (c *Client) SetLevelSettings(ctx context.Context, v LevelSettings) error {
	return c.tell(ctx, http.MethodPut, "/api/v1/availability/settings", v)
}
