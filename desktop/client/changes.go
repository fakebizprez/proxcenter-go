package client

import (
	"context"
	"net/url"
	"strconv"
	"time"
)

// ConfigChange is something that was changed in a cluster, also by hand in
// Proxmox.
type ConfigChange struct {
	ID        int64     `json:"id"`
	ClusterID string    `json:"connection"`
	Cluster   string    `json:"cluster"`
	At        time.Time `json:"at"`    // it was found then
	Since     time.Time `json:"since"` // and was not there then
	Kind      string    `json:"kind"`
	Object    string    `json:"object"`
	Name      string    `json:"name"`
	Node      string    `json:"node"`
	Action    string    `json:"action"` // added, changed or removed
	Fields    []struct {
		Key    string `json:"key"`
		Before string `json:"before"`
		After  string `json:"after"`
		Hidden bool   `json:"hidden"` // it may be a secret
	} `json:"fields"`
	Who []string `json:"who"` // users whose tasks ran on it at that time
}

// ChangeLog lists the newest changes before the line with an id, or the newest
// of all for 0. cluster and kind may be empty. more says that there are older
// ones.
func (c *Client) ChangeLog(ctx context.Context, cluster, kind string, before int64) (all []ConfigChange, more bool, err error) {
	q := url.Values{}
	for k, v := range map[string]string{"connection": cluster, "kind": kind} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if before > 0 {
		q.Set("before", strconv.FormatInt(before, 10))
	}
	v, err := Get[struct {
		Data []ConfigChange `json:"data"`
		More bool           `json:"more"`
	}](ctx, c, "/api/v1/change-log?"+q.Encode())
	return v.Data, v.More, err
}
