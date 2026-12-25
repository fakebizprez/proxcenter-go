package client

import (
	"context"
	"fmt"
	"net/url"
	"time"
)

// CephSample is one hour of the Ceph of a cluster.
type CephSample struct {
	At       time.Time `json:"at"`
	Used     float64   `json:"used"`
	Size     float64   `json:"size"`
	Read     float64   `json:"read"` // bytes per second
	Written  float64   `json:"written"`
	ReadOps  float64   `json:"readOps"` // per second
	WriteOps float64   `json:"writeOps"`
	Unwell   float64   `json:"unwell"` // share of the time in which Ceph complained
}

// CephCurve lists the last hours of the Ceph of a cluster.
func (c *Client) CephCurve(ctx context.Context, cluster string, hours int) ([]CephSample, error) {
	return read[[]CephSample](ctx, c, fmt.Sprintf("/api/v1/load/ceph?connection=%s&hours=%d", url.QueryEscape(cluster), hours))
}
