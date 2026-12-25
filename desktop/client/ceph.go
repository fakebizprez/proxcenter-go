package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
)

// OSD is a disk that Ceph stores data on. Node is the name of its host in Ceph,
// which is the one of its node.
type OSD struct {
	ID     int     `json:"id"`
	Name   string  `json:"name"`
	Node   string  `json:"host"`
	Class  string  `json:"deviceClass"`
	Up     bool    `json:"up"`
	In     bool    `json:"in"`
	Used   float64 `json:"usedBytes"`
	Free   float64 `json:"availBytes"`
	Commit float64 `json:"commitLatencyMs"`
}

// Pool is a pool of Ceph. Keeps is how many copies it keeps, and Needs how many
// it needs to go on writing.
type Pool struct {
	Name  string  `json:"name"`
	Use   string  `json:"application"`
	Keeps float64 `json:"size"`
	Needs float64 `json:"minSize"`
	PGs   float64 `json:"pgNum"`
	Rule  string  `json:"crushRuleName"`
	Scale string  `json:"pgAutoscaleMode"` // "on", "warn" or "off"
	Used  float64 `json:"bytesUsed"`
	Free  float64 `json:"maxAvail"`
}

// Problem is something Ceph complains about.
type Problem struct {
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Text     string `json:"summary"`
}

// Ceph is the state of the Ceph of a cluster.
type Ceph struct {
	Health struct {
		Status string    `json:"status"`
		Checks []Problem `json:"checks"`
	} `json:"health"`
	Capacity struct {
		Total float64 `json:"totalBytes"`
		Used  float64 `json:"usedBytes"`
	} `json:"capacity"`
	Work struct {
		Read     float64 `json:"readBytesSec"`
		Written  float64 `json:"writeBytesSec"`
		ReadOps  float64 `json:"readOpsSec"`
		WriteOps float64 `json:"writeOpsSec"`
	} `json:"performance"`
	OSDs struct {
		All  int   `json:"total"`
		Up   int   `json:"up"`
		In   int   `json:"in"`
		List []OSD `json:"list"`
	} `json:"osds"`
	Monitors struct {
		All    int           `json:"total"`
		Quorum int           `json:"inQuorum"`
		List   []CephService `json:"list"`
	} `json:"monitors"`
	Managers struct {
		Active   *CephService  `json:"active"`
		Standbys []CephService `json:"standbys"`
		Stopped  []CephService `json:"stopped"`
	} `json:"managers"`
	FileServers struct {
		List []CephService `json:"list"`
	} `json:"mds"`
	Pools struct {
		List []Pool `json:"list"`
	} `json:"pools"`
	Rules []struct {
		Name string `json:"name"`
	} `json:"crushRules"`
	Nodes []string `json:"pveNodes"`
}

func onCeph(cluster string) string {
	return "/api/v1/connections/" + url.PathEscape(cluster) + "/ceph"
}

// Ceph reads the Ceph of a cluster, or returns nil when it has none.
func (c *Client) Ceph(ctx context.Context, cluster string) (*Ceph, error) {
	v, err := read[Ceph](ctx, c, onCeph(cluster))
	var refused *Error
	if errors.As(err, &refused) && refused.Status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// CephFlags lists the flags that are set on the whole cluster, such as noout.
func (c *Client) CephFlags(ctx context.Context, cluster string) ([]string, error) {
	a, err := read[struct {
		Flags []string `json:"flags"`
	}](ctx, c, onCeph(cluster)+"/flags")
	return a.Flags, err
}

// SetCephFlag sets a flag on the whole cluster, or takes it away.
func (c *Client) SetCephFlag(ctx context.Context, cluster, flag string, on bool) error {
	method := http.MethodPut
	if !on {
		method = http.MethodDelete
	}
	_, err := Send[struct{}](ctx, c, method, onCeph(cluster)+"/flags", map[string]string{"flag": flag})
	return err
}

// ActOnOSD takes an OSD "in" or "out", or checks its data with "scrub" or
// "deep-scrub". Without force the server refuses when data would become
// unreachable.
func (c *Client) ActOnOSD(ctx context.Context, cluster string, o OSD, action string, force bool) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, onNode(cluster, o.Node)+"/ceph/osd/"+strconv.Itoa(o.ID), map[string]any{"action": action, "force": force})
	return err
}
