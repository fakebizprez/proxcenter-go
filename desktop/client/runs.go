package client

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Kinds of runs over the nodes of a cluster.
const (
	UpdateNodes  = "update"
	EmptyNode    = "empty"
	UpdateServer = "backup-server"
)

// NodeRun is a run that updates the nodes of a cluster one after another, or
// empties one.
type NodeRun struct {
	ID      string    `json:"id"`
	Cluster string    `json:"cluster"` // its name
	Kind    string    `json:"kind"`
	Status  string    `json:"status"` // running, waiting, failed, interrupted, done or ended
	Ending  bool      `json:"ending"` // it takes back what it did
	Halt    bool      `json:"halt"`   // it begins no other node
	Problem string    `json:"problem"`
	By      string    `json:"by"`
	Created time.Time `json:"created"`
	Nodes   []struct {
		Name        string     `json:"name"`
		State       string     `json:"state"`
		Maintenance bool       `json:"maintenance"`
		Noout       string     `json:"noout"`
		Packages    int        `json:"packages"`
		Before      string     `json:"before"`
		After       string     `json:"after"`
		Moved       []RunGuest `json:"moved"`
		Off         []RunGuest `json:"off"`
	} `json:"nodes"`
}

// RunGuest is a guest that a run moved or shut down.
type RunGuest struct {
	VMID string `json:"vmid"`
	Name string `json:"name"`
	To   string `json:"to"`
}

// Over reports whether nothing more can happen to a run.
func (r NodeRun) Over() bool { return r.Status == "done" || r.Status == "ended" }

// RunLine is a line in the log of a run.
type RunLine struct {
	At   time.Time `json:"at"`
	Node string    `json:"node"`
	Text string    `json:"text"`
}

// NodeAhead is what a run would meet on a node.
type NodeAhead struct {
	Name       string `json:"name"`
	Online     bool   `json:"online"`
	Version    string `json:"version"`
	Packages   int    `json:"packages"`
	Leap       string `json:"leap"` // a new main version, which no run installs
	Restart    bool   `json:"restart"`
	Guests     int    `json:"guests"`
	Containers int    `json:"containers"`
	Stuck      []struct {
		VMID   string `json:"vmid"`
		Name   string `json:"name"`
		Reason string `json:"reason"`
	} `json:"stuck"`
	Disks    int    `json:"disks"`
	Majority bool   `json:"majority"` // the other nodes keep it
	Problem  string `json:"problem"`
}

// Ahead is what a run would meet in a cluster.
type Ahead struct {
	Nodes   []NodeAhead `json:"nodes"`
	HA      bool        `json:"ha"`
	Problem string      `json:"problem"`
}

// NewRun is a run to start.
type NewRun struct {
	Cluster string   `json:"connection"` // its id
	Kind    string   `json:"kind"`
	Nodes   []string `json:"nodes"`
	Restart bool     `json:"restart"`
	Off     bool     `json:"off"`   // shut down what cannot leave
	Back    bool     `json:"back"`  // bring back what was moved
	Alone   bool     `json:"alone"` // the cluster may lose its majority for a while
	Ask     string   `json:"ask"`   // first, every or never
}

const nodeRuns = "/api/v1/cluster-runs"

// NodeRuns lists the runs, those that are not over first.
func (c *Client) NodeRuns(ctx context.Context) ([]NodeRun, error) {
	return read[[]NodeRun](ctx, c, nodeRuns)
}

// NodeRun reads a run and its log.
func (c *Client) NodeRun(ctx context.Context, id string) (NodeRun, []RunLine, error) {
	v, err := read[struct {
		Run   NodeRun   `json:"run"`
		Lines []RunLine `json:"lines"`
	}](ctx, c, nodeRuns+"/"+url.PathEscape(id))
	return v.Run, v.Lines, err
}

// Ahead looks at what a run would meet. It changes nothing.
func (c *Client) Ahead(ctx context.Context, cluster string) (Ahead, error) {
	return read[Ahead](ctx, c, nodeRuns+"/preview?connection="+url.QueryEscape(cluster))
}

// ServerAhead is what a run would meet on a Backup Server.
type ServerAhead struct {
	Version  string   `json:"version"`
	Packages int      `json:"packages"`
	Leap     string   `json:"leap"`
	Restart  bool     `json:"restart"`
	Tasks    []string `json:"tasks"` // what it does now
	Problem  string   `json:"problem"`
}

// ServerAhead looks at a Backup Server. It changes nothing.
func (c *Client) ServerAhead(ctx context.Context, server string) (ServerAhead, error) {
	return read[ServerAhead](ctx, c, nodeRuns+"/backup-server?connection="+url.QueryEscape(server))
}

// StartRun starts a run and returns its id.
func (c *Client) StartRun(ctx context.Context, r NewRun) (string, error) {
	v, err := Send[data[struct {
		ID string `json:"id"`
	}]](ctx, c, http.MethodPost, nodeRuns, r)
	return v.Data.ID, err
}

// ContinueRun goes on with a run that stands still.
func (c *Client) ContinueRun(ctx context.Context, id string) error {
	return c.onRun(ctx, id, "continue", nil)
}

// StopRun lets the node in work finish and begins no other.
func (c *Client) StopRun(ctx context.Context, id string) error { return c.onRun(ctx, id, "stop", nil) }

// EndRun takes back what a run that stands still did to its node. With asIs it
// only closes the run.
func (c *Client) EndRun(ctx context.Context, id string, asIs bool) error {
	return c.onRun(ctx, id, "end", map[string]bool{"as_is": asIs})
}

func (c *Client) onRun(ctx context.Context, id, what string, body any) error {
	return c.tell(ctx, http.MethodPost, nodeRuns+"/"+url.PathEscape(id)+"/"+what, body)
}
