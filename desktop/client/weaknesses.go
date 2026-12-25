package client

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// CheckedNode is a node whose packages were compared with Debian's list of
// known weaknesses.
type CheckedNode struct {
	ClusterID string    `json:"connection"`
	Cluster   string    `json:"cluster"`
	Node      string    `json:"node"`
	At        time.Time `json:"at"`
	Release   string    `json:"release"` // of Debian
	Packages  int       `json:"packages"`
	Unjudged  int       `json:"unjudged"` // packages that Proxmox built
	Problem   string    `json:"problem"`  // why it could not be asked, or ""
	Fixable   int       `json:"fixable"`
	Unfixed   int       `json:"unfixed"`
}

// Checked is every node, and how the check goes.
type Checked struct {
	Nodes        []CheckedNode `json:"data"`
	On           bool          `json:"enabled"`
	Checking     bool          `json:"checking"`
	Problem      string        `json:"problem"` // of the last check as a whole
	CanConfigure bool          `json:"canConfigure"`
}

// Weakness is one that a node has.
type Weakness struct {
	ID          string   `json:"id"`
	Source      string   `json:"source"`
	Packages    []string `json:"packages"`
	Installed   string   `json:"installed"`
	Fixed       string   `json:"fixed"`   // empty while there is no fix
	Urgency     string   `json:"urgency"` // high, medium, low, or empty
	Note        string   `json:"note"`
	Description string   `json:"description"`
}

const weaknesses = "/api/v1/weaknesses"

// Weaknesses lists the nodes with their numbers.
func (c *Client) Weaknesses(ctx context.Context) (Checked, error) {
	return Get[Checked](ctx, c, weaknesses)
}

// WeaknessesOf lists those of a node, first what can be fixed.
func (c *Client) WeaknessesOf(ctx context.Context, cluster, node string) ([]Weakness, error) {
	v, err := read[struct {
		Found []Weakness `json:"found"`
	}](ctx, c, weaknesses+"/node?"+url.Values{"connection": {cluster}, "node": {node}}.Encode())
	return v.Found, err
}

// CheckWeaknesses has a cluster checked at once.
func (c *Client) CheckWeaknesses(ctx context.Context, cluster string) error {
	return c.tell(ctx, http.MethodPost, weaknesses+"/check", map[string]string{"connection": cluster})
}

// SwitchWeaknesses turns the daily check on or off.
func (c *Client) SwitchWeaknesses(ctx context.Context, on bool) error {
	return c.tell(ctx, http.MethodPut, weaknesses+"/settings", map[string]bool{"enabled": on})
}
