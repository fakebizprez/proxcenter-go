package client

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
)

// Package is an update that waits on a node.
type Package struct {
	Name  string `json:"package"`
	Title string `json:"title"`
	Now   string `json:"currentVersion"`
	New   string `json:"newVersion"`
}

// Updates lists the updates of a node as it last looked for them. warning says
// why the list may be missing.
func (c *Client) Updates(ctx context.Context, cluster, node string) (all []Package, warning string, err error) {
	a, err := Get[struct {
		Data    []Package `json:"data"`
		Warning string    `json:"warning"`
	}](ctx, c, onNode(cluster, node)+"/apt")
	return a.Data, a.Warning, err
}

// LookForUpdates makes a node read its package lists again.
func (c *Client) LookForUpdates(ctx context.Context, cluster, node string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, onNode(cluster, node)+"/apt", nil)
	return err
}

// Card is a network interface of a node.
type Card struct {
	Name     string `json:"iface"`
	Type     string `json:"type"`
	Active   any    `json:"active"`
	Address  string `json:"cidr"`
	Address6 string `json:"cidr6"`
	Gateway  string `json:"gateway"`
	Ports    string `json:"bridge_ports"`
	Members  string `json:"slaves"`
	Comment  string `json:"comments"`
}

// Up reports whether an interface is up. Proxmox leaves the field out for one
// that is not.
func (v Card) Up() bool { return v.Active == 1.0 || v.Active == true || v.Active == "1" }

// Cards lists the network interfaces of a node.
func (c *Client) Cards(ctx context.Context, cluster, node string) ([]Card, error) {
	return read[[]Card](ctx, c, onNode(cluster, node)+"/network")
}

// Disk is a disk of a node.
type Disk struct {
	Path   string  `json:"devpath"`
	Model  string  `json:"model"`
	Serial string  `json:"serial"`
	Type   string  `json:"type"`
	Health string  `json:"health"`
	Used   string  `json:"used"`
	Wear   any     `json:"wearout"` // what is left in percent, or "N/A"
	Size   float64 `json:"size"`
}

// Left says how much life a disk has left, or "".
func (d Disk) Left() string {
	if n, ok := d.Wear.(float64); ok {
		return strconv.FormatFloat(n, 'f', -1, 64) + " %"
	}
	return ""
}

// DisksOf lists the disks of a node.
func (c *Client) DisksOf(ctx context.Context, cluster, node string) ([]Disk, error) {
	a, err := read[struct {
		Disks []Disk `json:"disks"`
	}](ctx, c, onNode(cluster, node)+"/disks?section=disks")
	return a.Disks, err
}

// Log returns the system log of a node since some time ago, newest line first.
// service narrows it, such as to pveproxy.
func (c *Client) Log(ctx context.Context, cluster, node, service string, back time.Duration) ([]string, error) {
	// Proxmox reads times in the zone of the node, and starts at the oldest line.
	a, err := read[struct {
		Time struct {
			Local int64 `json:"localtime"` // as if the clock on its wall were UTC
		} `json:"time"`
	}](ctx, c, onNode(cluster, node)+"/system?section=time")
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if a.Time.Local > 0 {
		now = time.Unix(a.Time.Local, 0).UTC()
	}
	q := url.Values{"limit": {"5000"}, "since": {now.Add(-back).Format("2006-01-02 15:04:05")}}
	if service != "" {
		q.Set("service", service)
	}
	lines, err := read[[]string](ctx, c, onNode(cluster, node)+"/syslog?"+q.Encode())
	slices.Reverse(lines)
	return lines, err
}

// Resting reports whether a node is in maintenance, where high availability
// moves its guests away.
func (c *Client) Resting(ctx context.Context, cluster, node string) (bool, error) {
	a, err := read[struct {
		Maintenance string `json:"maintenance"`
	}](ctx, c, onNode(cluster, node)+"/maintenance")
	return a.Maintenance != "", err
}

// Rest puts a node into maintenance, or takes it out.
func (c *Client) Rest(ctx context.Context, cluster, node string, on bool) error {
	method := http.MethodPost
	if !on {
		method = http.MethodDelete
	}
	_, err := Send[struct{}](ctx, c, method, onNode(cluster, node)+"/maintenance", nil)
	return err
}

// PowerNode restarts a node, or shuts it down. Its guests stop with it.
func (c *Client) PowerNode(ctx context.Context, cluster, node, command string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, onNode(cluster, node)+"/status", map[string]string{"command": command})
	return err
}
