package client

import (
	"context"
	"net/url"
	"strconv"
)

// Move is a move of a guest that the server recommends. Nothing was moved yet.
type Move struct {
	VMID   string  `json:"vmid"`
	Name   string  `json:"name"`
	Kind   string  `json:"type"`
	From   string  `json:"from"`
	To     string  `json:"to"`
	For    string  `json:"for"` // "cpu", "memory" or "empty"
	Before float64 `json:"before"`
	After  float64 `json:"after"`
	Note   string  `json:"note"`
}

// Ref names the guest of a move in a cluster.
func (m Move) Ref(cluster string) Ref {
	id, _ := strconv.Atoi(m.VMID)
	return Ref{Cluster: cluster, Kind: m.Kind, Node: m.From, VMID: id}
}

// Balance is how even a cluster is.
type Balance struct {
	Cluster string `json:"connection"`
	Name    string `json:"name"`
	Problem string `json:"problem"` // why nothing can be recommended
	Nodes   []struct {
		Name   string  `json:"name"`
		CPU    float64 `json:"cpu"`
		Memory float64 `json:"memory"`
		Guests int     `json:"guests"`
		Open   bool    `json:"open"`
	} `json:"nodes"`
	Moves []Move `json:"moves"`
}

// Balances recommends moves for all clusters.
func (c *Client) Balances(ctx context.Context) ([]Balance, error) {
	return read[[]Balance](ctx, c, "/api/v1/balance")
}

// Emptying is where the guests of a node could go.
type Emptying struct {
	Moves []Move `json:"moves"`
	Stuck []struct {
		VMID   string `json:"vmid"`
		Name   string `json:"name"`
		Reason string `json:"reason"`
	} `json:"stuck"`
}

// Emptying plans to move all guests off a node.
func (c *Client) Emptying(ctx context.Context, cluster, node string) (Emptying, error) {
	a, err := Get[data[Emptying]](ctx, c, "/api/v1/balance/"+url.PathEscape(cluster)+"/empty?node="+url.QueryEscape(node))
	return a.Data, err
}
