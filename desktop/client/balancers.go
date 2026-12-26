package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// BalancerPlatform is what the provider says about load balancers on one cluster, see
// docs/load-balancers.md.
type BalancerPlatform struct {
	Cluster  string      `json:"connectionId"`
	Offered  bool        `json:"offered"`
	Nodes    []string    `json:"nodes"`
	Storage  string      `json:"storage"`  // for disks
	Images   string      `json:"images"`   // for the image that the template is made from
	Snippets string      `json:"snippets"` // for the file of its first start
	Pool     string      `json:"pool"`
	First    int         `json:"firstNumber"`
	Most     int         `json:"most"` // that a datacenter may have, unless it has a limit
	Network  BalancerWay `json:"network"`
	Proxy    string      `json:"aptProxy"`

	// What the server adds.
	Name      string             `json:"connection"`
	Set       bool               `json:"set"`    // somebody has saved it
	Paused    bool               `json:"paused"` // since an import
	Ready     bool               `json:"ready"`  // somebody can make one now
	Why       string             `json:"why"`    // not
	Balancers int                `json:"balancers"`
	Templates []BalancerTemplate `json:"templates"`
	Limits    []BalancerLimit    `json:"limits"`
}

// BalancerWay is a network of the provider with a way into the internet, on which the
// template is made. Without an address the machine asks for one.
type BalancerWay struct {
	Bridge  string   `json:"bridge"`
	VLAN    int      `json:"vlan"`
	Address string   `json:"address"`
	Gateway string   `json:"gateway"`
	DNS     []string `json:"dns"`
}

// BalancerTemplate is a machine that those of load balancers are cloned from.
type BalancerTemplate struct {
	ID       string            `json:"id"`
	Node     string            `json:"node"`
	VMID     int               `json:"vmid"`
	Name     string            `json:"name"`
	Ours     bool              `json:"ours"`   // ProxCenter made it
	Shared   bool              `json:"shared"` // all nodes reach its disk
	State    string            `json:"state"`  // making, ready or old
	Versions map[string]string `json:"versions"`
	Made     Moment            `json:"madeAt"`
}

// BalancerLimit is how many load balancers one datacenter may have.
type BalancerLimit struct {
	VDC    string `json:"vdcId"`
	Name   string `json:"vdc"`
	Tenant string `json:"tenant"`
	Most   int    `json:"most"`
}

// Own are the numbers of the templates that the provider made.
func (p BalancerPlatform) Own() []int {
	out := []int{}
	for _, t := range p.Templates {
		if !t.Ours {
			out = append(out, t.VMID)
		}
	}
	return out
}

const (
	balancerPlatforms = "/api/v1/admin/balancer-platforms"
	allBalancers      = "/api/v1/admin/balancers"
	// The server asks each machine of a cluster, or waits until some have started.
	asksMachines = 5 * time.Minute
)

func onPlatform(cluster, below string) string {
	return balancerPlatforms + "/" + url.PathEscape(cluster) + below
}

// BalancerPlatforms lists the clusters of the provider with what is set for each.
func (c *Client) BalancerPlatforms(ctx context.Context) ([]BalancerPlatform, error) {
	return read[[]BalancerPlatform](ctx, c, balancerPlatforms)
}

// SaveBalancerPlatform sets what load balancers have on a cluster. own are the templates
// of the provider from now on. One that is not named is forgotten, and stays in Proxmox.
func (c *Client) SaveBalancerPlatform(ctx context.Context, p BalancerPlatform, own ...int) error {
	return c.tell(ctx, http.MethodPut, onPlatform(p.Cluster, ""), map[string]any{
		"offered": p.Offered, "nodes": p.Nodes, "storage": p.Storage, "images": p.Images, "snippets": p.Snippets, "pool": p.Pool, "firstNumber": p.First, "most": p.Most,
		"network": p.Network, "aptProxy": p.Proxy, "ownTemplates": append([]int{}, own...)})
}

// BalancerGround is what a cluster has for load balancers. A storage is named where it
// takes what is needed.
type BalancerGround struct {
	Nodes, Bridges          []string
	Disks, Images, Snippets []string
}

// BalancerGround reads that.
func (c *Client) BalancerGround(ctx context.Context, cluster string) (g BalancerGround, err error) {
	if g.Nodes, _, err = c.resources(ctx, cluster, ""); err != nil {
		return g, err
	}
	if g.Bridges, err = c.providerBridges(ctx, cluster, ""); err != nil {
		return g, err
	}
	all, _, err := c.Storages(ctx)
	for _, s := range all {
		for content, to := range map[string]*[]string{Disks: &g.Disks, "import": &g.Images, "snippets": &g.Snippets} {
			if s.Cluster == cluster && slices.Contains(s.Content, content) && !slices.Contains(*to, s.Name) {
				*to = append(*to, s.Name)
			}
		}
	}
	return g, err
}

// PrepareBalancers begins to make the template on a cluster, as a run. Once it is done, it
// takes the place of the one before.
func (c *Client) PrepareBalancers(ctx context.Context, p BalancerPlatform) (run string, err error) {
	a, err := Send[data[struct{ Run string }]](ctx, c, http.MethodPost, onPlatform(p.Cluster, "/prepare"), nil)
	return a.Data.Run, err
}

// BalancerPreparation reads the last of these runs, and the lines of its log after a
// number.
func (c *Client) BalancerPreparation(ctx context.Context, cluster string, after int) (KubeRun, error) {
	return read[KubeRun](ctx, c, onPlatform(cluster, "/prepare?after="+strconv.Itoa(after)))
}

// ChangeBalancerPreparation stops the last run, lets it go on or undoes it.
func (c *Client) ChangeBalancerPreparation(ctx context.Context, cluster, what string) error {
	return c.tell(ctx, http.MethodPost, onPlatform(cluster, "/prepare/"+what), nil)
}

// LimitBalancers says how many load balancers a datacenter may have. nil stands for what
// its cluster says.
func (c *Client) LimitBalancers(ctx context.Context, vdc string, most *int) error {
	return c.tell(ctx, http.MethodPut, "/api/v1/admin/balancer-limits/"+url.PathEscape(vdc), map[string]any{"most": most})
}

// BalancerFinding is something that a comparison of what is stored with the machines has
// found. Text also says what will happen.
type BalancerFinding struct {
	Kind    string `json:"kind"` // noMachine, noRow, address, differs, unread or broken
	Text    string `json:"text"`
	Node    string `json:"node"`
	VMID    int    `json:"vmid"`
	Address string `json:"address"`
}

// BalancerComparison is all of it. Seen stands for what was compared.
type BalancerComparison struct {
	Paused   bool              `json:"paused"`
	Seen     string            `json:"seen"`
	Findings []BalancerFinding `json:"findings"`
}

// CompareBalancers compares what is stored for a cluster with its machines, and changes
// nothing.
func (c *Client) CompareBalancers(ctx context.Context, cluster string) (BalancerComparison, error) {
	a, err := sendWithin[data[BalancerComparison]](ctx, c, asksMachines, http.MethodGet, onPlatform(cluster, "/compare"), nil)
	return a.Data, err
}

// ResumeBalancers ends the pause after an import, for who has seen a comparison. When it
// is not true any more, ComparedBefore tells it from the error.
func (c *Client) ResumeBalancers(ctx context.Context, cluster, seen string) error {
	_, err := sendWithin[struct{}](ctx, c, asksMachines, http.MethodPost, onPlatform(cluster, "/resume"), map[string]any{"seen": seen})
	return err
}

// ComparedBefore reports whether something has changed since the comparison that somebody
// relied on.
func ComparedBefore(err error) bool {
	var no *Error
	return errors.As(err, &no) && no.Status == http.StatusConflict && no.Code == "CHANGED"
}

// BalancerGuest is a machine of a load balancer.
type BalancerGuest struct {
	Node    string `json:"node"`
	VMID    int    `json:"vmid"`
	Name    string `json:"name"`
	Size    string `json:"size"`
	Old     bool   `json:"old"`     // a new one is to take its place
	How     string `json:"how"`     // serves, broken, silent, off, missing, unseen, or "" before somebody has looked
	Holds   bool   `json:"holds"`   // the public address
	Changed bool   `json:"changed"` // by hand
	Why     string `json:"why"`
}

// TenantBalancer is a load balancer of a tenant as the provider sees it.
type TenantBalancer struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	State   string `json:"state"`
	Problem string `json:"problem"`
	Public  *struct {
		Address string `json:"address"`
	} `json:"publicAddress"`
	Network struct {
		Name string `json:"name"`
		CIDR string `json:"cidr"`
	} `json:"network"`
	Private  []string   `json:"privateAddresses"`
	Size     string     `json:"size"`
	Machines int        `json:"machines"` // that its tenant ordered
	Serving  int        `json:"serving"`
	SameHost bool       `json:"sameHost"` // both stand on one node
	Newer    bool       `json:"newer"`    // there is a newer template
	Checked  *time.Time `json:"checkedAt"`
	Work     *struct {
		Title   string `json:"title"`
		Status  string `json:"status"`
		CanGoOn bool   `json:"canContinue"`
		Steps   []Step `json:"steps"`
	} `json:"work"`
	Tenant  string          `json:"tenant"`
	VDC     string          `json:"vdcId"`
	VDCName string          `json:"vdc"`
	Cluster string          `json:"connectionId"`
	Guests  []BalancerGuest `json:"guests"`
	Log     []KubeRunLine   `json:"log"` // of its last work, when one is read
}

// Address is the public address, or "".
func (b TenantBalancer) Address() string {
	if b.Public == nil {
		return ""
	}
	return b.Public.Address
}

// TenantBalancers lists the load balancers of all tenants.
func (c *Client) TenantBalancers(ctx context.Context) ([]TenantBalancer, error) {
	return read[[]TenantBalancer](ctx, c, allBalancers)
}

// TenantBalancer reads one, with the log of its last work.
func (c *Client) TenantBalancer(ctx context.Context, id string) (TenantBalancer, error) {
	return read[TenantBalancer](ctx, c, allBalancers+"/"+url.PathEscape(id))
}

// StartBalancer starts the machines of a load balancer that are off. The answer comes once
// they have started.
func (c *Client) StartBalancer(ctx context.Context, b TenantBalancer) error {
	_, err := sendWithin[struct{}](ctx, c, asksMachines, http.MethodPost, allBalancers+"/"+url.PathEscape(b.ID)+"/start", nil)
	return err
}

func (b TenantBalancer) ofTenant(what string) string {
	return strings.Join([]string{"/api/v1/vdcs", url.PathEscape(b.VDC), "balancers", url.PathEscape(b.ID), what}, "/")
}

// RenewBalancer begins to replace the machines with new ones from the template of now.
func (c *Client) RenewBalancer(ctx context.Context, b TenantBalancer) error {
	return c.tell(ctx, http.MethodPost, b.ofTenant("renew"), nil)
}

// ContinueBalancer goes on with work that stopped.
func (c *Client) ContinueBalancer(ctx context.Context, b TenantBalancer) error {
	return c.tell(ctx, http.MethodPost, b.ofTenant("continue"), nil)
}
