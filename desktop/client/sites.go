package client

import (
	"context"
	"net/http"
	"net/url"
)

// Site is a place where nodes stand, and what energy costs there.
type Site struct {
	ID       string  `json:"id,omitempty"`
	Name     string  `json:"name"`
	Place    string  `json:"locationLabel"`
	Country  string  `json:"country"`
	Price    float64 `json:"electricityPrice"` // of a kWh
	Currency string  `json:"currency"`
	Grid     string  `json:"co2CountryPreset"` // one of Grids, or "custom"
	CO2      float64 `json:"co2Factor"`        // kg for a kWh
	PUE      float64 `json:"pue"`
	PerCore  float64 `json:"tdpPerCoreW"` // watts
	PerGB    float64 `json:"wattsPerGbRam"`
	PerNode  float64 `json:"overheadPerNodeW"`
	Comment  string  `json:"comment"`
	Usual    bool    `json:"isDefault"` // it counts for every node that has no other
	Clusters int     `json:"clusterCount,omitempty"`
	Nodes    int     `json:"nodeCount,omitempty"`
}

// Grid is how much CO2 the power of a country makes.
type Grid struct {
	ID, Name string
	CO2      float64 // kg for a kWh
}

// Grids are rough yearly averages.
var Grids = []Grid{
	{"france", "France", 0.052}, {"germany", "Germany", 0.385}, {"usa", "United States", 0.417}, {"uk", "United Kingdom", 0.233}, {"spain", "Spain", 0.210}, {"italy", "Italy", 0.330},
	{"poland", "Poland", 0.650}, {"south_korea", "South Korea", 0.415}, {"sweden", "Sweden", 0.045}, {"norway", "Norway", 0.020}, {"europe_avg", "Europe on average", 0.276}, {"world_avg", "The world on average", 0.475},
}

const sites = "/api/v1/admin/datacenters"

func (s Site) path() string { return sites + "/" + url.PathEscape(s.ID) }

// Sites lists the sites of the provider, the usual one first.
func (c *Client) Sites(ctx context.Context) ([]Site, error) { return read[[]Site](ctx, c, sites) }

// SaveSite makes or changes a site.
func (c *Client) SaveSite(ctx context.Context, s Site) error {
	method, path := http.MethodPost, sites
	if s.ID != "" {
		method, path = http.MethodPut, s.path()
	}
	s.ID, s.Clusters, s.Nodes = "", 0, 0
	return c.tell(ctx, method, path, s)
}

// DeleteSite deletes a site where nothing stands.
func (c *Client) DeleteSite(ctx context.Context, s Site) error {
	return c.tell(ctx, http.MethodDelete, s.path(), nil)
}

// SiteNode is a node that stands somewhere else than its cluster.
type SiteNode struct {
	Cluster string `json:"connectionId"`
	Node    string `json:"nodeName"`
}

// AtSite is what stands at a site.
type AtSite struct {
	Clusters []string   `json:"clusters"`
	Nodes    []SiteNode `json:"nodes"`
}

// StandsAt reads what stands at a site.
func (c *Client) StandsAt(ctx context.Context, s Site) (AtSite, error) {
	return read[AtSite](ctx, c, s.path()+"/assignments")
}

// PutAt says what stands at a site, and that nothing else does.
func (c *Client) PutAt(ctx context.Context, s Site, v AtSite) error {
	return c.tell(ctx, http.MethodPut, s.path()+"/assignments", AtSite{append([]string{}, v.Clusters...), append([]SiteNode{}, v.Nodes...)})
}
