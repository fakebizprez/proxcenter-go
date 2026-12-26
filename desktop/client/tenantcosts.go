package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// CostView is what the provider lets a tenant see of its costs.
type CostView struct {
	Tenant  string     `json:"tenantId"`
	Name    string     `json:"tenantName"`
	Shown   bool       `json:"shown"`
	Since   string     `json:"since"` // the first month, as 2026-12
	Note    string     `json:"note"`  // that stands with the costs
	Changed *time.Time `json:"changedAt"`
	By      string     `json:"changedBy"`
	Closed  []string   `json:"closedMonths"` // that Rework can work out again
}

// CostProblem is something that keeps the costs of tenants from being right.
type CostProblem struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

const costTenants = showback + "/tenants"

// CostViews lists the tenants with virtual datacenters, and what is wrong.
func (c *Client) CostViews(ctx context.Context) ([]CostView, []CostProblem, error) {
	a, err := read[struct {
		Tenants  []CostView
		Problems []CostProblem
	}](ctx, c, costTenants)
	return a.Tenants, a.Problems, err
}

// ShowCosts decides what a tenant sees.
func (c *Client) ShowCosts(ctx context.Context, v CostView) error {
	body := map[string]any{"shown": v.Shown, "note": v.Note}
	if v.Since != "" {
		body["since"] = v.Since
	}
	return c.tell(ctx, http.MethodPut, costTenants+"/"+url.PathEscape(v.Tenant), body)
}

// Amount is a sum. A total that is nil is not known.
type Amount struct {
	Total    *float64 `json:"total"`
	Currency string   `json:"currency"`
}

// Words writes it for people.
func (a Amount) Words() string {
	if a.Total == nil {
		return "not known"
	}
	return fmt.Sprintf("%.2f %s", *a.Total, a.Currency)
}

// Reworked is what a virtual datacenter cost in a month, before and after it was
// worked out again.
type Reworked struct {
	VDC    string `json:"vdcId"`
	Name   string `json:"vdcName"`
	Before Amount `json:"before"`
	After  Amount `json:"after"`
}

// Rework works a closed month of a tenant out again, at the prices of today.
func (c *Client) Rework(ctx context.Context, tenant, month string) ([]Reworked, error) {
	a, err := Send[data[struct {
		VDCs []Reworked `json:"vdcs"`
	}]](ctx, c, http.MethodPost, costTenants+"/"+url.PathEscape(tenant)+"/months/"+url.PathEscape(month)+"/rework", nil)
	return a.Data.VDCs, err
}

// OwnPrice is the price that was agreed for one virtual datacenter.
type OwnPrice struct {
	VDC   string  `json:"vdcId"`
	Price float64 `json:"price"`
}

// Meter is something with a price of its own that the use of a datacenter does not
// have, such as public addresses.
type Meter struct {
	Name    string     `json:"name"`
	Title   string     `json:"title"`
	Unit    string     `json:"unit"` // that a price is for
	Monthly bool       `json:"monthly"`
	Price   *float64   `json:"price"` // nil while there is none
	Own     []OwnPrice `json:"vdcPrices"`
}

// Meters are those the server has.
type Meters struct {
	Currency string  `json:"currency"`
	All      []Meter `json:"meters"`
}

// Meters reads them with their prices.
func (c *Client) Meters(ctx context.Context) (Meters, error) {
	return read[Meters](ctx, c, showback+"/meters")
}

// SetMeters saves the prices of these meters, and leaves those of others alone.
func (c *Client) SetMeters(ctx context.Context, all []Meter) error {
	body := []map[string]any{}
	for _, m := range all {
		body = append(body, map[string]any{"name": m.Name, "price": m.Price, "vdcPrices": append([]OwnPrice{}, m.Own...)})
	}
	return c.tell(ctx, http.MethodPut, showback+"/meters", map[string]any{"meters": body})
}

// StatementLine is what one kind of thing cost in a month. A price or a cost that is
// nil is not known.
type StatementLine struct {
	Kind     string   `json:"kind"`  // vcpu, ram, storage, card, vm or the name of a meter
	Name     string   `json:"name"`  // of a card or a meter
	State    string   `json:"state"` // of the guests that have the card
	Storage  string   `json:"storageId"`
	Policies []string `json:"policies"` // on that storage
	Unit     string   `json:"unit"`
	Quantity float64  `json:"quantity"`
	Price    *float64 `json:"price"`
	Cost     *float64 `json:"cost"`
	Items    []struct {
		Name     string   `json:"name"`
		Quantity float64  `json:"quantity"`
		Cost     *float64 `json:"cost"`
	} `json:"items"`
}

// Statement is what a virtual datacenter cost in a month, exactly as its tenant
// sees it.
type Statement struct {
	VDC        string `json:"vdcId"`
	Name       string `json:"vdcName"`
	Month      string `json:"month"`
	Closed     bool   `json:"closed"`     // later prices do not change it
	Incomplete bool   `json:"incomplete"` // a part of what was counted is deleted
	Amount
	Until    *time.Time      `json:"measuredUntil"`
	Note     string          `json:"note"`
	Unpriced []string        `json:"noPrice"` // kinds that were used and have no price
	Lines    []StatementLine `json:"lines"`
	Days     []struct {
		Day   string             `json:"day"`
		Costs map[string]float64 `json:"costs"` // by kind
	} `json:"days"`
	Forecast *struct {
		Total float64  `json:"total"`
		Rough []string `json:"approximate"` // why: cards, noPrice
	} `json:"forecast"`
	Months []struct {
		Month      string `json:"month"`
		Closed     bool   `json:"closed"`
		Incomplete bool   `json:"incomplete"`
		Amount
	} `json:"months"`
	Budget *struct {
		Amount   float64  `json:"amount"`
		Currency string   `json:"currency"`
		Used     *float64 `json:"usedPercent"`
		Problem  string   `json:"problem"`
	} `json:"budget"`
}

func costsOf(vdc, below, month string) string {
	path := "/api/v1/vdcs/" + url.PathEscape(vdc) + "/costs" + below
	if month != "" {
		path += "?month=" + url.QueryEscape(month)
	}
	return path
}

// Statement reads a month of a virtual datacenter, or the running one for "".
func (c *Client) Statement(ctx context.Context, vdc, month string) (Statement, error) {
	return read[Statement](ctx, c, costsOf(vdc, "", month))
}

// StatementFile is the same as a table, with a line for each day.
func (c *Client) StatementFile(ctx context.Context, vdc, month string) ([]byte, error) {
	return c.file(ctx, costsOf(vdc, "/export", month))
}
