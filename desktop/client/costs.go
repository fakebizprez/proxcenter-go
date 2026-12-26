package client

import (
	"context"
	"net/http"
	"net/url"
)

// Rates are prices. One that is nil is not set, and 0 is free.
type Rates struct {
	CPU     *float64 `json:"vcpuHour"`
	Memory  *float64 `json:"ramGibHour"`      // a GB for an hour
	Storage *float64 `json:"storageGibMonth"` // a GB for a month
	Guest   *float64 `json:"vmHour"`
}

// StorageRate is the price of a GB for a month on one storage.
type StorageRate struct {
	Storage string  `json:"storageId"`
	Price   float64 `json:"gibMonth"`
}

// OwnRates are the prices agreed for one virtual datacenter. One that is nil is
// the usual one.
type OwnRates struct {
	VDC string `json:"vdcId"`
	Rates
}

// Prices is what the provider asks for virtual datacenters.
type Prices struct {
	Currency string        `json:"currency"`
	Provider string        `json:"providerName"` // who sends the bill
	Usual    Rates         `json:"rates"`
	Storages []StorageRate `json:"storageRates"`
	Own      []OwnRates    `json:"vdcRates"`

	VDCs  []Named  `json:"-"` // that prices can be for
	Known []string `json:"-"` // storages that prices can be for
}

// Currencies are those the server knows.
var Currencies = []string{"EUR", "USD", "GBP", "CHF", "CAD", "AUD", "JPY", "CNY", "SEK", "NOK", "DKK", "PLN", "CZK", "HUF", "RON", "BRL", "INR", "KRW", "TRY", "ZAR", "MXN"}

const showback = "/api/v1/admin/showback"

// Prices reads them.
func (c *Client) Prices(ctx context.Context) (Prices, error) {
	a, err := read[struct {
		Settings Prices `json:"settings"`
		VDCs     []struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Tenant string `json:"tenantName"`
		} `json:"vdcs"`
		Storages []string `json:"storages"`
	}](ctx, c, showback+"/settings")
	for _, v := range a.VDCs {
		a.Settings.VDCs = append(a.Settings.VDCs, Named{v.ID, v.Name + " for " + v.Tenant})
	}
	a.Settings.Known = a.Storages
	return a.Settings, err
}

// SetPrices saves them.
func (c *Client) SetPrices(ctx context.Context, p Prices) error {
	p.Storages, p.Own = append([]StorageRate{}, p.Storages...), append([]OwnRates{}, p.Own...)
	return c.tell(ctx, http.MethodPut, showback+"/settings", p)
}

// Cost is what one resource of a datacenter cost.
type Cost struct {
	Kind     string  `json:"sku"`       // vcpu, ram, storage, vm or the name of a meter
	Title    string  `json:"title"`     // of a meter
	Unit     string  `json:"unit"`      // of its quantity
	Storage  string  `json:"storageId"` // that has its own price
	Quantity float64 `json:"quantity"`
	Cost     float64 `json:"cost"`
}

// Costs is what the virtual datacenters cost in a month, by tenant.
type Costs struct {
	Period   string `json:"period"`
	Currency string `json:"currency"`
	Tenants  []struct {
		ID   string `json:"tenantId"`
		Name string `json:"tenantName"`
		VDCs []struct {
			ID    string  `json:"vdcId"`
			Name  string  `json:"vdcName"`
			Lines []Cost  `json:"lines"`
			Cost  float64 `json:"cost"`
		} `json:"vdcs"`
		Cost float64 `json:"cost"`
	} `json:"tenants"`
	Unpriced []string `json:"unpriced"` // kinds that were used but have no price
	Total    float64  `json:"total"`
}

// Costs reads the costs of a month, as 2026-12.
func (c *Client) Costs(ctx context.Context, month string) (Costs, error) {
	return read[Costs](ctx, c, showback+"?month="+url.QueryEscape(month))
}

// CostsFile is a table of the costs of a month. focus writes the FinOps form
// that other cost programs read.
func (c *Client) CostsFile(ctx context.Context, month string, focus bool) ([]byte, error) {
	format := "csv"
	if focus {
		format = "focus"
	}
	return c.file(ctx, showback+"/export?"+url.Values{"month": {month}, "format": {format}}.Encode())
}
