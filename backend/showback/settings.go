package showback

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/issues"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// rates are prices. One that is nil is not set, and one of 0 is free.
type rates struct {
	VCPU    *float64 `json:"vcpuHour"`
	RAM     *float64 `json:"ramGibHour"`
	Storage *float64 `json:"storageGibMonth"` // a month has 730 hours
	VM      *float64 `json:"vmHour"`
}

func (r rates) of(sku string) *float64 {
	switch sku {
	case "vcpu":
		return r.VCPU
	case "ram":
		return r.RAM
	case "storage":
		return r.Storage
	}
	return r.VM
}

type storageRate struct {
	ID    string  `json:"storageId"`
	Price float64 `json:"gibMonth"`
}

type vdcRates struct {
	ID string `json:"vdcId"`
	rates
}

// settings are the prices, and who sends the bill.
type settings struct {
	Currency string        `json:"currency"`
	Provider string        `json:"providerName"`
	Rates    rates         `json:"rates"`
	Storages []storageRate `json:"storageRates"` // a price for one storage
	VDCs     []vdcRates    `json:"vdcRates"`     // agreed with one tenant
}

// priced reports whether there is any price at all.
func (s settings) priced() bool {
	return s.Rates != rates{} || len(s.Storages) > 0 || slices.ContainsFunc(s.VDCs, func(r vdcRates) bool { return r.rates != rates{} })
}

const settingsKey = "vdc.showback"

var currencies = []string{"EUR", "USD", "GBP", "CHF", "CAD", "AUD", "JPY", "CNY", "SEK", "NOK", "DKK", "PLN", "CZK", "HUF", "RON", "BRL", "INR", "KRW", "TRY", "ZAR", "MXN"}

func parseRates(v issues.Value) rates {
	price := func(key string) *float64 {
		part := v.Key(key)
		if !part.Set || part.Null() {
			return nil
		}
		n := part.Number(0, 1e6)
		return &n
	}
	return rates{price("vcpuHour"), price("ramGibHour"), price("storageGibMonth"), price("vmHour")}
}

func parseSettings(body any) (settings, []issues.Issue) {
	s := settings{Currency: "EUR", Provider: "ProxCenter", Storages: []storageRate{}, VDCs: []vdcRates{}}
	v, wrong := issues.Check(body)
	if !v.Object() {
		return s, *wrong
	}
	if part := v.Key("currency"); part.Set {
		s.Currency = part.OneOf(currencies...)
	}
	if part := v.Key("providerName"); part.Set {
		s.Provider = part.TrimmedText(1, 120)
	}
	if part := v.Key("rates"); part.Set && part.Object() {
		s.Rates = parseRates(part)
	}
	if part := v.Key("storageRates"); part.Set {
		part.Array(200, func(v issues.Value) {
			if v.Object() {
				s.Storages = append(s.Storages, storageRate{v.Key("storageId").Text(1, 100), v.Key("gibMonth").Number(0, 1e6)})
			}
		})
	}
	if part := v.Key("vdcRates"); part.Set {
		part.Array(2000, func(v issues.Value) {
			if v.Object() {
				s.VDCs = append(s.VDCs, vdcRates{v.Key("vdcId").Text(1, 64), parseRates(v)})
			}
		})
	}
	return s, *wrong
}

func loadSettings(ctx context.Context, db authz.Querier) (settings, error) {
	value, err := vdc.Setting(ctx, db, settingsKey)
	if err != nil {
		return settings{}, err
	}
	if value != nil {
		if s, wrong := parseSettings(value); len(wrong) == 0 {
			return s, nil
		}
	}
	s, _ := parseSettings(map[string]any{})
	return s, nil
}

// lastOf keeps the last item of each name, at the place of the first.
func lastOf[T any](items []T, name func(T) string) []T {
	out := []T{}
	for _, item := range items {
		if i := slices.IndexFunc(out, func(o T) bool { return name(o) == name(item) }); i >= 0 {
			out[i] = item
		} else {
			out = append(out, item)
		}
	}
	return out
}

func mayChange(c *api.Call) error {
	if err := c.ProviderOnly(); err != nil {
		return err
	}
	return c.CanGlobally("admin.settings")
}

// readSettings answers with the prices, and the vDCs and storages they can be
// for. A storage counts apart only when it is the first of a vDC or that of a
// storage policy.
func readSettings(c *api.Call) error {
	if err := mayChange(c); err != nil {
		return err
	}
	s, err := loadSettings(c.Context(), c.DB)
	if err != nil {
		return err
	}
	type named struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Tenant string `json:"tenantName"`
	}
	rows, err := c.DB.Query(c.Context(), `SELECT v.id, v.name, t.name FROM vdcs v JOIN tenants t ON t.id = v.tenant_id ORDER BY v.name`)
	if err != nil {
		return err
	}
	vdcs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[named])
	if err != nil {
		return err
	}
	rows, err = c.DB.Query(c.Context(), `SELECT primary_storage FROM vdcs WHERE primary_storage <> ''
		UNION SELECT p.storage_id FROM vdc_storage_policies vp JOIN storage_policies p ON p.id = vp.policy_id WHERE p.storage_id <> ''`)
	if err != nil {
		return err
	}
	storages, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	slices.SortFunc(storages, loose.Compare)
	return c.JSON(http.StatusOK, data{map[string]any{"settings": s, "vdcs": append([]named{}, vdcs...), "storages": append([]string{}, storages...)}})
}

func saveSettings(c *api.Call) error {
	if err := mayChange(c); err != nil {
		return err
	}
	text, err := io.ReadAll(c.R.Body)
	if err != nil {
		return err
	}
	var body any
	if json.Unmarshal(text, &body) != nil {
		return api.Refuse(http.StatusBadRequest, "Invalid JSON body")
	}
	s, wrong := parseSettings(body)
	if len(wrong) > 0 {
		return &api.Refusal{Status: http.StatusBadRequest, Body: map[string]any{"error": "Invalid showback settings", "issues": wrong}}
	}
	s.Storages = lastOf(s.Storages, func(r storageRate) string { return r.ID })
	s.VDCs = lastOf(s.VDCs, func(r vdcRates) string { return r.ID })
	if _, err := c.DB.Exec(c.Context(), `INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ($1, $2, $3, now() AT TIME ZONE 'UTC')
		ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, settingsKey, authz.DefaultTenant, s); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{s})
}
