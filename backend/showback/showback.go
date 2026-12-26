// Package showback says what each virtual datacenter costs: to the provider, and to
// the tenants that the provider lets see it. It puts prices on the usage history and
// on what meters count, and never asks Proxmox. docs/tenant-costs.md has the design.
package showback

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes.
func Register(k *api.Kit) {
	k.Path("/api/v1/admin/showback", map[string]api.Route{"GET": {Do: readReport, Token: "admin-showback-report"}})
	k.Path("/api/v1/admin/showback/export", map[string]api.Route{"GET": {Do: export, Token: "admin-showback-export"}})
	k.Path("/api/v1/admin/showback/settings", map[string]api.Route{
		"GET": {Do: readSettings},
		"PUT": {Do: saveSettings, Audit: &audit.Route{Category: "settings", ResourceType: "vdc_showback_settings"}},
	})
	k.Path("/api/v1/admin/showback/tenants", map[string]api.Route{"GET": {Do: listTenants}})
	k.Path("/api/v1/admin/showback/tenants/{tenantId}", map[string]api.Route{
		"PUT": {Do: saveTenant, Audit: &audit.Route{Category: "settings", ResourceType: "tenant_costs", ResourceParam: "tenantId"}},
	})
	k.Path("/api/v1/admin/showback/tenants/{tenantId}/months/{month}/rework", map[string]api.Route{
		"POST": {Do: rework, Audit: &audit.Route{Category: "settings", Action: "rework", ResourceType: "tenant_costs", ResourceParam: "tenantId"}},
	})
	k.Path("/api/v1/admin/showback/meters", map[string]api.Route{
		"GET": {Do: readMeters},
		"PUT": {Do: saveMeters, Audit: &audit.Route{Category: "settings", ResourceType: "meter_prices"}},
	})
	k.Path("/api/v1/vdcs/{id}/costs", map[string]api.Route{"GET": {Do: readCosts, Token: "vdc-costs"}})
	k.Path("/api/v1/vdcs/{id}/costs/budget", map[string]api.Route{
		"PUT": {Do: saveBudget, Audit: &audit.Route{Category: "settings", ResourceType: "vdc_budget", ResourceParam: "id"}},
	})
	k.Path("/api/v1/vdcs/{id}/costs/export", map[string]api.Route{"GET": {Do: exportCosts, Token: "vdc-costs-export"}})
	k.Background(func(ctx context.Context) { work(ctx, k) })
}

// clock tells the time. Tests set it.
var clock = time.Now

type data struct {
	Data any `json:"data"`
}

// mayRead lets those read the costs of every tenant who may see the settings.
// The right to see reports is not enough, because it can be given for a single
// node. A token cannot carry the first right, so its maker must hold it.
func mayRead(c *api.Call) error {
	if err := c.ProviderOnly(); err != nil {
		return err
	}
	if _, err := c.Scope("reports.view"); err != nil {
		return err
	}
	if c.Caller.Kind == principal.Session {
		if err := c.CanGlobally("admin.settings.view"); err != nil {
			return err
		}
		return c.CanGlobally("reports.view")
	}
	if c.Caller.CreatorID != "" {
		g, err := authz.Load(c.Context(), c.DB, c.Caller.CreatorID, c.Caller.Tenant, time.Now().UTC())
		if err != nil {
			return err
		}
		if g.CanGlobally("admin.settings.view") {
			return nil
		}
	}
	return api.Refuse(http.StatusForbidden, "Forbidden")
}

// timespan is a day or a month in UTC.
type timespan struct {
	from, to time.Time
	label    string
}

var (
	dayForm   = regexp.MustCompile(`^\d{4}-\d\d-\d\d$`)
	monthForm = regexp.MustCompile(`^\d{4}-\d\d$`)
)

func parseTimespan(q url.Values, now time.Time) (timespan, error) {
	if q.Has("date") && q.Has("month") {
		return timespan{}, api.Refuse(http.StatusBadRequest, "Give month or date, not both")
	}
	if q.Has("date") {
		label := q.Get("date")
		from, err := time.Parse(time.DateOnly, label)
		if err != nil || !dayForm.MatchString(label) {
			return timespan{}, api.Refuse(http.StatusBadRequest, "date must be YYYY-MM-DD")
		}
		return timespan{from, from.AddDate(0, 0, 1), label}, nil
	}
	label := now.UTC().Format("2006-01")
	if q.Has("month") {
		label = q.Get("month")
	}
	from, err := time.Parse("2006-01", label)
	if err != nil || !monthForm.MatchString(label) {
		return timespan{}, api.Refuse(http.StatusBadRequest, "month must be YYYY-MM")
	}
	return timespan{from, from.AddDate(0, 1, 0), label}, nil
}

// question says what to put prices on.
type question struct {
	span        timespan
	hourly      bool
	connections []string // nil for all
	vdc         string   // "" for all
}

// pricing returns a valuator with today's prices, and nothing in it yet.
func pricing(ctx context.Context, k *api.Kit) (*valuator, error) {
	s, err := loadSettings(ctx, k.DB)
	if err != nil {
		return nil, err
	}
	sampling, err := vdc.LoadSampling(ctx, k.DB)
	if err != nil {
		return nil, err
	}
	prices, err := loadMeterPrices(ctx, k.DB)
	if err != nil {
		return nil, err
	}
	return &valuator{settings: s, meters: metersOf(k).meters, meterPrices: prices, usual: time.Duration(sampling.IntervalMinutes) * time.Minute}, nil
}

// value puts the prices on what was used in a time. It reads one vDC at a time,
// because a month of many vDCs is millions of rows.
func value(ctx context.Context, k *api.Kit, q question) (*valuator, error) {
	v, err := pricing(ctx, k)
	if err != nil {
		return nil, err
	}
	v.from, v.to, v.hourly = q.span.from, q.span.to, q.hourly
	if q.vdc != "" {
		v.parts = map[part]float64{}
	}
	if now := clock(); now.Before(v.to) {
		v.to = now
	}
	rows, err := k.DB.Query(ctx, `SELECT `+sampleColumns+`
		FROM vdc_usage_history WHERE sampled_at >= $1 AND sampled_at < $2 AND ($3::text[] IS NULL OR connection_id = ANY($3)) AND ($4 = '' OR vdc_id = $4) ORDER BY vdc_id, sampled_at, id`,
		q.span.from.Add(-margin), q.span.to.Add(margin), q.connections, q.vdc)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var one []sample
	for rows.Next() {
		next, err := pgx.RowToStructByPos[sample](rows)
		if err != nil {
			return nil, err
		}
		if len(one) > 0 && one[0].VDC != next.VDC {
			v.add(one)
			one = one[:0:0]
		}
		one = append(one, next)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	v.add(one)
	return v, v.addMeters(ctx, k.DB, q)
}

// addMeters counts what the meters measured. The newest names of a vDC come first.
func (v *valuator) addMeters(ctx context.Context, db authz.Querier, q question) error {
	if len(v.meters) == 0 {
		return nil
	}
	rows, err := db.Query(ctx, `SELECT vdc_id, max(vdc_name), max(tenant_id), max(tenant_name), max(connection_id), max(pve_pool_name), hour, meter, sum(amount)
		FROM meter_hours WHERE hour >= $1 AND hour < $2 AND ($3::text[] IS NULL OR connection_id = ANY($3)) AND ($4 = '' OR vdc_id = $4) GROUP BY vdc_id, hour, meter ORDER BY vdc_id, hour DESC, meter`,
		q.span.from, q.span.to, q.connections, q.vdc)
	if err != nil {
		return fmt.Errorf("read the hours of the meters: %w", err)
	}
	var (
		who, now sample
		meter    string
		amount   float64
	)
	if _, err := pgx.ForEachRow(rows, []any{&now.VDC, &now.VDCName, &now.Tenant, &now.TenantName, &now.Connection, &now.Pool, &now.At, &meter, &amount}, func() error {
		if who.VDC != now.VDC {
			who = now
		}
		v.measured(who, now.At, meter, amount)
		return nil
	}); err != nil {
		return fmt.Errorf("read the hours of the meters: %w", err)
	}
	return nil
}

// all values what the caller may see: a token can be for some connections only.
func all(c *api.Call, span timespan, hourly bool) (*valuator, error) {
	q := question{span: span, hourly: hourly}
	if limit := c.Caller.Connections; c.Caller.Kind == principal.Token && !limit.All {
		visible, err := c.Tokens.Visible(c.Context(), c.Caller)
		if err != nil {
			return nil, err
		}
		q.connections = []string{}
		for id := range visible {
			q.connections = append(q.connections, id)
		}
	}
	return value(c.Context(), c.Kit, q)
}

func readReport(c *api.Call) error {
	if err := mayRead(c); err != nil {
		return err
	}
	span, err := parseTimespan(c.R.URL.Query(), clock())
	if err != nil {
		return err
	}
	v, err := all(c, span, false)
	if err != nil {
		return err
	}
	charges, unpriced := v.result()
	tenants, total := report(charges)
	return c.JSON(http.StatusOK, data{struct {
		Period   string          `json:"period"`
		From     web.Time        `json:"from"`
		To       web.Time        `json:"to"`
		Currency string          `json:"currency"`
		Tenants  []*tenantReport `json:"tenants"`
		Unpriced []string        `json:"unpriced"`
		Total    float64         `json:"total"`
	}{span.label, web.Time{Time: span.from}, web.Time{Time: span.to}, v.settings.Currency, tenants, unpriced, total}})
}

func export(c *api.Call) error {
	if err := mayRead(c); err != nil {
		return err
	}
	q := c.R.URL.Query()
	span, err := parseTimespan(q, clock())
	if err != nil {
		return err
	}
	by := q.Get("granularity")
	if by != "" && by != "day" && by != "hour" {
		return api.Refuse(http.StatusBadRequest, "granularity must be day or hour")
	}
	if by == "hour" && !q.Has("date") {
		return api.Refuse(http.StatusBadRequest, "granularity=hour needs date=YYYY-MM-DD")
	}
	format := "focus"
	if q.Has("format") {
		format = q.Get("format")
	}
	if format != "focus" && format != "csv" {
		return api.Refuse(http.StatusBadRequest, "format must be focus or csv")
	}
	v, err := all(c, span, by == "hour")
	if err != nil {
		return err
	}
	charges, _ := v.result()
	text := focusCSV(charges, v.settings)
	if format == "csv" {
		text = plainCSV(charges, v.settings.Currency)
	}
	return vdc.SendCSV(c, "vdc-showback-"+format+"-"+span.label+".csv", text)
}

func csvTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// decimal writes a number without an exponent, as FOCUS asks.
func decimal(n float64) string {
	s := strings.TrimRight(strings.TrimRight(strconv.FormatFloat(n, 'f', 6, 64), "0"), ".")
	if s == "" || s == "-0" {
		return "0"
	}
	return s
}

func plainCSV(charges []charge, currency string) string {
	lines := [][]string{{"period_start", "period_end", "tenant", "vdc", "resource", "storage", "quantity", "unit", "unit_price", "cost_" + currency}}
	for _, c := range charges {
		lines = append(lines, []string{csvTime(c.start), csvTime(c.end), vdc.Harmless(c.TenantName), vdc.Harmless(c.VDCName), c.sku, vdc.Harmless(c.storage),
			decimal(c.quantity), c.kind.unit, decimal(c.own), decimal(c.cost)})
	}
	return vdc.WriteCSV(lines, ";", "\n")
}

// focusCSV writes FOCUS 1.4, the FinOps Open Cost and Usage Specification. The
// tenant is the billing account, and the vDC the sub account and the resource.
func focusCSV(charges []charge, s settings) string {
	const columns = "BilledCost,BillingAccountId,BillingAccountName,BillingAccountType,BillingCurrency,BillingPeriodEnd,BillingPeriodStart,ChargeCategory,ChargeClass,ChargeDescription," +
		"ChargeFrequency,ChargePeriodEnd,ChargePeriodStart,ConsumedQuantity,ConsumedUnit,ContractedCost,ContractedUnitPrice,EffectiveCost,HostProviderName,InvoiceIssuerName," +
		"ListCost,ListUnitPrice,PricingCategory,PricingQuantity,PricingUnit,ResourceId,ResourceName,ResourceType,ServiceCategory,ServiceName," +
		"ServiceProviderName,SkuId,SkuPriceId,SubAccountId,SubAccountName,SubAccountType,x_ConnectionId,x_ProxmoxPool,x_StorageId"
	lines := [][]string{strings.Split(columns, ",")}
	for _, c := range charges {
		month := time.Date(c.start.Year(), c.start.Month(), 1, 0, 0, 0, 0, time.UTC)
		sku, about := "vdc-"+c.sku, c.kind.about
		if c.storage != "" {
			sku, about = "vdc-storage:"+c.storage, about+" on storage "+c.storage
		}
		priceID := sku + ":list"
		if c.own != c.list {
			priceID = sku + ":vdc/" + c.VDC
		}
		cost, quantity, unit, id := decimal(c.cost), decimal(c.quantity), c.kind.unit, "vdc/"+c.VDC
		issuer, name := vdc.Harmless(s.Provider), vdc.Harmless(c.VDCName)
		lines = append(lines, []string{
			cost, "tenant/" + c.Tenant, vdc.Harmless(c.TenantName), "Tenant", s.Currency, csvTime(month.AddDate(0, 1, 0)), csvTime(month), "Usage", "", about,
			"Usage-Based", csvTime(c.end), csvTime(c.start), quantity, unit, cost, decimal(c.own), cost, issuer, issuer,
			decimal(c.listCost), decimal(c.list), "Standard", quantity, unit, id, name, "Virtual Datacenter", c.kind.area, c.kind.service,
			issuer, sku, priceID, id, name, "vDC", vdc.Harmless(c.Connection), vdc.Harmless(c.Pool), vdc.Harmless(c.storage),
		})
	}
	return vdc.WriteCSV(lines, ";", "\n")
}
