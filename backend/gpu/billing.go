package gpu

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

const (
	settingsKey = "gpu.billing"
	lastPassKey = "gpu.billing.lastPass"
)

// price is what a card of a model costs an hour, while its guest runs and while
// the guest is stopped.
type price struct {
	Model    string  `json:"modelKey"`
	Label    string  `json:"label"`
	Running  float64 `json:"runningHourly"`
	Reserved float64 `json:"reservedHourly"`
}

type billingSettings struct {
	Enabled   bool    `json:"enabled"`
	Interval  int     `json:"intervalMinutes"`
	Retention int     `json:"retentionDays"`
	Currency  string  `json:"currency"`
	Prices    []price `json:"prices"`
}

func defaults() billingSettings {
	return billingSettings{Enabled: true, Interval: 5, Retention: 400, Currency: "EUR", Prices: []price{}}
}

var currencyForm = regexp.MustCompile(`^[A-Z]{3}$`)

// parseSettings reads settings. A field that is missing gets its default.
func parseSettings(v any) (billingSettings, bool) {
	out, ok := defaults(), true
	fields, isObject := v.(map[string]any)
	if !isObject {
		return out, false
	}
	o := loose.Object(fields)
	whole := func(key string, into *int, most int) {
		if n, isWhole := loose.Integer(o[key]); isWhole && n >= 1 && n <= most {
			*into = n
		} else if o.Has(key) {
			ok = false
		}
	}
	if o.Has("enabled") {
		var is bool
		out.Enabled, is = o["enabled"].(bool)
		ok = ok && is
	}
	whole("intervalMinutes", &out.Interval, 60)
	whole("retentionDays", &out.Retention, 3650)
	if o.Has("currency") {
		out.Currency = o.String("currency")
		ok = ok && currencyForm.MatchString(out.Currency)
	}
	if !o.Has("prices") {
		return out, ok
	}
	list, isList := o["prices"].([]any)
	if !isList || len(list) > 500 {
		return out, false
	}
	for _, item := range list {
		fields, _ := item.(map[string]any)
		one := loose.Object(fields)
		p := price{Model: one.String("modelKey"), Label: one.String("label")}
		_, isText := one["label"].(string)
		if n := settings.Len(p.Model); n < 1 || n > 160 || one.Has("label") && !isText || settings.Len(p.Label) > 200 {
			return out, false
		}
		for key, into := range map[string]*float64{"runningHourly": &p.Running, "reservedHourly": &p.Reserved} {
			n, isNumber := one[key].(float64)
			if one.Has(key) && (!isNumber || n < 0 || n > 100000) {
				return out, false
			}
			*into = n
		}
		out.Prices = append(out.Prices, p)
	}
	return out, ok
}

// loadSettings returns the defaults for settings that make no sense.
func loadSettings(ctx context.Context, k *api.Kit) (billingSettings, error) {
	v, _, err := settings.Get(ctx, k.DB, settingsKey, authz.DefaultTenant)
	if err != nil {
		return defaults(), err
	}
	if s, ok := parseSettings(v); ok {
		return s, nil
	}
	return defaults(), nil
}

// mayPrice lets in who manages the settings of the provider.
func mayPrice(c *api.Call) error {
	if err := provider(c); err != nil {
		return err
	}
	return c.CanGlobally(settings.Permission)
}

func showSettings(c *api.Call) error {
	if err := mayPrice(c); err != nil {
		return err
	}
	now, err := loadSettings(c.Context(), c.Kit)
	if err != nil {
		return err
	}
	type model struct {
		Key  string `json:"modelKey"`
		Name string `json:"modelName"`
	}
	models, seen := []model{}, map[string]int{}
	list, err := inventories(c, "")
	if err != nil {
		return err
	}
	g, err := c.Grants()
	if err != nil {
		return err
	}
	for _, d := range build(list, sight{grants: g}).Cards {
		if !d.IsGPU() {
			continue
		}
		m := model{d.priceKey(), cmp.Or(orElse(d.Name, ""), orElse(d.VendorName, ""), "?")}
		if at, ok := seen[m.Key]; ok {
			models[at] = m
			continue
		}
		seen[m.Key] = len(models)
		models = append(models, m)
	}
	rows, err := c.DB.Query(c.Context(), `SELECT DISTINCT ON (model_key) model_key, model_name FROM gpu_usage_hours ORDER BY model_key`)
	if err != nil {
		return err
	}
	used, err := pgx.CollectRows(rows, pgx.RowToStructByPos[model])
	if err != nil {
		return err
	}
	for _, m := range used {
		if _, ok := seen[m.Key]; !ok {
			models = append(models, m)
		}
	}
	slices.SortStableFunc(models, func(a, b model) int { return loose.Compare(a.Name, b.Name) })
	return c.JSON(http.StatusOK, data{map[string]any{"settings": now, "models": models}})
}

func saveSettings(c *api.Call) error {
	if err := mayPrice(c); err != nil {
		return err
	}
	var v any
	if json.NewDecoder(c.R.Body).Decode(&v) != nil {
		return errBody
	}
	s, ok := parseSettings(v)
	if !ok {
		return errBody
	}
	// The last price of a model counts, at the place of the first.
	prices, at := []price{}, map[string]int{}
	for _, p := range s.Prices {
		if i, seen := at[p.Model]; seen {
			prices[i] = p
			continue
		}
		at[p.Model] = len(prices)
		prices = append(prices, p)
	}
	s.Prices = prices
	if err := settings.Set(c.Context(), c.DB, settingsKey, authz.DefaultTenant, s); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{s})
}

// priceKey names the model of a card in the prices and in the hours of use.
func (d *Card) priceKey() string {
	if vendor, device := orElse(d.Vendor, ""), orElse(d.Device, ""); vendor != "" && device != "" {
		return vendor + ":" + device
	}
	return "name:" + orElse(d.Name, "?")
}

// hour is what one guest used of one card in an hour.
type hour struct {
	Connection, ConnectionName, Node string
	VMID                             int
	Name, Model, ModelName           string
	VDC, VDCName, Tenant, TenantName *string
	Running, Reserved                int
}

type (
	usage struct {
		Model    string   `json:"modelKey"`
		Name     string   `json:"modelName"`
		Running  float64  `json:"runningHours"`
		Reserved float64  `json:"reservedHours"`
		Cost     *float64 `json:"cost"` // null while the model has no price
	}
	guestUsage struct {
		usage
		Key            string `json:"key"`
		ConnectionName string `json:"connectionName"`
		Node           string `json:"node"`
		VMID           int    `json:"vmid"`
		GuestName      string `json:"vmName"`
	}
	ownerUsage struct {
		Key      string       `json:"key"`
		Kind     string       `json:"kind"` // vdc, tenant or provider
		Tenant   *string      `json:"tenantName"`
		VDC      *string      `json:"vdcName"`
		Lines    []usage      `json:"lines"`
		Guests   []guestUsage `json:"vms"`
		Running  float64      `json:"runningHours"`
		Reserved float64      `json:"reservedHours"`
		Cost     *float64     `json:"cost"`
	}
	model struct {
		Key  string `json:"modelKey"`
		Name string `json:"modelName"`
	}
	totals struct {
		Running  float64 `json:"runningHours"`
		Reserved float64 `json:"reservedHours"`
		Cost     float64 `json:"cost"`
	}
	bill struct {
		Month    string        `json:"month"`
		From     string        `json:"from"`
		To       string        `json:"to"`
		Currency string        `json:"currency"`
		Owners   []*ownerUsage `json:"owners"`
		Unpriced []model       `json:"unpriced"`
		Totals   totals        `json:"totals"`
	}
)

func round(x float64) float64 { return loose.Round(x, 2) }

func amount(x *float64) float64 {
	if x == nil {
		return 0
	}
	return *x
}

// ownerOf says who pays: the virtual datacenter, the tenant that has the
// cluster, or the provider.
func ownerOf(h hour) *ownerUsage {
	tenant := orElse(h.Tenant, "")
	switch {
	case orElse(h.VDC, "") != "":
		return &ownerUsage{Key: "vdc:" + *h.VDC, Kind: "vdc", Tenant: h.TenantName, VDC: h.VDCName}
	case tenant != "" && tenant != authz.DefaultTenant:
		return &ownerUsage{Key: "tenant:" + tenant, Kind: "tenant", Tenant: h.TenantName}
	}
	return &ownerUsage{Key: "provider", Kind: "provider"}
}

// makeBill adds up the hours. The amounts of the guests are rounded first, and
// every sum is one of rounded amounts, so that a bill adds up.
func makeBill(hours []hour, s billingSettings) bill {
	prices := map[string]price{}
	for _, p := range s.Prices {
		prices[p.Model] = p
	}
	out := bill{Currency: s.Currency, Owners: []*ownerUsage{}, Unpriced: []model{}}
	owners := map[string]*ownerUsage{}
	for _, h := range hours {
		o := ownerOf(h)
		if owners[o.Key] == nil {
			owners[o.Key] = o
			out.Owners = append(out.Owners, o)
		}
		o = owners[o.Key]
		running, reserved := float64(h.Running)/3600, float64(h.Reserved)/3600
		at := slices.IndexFunc(o.Lines, func(l usage) bool { return l.Model == h.Model })
		if at < 0 {
			at = len(o.Lines)
			o.Lines = append(o.Lines, usage{Model: h.Model, Name: h.ModelName})
		}
		o.Lines[at].Running += running
		o.Lines[at].Reserved += reserved
		key := h.Connection + ":" + strconv.Itoa(h.VMID) + ":" + h.Model
		at = slices.IndexFunc(o.Guests, func(g guestUsage) bool { return g.Key == key })
		if at < 0 {
			at = len(o.Guests)
			o.Guests = append(o.Guests, guestUsage{usage: usage{Model: h.Model, Name: h.ModelName}, Key: key, ConnectionName: h.ConnectionName, Node: h.Node, VMID: h.VMID})
		}
		g := &o.Guests[at]
		g.Running += running
		g.Reserved += reserved
		g.GuestName = h.Name
		if _, priced := prices[h.Model]; !priced {
			if at := slices.IndexFunc(out.Unpriced, func(m model) bool { return m.Key == h.Model }); at >= 0 {
				out.Unpriced[at].Name = h.ModelName
			} else {
				out.Unpriced = append(out.Unpriced, model{h.Model, h.ModelName})
			}
		}
	}
	for _, o := range out.Owners {
		costs := map[string]float64{}
		for i := range o.Guests {
			g := &o.Guests[i]
			if p, ok := prices[g.Model]; ok {
				cost := round(g.Running*p.Running + g.Reserved*p.Reserved)
				g.Cost = &cost
			}
			g.Running, g.Reserved = round(g.Running), round(g.Reserved)
		}
		slices.SortStableFunc(o.Guests, func(a, b guestUsage) int {
			return cmp.Or(cmp.Compare(b.Running, a.Running), loose.Compare(a.GuestName, b.GuestName))
		})
		for _, g := range o.Guests {
			costs[g.Model] += amount(g.Cost)
		}
		cost, whole := 0.0, true
		for i := range o.Lines {
			l := &o.Lines[i]
			l.Running, l.Reserved = round(l.Running), round(l.Reserved)
			if _, priced := prices[l.Model]; priced {
				c := round(costs[l.Model])
				l.Cost = &c
			}
			o.Running += l.Running
			o.Reserved += l.Reserved
			cost, whole = cost+amount(l.Cost), whole && l.Cost != nil
		}
		o.Running, o.Reserved = round(o.Running), round(o.Reserved)
		if whole {
			c := round(cost)
			o.Cost = &c
		}
		out.Totals.Running += o.Running
		out.Totals.Reserved += o.Reserved
		out.Totals.Cost += cost
	}
	label := func(o *ownerUsage) string {
		s := orElse(o.Tenant, "") + " " + orElse(o.VDC, "")
		if o.Kind == "provider" {
			s = "~" + s
		}
		return s
	}
	slices.SortStableFunc(out.Owners, func(a, b *ownerUsage) int {
		return cmp.Or(cmp.Compare(amount(b.Cost), amount(a.Cost)), loose.Compare(label(a), label(b)))
	})
	out.Totals = totals{round(out.Totals.Running), round(out.Totals.Reserved), round(out.Totals.Cost)}
	return out
}

var monthForm = regexp.MustCompile(`^\d{4}-(0[1-9]|1[0-2])$`)

// billOf makes the bill of the month a request names, or of this one.
func billOf(c *api.Call) (bill, error) {
	if err := provider(c); err != nil {
		return bill{}, err
	}
	if err := c.CanGlobally("reports.view"); err != nil {
		return bill{}, err
	}
	month := time.Now().UTC().Format("2006-01")
	if q := c.R.URL.Query(); q.Has("month") {
		month = q.Get("month")
	}
	from, err := time.Parse("2006-01", month)
	if err != nil || !monthForm.MatchString(month) {
		return bill{}, code(http.StatusBadRequest, "invalid_month")
	}
	to := from.AddDate(0, 1, 0)
	rows, err := c.DB.Query(c.Context(), `SELECT connection_id, connection_name, node, vmid, vm_name, model_key, model_name, vdc_id, vdc_name, tenant_id, tenant_name, running_seconds, reserved_seconds
		FROM gpu_usage_hours WHERE hour >= $1 AND hour < $2 ORDER BY hour, id`, from, to)
	if err != nil {
		return bill{}, err
	}
	hours, err := pgx.CollectRows(rows, pgx.RowToStructByPos[hour])
	if err != nil {
		return bill{}, err
	}
	s, err := loadSettings(c.Context(), c.Kit)
	if err != nil {
		return bill{}, err
	}
	out := makeBill(hours, s)
	out.Month, out.From, out.To = month, isoTime(from), isoTime(to)
	return out, nil
}

func showBill(c *api.Call) error {
	b, err := billOf(c)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{b})
}

// exportBill writes a line for each guest and model.
func exportBill(c *api.Call) error {
	b, err := billOf(c)
	if err != nil {
		return err
	}
	h := c.W.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="gpu-chargeback-`+b.Month+`.csv"`)
	h.Set("Cache-Control", "no-store")
	_, err = c.W.Write([]byte(b.table()))
	return err
}

func (b bill) table() string {
	var out strings.Builder
	out.WriteString("tenant,vdc,cluster,node,vmid,vm,gpu_model,running_hours,reserved_hours,cost_" + b.Currency + "\n")
	number := func(x float64) string { return cell(loose.Text(x)) }
	for _, o := range b.Owners {
		for _, g := range o.Guests {
			cost := ""
			if g.Cost != nil {
				cost = number(*g.Cost)
			}
			out.WriteString(strings.Join([]string{cell(orElse(o.Tenant, "")), cell(orElse(o.VDC, "")), cell(g.ConnectionName), cell(g.Node), strconv.Itoa(g.VMID),
				cell(g.GuestName), cell(g.Name), number(g.Running), number(g.Reserved), cost}, ",") + "\n")
		}
	}
	return out.String()
}

// cell quotes a value. A spreadsheet would take one that starts like a formula
// for one.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@", rune(s[0])) {
		s = "'" + s
	}
	if strings.ContainsAny(s, "\",\n;") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}
