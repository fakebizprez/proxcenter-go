package k8scosts

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/inventory"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	hours = 730 // in a month
	gib   = 1 << 30
)

var currencies = []string{"EUR", "USD", "GBP", "CHF", "CAD", "AUD", "JPY", "KRW", "CNY"}

// prices are for an hour of one core, one GiB of memory and one GiB of a volume.
type prices struct {
	CPU     float64 `json:"cpu"`
	Memory  float64 `json:"ram"`
	Storage float64 `json:"storage"`
}

// basis is what a server costs a month, to work the prices out from.
type basis struct {
	Server        float64  `json:"serverMonthly"`
	CPUShare      float64  `json:"cpuShare"` // of the cost. The rest is for memory.
	Cores         float64  `json:"vcpus"`
	Memory        float64  `json:"ramGib"`
	StorageServer *float64 `json:"storageMonthly,omitempty"`
	Storage       *float64 `json:"storageGib,omitempty"`
}

func (b basis) prices() prices {
	p := prices{CPU: b.Server * b.CPUShare / b.Cores / hours, Memory: b.Server * (1 - b.CPUShare) / b.Memory / hours}
	if b.StorageServer != nil && b.Storage != nil {
		p.Storage = *b.StorageServer / *b.Storage / hours
	}
	return p
}

// rates are the prices someone set for a cluster.
type rates struct {
	Currency string `json:"currency"`
	prices
	Basis *basis   `json:"basis,omitempty"`
	By    string   `json:"updatedBy"`
	At    web.Time `json:"updatedAt"`
}

// stored returns the prices of a cluster, or nil when nobody set any.
func stored(c *api.Call, cl *k8s.Cluster) (*rates, error) {
	var r rates
	err := c.DB.QueryRow(c.Context(), `SELECT currency, cpu_hourly, ram_gib_hourly, storage_gib_hourly, basis, updated_by, updated_at FROM k8s_cost_rates WHERE cluster_id = $1 AND tenant_id = $2`,
		cl.ID, cl.Tenant).Scan(&r.Currency, &r.CPU, &r.Memory, &r.Storage, &r.Basis, &r.By, &r.At)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !slices.Contains(currencies, r.Currency) {
		return nil, nil
	}
	return &r, err
}

// parse reads prices from a request, or what to work them out from.
func parse(body any) (*rates, error) {
	bad := func(code string) (*rates, error) { return nil, api.Refuse(http.StatusBadRequest, code) }
	var o k8s.Object
	switch v := body.(type) {
	case k8s.Object:
		o = v
	case []any:
	default:
		return bad("invalid_body")
	}
	// within reads a number between two others.
	within := func(v any, low, high float64) (float64, bool) {
		n, ok := v.(json.Number)
		f, err := n.Float64()
		return f, ok && err == nil && f >= low && f <= high
	}
	const least = math.SmallestNonzeroFloat64
	r := &rates{Currency: k8s.Text(o, "currency")}
	if !slices.Contains(currencies, r.Currency) {
		return bad("invalid_currency")
	}
	if given := o["basis"]; given != nil {
		b := &basis{}
		var ok [4]bool
		b.Server, ok[0] = within(k8s.At(given, "serverMonthly"), least, 1e9)
		b.CPUShare, ok[1] = within(k8s.At(given, "cpuShare"), 0, 1)
		b.Cores, ok[2] = within(k8s.At(given, "vcpus"), least, 1e6)
		b.Memory, ok[3] = within(k8s.At(given, "ramGib"), least, 1e9)
		if ok != [4]bool{true, true, true, true} {
			return bad("invalid_basis")
		}
		if v := k8s.At(given, "storageMonthly"); v != nil {
			n, ok := within(v, 0, 1e9)
			if !ok {
				return bad("invalid_basis")
			}
			b.StorageServer = &n
		}
		if v := k8s.At(given, "storageGib"); v != nil {
			n, ok := within(v, least, 1e12)
			if !ok {
				return bad("invalid_basis")
			}
			b.Storage = &n
		}
		r.Basis, r.prices = b, b.prices()
		return r, nil
	}
	var ok [3]bool
	r.CPU, ok[0] = within(o["cpu"], 0, 1e6)
	r.Memory, ok[1] = within(o["ram"], 0, 1e6)
	r.Storage, ok[2] = within(o["storage"], 0, 1e6)
	if ok != [3]bool{true, true, true} || r.CPU == 0 && r.Memory == 0 {
		return bad("invalid_rates")
	}
	return r, nil
}

type capacity struct {
	Hosts  int     `json:"hosts"`
	Cores  float64 `json:"vcpus"` // of one host, as an average
	Memory float64 `json:"ramGib"`
}

// hosts returns the size of the Proxmox hosts that run the nodes of a cluster, or
// nil when it is not at hand. What the provider's hosts are is not for a tenant
// with a virtual datacenter.
func hosts(c *api.Call, cl *k8s.Cluster) (*capacity, error) {
	infra, err := c.Infra()
	if err != nil {
		return nil, err
	}
	if _, masked := infra.Mask(); masked {
		return nil, nil
	}
	own, every := infra.Connections()
	rows, err := c.DB.Query(c.Context(), `SELECT connection_id, vmid FROM kubernetes_cluster_nodes WHERE cluster_id = $1`, cl.ID)
	if err != nil {
		return nil, err
	}
	type member struct {
		Connection string
		VMID       int
	}
	members, err := pgx.CollectRows(rows, pgx.RowToStructByPos[member])
	if err != nil {
		return nil, err
	}
	found := map[string][2]float64{}
	for _, m := range members {
		if _, mine := own[m.Connection]; !every && !mine || !c.Caller.Connections.Has(m.Connection) {
			continue
		}
		for _, n := range inventory.Of(c.Kit).Peek(m.Connection) {
			guests, _ := n["guests"].([]inventory.Row)
			cores, memory := fleet.Number(n["maxcpu"]), fleet.Number(n["maxmem"])
			if cores > 0 && memory > 0 && slices.ContainsFunc(guests, func(g inventory.Row) bool { return int(fleet.Number(g["vmid"])) == m.VMID }) {
				found[m.Connection+"/"+fleet.Text(n["node"])] = [2]float64{cores, memory}
			}
		}
	}
	if len(found) == 0 {
		return nil, nil
	}
	var sum [2]float64
	for _, h := range found {
		sum[0], sum[1] = sum[0]+h[0], sum[1]+h[1]
	}
	n := float64(len(found))
	return &capacity{len(found), math.Round(sum[0] / n), math.Round(sum[1] / n / gib)}, nil
}

func showRates(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	r, err := stored(c, cl)
	if err != nil {
		return err
	}
	size, err := hosts(c, cl)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"rates": r, "capacity": size})
}

func saveRates(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	var body any
	if c.Decode(&body) != nil {
		body = nil
	}
	r, err := parse(body)
	if err != nil {
		return err
	}
	r.By, r.At = k8s.By(c), web.Time{Time: time.Now().UTC().Truncate(time.Millisecond)}
	if _, err := c.DB.Exec(c.Context(), `INSERT INTO k8s_cost_rates (cluster_id, tenant_id, currency, cpu_hourly, ram_gib_hourly, storage_gib_hourly, basis, updated_by, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (cluster_id) DO UPDATE SET currency = $3, cpu_hourly = $4, ram_gib_hourly = $5, storage_gib_hourly = $6, basis = $7, updated_by = $8, updated_at = $9`,
		cl.ID, cl.Tenant, r.Currency, r.CPU, r.Memory, r.Storage, r.Basis, r.By, r.At.Time); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"rates": r})
}

func resetRates(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	tag, err := c.DB.Exec(c.Context(), `DELETE FROM k8s_cost_rates WHERE cluster_id = $1 AND tenant_id = $2`, cl.ID, cl.Tenant)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return api.Refuse(http.StatusNotFound, "not_found")
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true})
}
