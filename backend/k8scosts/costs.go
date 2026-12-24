// Package k8scosts shows what the workloads of a Kubernetes cluster cost, as its
// OpenCost works it out, at the prices OpenCost has or at those someone set here.
package k8scosts

import (
	"cmp"
	"encoding/json"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const costs = "/api/v1/k8s/clusters/{id}/costs"
	audited := &audit.Route{Category: "k8s", ResourceType: "kubernetesCostRates", ResourceParam: "id"}
	k.Path(costs, map[string]api.Route{"GET": {Do: show, Token: "k8s-costs"}})
	k.Path(costs+"/rates", map[string]api.Route{
		"GET":    {Do: showRates, Token: "k8s-cost-rates"},
		"PUT":    {Do: saveRates, Token: "k8s-cost-rates-save", Audit: audited},
		"DELETE": {Do: resetRates, Token: "k8s-cost-rates-reset", Audit: audited},
	})
}

// builtIn are the prices OpenCost comes with, those of a cloud provider.
var builtIn = prices{0.031611, 0.004237, 0.00005479452}

// pricing says which prices a report rests on.
type pricing struct {
	Source      string   `json:"source"`
	Currency    string   `json:"currency,omitempty"`
	CPU         *float64 `json:"cpu,omitempty"`
	Memory      *float64 `json:"ram,omitempty"`
	Storage     *float64 `json:"storage,omitempty"`
	Description string   `json:"description,omitempty"`
}

// pricingOf reads the prices a cluster gave OpenCost, or nil for its own.
func pricingOf(data map[string]string) pricing {
	if data == nil {
		return pricing{Source: "default"}
	}
	rate := func(name string) *float64 {
		text, ok := data[name]
		text = strings.TrimSpace(text)
		n, err := strconv.ParseFloat(text, 64)
		if !ok || err != nil && text != "" || !(n >= 0) || math.IsInf(n, 0) {
			return nil
		}
		return &n
	}
	return pricing{"custom", "", rate("CPU"), rate("RAM"), rate("storage"), k8s.Cut(data["description"], 200)}
}

func deref(n *float64) float64 {
	if n == nil {
		return 0
	}
	return *n
}

// applied returns the prices OpenCost used.
func (p pricing) applied() prices {
	if p.Source == "default" {
		return builtIn
	}
	return prices{deref(p.CPU), deref(p.Memory), deref(p.Storage)}
}

type row struct {
	Name       string   `json:"name"`
	Special    string   `json:"special,omitempty"` // what belongs to no workload
	Kind       string   `json:"kind,omitempty"`
	Namespace  string   `json:"namespace,omitempty"`
	CPU        float64  `json:"cpuCost"`
	Memory     float64  `json:"ramCost"`
	Volumes    float64  `json:"pvCost"`
	Network    float64  `json:"networkCost"`
	GPU        float64  `json:"gpuCost"`
	Total      float64  `json:"totalCost"`
	CPUUse     *float64 `json:"cpuEfficiency,omitempty"` // used of what was requested
	MemoryUse  *float64 `json:"ramEfficiency,omitempty"`
	Use        *float64 `json:"totalEfficiency,omitempty"`
	Cores      float64  `json:"cpuCoresAvg"`
	MemoryUsed float64  `json:"ramBytesAvg"`
}

var special = map[string]string{"__idle__": "idle", "__unmounted__": "unmounted", "__unallocated__": "unallocated"}

func number(o any, name string) float64 {
	n, _ := k8s.At(o, name).(json.Number)
	f, err := n.Float64()
	if err != nil {
		return 0
	}
	return f
}

// money rounds an amount. A window that just began can have tiny negative ones.
func money(n float64) float64 { return max(0, math.Floor(n*10_000+0.5)/10_000) }

// rowOf reads one share of the costs. With own prices, a cost comes from the
// quantity, or without one from OpenCost's cost.
func rowOf(key string, o any, aggregate string, own *prices, theirs prices) row {
	r := row{Name: cmp.Or(k8s.Text(o, "name"), key), CPU: number(o, "cpuCost"), Memory: number(o, "ramCost"), Volumes: number(o, "pvCost"),
		Network: money(number(o, "networkCost") + number(o, "loadBalancerCost")), GPU: money(number(o, "gpuCost")), Total: number(o, "totalCost"),
		Cores: max(0, number(o, "cpuCoreUsageAverage")), MemoryUsed: max(0, number(o, "ramByteUsageAverage"))}
	if own != nil {
		at := func(quantity, cost, price, theirs float64) float64 {
			switch {
			case quantity > 0:
				return quantity * price
			case theirs > 0:
				return cost * (price / theirs)
			}
			return 0
		}
		r.CPU = at(number(o, "cpuCoreHours"), r.CPU, own.CPU, theirs.CPU)
		r.Memory = at(number(o, "ramByteHours")/gib, r.Memory, own.Memory, theirs.Memory)
		r.Volumes = at(number(o, "pvByteHours")/gib, r.Volumes, own.Storage, theirs.Storage)
	}
	r.CPU, r.Memory, r.Volumes = money(r.CPU), money(r.Memory), money(r.Volumes)
	if own != nil {
		r.Total = r.CPU + r.Memory + r.Volumes + r.Network + r.GPU
	}
	r.Total = money(r.Total)
	r.Special = cmp.Or(special[key], special[r.Name])
	if aggregate == "controller" {
		of := k8s.At(o, "properties")
		r.Kind, r.Namespace, r.Name = k8s.Text(of, "controllerKind"), k8s.Text(of, "namespace"), cmp.Or(k8s.Text(of, "controller"), r.Name)
	}
	use := func(name, requested string) *float64 {
		if _, ok := k8s.At(o, name).(json.Number); !ok || number(o, requested) <= 0 {
			return nil // of nothing
		}
		return new(max(0, number(o, name)))
	}
	r.CPUUse, r.MemoryUse = use("cpuEfficiency", "cpuCoreRequestAverage"), use("ramEfficiency", "ramByteRequestAverage")
	if (r.CPUUse != nil || r.MemoryUse != nil) && r.Total > 0 {
		all := max(0, number(o, "totalEfficiency"))
		if own != nil {
			all = 0
			if weight := r.CPU + r.Memory; weight > 0 {
				all = (deref(r.CPUUse)*r.CPU + deref(r.MemoryUse)*r.Memory) / weight
			}
		}
		r.Use = &all
	}
	return r
}

type report struct {
	Window    string  `json:"window"`
	Aggregate string  `json:"aggregate"`
	Start     string  `json:"start,omitempty"`
	End       string  `json:"end,omitempty"`
	Rows      []row   `json:"rows"`
	Total     float64 `json:"total"`
	Pricing   pricing `json:"pricing"`
}

// answer is what OpenCost said, before the prices of ProxCenter.
type answer struct {
	shares  k8s.Object
	pricing pricing
}

func (a answer) report(window, aggregate string, r *rates) report {
	out := report{Window: window, Aggregate: aggregate, Rows: []row{}, Pricing: a.pricing}
	var own *prices
	if r != nil {
		own = &r.prices
		out.Pricing = pricing{"proxcenter", r.Currency, &r.CPU, &r.Memory, &r.Storage, ""}
	}
	for i, key := range slices.Sorted(maps.Keys(a.shares)) {
		if i == 0 {
			out.Start, out.End = k8s.Text(a.shares[key], "window", "start"), k8s.Text(a.shares[key], "window", "end")
		}
		out.Rows = append(out.Rows, rowOf(key, a.shares[key], aggregate, own, a.pricing.applied()))
	}
	last := func(r row) int {
		if r.Special == "idle" {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(out.Rows, func(a, b row) int {
		return cmp.Or(last(a)-last(b), cmp.Compare(b.Total, a.Total), loose.Compare(a.Name, b.Name))
	})
	for _, r := range out.Rows {
		out.Total += r.Total
	}
	out.Total = money(out.Total)
	return out
}

// memory keeps answers: one makes OpenCost ask Prometheus for the whole window.
type memory map[string]*k8s.Memo[answer]

func show(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	window, aggregate := "7d", "namespace"
	if q.Has("window") {
		window = q.Get("window")
	}
	if q.Has("aggregate") {
		aggregate = q.Get("aggregate")
	}
	kept := (*api.Shared(c.Kit, func() *memory {
		m := memory{}
		for _, w := range []string{"24h", "7d", "30d"} {
			for _, a := range []string{"namespace", "controller", "node"} {
				m[w+" "+a] = &k8s.Memo[answer]{}
			}
		}
		return &m
	}))[window+" "+aggregate]
	if kept == nil {
		return api.Refuse(http.StatusBadRequest, "invalid_query")
	}
	own, err := stored(c, cl)
	if err != nil {
		return err
	}
	a, err := kept.Get(cl, 5*time.Minute, func() (answer, error) { return ask(c, cl, window, aggregate) })
	if err != nil {
		return k8s.Refuse(err)
	}
	return c.JSON(http.StatusOK, a.report(window, aggregate, own))
}

func ask(c *api.Call, cl *k8s.Cluster, window, aggregate string) (a answer, err error) {
	client, err := cl.Client()
	if err != nil {
		return a, err
	}
	at, err := k8sfind.OpenCost(c.Context(), c.Kit, cl)
	if err == nil && at == nil {
		err = &k8s.Error{Status: http.StatusNotFound}
	}
	if err != nil {
		return a, err
	}
	var body any
	err = k8sfind.All(func() (err error) {
		body, err = at.Get(c.Context(), client, "allocation/compute", map[string][]string{"window": {window}, "aggregate": {aggregate}, "accumulate": {"true"}, "includeIdle": {"true"}}, 30*time.Second, 8<<20)
		return err
	}, func() error {
		var data map[string]string // without its own prices, OpenCost uses those it comes with
		if o, err := client.Get(c.Context(), k8s.Path("/api/v1", "namespaces", at.Namespace, "configmaps", "custom-pricing-model")); err == nil {
			if data = k8s.Texts(o, "data"); data == nil {
				data = map[string]string{}
			}
		}
		a.pricing = pricingOf(data)
		return nil
	})
	for _, set := range k8s.Items(body, "data") {
		if a.shares = k8s.Map(set); a.shares != nil {
			break
		}
	}
	return a, err
}
