package resources

import (
	"cmp"
	"math"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/datacenter"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

// energy is what power costs and what a server takes.
type energy struct {
	perCore, perGB, perServer float64 // watts
	coresPerServer            float64
	pue, co2, price           float64 // co2 in kg per kWh
	currency                  string
}

// loadEnergy reads the settings of the tenant, those of the provider, or the
// default datacenter, the first that is there.
func loadEnergy(c *api.Call) (energy, error) {
	for _, tenant := range []string{c.Caller.Tenant, authz.DefaultTenant} {
		saved, _, err := settings.Get(c.Context(), c.DB, "green", tenant)
		if err != nil {
			return energy{}, err
		}
		if stored, ok := saved.(Row); ok {
			return readEnergy(stored), nil
		}
	}
	d, err := datacenter.Default(c)
	if err != nil {
		return energy{}, err
	}
	return readEnergy(Row{"pue": d.PUE, "co2Factor": d.CO2Factor, "electricityPrice": d.ElectricityPrice, "currency": d.Currency,
		"serverSpecs": Row{"tdpPerCore": d.TDPPerCoreW, "wattsPerGbRam": d.WattsPerGBRAM, "overheadPerServer": d.OverheadPerNodeW}}), nil
}

func readEnergy(stored Row) energy {
	specs, _ := stored["serverSpecs"].(Row)
	return energy{
		perCore: cmp.Or(fleet.Number(specs["tdpPerCore"]), 10), perGB: cmp.Or(fleet.Number(specs["wattsPerGbRam"]), 0.375),
		perServer: cmp.Or(fleet.Number(specs["overheadPerServer"]), 50), coresPerServer: cmp.Or(fleet.Number(specs["avgCoresPerServer"]), 64),
		pue: cmp.Or(fleet.Number(stored["pue"]), 1.4), co2: cmp.Or(fleet.Number(stored["co2Factor"]), 0.052),
		price: cmp.Or(fleet.Number(stored["electricityPrice"]), 0.18), currency: cmp.Or(fleet.Text(stored["currency"]), "EUR"),
	}
}

type green struct {
	Power struct {
		Current  float64 `json:"current"`
		Max      float64 `json:"max"`
		Monthly  float64 `json:"monthly"`
		Yearly   float64 `json:"yearly"`
		Measured int     `json:"measuredNodes"`
		Nodes    int     `json:"totalNodes"`
	} `json:"power"`
	CO2 struct {
		Hourly  float64 `json:"hourly"`
		Daily   float64 `json:"daily"`
		Monthly float64 `json:"monthly"`
		Yearly  float64 `json:"yearly"`
		Factor  float64 `json:"factor"`
		KmByCar float64 `json:"equivalentKmCar"`
		Trees   float64 `json:"equivalentTrees"`
	} `json:"co2"`
	Cost struct {
		Hourly   float64 `json:"hourly"`
		Daily    float64 `json:"daily"`
		Monthly  float64 `json:"monthly"`
		Yearly   float64 `json:"yearly"`
		Price    float64 `json:"pricePerKwh"`
		Currency string  `json:"currency"`
	} `json:"cost"`
	Efficiency struct {
		PUE     float64 `json:"pue"`
		VMPerKW float64 `json:"vmPerKw"`
		Score   float64 `json:"score"`
	} `json:"efficiency"`
}

// figures works out the power of all nodes from their size and load. What was
// measured on a node replaces the guess for its processors and memory.
func (e energy) figures(o *Overview, p power) *green {
	k := o.KPIs
	cores, busy := k.CPU.Total, o.busy
	servers := max(1, math.Ceil(cores/e.coresPerServer)) * e.perServer
	memory := e.perGB * (k.RAM.Total / gib)
	estimate := float64(e.perCore*cores*(busy/100)) + memory
	if p.nodes > 0 {
		estimate = max(p.watts, estimate-p.estimated+p.watts)
	}
	watts := (estimate + servers) * e.pue

	g := &green{}
	monthly, yearly, daily, hourly := watts*24*30/1000, watts*24*365/1000, watts*24/1000, watts/1000
	g.Power.Current, g.Power.Max = loose.Round(watts, 0), loose.Round(max(watts, (float64(e.perCore*cores)+memory+servers)*e.pue), 0)
	g.Power.Monthly, g.Power.Yearly = loose.Round(monthly, 0), loose.Round(yearly, 0)
	g.Power.Measured, g.Power.Nodes = p.nodes, p.of
	g.CO2.Hourly, g.CO2.Daily, g.CO2.Monthly, g.CO2.Yearly = loose.Round(hourly*e.co2, 3), round2(daily*e.co2), round1(monthly*e.co2), loose.Round(yearly*e.co2, 0)
	g.CO2.Factor = e.co2
	g.CO2.KmByCar, g.CO2.Trees = loose.Round(yearly*e.co2/0.193, 0), round1(yearly*e.co2/25) // kg a car emits per km, kg a tree takes per year
	g.Cost.Hourly, g.Cost.Daily, g.Cost.Monthly, g.Cost.Yearly = round2(hourly*e.price), round2(daily*e.price), loose.Round(monthly*e.price, 0), loose.Round(yearly*e.price, 0)
	g.Cost.Price, g.Cost.Currency = e.price, e.currency
	g.Efficiency.PUE = e.pue
	if hourly > 0 {
		g.Efficiency.VMPerKW = round1(float64(k.VMs.Running) / hourly)
	}
	stopped := 0.0
	if k.VMs.Total > 0 {
		stopped = float64(k.VMs.Total-k.VMs.Running) / float64(k.VMs.Total)
	}
	g.Efficiency.Score = greenScore(busy, stopped, k.Efficiency, e.pue)
	return g
}

// greenScore is from 0 to 100. Idle nodes, stopped guests and a high PUE lower
// it, and guests that use what they were given raise it.
func greenScore(busy, stopped, efficiency, pue float64) float64 {
	s := 100.0
	switch {
	case busy < 10:
		s -= 20
	case busy < 20:
		s -= 10
	case busy < 30:
		s -= 5
	}
	switch {
	case stopped > 0.5:
		s -= 15
	case stopped > 0.3:
		s -= 10
	case stopped > 0.2:
		s -= 5
	}
	switch {
	case efficiency > 70:
		s += 10
	case efficiency > 50:
		s += 5
	}
	switch {
	case pue > 1.8:
		s -= 15
	case pue > 1.5:
		s -= 10
	case pue > 1.3:
		s -= 5
	case pue <= 1.2:
		s += 5
	}
	return max(0, min(100, s))
}
