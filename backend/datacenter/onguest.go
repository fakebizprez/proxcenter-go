package datacenter

import (
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// Footprint is what one running guest uses, emits and costs. All values are
// rounded for display.
type Footprint struct {
	metrics
	Cost struct {
		Hourly   float64 `json:"hourly"`
		Daily    float64 `json:"daily"`
		Monthly  float64 `json:"monthly"`
		Yearly   float64 `json:"yearly"`
		Price    float64 `json:"pricePerKwh"`
		Currency string  `json:"currency"`
	} `json:"cost"`
}

// FootprintOf works out the footprint of a guest that runs on a node, and
// returns the PUE of the site it is in. use is from 0 to 1.
func FootprintOf(c *api.Call, connection, node string, cores, gigabytes, use float64) (f Footprint, pue float64, err error) {
	fallback, err := ensureDefault(c)
	if err != nil {
		return f, 0, err
	}
	s, err := siteOf(c.Context(), c.DB, connection, node, fallback)
	if err != nil {
		return f, 0, err
	}
	f.metrics = measure([]load{{site: s, cores: cores, gigabytes: gigabytes, use: use, running: true}}, s.Datacenter)
	watts := (s.tdp*cores*max(0, min(1, use)) + s.ram*gigabytes) * s.PUE
	yearly := watts * 24 * 365 / 1000
	perKWh := yearly * s.ElectricityPrice / max(1, yearly) // lower for a guest that uses less than one kWh
	f.Cost.Hourly, f.Cost.Daily = loose.Round(watts/1000*perKWh, 2), loose.Round(watts*24/1000*perKWh, 2)
	f.Cost.Monthly, f.Cost.Yearly = loose.Round(watts*24*30/1000*perKWh, 0), loose.Round(yearly*s.ElectricityPrice, 0)
	f.Cost.Price, f.Cost.Currency = loose.Round(s.ElectricityPrice, 3), s.Currency
	return f, s.PUE, nil
}

// Scale lowers the footprint to the part of the time the guest ran.
func (f *Footprint) Scale(part float64) {
	for value, decimals := range map[*float64]int{
		&f.Power.Current: 0, &f.Power.Monthly: 0, &f.Power.Yearly: 0,
		&f.CO2.Hourly: 3, &f.CO2.Daily: 2, &f.CO2.Monthly: 1, &f.CO2.Yearly: 0, &f.CO2.KmByCar: 0, &f.CO2.Trees: 2,
		&f.Cost.Hourly: 2, &f.Cost.Daily: 2, &f.Cost.Monthly: 0, &f.Cost.Yearly: 0,
	} {
		*value = loose.Round(*value*part, decimals)
	}
}
