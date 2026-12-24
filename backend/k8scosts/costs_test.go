package k8scosts

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

func decode(t *testing.T, text string) any {
	t.Helper()
	v, err := k8s.Decode([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestPricesOfAServer(t *testing.T) {
	r, err := parse(decode(t, `{"currency":"EUR","basis":{"serverMonthly":730,"cpuShare":0.5,"vcpus":10,"ramGib":100,"storageMonthly":1460,"storageGib":1}}`))
	if err != nil || r.CPU != 0.05 || r.Memory != 0.005 || r.Storage != 2 {
		t.Errorf("%+v, %v", r, err)
	}
	if r, err = parse(decode(t, `{"currency":"EUR","basis":{"serverMonthly":730,"cpuShare":0.5,"vcpus":10,"ramGib":100,"storageMonthly":73}}`)); err != nil || r.Storage != 0 {
		t.Errorf("without a size of the storage: %+v, %v", r, err)
	}
	for _, body := range []string{`null`, `"x"`, `{"currency":"EUR","cpu":"1","ram":1,"storage":1}`, `{"currency":"EUR","cpu":1000001,"ram":1,"storage":1}`, `{"currency":"EUR","basis":"x"}`} {
		if _, err := parse(decode(t, body)); err == nil {
			t.Errorf("%s is a price", body)
		}
	}
}

func TestPricesOfOpenCost(t *testing.T) {
	if p := pricingOf(nil); p.Source != "default" || p.applied() != builtIn {
		t.Errorf("%+v", p)
	}
	p := pricingOf(map[string]string{"CPU": "0.5", "RAM": "-1", "storage": "NaN"})
	if p.applied() != (prices{CPU: 0.5}) || p.Memory != nil || p.Storage != nil {
		t.Errorf("%+v", p)
	}
}

func TestOwnPrices(t *testing.T) {
	o := decode(t, `{"cpuCoreHours":10,"cpuCost":99,"ramByteHours":0,"ramCost":2,"pvCost":3,"networkCost":1,"cpuEfficiency":0.5,"cpuCoreRequestAverage":1}`)
	r := rowOf("shop", o, "namespace", &prices{0.1, 2, 7}, prices{Memory: 1})
	if r.CPU != 1 || r.Memory != 4 || r.Volumes != 0 || r.Total != 6 || r.Name != "shop" {
		t.Errorf("%+v", r)
	}
	if r.Use == nil || *r.Use != 0.1 { // half of the CPU, which is a fifth of the cost
		t.Errorf("%v", r.Use)
	}
}
