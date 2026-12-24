package showback

import (
	"testing"
	"time"
)

func TestSampleHolds(t *testing.T) {
	at := func(minutes int) time.Time { return time.Date(2026, 2, 1, 0, minutes, 0, 0, time.UTC) }
	interval := 30
	for name, tc := range map[string]struct {
		minutes []int
		want    float64 // hours
	}{
		"one sample":               {[]int{0}, 0.5},
		"the next one":             {[]int{0, 30}, 1},
		"a missed beat":            {[]int{0, 90}, 2},
		"a stop":                   {[]int{0, 91}, 1},
		"one before the period":    {[]int{-20, 10}, 10./60 + 0.5},
		"one after the period":     {[]int{24*60 - 10}, 10. / 60},
		"nothing inside":           {[]int{-60}, 0},
		"the last ends the period": {[]int{24*60 - 30, 24 * 60}, 0.5},
	} {
		one := 1.0
		v := &valuator{settings: settings{Rates: rates{VCPU: &one}}, from: at(0), to: at(24 * 60), usual: time.Hour}
		var samples []sample
		for _, m := range tc.minutes {
			samples = append(samples, sample{VDC: "v", At: at(m), VCPUs: 1, Interval: &interval})
		}
		v.add(samples)
		charges, _ := v.result()
		got := 0.0
		for _, c := range charges {
			got += c.quantity
		}
		if round6(got) != round6(tc.want) {
			t.Errorf("%s: %v hours, want %v", name, got, tc.want)
		}
	}
}

func TestDecimal(t *testing.T) {
	for n, want := range map[float64]string{0: "0", 1: "1", 100: "100", 0.1: "0.1", 0.0000001: "0", -0.0000001: "0", 12.3456789: "12.345679"} {
		if got := decimal(n); got != want {
			t.Errorf("decimal(%v) = %s, want %s", n, got, want)
		}
	}
}
