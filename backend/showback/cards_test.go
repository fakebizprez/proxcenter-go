package showback

import (
	"slices"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/gpu"
)

const cardPrices = `{"currency": "EUR", "prices": [{"modelKey": "l4", "runningHourly": 0.5, "reservedHourly": 0.13}, {"modelKey": "t4", "runningHourly": 0.777}]}`

func cardSettings(t *testing.T, k *api.Kit, settings string) {
	t.Helper()
	apitest.Exec(t, k, `INSERT INTO settings (key, tenant_id, value) VALUES ('gpu.billing', 'default', '`+settings+`') ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`)
}

// carded writes hours in which a guest of a vDC has a card.
func carded(t *testing.T, k *api.Kit, vdc, guest string, vmid int, model string, from, to time.Time, running, stopped int) {
	t.Helper()
	if _, err := k.DB.Exec(t.Context(), `INSERT INTO gpu_usage_hours (id, hour, connection_id, connection_name, node, vmid, vm_name, device_key, model_key, model_name, vdc_id, vdc_name, tenant_id, tenant_name, running_seconds, reserved_seconds)
		SELECT gen_random_uuid()::text, at, v.connection_id, 'hidden-cluster', 'hidden-node', $2::int, $3, $4::text || $2::int, $4::text, 'NVIDIA ' || upper($4::text), v.id, v.name, v.tenant_id, t.name, $7, $8
		FROM vdcs v JOIN tenants t ON t.id = v.tenant_id, generate_series($5::timestamp, $6::timestamp - interval '1 hour', interval '1 hour') at WHERE v.id = $1`,
		vdc, vmid, guest, model, from, to, running, stopped); err != nil {
		t.Fatal(err)
	}
}

func TestCardsInAnotherCurrency(t *testing.T) {
	k := stage(t)
	gpu.Register(k)
	show(t, k, "acme", "2026-12")
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"currency": "EUR", "rates": {"vcpuHour": 0.01}}`, 200)
	cardSettings(t, k, cardPrices)
	usage(t, k, "v1", day(1), day(2), 1, 0, 0, 0, `{}`) // 0.24
	carded(t, k, "v1", "render", 104, "l4", day(1), day(2), 3600, 0)
	carded(t, k, "v1", "render", 104, "l4", day(3), day(3).Add(5*time.Hour), 1800, 1800)
	carded(t, k, "v1", "train", 105, "l4", day(1), day(1).Add(7*time.Hour), 100, 0) // 0.0972, which is 0.10
	carded(t, k, "v2", "other", 106, "t4", day(1), day(2), 3600, 0)

	lines := []string{"vcpu||||[]|Core-Hours|24|0.01|0.24", "card|NVIDIA L4|running||[]|Card-Hours|26.69|0.5|13.35", "card|NVIDIA L4|stopped||[]|Card-Hours|2.5|0.13|0.33"}
	got := costsOf(t, k, "ann", "v1", "")
	// The bill of the provider has 13.58 for one guest and 0.10 for the other.
	if !slices.Equal(got.text(), lines) || amountOf(got.Total) != 13.92 || len(got.NoPrice) != 0 {
		t.Errorf("in one currency: %q, %v", got.text(), amountOf(got.Total))
	}
	bill := read[struct {
		Owners []struct {
			Key  string
			Cost float64
		}
	}](t, ask(t, k, "root", "GET", "gpu/billing?month=2026-12", "", 200))
	for _, o := range bill.Owners {
		if o.Key == "vdc:v1" && cents(o.Cost+0.24) != amountOf(got.Total) {
			t.Errorf("the bill of the provider says %v", o.Cost)
		}
	}
	if i := got.Lines[1].Items; len(i) != 2 || i[0].Name != "render" || i[0].VMID != 104 || i[0].Quantity != 26.5 || amountOf(i[0].Cost) != 13.25 || i[1].Name != "train" || amountOf(i[1].Cost) != 0.1 {
		t.Errorf("the guests: %+v", i)
	}
	if got.Days[0].Costs[cardKind] != 12.1 || got.Days[1].Day != "2026-12-03" || got.Days[1].Costs[cardKind] != 1.58 {
		t.Errorf("the days: %+v", got.Days)
	}

	// Another currency cannot be added up. The hours stay, without a cost.
	cardSettings(t, k, `{"currency": "USD", "prices": [{"modelKey": "l4", "runningHourly": 0.5}]}`)
	lines = []string{lines[0], "card|NVIDIA L4|running||[]|Card-Hours|26.69|-|-", "card|NVIDIA L4|stopped||[]|Card-Hours|2.5|-|-"}
	got = costsOf(t, k, "ann", "v1", "")
	if !slices.Equal(got.text(), lines) || amountOf(got.Total) != 0.24 || !slices.Equal(got.NoPrice, []string{"card"}) || got.Lines[1].Items[0].Cost != nil {
		t.Errorf("in two currencies: %q, %v, %v", got.text(), amountOf(got.Total), got.NoPrice)
	}
	// Nor does a card without a price.
	cardSettings(t, k, `{"currency": "EUR"}`)
	if got = costsOf(t, k, "ann", "v1", ""); !slices.Equal(got.text(), lines) || amountOf(got.Total) != 0.24 || !slices.Equal(got.NoPrice, []string{"card"}) {
		t.Errorf("without a price: %q, %v, %v", got.text(), amountOf(got.Total), got.NoPrice)
	}

	// Who may not see the guests gets no names.
	member(t, k, "bookkeeper", "acme", "costs.view", "global", "")
	for _, l := range costsOf(t, k, "bookkeeper", "v1", "").Lines {
		if len(l.Items) != 0 {
			t.Errorf("a name without the right for it: %+v", l.Items)
		}
	}
}

func TestItemsOfMeters(t *testing.T) {
	k := stage(t)
	show(t, k, "acme", "2026-12")
	var a addresses
	Measure(k, a.meter())
	ask(t, k, "root", "PUT", "admin/showback/meters", `{"meters": [{"name": "public-ip", "price": 0.1}]}`, 200)
	metered(t, k, "public-ip", "v1", "a", day(1), day(2), 1)
	metered(t, k, "public-ip", "v1", "b", day(1).Add(5*time.Hour), day(3), 1)
	got := costsOf(t, k, "ann", "v1", "")
	if want := []string{"public-ip|Public addresses|||[]|Address-Hours|67|0.1|6.7"}; !slices.Equal(got.text(), want) || amountOf(got.Total) != 6.7 {
		t.Errorf("addresses: %q, %v", got.text(), amountOf(got.Total))
	}
	if i := got.Lines[0].Items; len(i) != 2 || i[0].Name != "name of b" || i[0].Quantity != 43 || amountOf(i[0].Cost) != 4.3 || i[1].Name != "name of a" || amountOf(i[1].Cost) != 2.4 {
		t.Errorf("each address: %+v", i)
	}
	// Each meter has a right of its own for that.
	member(t, k, "machines", "acme", "costs.view vm.view", "global", "")
	member(t, k, "network", "acme", "costs.view publicip.view", "global", "")
	for user, names := range map[string]int{"machines": 0, "network": 2} {
		if got := costsOf(t, k, user, "v1", "").Lines[0].Items; len(got) != names {
			t.Errorf("%s sees %+v", user, got)
		}
	}
}
