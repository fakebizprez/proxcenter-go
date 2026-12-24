package gpu

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

func TestCardsAndGuests(t *testing.T) {
	nvidia := func(id, class string, more ...any) pciEntry {
		e := pciEntry{ID: id, Class: class, Vendor: "0x10de", Device: "0x2204", VendorName: "NVIDIA", DeviceName: "RTX"}
		if len(more) > 0 {
			e.Parent, e.Device = more[0], "0x20b5"
		}
		return e
	}
	mappings := Mappings(json.RawMessage(`[{"id":"any","map":["node=n1,path=0000:01:00.0","node=n1,path=0000:41:00","node=n2,path=0000:01:00"]},{"id":"split","map":[{"node":"n1","path":"0000:81:00.4"}]},{"map":[]},5]`))
	cards := cardsOf("c", "n1", []pciEntry{
		nvidia("0000:41:00.0", "0x030200"), nvidia("01:00.0", "0x030000"), nvidia("01:00.1", "0x040300"),
		nvidia("0000:81:00.0", "0x030200"), nvidia("0000:81:00.4", "0x030200", "0000:81:00.0"),
		{ID: "0000:03:00.0", Class: "0x030000", Vendor: "0x1A03"}, {ID: "0000:04:00.0", Class: "0x038000", Vendor: "0x1002"},
	}, mappings)
	var slots []string
	for _, d := range cards {
		slots = append(slots, d.Slot)
	}
	if !slices.Equal(slots, []string{"0000:01:00", "0000:03:00", "0000:04:00", "0000:41:00", "0000:81:00"}) || cards[1].IsGPU() || cards[2].IsGPU() || !cards[0].IsGPU() || !cards[4].Splits() {
		t.Fatalf("%+v", cards)
	}

	vm := func(vmid string, running bool, values map[string]any) guest {
		status, pool := "stopped", "p"
		if running {
			status = "running"
		}
		return guest{vmid: vmid, node: "n1", pool: &pool, status: status, config: config{values: values}}
	}
	held := allocations(cards, mappings, []guest{
		vm("9", false, map[string]any{"hostpci0": "mapping=any"}), vm("10", true, map[string]any{"hostpci1": "mapping=any", "hostpci0": "mapping=split,mdev=nvidia-1", "hostpci2": "0000:99:00"}),
		vm("11", false, map[string]any{"hostpci0": "mapping=any"}), vm("12", false, map[string]any{"hostpci0": "mapping=none"}),
	})
	var got []string
	for _, a := range held {
		got = append(got, a.Card.Slot)
	}
	// 10 runs, so it has the first card. 9 gets the other one, and 11 waits for the first.
	if want := []string{"0000:81:00", "0000:01:00", "0000:41:00", "0000:01:00"}; !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
	inv := &Inventory{Cards: cards, Held: held}
	quota := &lines{vdc: "v", pool: "p", list: []line{{ID: "a", Kind: "whole", Model: "0x10de:0x2204", Count: 4}, {ID: "b", Kind: "vgpu", Model: "0x10de:0x20b5", Count: 1}}}
	if used := quota.used(inv, ""); used["a"] != 3 || used["b"] != 0 {
		t.Errorf("used: %v", used)
	}
	if used := quota.used(inv, "9"); used["a"] != 2 {
		t.Errorf("used without a guest: %v", used)
	}
	if used := (&lines{pool: "other", list: quota.list}).used(inv, ""); used["a"] != 0 {
		t.Errorf("used by another pool: %v", used)
	}
	one := []need{{model: "0x10de:0x2204"}}
	if err := quota.admit(inv, one, ""); err != nil {
		t.Error(err)
	}
	if err := quota.admit(inv, append(one, one...), ""); err == nil {
		t.Error("two cards fit where one is left")
	}
	// A guest that is still being made counts until Proxmox shows it.
	done := coming.Add("v", "50", one)
	if err := quota.admit(inv, one, ""); err == nil {
		t.Error("a card fits although one is on its way")
	}
	done()
	defer coming.Add("v", "9", one)()
	if err := quota.admit(inv, one, ""); err != nil {
		t.Errorf("a guest that is listed counts twice: %v", err)
	}
	if err := quota.admit(inv, []need{{model: "0x10de:0x20b5", part: true}}, ""); err != errUnclear {
		t.Error(err)
	}
	if err := quota.admit(inv, []need{{model: "0x1002:0x1"}}, ""); err == nil {
		t.Error("a card without a line fits")
	}
	if !quota.unclear(inv, "0x10de:0x2204") || quota.unclear(inv, "0x10de:0x20b5") {
		t.Error("the parts of a card are not seen")
	}
	// A mapping counts on any node, an address on its own.
	for name, tt := range map[string]struct {
		node, value string
		want        int
	}{"mapping": {"n2", "mapping=any", 1}, "address": {"n1", "01:00.0", 1}, "address elsewhere": {"n2", "01:00.0", 0}, "sound": {"n1", "01:00.1", 0}, "console": {"n1", "03:00", 0}} {
		if n := inv.needsOf(tt.node, map[string]any{"hostpci0": tt.value, "scsi0": "01:00.0"}); len(n) != tt.want {
			t.Errorf("%s: %v", name, n)
		}
	}
}

func TestAfterStart(t *testing.T) {
	got := afterStart([]map[string]any{{"key": "a", "value": 1.0, "pending": 2.0}, {"key": "b", "value": 1.0, "delete": 1.0}, {"key": "hostpci0", "value": "x", "delete": "1"}, {"key": "hostpci1", "delete": 1.0}, {"value": 1.0}})
	if !reflect.DeepEqual(got, config{map[string]any{"a": 2.0, "hostpci0": "x"}, map[string]bool{"hostpci0": true}}) {
		t.Error(got)
	}
}

func TestWithoutCards(t *testing.T) {
	raw := `[{"id":"card","map":["node=a,path=0000:01:00.0"]},{"id":"whole","map":["node=a,path=01:00"]},{"id":"part","map":["node=a,path=01:00.4"]},
		{"id":"console","map":["node=a,path=03:00.0"]},{"id":"nic","map":["node=a,path=02:00.0;02:00.1"]},{"id":"unread","map":["node=a,path=02:00.0","node=b,path=02:00.0"]},{"id":"empty"}]`
	var rows []map[string]any
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		t.Fatal(err)
	}
	cards := []Card{{Kind: "gpu", Node: "a", Slot: "0000:01:00", Displays: []string{"0000:01:00.0"}, Split: &Split{Mode: "sriov", Functions: []string{"0000:01:00.4"}}}, {Kind: "console", Node: "a", Slot: "0000:03:00", Displays: []string{"0000:03:00.0"}}}
	var got []string
	for _, r := range withoutCards(rows, Mappings(json.RawMessage(raw)), cards, map[string]bool{"a": true, "b": false}) {
		got = append(got, r["id"].(string))
	}
	if !slices.Equal(got, []string{"console", "nic", "empty"}) {
		t.Error(got)
	}
}
