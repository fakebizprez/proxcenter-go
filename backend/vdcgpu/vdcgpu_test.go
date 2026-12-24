package vdcgpu

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

func TestMonth(t *testing.T) {
	// It is already January in the time zone of the clock.
	now := time.Date(2027, 1, 1, 1, 0, 0, 0, time.FixedZone("", 7200))
	if month, from, ok := monthOf("", false, now); !ok || month != "2026-12" || !from.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error(month, from, ok)
	}
	for _, in := range []string{"", "2026-13", "2026-1", "2026-01-01", "x"} {
		if _, _, ok := monthOf(in, true, now); ok {
			t.Errorf("%q is a month", in)
		}
	}
}

func TestParseEntries(t *testing.T) {
	line := map[string]any{"kind": "whole", "modelKey": "0x10de:0x2204", "modelName": "x", "profileName": "", "count": 1.0}
	many := make([]any, 33)
	for i := range many {
		many[i] = line
	}
	for name, tt := range map[string]struct {
		in any
		ok bool
	}{"nothing": {nil, false}, "empty": {[]any{}, true}, "one": {[]any{line}, true}, "twice": {[]any{line, line}, false}, "too many": {many, false}, "null": {[]any{nil}, false}} {
		if _, ok := parseEntries(tt.in); ok != tt.ok {
			t.Errorf("%s: %v", name, ok)
		}
	}
}

func TestCardsAndGuests(t *testing.T) {
	nvidia := func(id, class string, more ...any) pciEntry {
		e := pciEntry{ID: id, Class: class, Vendor: "0x10de", Device: "0x2204", VendorName: "NVIDIA", DeviceName: "RTX"}
		if len(more) > 0 {
			e.Parent, e.Device = more[0], "0x20b5"
		}
		return e
	}
	cards := cardsOf("n1", []pciEntry{
		nvidia("0000:41:00.0", "0x030200"), nvidia("01:00.0", "0x030000"), nvidia("01:00.1", "0x040300"),
		nvidia("0000:81:00.0", "0x030200"), nvidia("0000:81:00.4", "0x030200", "0000:81:00.0"),
		{ID: "0000:03:00.0", Class: "0x030000", Vendor: "0x1A03"}, {ID: "0000:04:00.0", Class: "0x038000", Vendor: "0x1002"},
	})
	var slots []string
	for _, d := range cards {
		slots = append(slots, d.slot)
	}
	if !slices.Equal(slots, []string{"0000:01:00", "0000:03:00", "0000:04:00", "0000:41:00", "0000:81:00"}) || !cards[1].console || !cards[2].console || cards[0].console || len(cards[4].virtual) != 1 {
		t.Fatalf("%+v", cards)
	}

	mappings := parseMappings(json.RawMessage(`[{"id":"any","map":["node=n1,path=0000:01:00.0","node=n1,path=0000:41:00","node=n2,path=0000:01:00"]},{"id":"split","map":[{"node":"n1","path":"0000:81:00.4"}]},{"map":[]},5]`))
	vm := func(vmid string, running bool, config map[string]any) guest {
		return guest{vmid: vmid, node: "n1", pool: "p", running: running, config: config}
	}
	held := allocations(cards, mappings, []guest{
		vm("9", false, map[string]any{"hostpci0": "mapping=any"}), vm("10", true, map[string]any{"hostpci1": "mapping=any", "hostpci0": "mapping=split,mdev=nvidia-1", "hostpci2": "0000:99:00"}),
		vm("11", false, map[string]any{"hostpci0": "mapping=any"}), vm("12", false, map[string]any{"hostpci0": "mapping=none"}),
	})
	var got []string
	for _, a := range held {
		got = append(got, a.card.slot)
	}
	// 10 runs, so it has the first card. 9 gets the other one, and 11 waits for the first.
	if want := []string{"0000:81:00", "0000:01:00", "0000:41:00", "0000:01:00"}; !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
	if n := heldBy(entry{Kind: "whole", Model: "0x10de:0x2204"}, "p", held); n != 3 {
		t.Errorf("%d cards held", n)
	}
	if n := heldBy(entry{Kind: "whole", Model: "0x10de:0x2204"}, "other", held); n != 0 {
		t.Errorf("%d cards held by another pool", n)
	}
	if o := offers(cards, held[:2]); len(o) != 1 || o[0].Free != 1 {
		t.Errorf("%+v", o)
	}
}

func TestAfterStart(t *testing.T) {
	got := afterStart([]map[string]any{{"key": "a", "value": 1.0, "pending": 2.0}, {"key": "b", "value": 1.0, "delete": 1.0}, {"key": "hostpci0", "value": "x", "delete": "1"}, {"key": "hostpci1", "delete": 1.0}, {"value": 1.0}})
	if !reflect.DeepEqual(got, map[string]any{"a": 2.0, "hostpci0": "x"}) {
		t.Error(got)
	}
}

// A guest that moved between nodes is shown whole or not at all.
func TestVisible(t *testing.T) {
	var g authz.Grants
	g.Add(authz.Scope{Type: "node", Target: "c1:pve2"}, "vm.view")
	got := visible(g, place{connection: "c1", pool: "apps"}, []usageRow{
		{vmid: 1, device: "c1:pve2:0000:01:00"}, {vmid: 2, device: "c1:pve1:0000:01:00"},
		{vmid: 1, device: "c1:pve1:0000:01:00"}, {vmid: 2, device: "c1:pve2:0000:01:00"}, {vmid: 3, device: "odd"},
	})
	if len(got) != 2 || got[0].vmid != 1 || got[1].vmid != 1 {
		t.Errorf("%+v", got)
	}
}
