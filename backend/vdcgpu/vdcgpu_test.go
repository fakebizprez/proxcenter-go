package vdcgpu

import (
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
