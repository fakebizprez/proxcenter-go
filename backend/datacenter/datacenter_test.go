package datacenter

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

func TestScore(t *testing.T) {
	for _, tt := range []struct{ use, stopped, pue, want float64 }{
		{50, 0, 1.1, 100}, {50, 0, 1.25, 100}, {25, 0.25, 1.4, 85}, {15, 0.4, 1.6, 70}, {0, 1, 2, 50},
	} {
		if got := score(tt.use, tt.stopped, tt.pue); got != tt.want {
			t.Errorf("%+v: %v", tt, got)
		}
	}
}

func TestHealth(t *testing.T) {
	up, down := "online", "offline"
	for want, nodes := range map[string][]*hostedNode{
		"online": {{Status: &up}, {Status: &up}}, "degraded": {{Status: &up}, {Status: &down}}, "offline": {{Status: nil}, {Status: &down}},
	} {
		if got := health(nodes); got != want {
			t.Errorf("%s: %s", want, got)
		}
	}
}

func TestUpdate(t *testing.T) {
	text := func(s string) *string { return &s }
	d := Datacenter{Name: "a", Country: text("FR"), Comment: text("old"), PUE: 1.4}
	if !d.update(loose.Object{"country": nil, "comment": nil, "pue": 2.0, "tdpPerCoreW": "9"}) || *d.Country != "FR" || d.Comment != nil || d.PUE != 2 || d.TDPPerCoreW != 0 {
		t.Errorf("%+v", d)
	}
	for _, bad := range []loose.Object{{"name": nil}, {"name": 5.0}, {"pue": nil}, {"country": 1.0}, {"latitude": "x"}} {
		if d.update(bad) {
			t.Errorf("%v passed", bad)
		}
	}
}

func TestAssigned(t *testing.T) {
	c, nc, nn, ok := assigned(loose.Object{
		"clusters": []any{"a", "a", "", nil},
		"nodes":    []any{map[string]any{"connectionId": "a", "nodeName": "n1"}, map[string]any{"connectionId": "b", "nodeName": "n2"}, map[string]any{"connectionId": "b"}, nil},
	})
	if !ok || len(c) != 1 || len(nc) != 1 || nc[0] != "b" || nn[0] != "n2" {
		t.Error(c, nc, nn, ok)
	}
	for _, bad := range []loose.Object{{"clusters": "a"}, {"clusters": []any{5.0}}, {"nodes": map[string]any{}}} {
		if _, _, _, ok := assigned(bad); ok {
			t.Errorf("%v passed", bad)
		}
	}
}
