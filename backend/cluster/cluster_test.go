package cluster

import (
	"encoding/json"
	"testing"
)

func TestSize(t *testing.T) {
	for bytes, want := range map[float64]string{0: "0 B", 1: "1 B", 0.5: "0.5 B", 1023: "1023 B", 1024: "1 KiB", 1536: "1.5 KiB", 1 << 30: "1 GiB", 1288490189: "1.2 GiB", 1 << 60: "1024 PiB"} {
		if got := size(bytes); got != want {
			t.Errorf("size(%v) = %q, want %q", bytes, got, want)
		}
	}
}

func TestNameAndQuorum(t *testing.T) {
	for _, tt := range []struct {
		rows         []row
		name, quorum string
	}{
		{nil, "conn", "null"},
		{[]row{{"type": "node", "name": "pve1"}}, "pve1", "null"},
		{[]row{{"type": "node", "name": "pve1"}, {"type": "cluster", "quorate": 1.0}}, "conn", `{"expected_votes":null,"nodes":null,"quorate":1,"votes":null}`},
		{[]row{{"cluster_name": "lab"}, {"type": "quorum", "votes": 2.0}}, "lab", `{"expected_votes":null,"nodes":null,"quorate":null,"votes":2}`},
	} {
		name, quorum := nameAndQuorum("conn", tt.rows)
		raw, _ := json.Marshal(quorum)
		if name != tt.name || string(raw) != tt.quorum {
			t.Errorf("%v: %q %s", tt.rows, name, raw)
		}
	}
}
