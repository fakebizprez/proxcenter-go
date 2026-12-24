package vdcgpu

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestWithoutCards(t *testing.T) {
	raw := `[{"id":"card","map":["node=a,path=0000:01:00.0"]},{"id":"whole","map":["node=a,path=01:00"]},{"id":"part","map":["node=a,path=01:00.4"]},
		{"id":"console","map":["node=a,path=03:00.0"]},{"id":"nic","map":["node=a,path=02:00.0;02:00.1"]},{"id":"unread","map":["node=a,path=02:00.0","node=b,path=02:00.0"]},{"id":"empty"}]`
	var rows []map[string]any
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		t.Fatal(err)
	}
	cards := []card{{node: "a", slot: "0000:01:00", displays: []string{"0000:01:00.0"}, virtual: []string{"0000:01:00.4"}}, {node: "a", slot: "0000:03:00", displays: []string{"0000:03:00.0"}, console: true}}
	var got []string
	for _, r := range withoutCards(rows, parseMappings(json.RawMessage(raw)), cards, map[string]bool{"a": true, "b": false}) {
		got = append(got, r["id"].(string))
	}
	if !slices.Equal(got, []string{"console", "nic", "empty"}) {
		t.Error(got)
	}
}
