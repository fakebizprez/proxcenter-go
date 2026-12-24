package coverage

import (
	"slices"
	"testing"
)

func TestCheck(t *testing.T) {
	pool := "apps"
	g := guest{VMID: "100", Node: "n1", Pool: &pool}
	for name, test := range map[string]struct {
		jobs   []row
		reason string
		behind []string
	}{
		"no job":                    {nil, "no_job", []string{}},
		"in a list":                 {[]row{{"id": "a", "vmid": "99, 100"}}, "", []string{"a"}},
		"not in a list":             {[]row{{"id": "a", "vmid": "1000"}}, "not_selected", []string{}},
		"in the pool":               {[]row{{"id": "a", "pool": "apps", "vmid": "5"}}, "", []string{"a"}},
		"a pool goes before a list": {[]row{{"id": "a", "pool": "x", "vmid": "100", "all": 1.0}}, "not_selected", []string{}},
		"a list goes before all":    {[]row{{"id": "a", "vmid": "5", "all": 1.0}}, "not_selected", []string{}},
		"all":                       {[]row{{"id": "a", "all": "1", "node": "n1"}}, "", []string{"a"}},
		"all but this one":          {[]row{{"id": "a", "all": true, "exclude": "7;100"}}, "excluded", []string{"a"}},
		"another node":              {[]row{{"id": "a", "all": 1.0, "node": "n2"}}, "other_node", []string{"a"}},
		"turned off":                {[]row{{"id": "a", "all": 1.0, "enabled": 0.0}}, "disabled_job", []string{"a"}},
		"excluded goes first":       {[]row{{"id": "a", "all": 1.0, "node": "n2"}, {"id": "b", "all": 1.0, "enabled": false}, {"id": "c", "all": 1.0, "exclude": "100"}}, "excluded", []string{"c"}},
		"one is enough":             {[]row{{"id": "a", "all": 1.0, "exclude": "100"}, {"id": "b", "vmid": "100", "enabled": nil}}, "", []string{"b"}},
	} {
		if reason, behind := check(g, test.jobs); reason != test.reason || !slices.Equal(behind, test.behind) {
			t.Errorf("%s: %q %v, want %q %v", name, reason, behind, test.reason, test.behind)
		}
	}
	if reason, _ := check(guest{VMID: "1"}, []row{{"pool": "apps"}}); reason != "not_selected" {
		t.Errorf("a guest without a pool gives %q", reason)
	}
}

func TestReadRules(t *testing.T) {
	const grace, tag = "backup_coverage_grace_hours", "backup_coverage_exclude_tag"
	for _, test := range []struct {
		saved any
		want  rules
	}{
		{nil, rules{24, "no-backup"}}, {"x", rules{24, "no-backup"}},
		{row{grace: "12.9", tag: " Skip "}, rules{12, "skip"}},
		{row{grace: -5.0, tag: ""}, rules{0, ""}},
		{row{grace: 1e9, tag: "a b"}, rules{8760, "no-backup"}},
		{row{grace: nil, tag: 5.0}, rules{0, "no-backup"}},
		{row{grace: "many"}, rules{24, "no-backup"}},
	} {
		if got := readRules(test.saved); got != test.want {
			t.Errorf("%v gives %+v, want %+v", test.saved, got, test.want)
		}
	}
}

func TestWhatTheAssistantReads(t *testing.T) {
	pool := "apps"
	if got := Reason("n1", "1", &pool, []map[string]any{{"pool": "apps"}}); got != "" {
		t.Errorf("a guest in a pool gives %q", got)
	}
	if got := Reason("n1", "1", nil, []map[string]any{{"all": 1.0, "node": "n2"}}); got != "other_node" {
		t.Errorf("a guest elsewhere gives %q", got)
	}
	if OptOutTag(nil) != "no-backup" || OptOutTag(row{"backup_coverage_exclude_tag": ""}) != "" {
		t.Error("reads the wrong tag")
	}
}
