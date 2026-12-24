package broadcast

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/harness/vectors"
)

func TestNodeVectors(t *testing.T) {
	zone := time.Local
	time.Local = time.UTC // as the script has it
	defer func() { time.Local = zone }()
	var cases []struct {
		Input  any
		Output struct {
			Value  any
			Issues any
			Threw  bool
		}
	}
	vectors.Load(t, &cases)
	for _, c := range cases {
		value, issues := form.Parse(c.Input)
		in, _ := json.Marshal(c.Input)
		if c.Output.Threw {
			// Node fails when it compares a refused date with a good one. Go
			// reports the refused date.
			if len(issues) != 1 || issues[0]["message"] != "Invalid date" {
				t.Errorf("%s: %v", in, issues)
			}
			continue
		}
		check := func(what string, got, want any) {
			raw, err := json.Marshal(got)
			var plain any
			if err == nil {
				err = json.Unmarshal(raw, &plain)
			}
			if err != nil || !reflect.DeepEqual(plain, want) {
				wanted, _ := json.Marshal(want)
				t.Errorf("%s of %.500s\ngot  %.500s\nwant %.500s", what, in, raw, wanted)
			}
		}
		if issues == nil {
			check("value", value, c.Output.Value)
		} else {
			check("issues", issues, c.Output.Issues)
		}
	}
}

func TestTargets(t *testing.T) {
	for _, tt := range []struct {
		kind, targets, tenant string
		roles                 []string
		want                  bool
	}{
		{"all", `[]`, "acme", nil, true},
		{"tenants", `["acme"]`, "acme", nil, true}, {"tenants", `["acme"]`, "default", nil, false}, {"tenants", `{"0":"acme"}`, "acme", nil, false},
		{"roles", `["viewer"]`, "acme", []string{"role_viewer"}, true}, {"roles", `["role_viewer"]`, "acme", []string{"viewer"}, true},
		{"roles", `["viewer", 1, ""]`, "acme", []string{""}, true}, {"roles", `["admin"]`, "acme", []string{"role_viewer"}, false}, {"roles", `["viewer"]`, "acme", nil, false},
		{"roles", `[""]`, "acme", []string{"viewer"}, false},
		{"users", `["acme"]`, "acme", []string{"acme"}, false},
	} {
		if got := (banner{Kind: tt.kind, Targets: json.RawMessage(tt.targets)}).isFor(tt.tenant, tt.roles); got != tt.want {
			t.Errorf("%+v: %v", tt, got)
		}
	}
}
