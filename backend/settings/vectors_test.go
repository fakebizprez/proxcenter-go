package settings

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/settings/schema"
	"github.com/fakebizprez/proxcenter-go/harness/vectors"
)

// parsed is the form cases.mts gives the result of a schema.
func parsed(form schema.Type, in any) any {
	v, issues := form.Parse(in)
	if len(issues) > 0 {
		return map[string]any{"issues": issues}
	}
	return map[string]any{"value": v}
}

func TestNodeVectors(t *testing.T) {
	var cases []struct {
		Kind          string
		Input, Output any
	}
	vectors.Load(t, &cases)
	checks := map[string]func(any) any{
		"restore":    func(v any) any { return parsed(fileRestore.form, v) },
		"moves":      func(v any) any { return parsed(vdcMoves.form, v) },
		"usage":      func(v any) any { return parsed(usageHistory.form, v) },
		"map":        func(v any) any { return readBasemap(v) },
		"appearance": func(v any) any { return readAppearance(v) },
		"report": func(v any) any {
			r := readReport(v)
			code, _ := checkCSS(r.CustomCSS)
			return map[string]any{"value": r, "css": code}
		},
	}
	for _, c := range cases {
		raw, err := json.Marshal(checks[c.Kind](c.Input))
		var got any
		if err == nil {
			err = json.Unmarshal(raw, &got)
		}
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, c.Output) {
			in, _ := json.Marshal(c.Input)
			want, _ := json.Marshal(c.Output)
			t.Errorf("%s of %.600s\ngot  %.500s\nwant %.500s", c.Kind, in, raw, want)
		}
	}
}
