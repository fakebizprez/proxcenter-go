package harness

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Step is one request, sent the same way to both sides.
//
// {{name}} in a path, form, header or JSON body is replaced by a value a former
// step saved, or by one of the values Prepare sets.
type Step struct {
	Name   string
	As     string // whose cookies to use, "" for a visitor
	Method string
	Path   string
	JSON   any
	Form   map[string]string
	Header map[string]string
	Save   map[string]string // variable name to path in the answer, such as "data.0.id"
	Before func(testing.TB, *Side)
	// NoDatabase cuts the server off from its database during the request.
	NoDatabase bool
	Status     int // what both sides must answer, so a scenario cannot fail unnoticed

	// Intended explains differences we want, by the place they appear, such as
	// "status". One that no longer appears is an error.
	Intended map[string]string
}

// Difference is one place where the sides differ.
type Difference struct {
	Step, Place, Left, Right string
}

func (d Difference) String() string {
	return fmt.Sprintf("%s: %s\n    left:  %s\n    right: %s", d.Step, d.Place, d.Left, d.Right)
}

// Compare runs the steps on both sides and returns every difference that is
// not intended.
func Compare(t testing.TB, left, right *Side, steps []Step) []Difference {
	t.Helper()
	for _, s := range []*Side{left, right} {
		s.variables["pve"], s.variables["ssh port"], s.variables["self"] = s.PVE.URL, strconv.Itoa(s.SSH.Port), s.URL
	}
	var out []Difference
	for _, step := range steps {
		var a, b obj
		var wg sync.WaitGroup
		wg.Go(func() { a = left.Run(t, step) })
		wg.Go(func() { b = right.Run(t, step) })
		wg.Wait()
		if a == nil || b == nil {
			t.FailNow()
		}
		if step.Status != 0 && a["status"] != step.Status {
			t.Errorf("%s: %s answered %v, want %d: %s", step.Name, left.Name, a["status"], step.Status, encode(a["body"]))
		}
		used := map[string]bool{}
		for _, d := range differences(step.Name, "", a, b) {
			reason := ""
			for place := range step.Intended {
				if d.Place == place || strings.HasPrefix(d.Place, place+".") {
					reason, used[place] = step.Intended[place], true
				}
			}
			if reason == "" {
				out = append(out, d)
			}
		}
		for place := range step.Intended {
			if !used[place] {
				t.Errorf("%s: the intended difference in %s did not appear", step.Name, place)
			}
		}
	}
	return out
}

func differences(step, place string, a, b any) []Difference {
	join := func(key string) string {
		if place == "" {
			return key
		}
		return place + "." + key
	}
	switch a := a.(type) {
	case map[string]any:
		b, ok := b.(map[string]any)
		if !ok {
			break
		}
		keys := map[string]bool{}
		for k := range a {
			keys[k] = true
		}
		for k := range b {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		var out []Difference
		for _, k := range sorted {
			x, inA := a[k]
			y, inB := b[k]
			switch {
			case !inA:
				out = append(out, Difference{step, join(k), "missing", encode(y)})
			case !inB:
				out = append(out, Difference{step, join(k), encode(x), "missing"})
			default:
				out = append(out, differences(step, join(k), x, y)...)
			}
		}
		return out
	case []any:
		b, ok := b.([]any)
		if !ok {
			break
		}
		var out []Difference
		for i := range max(len(a), len(b)) {
			switch {
			case i >= len(a):
				out = append(out, Difference{step, join(strconv.Itoa(i)), "missing", encode(b[i])})
			case i >= len(b):
				out = append(out, Difference{step, join(strconv.Itoa(i)), encode(a[i]), "missing"})
			default:
				out = append(out, differences(step, join(strconv.Itoa(i)), a[i], b[i])...)
			}
		}
		return out
	}
	if x, y := encode(a), encode(b); x != y {
		return []Difference{{step, place, x, y}}
	}
	return nil
}
