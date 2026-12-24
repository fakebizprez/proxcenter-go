package hypervisors

import (
	"bytes"
	"encoding/json"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// The answers of these APIs come without a promise about their types, and Node
// takes what it finds. These read them the same way.

// at walks into objects. A step that is not there gives nil.
func at(v any, path ...string) any {
	for _, key := range path {
		o, _ := v.(object)
		v = o[key]
	}
	return v
}

// pick returns the first value JavaScript takes for true, as "||" does.
func pick(values ...any) any {
	for _, v := range values {
		if loose.Truthy(v) {
			return v
		}
	}
	return nil
}

func str(values ...any) string { s, _ := pick(values...).(string); return s }

// num returns the first number that is not 0. A text that is a number counts.
func num(values ...any) float64 {
	for _, v := range values {
		if v == nil {
			continue
		}
		if n, ok := loose.Numeric(v); ok && n != 0 {
			return n
		}
	}
	return 0
}

func items(v any) []any { l, _ := v.([]any); return l }

// members returns the values of a JSON object in their order.
func members(raw json.RawMessage) ([]object, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, err
	}
	var out []object
	for d.More() {
		if _, err := d.Token(); err != nil {
			return nil, err
		}
		var v any
		if err := d.Decode(&v); err != nil {
			return nil, err
		}
		if o, ok := v.(object); ok {
			out = append(out, o)
		}
	}
	return out, nil
}

// mebibytes rounds a number of bytes.
func mebibytes(bytes float64) float64 { return loose.Round(bytes/(1<<20), 0) }
