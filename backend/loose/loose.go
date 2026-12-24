// Package loose reads JSON bodies the way JavaScript does, for routes where
// Node checks no types before it uses a value.
package loose

import (
	"encoding/json"
	"errors"
	"io"
	"math"
)

// Errors of Read.
var (
	ErrSyntax = errors.New("the request body is not valid JSON")
	ErrNull   = errors.New("the request body is null")
)

// Object is a JSON object. A key that is absent is undefined in JavaScript, and
// a nil value is null.
type Object map[string]any

// Read reads a body. A value other than an object has none of the fields a
// route looks for, so it counts as an empty one. Reading a field of null fails
// in JavaScript, so null is an error.
func Read(r io.Reader) (Object, error) {
	var v any
	d := json.NewDecoder(r)
	if err := d.Decode(&v); err != nil {
		return nil, ErrSyntax
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrSyntax
	}
	switch v := v.(type) {
	case nil:
		return nil, ErrNull
	case map[string]any:
		return v, nil
	}
	return Object{}, nil
}

// ReadOr reads a body, and takes an empty object for one that is not JSON.
func ReadOr(r io.Reader) (Object, error) {
	o, err := Read(r)
	if errors.Is(err, ErrSyntax) {
		return Object{}, nil
	}
	return o, err
}

// Has reports whether the key is there, null included.
func (o Object) Has(key string) bool { _, ok := o[key]; return ok }

// String returns a text, or "" when the value is something else.
func (o Object) String(key string) string { s, _ := o[key].(string); return s }

// Text returns a text, nil for null or nothing, and ok false for any other type.
func (o Object) Text(key string) (value *string, ok bool) {
	switch v := o[key].(type) {
	case nil:
		return nil, true
	case string:
		return &v, true
	}
	return nil, false
}

// Number returns a number, nil for null or nothing, and ok false for any other
// type.
func (o Object) Number(key string) (value *float64, ok bool) {
	switch v := o[key].(type) {
	case nil:
		return nil, true
	case float64:
		return &v, true
	}
	return nil, false
}

// Truthy reports whether JavaScript takes a value for true.
func Truthy(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case float64:
		return v != 0 && !math.IsNaN(v)
	}
	return true
}

// Integer returns a whole number, and ok false for anything else.
func Integer(v any) (n int, ok bool) {
	f, ok := v.(float64)
	if !ok || f != math.Trunc(f) || math.Abs(f) > 1<<53 {
		return 0, false
	}
	return int(f), true
}

// Round rounds to a number of decimals as Math.round(x * 10^n) / 10^n does:
// halves go up, also below zero.
func Round(x float64, decimals int) float64 {
	p := math.Pow10(decimals)
	return math.Floor(x*p+0.5) / p
}
