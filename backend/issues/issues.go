// Package issues checks JSON the way the zod library of Node does, and
// describes what is wrong in the same words.
package issues

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Issue is one thing that is wrong.
type Issue map[string]any

// Value is a part of the JSON under check.
type Value struct {
	V    any
	Set  bool // false for a key that is not there
	path []any
	list *[]Issue
}

// Check starts with decoded JSON. The list fills up as parts of it are read.
func Check(v any) (Value, *[]Issue) {
	list := &[]Issue{}
	return Value{V: v, Set: true, path: []any{}, list: list}, list
}

func (v Value) add(i Issue) {
	i["path"] = v.path
	*v.list = append(*v.list, i)
}

// kind is the name JavaScript gives the type.
func (v Value) kind() string {
	if !v.Set {
		return "undefined"
	}
	switch v.V.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	}
	return "object"
}

func (v Value) is(kind string) bool {
	if got := v.kind(); got != kind {
		v.add(Issue{"code": "invalid_type", "expected": kind, "message": "Invalid input: expected " + kind + ", received " + got})
		return false
	}
	return true
}

// Null reports whether the value is there and null.
func (v Value) Null() bool { return v.Set && v.V == nil }

// Object checks that the value is an object.
func (v Value) Object() bool { return v.is("object") }

// Key returns a part of an object.
func (v Value) Key(name string) Value {
	o, _ := v.V.(map[string]any)
	part, set := o[name]
	return Value{V: part, Set: set, path: append(slices.Clone(v.path), name), list: v.list}
}

// Array runs item for each item of a list, which has at most a number of them.
func (v Value) Array(most int, item func(Value)) {
	if v.is("array") {
		for i, part := range v.V.([]any) {
			item(Value{V: part, Set: true, path: append(slices.Clone(v.path), i), list: v.list})
		}
	}
	v.length(0, most)
}

// Least checks that a list or text has at least a number of items.
func (v Value) Least(n int) { v.length(n, math.MaxInt) }

// Text returns a text of least to most characters.
func (v Value) Text(least, most int) string {
	v.is("string")
	v.length(least, most)
	s, _ := v.V.(string)
	return s
}

// TrimmedText is Text without the space around it.
func (v Value) TrimmedText(least, most int) string {
	if s, ok := v.V.(string); ok {
		v.V = strings.TrimSpace(s)
	}
	return v.Text(least, most)
}

// length checks anything that has a length. The library does so even when the
// type is wrong.
func (v Value) length(least, most int) {
	var (
		n            int
		origin, unit string
	)
	switch x := v.V.(type) {
	case string:
		n, origin, unit = len(utf16.Encode([]rune(x))), "string", "characters"
	case []any:
		n, origin, unit = len(x), "array", "items"
	default:
		return
	}
	if n < least {
		v.add(Issue{"code": "too_small", "origin": origin, "minimum": least, "inclusive": true, "message": "Too small: expected " + origin + " to have >=" + strconv.Itoa(least) + " " + unit})
	}
	if n > most {
		v.add(Issue{"code": "too_big", "origin": origin, "maximum": most, "inclusive": true, "message": "Too big: expected " + origin + " to have <=" + strconv.Itoa(most) + " " + unit})
	}
}

// Number returns a number from least to most.
func (v Value) Number(least, most float64) float64 {
	if !v.is("number") {
		return 0
	}
	n := v.V.(float64)
	text := func(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }
	if n < least {
		v.add(Issue{"code": "too_small", "origin": "number", "minimum": least, "inclusive": true, "message": "Too small: expected number to be >=" + text(least)})
	}
	if n > most {
		v.add(Issue{"code": "too_big", "origin": "number", "maximum": most, "inclusive": true, "message": "Too big: expected number to be <=" + text(most)})
	}
	return n
}

// OneOf returns one of some texts.
func (v Value) OneOf(options ...string) string {
	s, isText := v.V.(string)
	if !isText || !slices.Contains(options, s) {
		v.add(Issue{"code": "invalid_value", "values": options, "message": `Invalid option: expected one of "` + strings.Join(options, `"|"`) + `"`})
	}
	return s
}

// Flatten groups issues by the first part of their path, as the flatten method
// of an error does in the library. An issue about the whole goes to formErrors.
func Flatten(list []Issue) map[string]any {
	form, fields := []any{}, map[string][]any{}
	for _, i := range list {
		if path := i["path"].([]any); len(path) > 0 {
			key, _ := path[0].(string)
			fields[key] = append(fields[key], i["message"])
		} else {
			form = append(form, i["message"])
		}
	}
	return map[string]any{"formErrors": form, "fieldErrors": fields}
}
