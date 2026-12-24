// Package schema checks decoded JSON the way Node's library zod does, with the
// same problems in the same words and order, because the settings pages show
// them. It has only what the settings need.
//
// Numbers are float64 and objects map[string]any, as encoding/json makes them.
package schema

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Issue is one problem, in the form zod reports it. It always has a "code", a
// "path" and a "message".
type Issue map[string]any

// problem is an issue on its way up. A final one keeps later checks of the
// same value from running.
type problem struct {
	Issue
	final bool
}

type result struct {
	value    any
	problems []problem
	stopped  bool // no later check runs, whatever the problems say
}

func (r result) done() bool {
	return r.stopped || slices.ContainsFunc(r.problems, func(p problem) bool { return p.final })
}

func (r *result) add(final bool, i Issue) {
	if i["path"] == nil {
		i["path"] = []any{}
	}
	r.problems = append(r.problems, problem{i, final})
}

// Type is what a value must look like.
type Type struct {
	check func(v any) result
}

// absent is the value of a field that is not there, undefined in JavaScript.
type absent struct{}

// Parse returns the value with defaults filled in and unknown fields left out,
// or what is wrong with it.
func (t Type) Parse(v any) (any, []Issue) {
	r := t.check(v)
	if len(r.problems) == 0 {
		return r.value, nil
	}
	issues := make([]Issue, len(r.problems))
	for i, p := range r.problems {
		issues[i] = p.Issue
	}
	return nil, issues
}

// Decode is Parse into a Go value, through its JSON form.
func (t Type) Decode(v, into any) ([]Issue, error) {
	parsed, issues := t.Parse(v)
	if len(issues) > 0 {
		return issues, nil
	}
	raw, err := json.Marshal(parsed)
	if err != nil {
		return nil, err
	}
	return nil, json.Unmarshal(raw, into)
}

// Short is the form most routes answer with: the path as text and the message.
type Short struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

// Shorten returns the short form of issues.
func Shorten(issues []Issue) []Short {
	out := make([]Short, len(issues))
	for i, issue := range issues {
		path := issue["path"].([]any)
		parts := make([]string, len(path))
		for j := range path {
			parts[j] = fmt.Sprint(path[j])
		}
		out[i] = Short{strings.Join(parts, "."), issue["message"].(string)}
	}
	return out
}

func typeName(v any) string {
	switch v.(type) {
	case absent:
		return "undefined"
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

func wrongType(expected string, v any) result {
	r := result{value: v}
	r.add(true, Issue{"code": "invalid_type", "expected": expected, "message": fmt.Sprintf("Invalid input: expected %s, received %s", expected, typeName(v))})
	return r
}

func simple[T any](name string) Type {
	return Type{check: func(v any) result {
		if _, ok := v.(T); !ok {
			return wrongType(name, v)
		}
		return result{value: v}
	}}
}

// String accepts text.
func String() Type { return simple[string]("string") }

// Bool accepts true and false.
func Bool() Type { return simple[bool]("boolean") }

// then runs another check after t, unless t ended the matter.
func (t Type) then(next func(*result)) Type {
	return Type{check: func(v any) result {
		r := t.check(v)
		if !r.done() {
			next(&r)
		}
		return r
	}}
}

const maxSafe = 1<<53 - 1

// Int accepts whole numbers from low to high.
func Int(low, high float64) Type {
	text := func(n float64) string { return strconv.FormatFloat(n, 'f', -1, 64) }
	outside := func(r *result, code, side, sign string, limit float64, origin string) Issue {
		i := Issue{"code": code, "origin": origin, "inclusive": true,
			"message": fmt.Sprintf("Too %s: expected %s to be %s=%s", strings.TrimPrefix(code, "too_"), origin, sign, text(limit)), side: limit}
		r.add(false, i)
		return i
	}
	return simple[float64]("number").then(func(r *result) {
		n := r.value.(float64)
		const unsafe = "Integers must be within the safe integer range."
		switch {
		case n != math.Trunc(n):
			r.add(true, Issue{"code": "invalid_type", "expected": "int", "format": "safeint", "message": "Invalid input: expected int, received number"})
			return
		case n > maxSafe:
			outside(r, "too_big", "maximum", "<", maxSafe, "int")["note"] = unsafe
		case n < -maxSafe:
			outside(r, "too_small", "minimum", ">", -maxSafe, "int")["note"] = unsafe
		}
		if n < low {
			outside(r, "too_small", "minimum", ">", low, "number")
		}
		if n > high {
			outside(r, "too_big", "maximum", "<", high, "number")
		}
	})
}

// Enum accepts one of some words.
func Enum(words ...string) Type {
	message := "Invalid option: expected one of " + strconv.Quote(words[0])
	for _, w := range words[1:] {
		message += "|" + strconv.Quote(w)
	}
	return Type{check: func(v any) result {
		r := result{value: v}
		if s, ok := v.(string); !ok || !slices.Contains(words, s) {
			r.add(true, Issue{"code": "invalid_value", "values": words, "message": message})
		}
		return r
	}}
}

// One accepts the number 1 only.
func One() Type {
	return Type{check: func(v any) result {
		r := result{value: v}
		if v != 1.0 {
			r.add(true, Issue{"code": "invalid_value", "values": []int{1}, "message": "Invalid input: expected 1"})
		}
		return r
	}}
}

// Trim removes the space around text for what follows.
func (t Type) Trim() Type {
	return t.then(func(r *result) { r.value = Trim(r.value.(string)) })
}

// Min needs text of at least n characters.
func (t Type) Min(n int) Type {
	return t.length(func(r *result, size int, origin, unit string) {
		if size < n {
			r.add(false, Issue{"code": "too_small", "origin": origin, "minimum": n, "inclusive": true, "message": fmt.Sprintf("Too small: expected %s to have >=%d %s", origin, n, unit)})
		}
	})
}

// Max allows text of at most n characters.
func (t Type) Max(n int) Type {
	return t.length(func(r *result, size int, origin, unit string) {
		if size > n {
			r.add(false, Issue{"code": "too_big", "origin": origin, "maximum": n, "inclusive": true, "message": fmt.Sprintf("Too big: expected %s to have <=%d %s", origin, n, unit)})
		}
	})
}

// length runs a check of the length. Zod does so even on a value of the wrong
// type, when it has a length.
func (t Type) length(check func(r *result, size int, origin, unit string)) Type {
	return Type{check: func(v any) result {
		r := t.check(v)
		if r.stopped {
			return r
		}
		switch v := r.value.(type) {
		case string:
			check(&r, utf8.RuneCountInString(v), "string", "characters")
		case []any:
			check(&r, len(v), "array", "items")
		}
		return r
	}}
}

// Pattern needs text that ok accepts. pattern is its regular expression in
// JavaScript, for the report.
func (t Type) Pattern(pattern string, ok func(string) bool, message string) Type {
	return t.then(func(r *result) {
		if !ok(r.value.(string)) {
			r.add(false, Issue{"code": "invalid_format", "origin": "string", "format": "regex", "pattern": pattern, "message": message})
		}
	})
}

// Check needs text that ok accepts, and shows message for other text.
func (t Type) Check(format, message string, ok func(string) bool) Type {
	return t.then(func(r *result) {
		if !ok(r.value.(string)) {
			r.add(false, Issue{"code": "invalid_format", "format": format, "message": message})
		}
	})
}

// Refine needs a value that ok accepts. Without a path, the message is about
// the value itself, which can be nil for a field that is not there.
func (t Type) Refine(ok func(any) bool, message string, path ...any) Type {
	return t.then(func(r *result) {
		v := r.value
		if v == (any)(absent{}) {
			v = nil
		}
		if !ok(v) {
			i := Issue{"code": "custom", "message": message}
			if len(path) > 0 {
				i["path"] = path
			}
			r.add(false, i)
		}
	})
}

// Transform changes a value without problems.
func (t Type) Transform(change func(any) any) Type {
	return Type{check: func(v any) result {
		r := t.check(v)
		if len(r.problems) > 0 {
			r.stopped = true
			return r
		}
		if r.value == (any)(absent{}) {
			r.value = nil
		}
		r.value = change(r.value)
		return r
	}}
}

// Default stands in for a field that is not there.
func (t Type) Default(value any) Type {
	return Type{check: func(v any) result {
		if v == (any)(absent{}) {
			return result{value: value}
		}
		return t.check(v)
	}}
}

// Optional accepts a field that is not there.
func (t Type) Optional() Type {
	return Type{check: func(v any) result {
		if v == (any)(absent{}) {
			return result{value: v}
		}
		return t.check(v)
	}}
}

// Nullable accepts null.
func (t Type) Nullable() Type {
	return Type{check: func(v any) result {
		if v == nil {
			return result{value: v}
		}
		return t.check(v)
	}}
}

// OrEmpty accepts empty text as well. Zod makes a union of it, which has a
// message of its own for a value of the wrong type.
func (t Type) OrEmpty() Type {
	return Type{check: func(v any) result {
		if v == "" {
			return result{value: v}
		}
		if _, ok := v.(string); ok {
			return t.check(v)
		}
		r := result{value: v}
		r.add(true, Issue{"code": "invalid_union", "message": "Invalid input"})
		return r
	}}
}

// OptionalDate accepts what zod's union of text and a date does, null, or
// nothing. JSON has no dates, so the other half of the union never matches.
func OptionalDate() Type {
	return Type{check: func(v any) result {
		r := result{value: v}
		switch v.(type) {
		case string, nil, absent:
			return r
		}
		part := func(expected string) []Issue { return []Issue{wrongType(expected, v).problems[0].Issue} }
		r.add(true, Issue{"code": "invalid_union", "message": "Invalid input", "errors": [][]Issue{part("string"), part("date")}})
		return r
	}}
}

// List accepts a list.
func List(item Type) Type {
	return Type{check: func(v any) result {
		list, ok := v.([]any)
		if !ok {
			return wrongType("array", v)
		}
		out := make([]any, len(list))
		r := result{value: out}
		for i := range list {
			out[i] = r.take(item, i, list[i])
		}
		return r
	}}
}

// ListOf accepts a list of at most limit items. A longer one is refused before
// its items are looked at.
func ListOf(item Type, limit int) Type {
	all := List(item).Max(limit)
	return Type{check: func(v any) result {
		if list, ok := v.([]any); ok && len(list) > limit {
			v = make([]any, len(list))
			return List(Type{check: func(any) result { return result{} }}).Max(limit).check(v)
		}
		return all.check(v)
	}}
}

// take checks a part of a value and keeps its problems under key.
func (r *result) take(t Type, key, v any) any {
	part := t.check(v)
	for _, p := range part.problems {
		p.Issue["path"] = append([]any{key}, p.Issue["path"].([]any)...)
		r.problems = append(r.problems, p)
	}
	return part.value
}

// Field is one field of an object.
type Field struct {
	Name string
	Type Type
}

// Object accepts an object and keeps only these fields.
func Object(fields ...Field) Type {
	return Type{check: func(v any) result {
		in, ok := v.(map[string]any)
		if !ok {
			return wrongType("object", v)
		}
		out := map[string]any{}
		r := result{value: out}
		for _, f := range fields {
			value, there := in[f.Name]
			if !there {
				value = absent{}
			}
			if value = r.take(f.Type, f.Name, value); value != (any)(absent{}) {
				out[f.Name] = value
			}
		}
		return r
	}}
}

// Map accepts an object with any keys. key and value say what each looks like.
func Map(key, value Type) Type {
	return Type{check: func(v any) result {
		in, ok := v.(map[string]any)
		if !ok {
			return wrongType("record", v)
		}
		out := map[string]any{}
		r := result{value: out}
		for _, name := range slices.Sorted(maps.Keys(in)) {
			if len(key.check(name).problems) > 0 {
				r.add(false, Issue{"code": "invalid_key", "origin": "record", "message": "Invalid key in record", "path": []any{name}})
				continue
			}
			out[name] = r.take(value, name, in[name])
		}
		return r
	}}
}

// Flat is the form some routes answer with: the messages about the whole value,
// and those about each of its fields.
type Flat struct {
	Form   []string            `json:"formErrors"`
	Fields map[string][]string `json:"fieldErrors"`
}

// Flatten returns the flat form of issues.
func Flatten(issues []Issue) Flat {
	flat := Flat{[]string{}, map[string][]string{}}
	for _, i := range issues {
		message := i["message"].(string)
		if path := i["path"].([]any); len(path) == 0 {
			flat.Form = append(flat.Form, message)
		} else {
			field := fmt.Sprint(path[0])
			flat.Fields[field] = append(flat.Fields[field], message)
		}
	}
	return flat
}

// IsSpace reports whether JavaScript's trim removes a character.
func IsSpace(r rune) bool {
	switch {
	case r >= '\t' && r <= '\r', r == ' ', r == 0xa0, r == 0x1680, r >= 0x2000 && r <= 0x200a, r == 0x2028, r == 0x2029, r == 0x202f, r == 0x205f, r == 0x3000, r == 0xfeff:
		return true
	}
	return false
}

// Trim is trim in JavaScript.
func Trim(s string) string { return strings.TrimFunc(s, IsSpace) }
