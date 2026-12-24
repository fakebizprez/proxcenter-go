package k8s

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"time"
)

// Object is a value of a cluster as JSON has it. Nothing in it can be trusted
// to have the type it should: read it with the functions here.
type Object = map[string]any

// At returns what is at a path of an object, or nil.
func At(v any, path ...string) any {
	for _, key := range path {
		o, _ := v.(Object)
		v = o[key]
	}
	return v
}

// Text returns the text at a path, or "" for anything else.
func Text(v any, path ...string) string {
	s, _ := At(v, path...).(string)
	return s
}

// String returns what is at a path as JavaScript's String does, and "" for
// null, an object and a list.
func String(v any, path ...string) string {
	switch v := At(v, path...).(type) {
	case string:
		return v
	case json.Number:
		return jsNumber(v)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

// Int returns the whole number at a path, or 0.
func Int(v any, path ...string) int64 {
	n, _ := At(v, path...).(json.Number)
	i, _ := n.Int64()
	return i
}

// True reports whether true is at a path.
func True(v any, path ...string) bool { b, _ := At(v, path...).(bool); return b }

// Items returns the list at a path, or nil.
func Items(v any, path ...string) []any { l, _ := At(v, path...).([]any); return l }

// Map returns the object at a path, or nil.
func Map(v any, path ...string) Object { o, _ := At(v, path...).(Object); return o }

// Texts returns the object at a path with only its texts, such as labels.
func Texts(v any, path ...string) map[string]string {
	out := map[string]string{}
	for k, value := range Map(v, path...) {
		if s, ok := value.(string); ok {
			out[k] = s
		}
	}
	return out
}

// Strings returns the list at a path as texts.
func Strings(v any, path ...string) []string {
	out := []string{}
	for _, item := range Items(v, path...) {
		out = append(out, String(item))
	}
	return out
}

// Name returns the name of an object.
func Name(o any) string { return Text(o, "metadata", "name") }

// Namespace returns the namespace of an object.
func Namespace(o any) string { return Text(o, "metadata", "namespace") }

// Time writes a time without decimals, and "" for anything that is not one.
func Time(v any) string {
	s, _ := v.(string)
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

// Clone copies a value with everything in it.
func Clone[T any](v T) T {
	out, _ := clone(v).(T)
	return out
}

func clone(v any) any {
	switch v := v.(type) {
	case Object:
		if v == nil {
			return v
		}
		out := make(Object, len(v))
		for k, inner := range v {
			out[k] = clone(inner)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, inner := range v {
			out[i] = clone(inner)
		}
		return out
	}
	return v
}

// decode reads one JSON value, with numbers as they were written.
// Decode reads one JSON value. Numbers keep their digits, as json.Number.
func Decode(raw []byte) (any, error) { return decodeOne(bytes.NewReader(raw)) }

// decodeOne reads one JSON value and nothing after it.
func decodeOne(r io.Reader) (any, error) {
	d := json.NewDecoder(r)
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("more than one JSON value")
	}
	return v, nil
}
