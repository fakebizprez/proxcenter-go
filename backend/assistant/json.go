package assistant

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// object is a JSON object whose fields stay in order. The model reads them in
// that order, and a long result is cut at its end.
type object []field

type field struct {
	name  string
	value any
}

// missing is a value that leaves its field out.
type missing struct{}

// o makes an object from names and values, in turns.
func o(pairs ...any) object {
	out := make(object, 0, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		if _, gone := pairs[i+1].(missing); !gone {
			out = append(out, field{pairs[i].(string), pairs[i+1]})
		}
	}
	return out
}

func (x object) get(name string) any {
	for _, f := range x {
		if f.name == name {
			return f.value
		}
	}
	return nil
}

// MarshalJSON implements json.Marshaler.
func (x object) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, f := range x {
		if i > 0 {
			b.WriteByte(',')
		}
		for j, part := range []any{f.name, f.value} {
			if j > 0 {
				b.WriteByte(':')
			}
			raw, err := encode(part)
			if err != nil {
				return nil, err
			}
			b.Write(raw)
		}
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// encode writes a value as JSON.stringify does.
func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// maybe is a value that may be absent: it then leaves its field out.
func maybe[T any](v *T) any {
	if v == nil {
		return missing{}
	}
	return *v
}

// orNull is a value that may be absent: it is then null.
func orNull[T any](v *T) any {
	if v == nil {
		return nil
	}
	return *v
}

// unless leaves a field out when its text is empty.
func unless(s string) any {
	if s == "" {
		return missing{}
	}
	return s
}

// textOrNull is null for an empty text.
func textOrNull(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// when leaves a field out unless ok.
func when(ok bool, v any) any {
	if !ok {
		return missing{}
	}
	return v
}

// list makes the rows of an answer. It is never null.
func list[T, U any](from []T, f func(T) U) []U {
	out := make([]U, len(from))
	for i, v := range from {
		out[i] = f(v)
	}
	return out
}

func keep[T any](from []T, ok func(T) bool) []T {
	out := []T{}
	for _, v := range from {
		if ok(v) {
			out = append(out, v)
		}
	}
	return out
}

func cut[T any](from []T, n int) []T { return from[:min(n, len(from))] }

// fixed rounds as Number(x.toFixed(decimals)) does.
func fixed(x float64, decimals int) float64 {
	n, err := strconv.ParseFloat(loose.Fixed(x, decimals), 64)
	if err != nil {
		return x
	}
	return n + 0 // no negative zero
}

const gib = 1 << 30

// gb turns bytes into GB. Nothing known counts as none.
func gb(bytes float64, decimals int) float64 {
	if math.IsNaN(bytes) || bytes <= 0 {
		return 0
	}
	return fixed(bytes/gib, decimals)
}

func percent(used, total float64) float64 {
	if used == 0 || total <= 0 {
		return 0
	}
	return fixed(used/total*100, 1)
}

// text is String(value).
func text(v any) string {
	switch v := v.(type) {
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(v)
	case map[string]any:
		return "[object Object]"
	case []any:
		parts := list(v, func(x any) string {
			if x == nil {
				return ""
			}
			return text(x)
		})
		return strings.Join(parts, ",")
	}
	return loose.Text(v)
}

// number is Number(value) for what can be one.
func number(v any) (float64, bool) {
	if v == nil || v == "" {
		return 0, false
	}
	n, ok := loose.Numeric(v)
	return n, ok && !math.IsInf(n, 0)
}

func numberOr(v any, otherwise float64) float64 {
	if n, ok := number(v); ok {
		return n
	}
	return otherwise
}

// finite is a number as it is, and nothing for any other type.
func finite(v any) (float64, bool) {
	n, ok := v.(float64)
	return n, ok && !math.IsNaN(n) && !math.IsInf(n, 0)
}

// units is the length of a text in JavaScript.
func units(s string) int {
	n := 0
	for _, r := range s {
		n += max(1, utf16.RuneLen(r))
	}
	return n
}

// head is s.slice(0, n), without half a character at its end.
func head(s string, n int) string {
	for i, r := range s {
		if n -= max(1, utf16.RuneLen(r)); n < 0 {
			return s[:i]
		}
	}
	return s
}

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
