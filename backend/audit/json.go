package audit

import (
	"bytes"
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

// object is a JSON object with its keys in the order JavaScript gives them.
type object struct {
	keys   []string
	values map[string]any
}

// parse reads JSON the way JavaScript does: numbers are float64, and the last
// of two equal keys wins. Objects come back as object.
func parse(data []byte) (any, bool) {
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	if !json.Valid(data) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	v, err := parseValue(d)
	return v, err == nil
}

func parseValue(d *json.Decoder) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t := t.(type) {
	case json.Number:
		// Too large a number is infinite, not an error.
		n, _ := strconv.ParseFloat(t.String(), 64)
		return n, nil
	case json.Delim:
		if t == '[' {
			list := []any{}
			for d.More() {
				v, err := parseValue(d)
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			_, err := d.Token()
			return list, err
		}
		o := object{values: map[string]any{}}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, err
			}
			v, err := parseValue(d)
			if err != nil {
				return nil, err
			}
			k, _ := key.(string)
			if _, seen := o.values[k]; !seen {
				o.keys = append(o.keys, k)
			}
			o.values[k] = v
		}
		_, err := d.Token()
		slices.SortStableFunc(o.keys, compareKeys)
		return o, err
	}
	return t, nil // a string, a bool or nil
}

// compareKeys puts whole numbers first, in order, and leaves the rest alone.
func compareKeys(a, b string) int {
	x, y := arrayIndex(a), arrayIndex(b)
	switch {
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

func arrayIndex(key string) uint64 {
	n, err := strconv.ParseUint(key, 10, 32)
	if err != nil || n == math.MaxUint32 || strconv.FormatUint(n, 10) != key {
		return math.MaxUint64
	}
	return n
}

// stringify is JSON.stringify for what parse returns. With redact, the value
// of every key that names a credential is masked.
func stringify(v any, redact bool) string {
	var b strings.Builder
	write(&b, v, redact)
	return b.String()
}

// Redact masks the credentials in the details of a row, for a copy that leaves
// the server.
func Redact(details string) string {
	v, ok := parse([]byte(details))
	if !ok {
		return ""
	}
	return stringify(v, true)
}

func write(b *strings.Builder, v any, redact bool) {
	switch v := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(v))
	case float64:
		b.WriteString(number(v))
	case string:
		if redact {
			v = HidePassword(v)
		}
		b.WriteString(quote(v))
	case []any:
		b.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			write(b, item, redact)
		}
		b.WriteByte(']')
	case object:
		b.WriteByte('{')
		for i, k := range v.keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(quote(k))
			b.WriteByte(':')
			item := v.values[k]
			if redact {
				item = mask(k, item)
			}
			write(b, item, redact)
		}
		b.WriteByte('}')
	}
}

func number(n float64) string {
	if math.IsInf(n, 0) || math.IsNaN(n) {
		return "null"
	}
	if n == 0 {
		return "0" // also for -0
	}
	text, _ := json.Marshal(n) // the format of JavaScript
	return string(text)
}

// Go escapes these two characters and JavaScript does not. The first pair
// keeps an escaped backslash in one piece.
var unescape = strings.NewReplacer(`\\`, `\\`, `\u2028`, "\u2028", `\u2029`, "\u2029")

func quote(s string) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(s) // text never fails
	return unescape.Replace(strings.TrimSuffix(b.String(), "\n"))
}

// text is String(v) in JavaScript.
func text(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case float64:
		switch {
		case math.IsInf(v, 1):
			return "Infinity"
		case math.IsInf(v, -1):
			return "-Infinity"
		}
		return number(v)
	case []any:
		parts := make([]string, len(v))
		for i, item := range v {
			if item != nil {
				parts[i] = text(item)
			}
		}
		return strings.Join(parts, ",")
	case object:
		return "[object Object]"
	}
	return stringify(v, false)
}

// jsLen is the length of a string in JavaScript, in UTF-16 units.
func jsLen(s string) int {
	n := 0
	for _, r := range s {
		n += max(1, utf16.RuneLen(r))
	}
	return n
}

// truncate keeps the first limit UTF-16 units.
func truncate(s string, limit int) string {
	if jsLen(s) <= limit {
		return s
	}
	return string(utf16.Decode(utf16.Encode([]rune(s))[:limit]))
}

const redacted = "[redacted]"

var addressPassword = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://[^/?#\s:@]*:)[^/?#\s]*@`)

// HidePassword masks the password in every address of a text, such as
// http://user:password@host.
func HidePassword(text string) string {
	return addressPassword.ReplaceAllString(text, "${1}"+redacted+"@")
}

// Address is an address without what may let someone in: its password, and what
// follows the path, where a signature or a token is.
func Address(text string) string {
	place, _, more := strings.Cut(HidePassword(text), "?")
	if more {
		place += "?" + redacted
	}
	return place
}

// Which keys hold a credential. A name that only mentions one, such as
// tokenId, stays readable.
var (
	sensitiveKey = regexp.MustCompile(`(?i)pass(word|wd|phrase)?|secret|token|api[_-]?key|private[_-]?key|key[_-]?pem|hmac|credential|authorization|cookie|otp|^(openai|anthropic)Key$|key(_?enc|_?encrypted)?$|^(kube|talos)config$|keyring`)
	harmlessEnd  = regexp.MustCompile(`(?i)(id|name|prefix|method|type|enabled|count|ttl|expires?(at)?|scopes?|path|file|algo(rithm)?|fingerprint|size|bits|length|check)$`)
	harmlessKey  = regexp.MustCompile(`(?i)^(key|keys|setting_?key|cache_?key|primary_?key|foreign_?key|sort_?key|row_?key)$`)
	alwaysSecret = regexp.MustCompile(`(?i)^(yaml|manifest|values|values_?yaml|values_?content)$|secret[_-]?id$`)
)

func isSensitive(key string) bool {
	if alwaysSecret.MatchString(key) {
		return true
	}
	return !harmlessKey.MatchString(key) && sensitiveKey.MatchString(key) && !harmlessEnd.MatchString(key)
}

func mask(key string, v any) any {
	if v == nil || v == "" || !isSensitive(key) {
		return v
	}
	return redacted
}
