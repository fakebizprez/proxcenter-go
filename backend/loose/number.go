package loose

import (
	"math"
	"strconv"
	"strings"
)

// Numeric turns a value into a number as Number(value) does, with ok false for
// NaN. It leaves out null and arrays, which JavaScript turns into numbers too.
func Numeric(v any) (n float64, ok bool) {
	switch v := v.(type) {
	case float64:
		return v, true
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0, true
		}
		if len(s) > 2 && s[0] == '0' && strings.ContainsRune("xXbBoO", rune(s[1])) {
			i, err := strconv.ParseUint(s, 0, 64)
			return float64(i), err == nil && !strings.Contains(s, "_")
		}
		if strings.Trim(s, "0123456789+-.eE") != "" {
			return 0, false
		}
		n, err := strconv.ParseFloat(s, 64)
		return n, err == nil
	}
	return 0, false
}

// Whole is Numeric for a value that must be a whole number.
func Whole(v any) (int, bool) {
	n, ok := Numeric(v)
	if !ok || n != math.Trunc(n) || math.Abs(n) > 1<<53 {
		return 0, false
	}
	return int(n), true
}

// Text turns a value into a text as String(value) does, for a text, a number or
// a boolean. Null and anything else give "".
func Text(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}
