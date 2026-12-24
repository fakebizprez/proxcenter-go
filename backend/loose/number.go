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

// Fixed writes a number as x.toFixed(decimals) does: halves go away from zero.
// strconv rounds an exact half to the even digit.
func Fixed(x float64, decimals int) string {
	exact := strconv.FormatFloat(x, 'f', 60, 64)
	if rest := exact[strings.IndexByte(exact, '.')+1+decimals:]; rest[0] == '5' && strings.Trim(rest[1:], "0") == "" {
		x = math.Nextafter(x, math.Copysign(math.Inf(1), x))
	}
	return strconv.FormatFloat(x, 'f', decimals, 64)
}

// Bytes writes a size as people read it, such as "1.5 GiB".
func Bytes(n float64) string {
	if n == 0 || math.IsNaN(n) {
		return "0 B"
	}
	if n < 0 {
		return "NaN undefined" // as Node shows it
	}
	i := max(0, min(int(math.Floor(math.Log(n)/math.Log(1024))), 5))
	s := Fixed(n/math.Pow(1024, float64(i)), 2)
	return strings.TrimSuffix(strings.TrimRight(s, "0"), ".") + " " + []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}[i]
}
