package k8s

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	quantity = regexp.MustCompile(`^([+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)([a-zA-Z]{0,2})$`)
	factors  = map[string]float64{"": 1, "m": 1e-3, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "E": 1e18,
		"Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30, "Ti": 1 << 40, "Pi": 1 << 50, "Ei": 1 << 60}
)

// Quantity reads an amount such as "500m", "1Gi" or "1e3".
func Quantity(s string) (float64, bool) {
	m := quantity.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, false
	}
	factor, known := factors[m[2]]
	n, err := strconv.ParseFloat(m[1], 64)
	return n * factor, known && err == nil
}

// Used returns how much of a limit is used, 1 for all of it. ok is false when
// that cannot be told.
func Used(used, hard string) (ratio float64, ok bool) {
	u, fine := Quantity(used)
	h, also := Quantity(hard)
	switch {
	case !fine || !also || h == 0 && u <= 0:
		return 0, false
	case h == 0:
		return 1, true
	}
	return u / h, true
}
