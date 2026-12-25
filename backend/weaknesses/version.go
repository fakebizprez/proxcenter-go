package weaknesses

import (
	"cmp"
	"strings"
)

// compare orders two versions of Debian packages: below 0 when a is older. It
// follows the section "Version" of Debian's policy.
func compare(a, b string) int {
	epochA, restA := epoch(a)
	epochB, restB := epoch(b)
	if c := number(epochA, epochB); c != 0 {
		return c
	}
	upstreamA, revisionA := revision(restA)
	upstreamB, revisionB := revision(restB)
	return cmp.Or(part(upstreamA, upstreamB), part(revisionA, revisionB))
}

func epoch(v string) (epoch, rest string) {
	if e, rest, ok := strings.Cut(v, ":"); ok {
		return e, rest
	}
	return "0", v
}

func revision(v string) (upstream, revision string) {
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, "0"
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

// weight orders the letters: a tilde before the end, and that before letters,
// and those before everything else.
func weight(s string) int {
	if s == "" || digit(s[0]) {
		return 0
	}
	switch c := s[0]; {
	case c == '~':
		return -1
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return int(c)
	default:
		return int(c) + 256
	}
}

// part compares by turns what is no digit and what is a number.
func part(a, b string) int {
	for a != "" || b != "" {
		for a != "" && !digit(a[0]) || b != "" && !digit(b[0]) {
			if c := cmp.Compare(weight(a), weight(b)); c != 0 {
				return c
			}
			// Both have the same letter here: a digit and the end weigh 0, and no
			// letter does.
			a, b = a[1:], b[1:]
		}
		i, j := 0, 0
		for i < len(a) && digit(a[i]) {
			i++
		}
		for j < len(b) && digit(b[j]) {
			j++
		}
		if c := number(a[:i], b[:j]); c != 0 {
			return c
		}
		a, b = a[i:], b[j:]
	}
	return 0
}

// number compares two numbers of any length. An empty one is 0.
func number(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}
