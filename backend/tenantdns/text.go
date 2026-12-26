package tenantdns

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// kind is a type of record that a tenant can write.
type kind struct {
	// shown turns what PowerDNS has into what a person reads. It is false when that
	// cannot be written again.
	shown func(string) (string, bool)
	// stored turns what a person typed into what PowerDNS takes.
	stored func(string) (string, error)
	// underscore says that names of such records may have one, as in _dmarc.
	underscore bool
}

func same(s string) (string, bool) { return s, true }

var kinds = map[string]kind{
	"A":     {same, func(s string) (string, error) { return ip(s, netip.Addr.Is4, "an IPv4 address, such as 203.0.113.10") }, false},
	"AAAA":  {same, func(s string) (string, error) { return ip(s, netip.Addr.Is6, "an IPv6 address, such as 2001:db8::1") }, false},
	"CNAME": {undotted, func(s string) (string, error) { return target(s, true) }, true},
	"NS":    {undotted, func(s string) (string, error) { return target(s, false) }, false},
	"MX": {undotted, func(s string) (string, error) {
		return numbered(s, 1, "a number and a mail server, such as 10 mail.example.org")
	}, false},
	"SRV": {undotted, func(s string) (string, error) {
		return numbered(s, 3, "priority, weight, port and server, such as 10 5 443 www.example.org")
	}, true},
	"CAA": {shownCAA, storedCAA, false},
	"TXT": {unquote, storedText, true},
}

// longestText is more than any known use of a TXT record needs.
const longestText = 4096

func ip(s string, right func(netip.Addr) bool, what string) (string, error) {
	at, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !right(at) || at.Is4In6() || at.Zone() != "" {
		return "", bad("%q is not %s", s, what)
	}
	if at.IsUnspecified() || at.IsMulticast() || at == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return "", bad("%s is not the address of a machine", at)
	}
	return at.String(), nil
}

func undotted(s string) (string, bool) {
	if s == "." || strings.HasSuffix(s, " .") {
		return s, true // no server at all
	}
	return strings.TrimSuffix(s, "."), true
}

var underscored = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// label returns one part of a name in the form that DNS has.
func label(s string, underscore bool) (string, bool) {
	s = strings.ToLower(s)
	if underscore && strings.Contains(s, "_") {
		return s, underscored.MatchString(s)
	}
	out, err := idna.Lookup.ToASCII(s)
	return out, err == nil && plainLabel.MatchString(out)
}

// target reads the name of a server. It is always a whole one. With a missing dot
// at the end, other programs add the domain to it.
func target(s string, underscore bool) (string, error) {
	s = strings.TrimSpace(s)
	name := strings.TrimSuffix(s, ".")
	if !underscore || !strings.Contains(name, "_") {
		name, err := ascii(name)
		if err != nil {
			return "", bad("%q is not the whole name of a server, such as www.example.org", s)
		}
		return name + ".", nil
	}
	labels := strings.Split(name, ".")
	for i, l := range labels {
		var ok bool
		if labels[i], ok = label(l, true); !ok {
			return "", bad("%q is not the whole name of a server, such as www.example.org", s)
		}
	}
	if name = strings.Join(labels, "."); len(labels) < 2 || len(name) > longest {
		return "", bad("%q is not the whole name of a server, such as www.example.org", s)
	}
	return name + ".", nil
}

// numbered reads numbers and the name of a server after them. A dot in its place
// says that there is no server.
func numbered(s string, numbers int, what string) (string, error) {
	parts := strings.Fields(s)
	if len(parts) != numbers+1 {
		return "", bad("%q is not %s", s, what)
	}
	for i, p := range parts[:numbers] {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return "", bad("%q is not %s", s, what)
		}
		parts[i] = strconv.FormatUint(n, 10)
	}
	if parts[numbers] != "." {
		var err error
		if parts[numbers], err = target(parts[numbers], false); err != nil {
			return "", err
		}
	}
	return strings.Join(parts, " "), nil
}

var formCAA = regexp.MustCompile(`^(0|128)\s+([A-Za-z0-9]{1,15})\s+(\S.*)$`)

func storedCAA(s string) (string, error) {
	const what = `is not a CAA record, such as 0 issue "letsencrypt.org"`
	m := formCAA.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return "", bad("%q %s", s, what)
	}
	text := m[3]
	if strings.HasPrefix(text, `"`) {
		var ok bool
		if text, ok = unquote(text); !ok {
			return "", bad("%q %s", s, what)
		}
	}
	if len(text) > 255 || strings.ContainsFunc(text, func(r rune) bool { return r < ' ' || r > '~' }) {
		return "", bad("%q %s", s, what)
	}
	return m[1] + " " + strings.ToLower(m[2]) + " " + quote(text), nil
}

func shownCAA(s string) (string, bool) {
	again, err := storedCAA(s)
	return s, err == nil && again == s
}

func storedText(s string) (string, error) {
	if len(s) > longestText {
		return "", bad("A text has %d bytes at most", longestText)
	}
	if !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return "", bad("A text is one line, without a line break or other control characters")
	}
	return quote(s), nil
}

// quote writes a text as DNS has it: in parts of 255 bytes, each in quotes. What
// is not plain is written as a number, so that nothing in between has to guess.
func quote(s string) string {
	const part = 255
	var out strings.Builder
	for start := 0; start == 0 || start < len(s); start += part {
		if start > 0 {
			out.WriteByte(' ')
		}
		out.WriteByte('"')
		for _, b := range []byte(s[start:min(start+part, len(s))]) {
			switch {
			case b == '"' || b == '\\':
				out.WriteByte('\\')
				out.WriteByte(b)
			case b < ' ' || b > '~':
				fmt.Fprintf(&out, `\%03d`, b)
			default:
				out.WriteByte(b)
			}
		}
		out.WriteByte('"')
	}
	return out.String()
}

// unquote joins the parts of a text. It is false for what is no text in a form
// that a person can read.
func unquote(s string) (string, bool) {
	var out []byte
	inside, parts := false, 0
	for i := 0; i < len(s); i++ {
		switch b := s[i]; {
		case b == '"':
			if inside = !inside; inside {
				parts++
			}
		case !inside:
			if b != ' ' && b != '\t' {
				return s, false
			}
		case b != '\\':
			out = append(out, b)
		case i+3 < len(s) && isNumber(s[i+1:i+4]):
			n, err := strconv.ParseUint(s[i+1:i+4], 10, 8)
			if err != nil {
				return s, false
			}
			out = append(out, byte(n))
			i += 3
		case i+1 < len(s):
			i++
			out = append(out, s[i])
		default:
			return s, false
		}
	}
	if inside || parts == 0 || !utf8.Valid(out) {
		return s, false
	}
	return string(out), true
}

func isNumber(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
}

// whole returns the name of a record from what a person typed: without the domain,
// and @ for the domain itself.
func whole(typed, zone, of string) (string, error) {
	typed = strings.ToLower(strings.TrimSpace(typed))
	if typed == "@" {
		return zone, nil
	}
	const example = ", such as www, or @ for the domain itself"
	switch {
	case typed == "":
		return "", bad("Give the name of the record" + example)
	case strings.HasSuffix(typed, ".") || within(typed, zone):
		return "", bad("Give the name without the domain at its end" + example)
	}
	k, known := kinds[of]
	labels := strings.Split(typed, ".")
	for i, l := range labels {
		if l == "*" && i == 0 && of != "NS" {
			continue
		}
		var ok bool
		if labels[i], ok = label(l, k.underscore || !known); !ok {
			return "", bad("%q is no name for a record of the type %s", typed, of)
		}
	}
	name := strings.Join(labels, ".") + "." + zone
	if len(name) > longest || within(strings.Join(labels, "."), zone) {
		return "", bad("%q is no name for a record of the type %s", typed, of)
	}
	return name, nil
}

// relative is the way back.
func relative(name, zone string) string {
	if name == zone {
		return "@"
	}
	return strings.TrimSuffix(name, "."+zone)
}
