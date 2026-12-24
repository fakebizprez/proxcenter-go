package proxmox

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Node builds every request with the WHATWG URL parser, which net/url is not:
// it accepts odd paths, resolves dot segments and reads "127.1" as an address.
// address is the part of that parser a Proxmox URL needs.
type address struct {
	scheme string // "http" or "https"
	user   string // with its "@"
	host   string // lower case, an IPv6 address in brackets
	port   string // empty when it is the default of the scheme
	target string // path and query, encoded
}

var (
	errBadURL    = errors.New("Invalid URL")
	errBadScheme = errors.New("Invalid URL protocol: the URL must start with `http:` or `https:`.")

	schemePattern = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*):`)
)

// parseAddress differs from Node in one way: a host name outside ASCII is
// refused, because the standard library cannot convert one.
func parseAddress(s string) (address, error) {
	s = strings.TrimFunc(s, func(r rune) bool { return r <= ' ' })
	s = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)
	m := schemePattern.FindStringSubmatch(s)
	if m == nil {
		return address{}, errBadURL
	}
	a := address{scheme: strings.ToLower(m[1])}
	if a.scheme != "http" && a.scheme != "https" {
		return address{}, errBadScheme
	}
	rest, _, _ := strings.Cut(s[len(m[0]):], "#")
	rest = strings.TrimLeft(rest, `/\`)
	authority, tail := rest, ""
	if i := strings.IndexAny(rest, `/\?`); i >= 0 {
		authority, tail = rest[:i], rest[i:]
	}
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		a.user, authority = authority[:i+1], authority[i+1:]
	}
	host, port, _ := strings.Cut(authority, ":")
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return address{}, errBadURL
		}
		after := authority[end+1:]
		if after != "" && after[0] != ':' {
			return address{}, errBadURL
		}
		host, port = authority[:end+1], strings.TrimPrefix(after, ":")
	}
	var ok bool
	if a.host, ok = parseHost(host); !ok {
		return address{}, errBadURL
	}
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return address{}, errBadURL
		}
		if port = strconv.FormatUint(n, 10); port != a.defaultPort() {
			a.port = port
		}
	}
	path, query, _ := strings.Cut(tail, "?")
	a.target = cleanPath(path)
	if query != "" {
		a.target += "?" + escape(query, "\"#<>'")
	}
	return a, nil
}

func (a address) defaultPort() string {
	if a.scheme == "https" {
		return "443"
	}
	return "80"
}

func (a address) portOrDefault() string {
	if a.port == "" {
		return a.defaultPort()
	}
	return a.port
}

func (a address) String() string {
	s := a.scheme + "://" + a.user + a.host
	if a.port != "" {
		s += ":" + a.port
	}
	return s + a.target
}

// bareHost has no brackets.
func (a address) bareHost() string { return strings.Trim(a.host, "[]") }

func parseHost(s string) (string, bool) {
	if strings.HasPrefix(s, "[") {
		ip, err := netip.ParseAddr(strings.TrimSuffix(s[1:], "]"))
		if err != nil || !ip.Is6() || ip.Zone() != "" || !strings.HasSuffix(s, "]") {
			return "", false
		}
		if ip.Is4In6() {
			b := ip.As16()
			return fmt.Sprintf("[::ffff:%x:%x]", uint(b[12])<<8|uint(b[13]), uint(b[14])<<8|uint(b[15])), true
		}
		return "[" + ip.String() + "]", true
	}
	if decoded, err := url.PathUnescape(s); err == nil {
		s = decoded
	}
	s = strings.ToLower(s)
	if s == "" {
		return "", false
	}
	for i := range len(s) {
		if s[i] <= ' ' || s[i] >= 0x7f || strings.IndexByte(`#/:<>?@[\]^|%`, s[i]) >= 0 {
			return "", false
		}
	}
	parts := strings.Split(s, ".")
	if n := len(parts); n > 1 && parts[n-1] == "" {
		parts = parts[:n-1]
	}
	if last := parts[len(parts)-1]; !allDigits(last) {
		if _, ok := parseNumber(last); !ok {
			return s, true // a name
		}
	}
	return parseIPv4(parts)
}

// parseIPv4 reads the old forms too: "127.1", "0x7f.0.0.1" and "2130706433".
func parseIPv4(parts []string) (string, bool) {
	if len(parts) > 4 {
		return "", false
	}
	var ip uint64
	for i, part := range parts {
		n, ok := parseNumber(part)
		if !ok {
			return "", false
		}
		if i < len(parts)-1 {
			if n > 255 {
				return "", false
			}
			ip |= n << (8 * (3 - i))
		} else {
			if n >= 1<<(8*(5-len(parts))) {
				return "", false
			}
			ip |= n
		}
	}
	return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}).String(), true
}

func parseNumber(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	base := 10
	if strings.HasPrefix(s, "0x") {
		if s, base = s[2:], 16; s == "" {
			return 0, true
		}
	} else if len(s) > 1 && s[0] == '0' {
		s, base = s[1:], 8
	}
	n, err := strconv.ParseUint(s, base, 64)
	return n, err == nil
}

func allDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// cleanPath encodes a path and resolves its dot segments.
func cleanPath(path string) string {
	if path == "" {
		return "/"
	}
	parts := strings.Split(strings.ReplaceAll(path[1:], `\`, "/"), "/")
	var out []string
	for i, part := range parts {
		last := i == len(parts)-1
		switch strings.ReplaceAll(strings.ToLower(part), "%2e", ".") {
		case "..":
			out = out[:max(0, len(out)-1)]
			if last {
				out = append(out, "")
			}
		case ".":
			if last {
				out = append(out, "")
			}
		default:
			out = append(out, escape(part, "\"#<>?^`{}"))
		}
	}
	return "/" + strings.Join(out, "/")
}

// climbs reports whether a path has a segment "." or "..", also an encoded one.
// Escape leaves dots alone, so a name ".." would turn, for example, the deletion
// of a snapshot into the deletion of its guest.
func climbs(path string) bool {
	path, _, _ = strings.Cut(path, "?")
	path, _, _ = strings.Cut(path, "#")
	return slices.ContainsFunc(strings.FieldsFunc(path, func(c rune) bool { return c == '/' || c == '\\' }), func(part string) bool {
		part = strings.ReplaceAll(strings.ToLower(part), "%2e", ".")
		return part == "." || part == ".."
	})
}

// escape encodes spaces, control characters, anything outside ASCII, and the
// characters of set.
func escape(s, set string) string {
	return percent(s, func(c byte) bool { return c > ' ' && c < 0x7f && strings.IndexByte(set, c) < 0 })
}

func percent(s string, keep func(byte) bool) string {
	var b strings.Builder
	for _, c := range []byte(validText(s)) {
		if keep(c) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// validText replaces each byte that is not UTF-8, as JavaScript text cannot
// hold one.
func validText(s string) string { return string([]rune(s)) }

func alphanumeric(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// Escape encodes one segment of a path or one value of a query, as
// encodeURIComponent does.
func Escape(s string) string {
	return percent(s, func(c byte) bool { return alphanumeric(c) || strings.IndexByte("-_.!~*'()", c) >= 0 })
}

// Form is a form body. It keeps the order of its fields, as URLSearchParams
// does and url.Values does not.
type Form [][2]string

// Add appends a field.
func (f *Form) Add(name, value string) { *f = append(*f, [2]string{name, value}) }

// Encode writes the form as it is sent.
func (f Form) Encode() string {
	encode := func(s string) string {
		s = percent(s, func(c byte) bool { return alphanumeric(c) || c == ' ' || strings.IndexByte("*-._", c) >= 0 })
		return strings.ReplaceAll(s, " ", "+")
	}
	fields := make([]string, len(f))
	for i, field := range f {
		fields[i] = encode(field[0]) + "=" + encode(field[1])
	}
	return strings.Join(fields, "&")
}

// Origin is what an API token is bound to: scheme, host and port.
func Origin(baseURL string) string {
	a, err := parseAddress(baseURL)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(baseURL))
	}
	return a.scheme + "://" + a.host + ":" + a.portOrDefault()
}

// SplitURL reads an address as Node's URL class does. The origin has no port when
// it is the usual one, and the path has no query. An address with a user is an
// error.
func SplitURL(s string) (origin, path string, err error) {
	a, err := parseAddress(s)
	if err != nil {
		return "", "", err
	}
	if a.user != "" {
		return "", "", errBadURL
	}
	path, _, _ = strings.Cut(a.target, "?")
	a.target = ""
	return a.String(), path, nil
}

// hostOf returns the host of a URL, or "" when it has none.
func hostOf(baseURL string) string {
	a, _ := parseAddress(baseURL)
	return a.host
}

// replaceHost points a URL at another host. As in Node, a host that cannot
// stand in a URL, such as an IPv6 address without brackets, changes nothing.
func replaceHost(baseURL, host string) (string, error) {
	a, err := parseAddress(baseURL)
	if err != nil {
		return "", err
	}
	if i := strings.IndexAny(host, `/\?#`); i >= 0 {
		host = host[:i]
	}
	if h, ok := parseHost(host); ok {
		a.host = h
	}
	return strings.TrimSuffix(a.String(), "/"), nil
}
