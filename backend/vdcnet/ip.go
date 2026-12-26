package vdcnet

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// subnet is an IPv4 network. The addresses are numbers.
type subnet struct{ prefix, first, last int }

var leadingNumber = regexp.MustCompile(`^\s*[+-]?\d+`)

func ipNumber(s string) (int, bool) {
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is4() {
		return 0, false
	}
	b := ip.As4()
	return int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3]), true
}

func ipText(n int) string {
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}).String()
}

// parseSubnet reads "10.0.0.0/24". As in Node, what follows the number of bits
// does not matter.
func parseSubnet(s string) (subnet, bool) {
	at, bits, ok := strings.Cut(s, "/")
	ip, isIP := ipNumber(at)
	if !ok || !isIP {
		return subnet{}, false
	}
	prefix, err := strconv.Atoi(strings.TrimSpace(leadingNumber.FindString(bits)))
	if err != nil || prefix < 0 || prefix > 32 {
		return subnet{}, false
	}
	size := 1 << (32 - prefix)
	first := ip &^ (size - 1)
	last := first + size - 1
	if prefix < 31 {
		first, last = first+1, last-1
	}
	return subnet{prefix, first, last}, true
}

// Range reads the range of a network as this package takes it, and as Node stored it: the
// rows have texts such as "10.9.0.0/024". ok is false for what is no range.
func Range(cidr string) (p netip.Prefix, ok bool) {
	s, ok := parseSubnet(cidr)
	if !ok {
		return p, false
	}
	at, _, _ := strings.Cut(cidr, "/")
	return netip.PrefixFrom(netip.MustParseAddr(at), s.prefix).Masked(), true
}

// clean writes a range as other programs read it, with the address as it was typed.
func clean(cidr string) string {
	s, ok := parseSubnet(cidr)
	if !ok {
		return cidr
	}
	at, _, _ := strings.Cut(cidr, "/")
	return at + "/" + strconv.Itoa(s.prefix)
}

func (s subnet) holds(ip int) bool { return ip >= s.first && ip <= s.last }

func gatewayFits(gateway, cidr string) bool {
	ip, ok := ipNumber(gateway)
	s, isSubnet := parseSubnet(cidr)
	return ok && isSubnet && s.holds(ip)
}

// usable counts the addresses for guests: all but the gateway.
func usable(cidr, gateway string) int {
	s, ok := parseSubnet(cidr)
	if !ok {
		return 0
	}
	n := s.last - s.first + 1
	if gatewayFits(gateway, cidr) {
		n--
	}
	return n
}

// names splits a list of name servers kept as "1.1.1.1,9.9.9.9".
func names(csv *string) []string {
	out := []string{}
	if csv == nil {
		return out
	}
	for _, s := range strings.Split(*csv, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// joined is the opposite of names, with nil for none.
func joined(list []string) *string {
	csv := strings.Join(list, ",")
	list = names(&csv)
	if len(list) == 0 {
		return nil
	}
	csv = strings.Join(list, ",")
	return &csv
}
