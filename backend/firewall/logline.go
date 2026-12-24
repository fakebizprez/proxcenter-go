package firewall

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// line is one packet in a firewall log of Proxmox:
//
//	101 6 veth101i0-IN 15/Oct/2026:22:59:45 +0200 ACCEPT: IN=fwbr101i0 ... DPT=22
//	0 6 GROUP-web-IN 15/Oct/2026:22:59:42 +0200 IN=fwbr101i0 ... DPT=9999
//
// The rules of a security group log without the number of the guest, so only
// the interface tells it, and with iptables they do not log what they did.
type line struct {
	vmid, level int
	chain       string
	at          time.Time
	action      string
	policy      bool // the policy of the chain decided, not a rule
	direction   string
	group       string // the security group, for a chain of one
	guest, card int    // from the interface, -1 when it is none of a guest
	fields      map[string]string
	raw         string
}

var (
	lineForm   = regexp.MustCompile(`^([0-9]+) ([0-9]) (\S+) ([0-9]{2}/[A-Za-z]{3}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}) (.*)$`)
	actionForm = regexp.MustCompile(`^(policy )?(ACCEPT|DROP|REJECT): ?`)
	groupChain = regexp.MustCompile(`(?i)^group-(.+)-(?:in|out)$`)
	chainEnd   = regexp.MustCompile(`(?i)-(in|out)$`)
	guestCard  = regexp.MustCompile(`^(?:tap|veth|fwln|fwpr)([0-9]+)i([0-9]+)$`)
)

// lineTime returns when a line was written, also for a line of the logger
// itself, and false for anything else.
func lineTime(raw string) (time.Time, bool) {
	m := lineForm.FindStringSubmatch(raw)
	if m == nil {
		return time.Time{}, false
	}
	at, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[4])
	return at, err == nil
}

// readLine reads the line of a packet, and returns false for any other line.
func readLine(raw string) (line, bool) {
	m := lineForm.FindStringSubmatch(raw)
	at, ok := lineTime(raw)
	if !ok || m[3] == "-" {
		return line{}, false
	}
	l := line{chain: m[3], at: at, guest: -1, card: -1, fields: map[string]string{}, raw: raw}
	l.vmid, _ = strconv.Atoi(m[1])
	l.level, _ = strconv.Atoi(m[2])
	rest := m[5]
	if a := actionForm.FindStringSubmatch(rest); a != nil {
		l.policy, l.action, rest = a[1] != "", a[2], rest[len(a[0]):]
	}
	for token := range strings.SplitSeq(rest, " ") {
		// ICMP has a second ID. The first one is that of the IP header.
		if name, value, ok := strings.Cut(token, "="); ok && name != "" {
			if _, there := l.fields[name]; !there {
				l.fields[name] = value
			}
		}
	}
	if g := groupChain.FindStringSubmatch(l.chain); g != nil {
		l.group = g[1]
	}
	if d := chainEnd.FindStringSubmatch(l.chain); d != nil {
		l.direction = strings.ToLower(d[1])
	}
	for _, name := range []string{"PHYSIN", "PHYSOUT", "IN", "OUT"} {
		if i := guestCard.FindStringSubmatch(l.fields[name]); i != nil {
			l.guest, _ = strconv.Atoi(i[1])
			l.card, _ = strconv.Atoi(i[2])
			break
		}
	}
	return l, true
}

// number returns a field that holds a whole number, and nil otherwise.
func (l line) number(name string) *int {
	if !digits.MatchString(l.fields[name]) {
		return nil
	}
	n, err := strconv.Atoi(l.fields[name])
	if err != nil {
		return nil
	}
	return &n
}

// match says whether a rule fits a line. Not all of a rule can be judged here.
type match int

const (
	no match = iota
	maybe
	yes
)

var levels = map[string]int{"emerg": 0, "alert": 1, "crit": 2, "err": 3, "warning": 4, "notice": 5, "info": 6, "debug": 7}

func protocol(name string) string {
	switch name = strings.ToLower(name); name {
	case "1":
		return "icmp"
	case "6":
		return "tcp"
	case "17":
		return "udp"
	case "58", "icmpv6":
		return "ipv6-icmp"
	}
	return name
}

func matchProtocol(rule, logged string) match {
	switch {
	case rule == "":
		return yes
	case logged == "":
		return maybe
	case protocol(rule) == protocol(logged):
		return yes
	}
	return no
}

// parts splits a list with commas and leaves out what is empty.
func parts(list string) (out []string) {
	for part := range strings.SplitSeq(list, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

var portRange = regexp.MustCompile(`^([0-9]+)(?::([0-9]+))?$`)

// matchPort judges ports such as "80,1000:2000". The name of a service cannot
// be looked up here.
func matchPort(rule string, port *int) match {
	if rule == "" {
		return yes
	}
	if port == nil {
		return no // what has ports logs them
	}
	found := no
	for _, part := range parts(rule) {
		m := portRange.FindStringSubmatch(part)
		if m == nil {
			found = maybe
			continue
		}
		from, _ := strconv.Atoi(m[1])
		to := from
		if m[2] != "" {
			to, _ = strconv.Atoi(m[2])
		}
		if *port >= from && *port <= to {
			return yes
		}
	}
	return found
}

func ipv4(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(s)
	return ip, err == nil && ip.Is4()
}

// matchTerm judges one address, network or range. IPv6 is compared as text.
func matchTerm(term, ip string) match {
	logged, is4 := ipv4(ip)
	if from, to, ok := strings.Cut(term, "-"); ok && from != "" && to != "" && !strings.Contains(to, "-") {
		low, ok1 := ipv4(from)
		high, ok2 := ipv4(to)
		switch {
		case !ok1 || !ok2 || !is4:
			return maybe
		case logged.Compare(low) >= 0 && logged.Compare(high) <= 0:
			return yes
		}
		return no
	}
	base, size, sized := strings.Cut(term, "/")
	at, ok := ipv4(base)
	if !ok || !is4 {
		switch {
		case !sized && strings.EqualFold(base, ip):
			return yes
		case strings.Contains(base+ip, ":"):
			return maybe
		}
		return no
	}
	bits := 32
	if sized {
		n, ok := loose.Whole(size)
		if !ok || n < 0 || n > 32 {
			return maybe
		}
		bits = n
	}
	if netip.PrefixFrom(at, bits).Contains(logged) {
		return yes
	}
	return no
}

// book has the aliases and IP sets that rules may name.
type book struct{ aliases, sets []object }

func field(o object, name string) string { s, _ := o[name].(string); return s }

func named(rows []object, name string) object {
	for _, scope := range []string{"dc/", "guest/"} {
		if rest, ok := strings.CutPrefix(name, scope); ok {
			name = rest
			break
		}
	}
	for _, row := range rows {
		if field(row, "name") == name {
			return row
		}
	}
	return nil
}

func (b book) matchSet(name, ip string) match {
	members, ok := named(b.sets, name)["members"].([]object)
	if !ok {
		return maybe
	}
	found := no
	for _, m := range members {
		if loose.Truthy(m["nomatch"]) {
			return maybe // an exception, which nobody works out here
		}
		found = max(found, matchTerm(field(m, "cidr"), ip))
	}
	return found
}

func (b book) matchAddress(rule, ip string) match {
	switch {
	case rule == "":
		return yes
	case ip == "":
		return maybe
	}
	found := no
	for _, term := range parts(rule) {
		m := maybe
		if set, ok := strings.CutPrefix(term, "+"); ok {
			m = b.matchSet(set, ip)
		} else if first := rune(term[0]); first < unicode.MaxASCII && unicode.IsLetter(first) && !strings.Contains(term, ":") {
			if alias := named(b.aliases, term); alias != nil {
				m = matchTerm(field(alias, "cidr"), ip)
			}
		} else {
			m = matchTerm(term, ip)
		}
		if found = max(found, m); found == yes {
			return yes
		}
	}
	return found
}

func (b book) matches(rule object, l line) match {
	if loose.Truthy(rule["macro"]) {
		return maybe // only Proxmox knows its protocols and ports
	}
	card := yes
	if name := field(rule, "iface"); name != "" {
		switch {
		case l.card < 0:
			card = maybe
		case name != "net"+strconv.Itoa(l.card):
			card = no
		}
	}
	return min(
		matchProtocol(loose.Text(rule["proto"]), l.fields["PROTO"]),
		matchPort(loose.Text(rule["dport"]), l.number("DPT")),
		matchPort(loose.Text(rule["sport"]), l.number("SPT")),
		b.matchAddress(field(rule, "source"), l.fields["SRC"]),
		b.matchAddress(field(rule, "dest"), l.fields["DST"]),
		card)
}

// candidates are the rules that may have written a line, in order. Proxmox logs
// what happened and not which rule did it. Only rules that are on, log at the
// level of the line, and have its direction and action come into question. The
// first one that surely fits is the last candidate.
func (b book) candidates(l line, rules []object) []object {
	found := []object{}
	if l.direction == "" {
		return found
	}
	for _, rule := range rules {
		level, logs := levels[field(rule, "log")]
		if !turnedOn(rule) || field(rule, "type") != l.direction || !logs || level != l.level || l.action != "" && field(rule, "action") != l.action {
			continue
		}
		m := b.matches(rule, l)
		if m != no {
			found = append(found, rule)
		}
		if m == yes {
			break
		}
	}
	return found
}

// deduce returns the action of a line without one, when all its candidates
// agree.
func (b book) deduce(l line, rules []object) string {
	l.action = ""
	var actions []string
	for _, rule := range b.candidates(l, rules) {
		if a := field(rule, "action"); !slices.Contains(actions, a) {
			actions = append(actions, a)
		}
	}
	if len(actions) == 1 && slices.Contains([]string{"ACCEPT", "DROP", "REJECT"}, actions[0]) {
		return actions[0]
	}
	return ""
}
