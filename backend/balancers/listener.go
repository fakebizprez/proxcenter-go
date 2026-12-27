package balancers

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/ids"
)

// size is what a machine has, and how many connections it takes. These numbers are
// estimates.
type size struct {
	Name        string `json:"name"`
	Cores       int    `json:"cores"`
	Memory      int    `json:"memoryMb"`
	Connections int    `json:"connections"`
	Units       int    `json:"units"` // that a machine costs for an hour
}

var sizes = []size{{"small", 1, 1024, 5000, 1}, {"medium", 2, 2048, 15000, 2}, {"large", 4, 4096, 40000, 4}}

func sizeOf(name string) (size, bool) {
	i := slices.IndexFunc(sizes, func(s size) bool { return s.Name == name })
	if i < 0 {
		return size{}, false
	}
	return sizes[i], true
}

// The protocols of a listener.
const (
	plainTCP    = "tcp"
	passthrough = "passthrough" // TLS that ends at the target
	plainHTTP   = "http"
	endsTLS     = "https"
)

// How a listener shares the load.
const (
	inTurn    = "roundrobin"
	leastBusy = "leastconn"
	bySource  = "source"
)

// The kinds of a check.
const (
	connects = "tcp"
	asks     = "http"
)

const (
	mostListeners    = 20
	mostTargets      = 50
	mostSources      = 20
	mostCertificates = 10
	mostWeight       = 100
	mostConnections  = 40000
	shortestIdle     = 10    // seconds
	longestIdle      = 86400 // seconds
	fastestCheck     = 2     // seconds
	slowestCheck     = 60    // seconds
	mostAnswers      = 10    // or failures, before a target counts as up or down
)

// portSettings are what a port has, however it is stored or shown.
type portSettings struct {
	ID            string         `json:"id"`
	Port          int            `json:"port"`
	Protocol      string         `json:"protocol"`
	Certificates  []string       `json:"certificates"`
	Redirect      bool           `json:"redirect"`
	Sources       []netip.Prefix `json:"sources"`
	Limit         int            `json:"limit"` // 0 for that of the machine
	IdleSeconds   int            `json:"idleSeconds"`
	Method        string         `json:"method"`
	ProxyProtocol bool           `json:"proxyProtocol"`
	Check         check          `json:"check"`
}

// listener is a port of a balancer, as it is stored.
type listener struct {
	portSettings
	Targets []target `json:"targets"`
	// Next is the number for the next target. A number is never used again: a client
	// is sent to its target by it.
	Next int `json:"next"`
}

type check struct {
	Type  string `json:"type"`
	Path  string `json:"path"`
	Host  string `json:"host"`
	Every int    `json:"every"` // seconds
	Fall  int    `json:"fall"`
	Rise  int    `json:"rise"`
}

// target is a guest of the vDC, or an address of its network.
type target struct {
	ID      int        `json:"id,string"`
	VMID    int        `json:"vmid,omitempty"`
	MAC     string     `json:"mac,omitempty"` // of the card of the guest that was chosen
	Address netip.Addr `json:"address"`
	Port    int        `json:"port"`
	Weight  int        `json:"weight"`
}

func (l *listener) speaksHTTP() bool { return l.Protocol == plainHTTP || l.Protocol == endsTLS }

// fault is what is wrong with a value of a listener.
type fault struct{ field, text string }

func (f *fault) Error() string { return f.field + ": " + f.text }

// fill sets what was left out to the usual values.
func (l *listener) fill() {
	for _, d := range []struct {
		to *int
		is int
	}{{&l.IdleSeconds, 60}, {&l.Check.Every, 5}, {&l.Check.Fall, 3}, {&l.Check.Rise, 2}} {
		if *d.to == 0 {
			*d.to = d.is
		}
	}
	if l.Method == "" {
		l.Method = inTurn
	}
	if l.Check.Type == "" {
		l.Check.Type = connects
	}
	for i := range l.Targets {
		if l.Targets[i].Weight == 0 {
			l.Targets[i].Weight = 1
		}
	}
	for i, s := range l.Sources {
		l.Sources[i] = s.Masked()
	}
	if l.Certificates == nil {
		l.Certificates = []string{}
	}
	if l.Targets == nil {
		l.Targets = []target{}
	}
}

// fits says what is wrong with a listener, whoever wrote it. Whether a target may be
// one is not asked here.
func (l *listener) fits() error {
	between := func(n, low, high int) bool { return n >= low && n <= high }
	tls := l.Protocol == endsTLS
	c := l.Check
	for _, rule := range []struct {
		ok          bool
		field, text string
	}{
		{between(l.Port, 1, highestPort), "port", "A port is a number from 1 to 65535"},
		{slices.Contains([]string{plainTCP, passthrough, plainHTTP, endsTLS}, l.Protocol), "protocol", "A protocol is tcp, passthrough, http or https"},
		{!tls || between(len(l.Certificates), 1, mostCertificates), "certificates", "A listener for https needs one to ten certificates"},
		{tls || len(l.Certificates) == 0, "certificates", "Only a listener for https has certificates"},
		{!twice(l.Certificates, func(id string) string { return id }), "certificates", "A certificate is named twice"},
		{!l.Redirect || l.Protocol == plainHTTP, "redirect", "Only a listener for http can send people to HTTPS"},
		{!l.Redirect || len(l.Targets) == 0, "targets", "A listener that sends people to HTTPS has no targets"},
		{between(len(l.Sources), 1, mostSources), "sources", "Name one to twenty networks that may come in. 0.0.0.0/0 is everybody"},
		{!slices.ContainsFunc(l.Sources, func(p netip.Prefix) bool { return !p.IsValid() || !p.Addr().Is4() }), "sources", "Write a network as 198.51.100.0/24. Only IPv4 is possible"},
		{between(l.Limit, 0, mostConnections), "limit", "The limit is a number of connections up to 40000, or 0 for that of the machine"},
		{between(l.IdleSeconds, shortestIdle, longestIdle), "idleSeconds", "An idle connection ends after 10 to 86400 seconds"},
		{slices.Contains([]string{inTurn, leastBusy, bySource}, l.Method), "method", "A method is roundrobin, leastconn or source"},
		{!l.ProxyProtocol || !l.speaksHTTP(), "proxyProtocol", "A target of http learns the client from a header, not from the PROXY protocol"},
		{c.Type == connects || c.Type == asks, "check.type", "A check is tcp or http"},
		{c.Type != asks || locationForm.MatchString(c.Path), "check.path", "A path begins with / and has up to 200 letters, digits and common signs, and no space"},
		{c.Type == asks || c.Path == "" && c.Host == "", "check.path", "Only a check with http has a path and a host"},
		{c.Host == "" || hostname(c.Host).word() != "", "check.host", "A host is a name such as www.example.com, in small letters"},
		{between(c.Every, fastestCheck, slowestCheck), "check.every", "A check comes every 2 to 60 seconds"},
		{between(c.Fall, 1, mostAnswers), "check.fall", "A target is down after 1 to 10 failures"},
		{between(c.Rise, 1, mostAnswers), "check.rise", "A target is up again after 1 to 10 answers"},
		{len(l.Targets) <= mostTargets, "targets", "A listener has up to 50 targets"},
	} {
		if !rule.ok {
			return &fault{rule.field, rule.text}
		}
	}
	for i, t := range l.Targets {
		at := fmt.Sprintf("targets[%d].", i)
		if !between(t.Port, 1, highestPort) {
			return &fault{at + "port", "A port is a number from 1 to 65535"}
		}
		if !between(t.Weight, 1, mostWeight) {
			return &fault{at + "weight", "A weight is a number from 1 to 100"}
		}
	}
	return nil
}

// fitTogether says what is wrong with all listeners of a balancer.
func fitTogether(all []listener) error {
	if len(all) > mostListeners {
		return &fault{"listeners", "A balancer has up to 20 listeners"}
	}
	for i := range all {
		if err := all[i].fits(); err != nil {
			f := err.(*fault)
			return &fault{fmt.Sprintf("listeners[%d].%s", i, f.field), f.text}
		}
	}
	if twice(all, func(l listener) int { return l.Port }) {
		return &fault{"listeners", "Two listeners have the same port"}
	}
	return nil
}

// keepNumbers gives new listeners and targets their identifiers. Those that were there
// before keep theirs, and a chosen guest its card. A target that is another guest or
// another address now is a new one, because clients are sent to a target by its number.
func keepNumbers(before, all []listener) error {
	for i := range all {
		l, old := &all[i], listener{portSettings: portSettings{ID: ids.UUID()}, Next: 1}
		if l.ID != "" {
			at := slices.IndexFunc(before, func(o listener) bool { return o.ID == l.ID })
			if at < 0 {
				return &fault{fmt.Sprintf("listeners[%d].id", i), "The balancer has no such listener"}
			}
			old = before[at]
		}
		l.ID, l.Next = old.ID, old.Next
		for j := range l.Targets {
			t := &l.Targets[j]
			t.MAC = ""
			if t.ID != 0 {
				at := slices.IndexFunc(old.Targets, func(o target) bool { return o.ID == t.ID })
				if at < 0 {
					return &fault{fmt.Sprintf("listeners[%d].targets[%d].id", i, j), "The listener has no such target"}
				}
				if was := old.Targets[at]; was.VMID == t.VMID && (t.VMID != 0 || was.Address == t.Address) {
					t.MAC = was.MAC
				} else {
					t.ID = 0
				}
			}
			if t.ID == 0 {
				t.ID = l.Next
				l.Next++
			}
		}
		if twice(l.Targets, func(t target) int { return t.ID }) {
			return &fault{fmt.Sprintf("listeners[%d].targets", i), "Two targets have the same identifier"}
		}
	}
	if twice(all, func(l listener) string { return l.ID }) {
		return &fault{"listeners", "Two listeners have the same identifier"}
	}
	return nil
}

func twice[T any, K comparable](all []T, key func(T) K) bool {
	seen := map[K]bool{}
	return slices.ContainsFunc(all, func(one T) bool {
		k := key(one)
		was := seen[k]
		seen[k] = true
		return was
	})
}
