// Package modelhost reaches the servers of language models at an address an
// administrator gave.
package modelhost

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ErrForbidden is the error of a request that would reach an address where a
// cloud hands out the keys of a machine.
var ErrForbidden = errors.New("this address is one of the cloud's own")

// forbidden are those addresses.
var forbidden = []string{"169.254.169.254", "100.100.100.200", "fd00:ec2::254", "192.0.0.192"}

// Address checks the address of a server a user gave, and returns it without a
// slash at its end. Local ones are allowed: that is where Ollama runs.
func Address(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" && (u.Scheme == "http" || u.Scheme == "https") {
		return "", errors.New("Invalid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("Only http and https URLs are allowed")
	}
	host := strings.ToLower(u.Hostname())
	if ip := ipv4(host); ip != nil {
		host = ip.String()
	}
	if isForbidden(host) {
		return "", fmt.Errorf("Host %s is blocked (cloud metadata endpoint)", host)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	return u.Scheme + "://" + host + strings.TrimRight(u.EscapedPath(), "/"), nil
}

// ipv4 reads an address in the odd forms browsers and C libraries take, such as
// one number, or parts in hexadecimal. It is nil for a name.
func ipv4(host string) net.IP {
	parts := strings.Split(strings.TrimSuffix(host, "."), ".")
	if len(parts) > 4 {
		return nil
	}
	var all uint64
	for i, p := range parts {
		if p == "0x" {
			p = "0"
		}
		n, err := strconv.ParseUint(p, 0, 32)
		if err != nil || strings.ContainsAny(p, "_bo") && !strings.HasPrefix(p, "0x") {
			return nil
		}
		if last := i == len(parts)-1; last && n < 1<<(8*(5-len(parts))) {
			all += n
		} else if !last && n < 256 {
			all += n << (8 * (3 - i))
		} else {
			return nil
		}
	}
	if all > math.MaxUint32 {
		return nil
	}
	return net.IPv4(byte(all>>24), byte(all>>16), byte(all>>8), byte(all))
}

func isForbidden(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && slices.ContainsFunc(forbidden, func(f string) bool { return net.ParseIP(f).Equal(ip) })
}

// Dialer connects to a server at an address an administrator gave. It refuses a
// forbidden address also when a name leads there. also can refuse more, or is
// nil.
func Dialer(also func(netip.Addr) error) *net.Dialer {
	return &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		at, err := netip.ParseAddrPort(address)
		if err != nil || isForbidden(at.Addr().WithZone("").String()) {
			return ErrForbidden
		}
		if also == nil {
			return nil
		}
		return also(at.Addr().Unmap())
	}}
}

// Client calls these servers, never through a proxy. It refuses a forbidden
// address also when a name or a redirect leads there. It has no time limit of
// its own.
var Client = &http.Client{Transport: &http.Transport{
	DialContext:  Dialer(nil).DialContext,
	MaxIdleConns: 10, IdleConnTimeout: time.Minute, TLSHandshakeTimeout: 10 * time.Second,
}, CheckRedirect: func(r *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	// By itself Go sends a key on to another port, and X-Api-Key anywhere.
	if from := via[0].URL; r.URL.Scheme != from.Scheme || r.URL.Host != from.Host {
		r.Header.Del("Authorization")
		r.Header.Del("X-Api-Key")
	}
	return nil
}}
