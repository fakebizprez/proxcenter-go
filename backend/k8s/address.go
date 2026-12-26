package k8s

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Addresses ProxCenter never calls for a cluster, a registry or a backup
// target. Private networks are allowed: that is where clusters are.
var blocked = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "100.64.0.0/10", "198.18.0.0/15",
		"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "255.255.255.255/32",
		"::/128", "::1/128", "ff00::/8", "fe80::/10",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

var (
	compatible = netip.MustParsePrefix("::/96")
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
)

// carried returns the IPv4 address inside an IPv6 one, in any of the ways to
// write it, or the address itself.
func carried(ip netip.Addr) netip.Addr {
	ip = ip.WithZone("").Unmap()
	if !ip.Is6() {
		return ip
	}
	b := ip.As16()
	inner := netip.AddrFrom4([4]byte(b[12:]))
	if nat64.Contains(ip) || compatible.Contains(ip) && inner != netip.AddrFrom4([4]byte{}) && inner != netip.AddrFrom4([4]byte{0, 0, 0, 1}) {
		return inner
	}
	return ip
}

// Blocked reports whether an address must never be called.
func Blocked(ip netip.Addr) bool {
	ip = carried(ip)
	if !ip.IsValid() {
		return true
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// BlockedRange reports whether a network has an address that must never be called.
func BlockedRange(net netip.Prefix) bool { return slices.ContainsFunc(blocked, net.Overlaps) }

// ErrBlocked is the refusal to call an address.
var ErrBlocked = errors.New("SSRF guard")

// Guard is what one connection may reach. Every connection is checked, also
// the ones that follow a redirect.
type Guard struct {
	// Host is the only "host:port" to call. Empty allows any.
	Host string
	// Also refuses more addresses, such as those of the provider's own hosts.
	Also func(netip.Addr) bool
}

// Resolve looks a host up and returns its addresses when all may be called.
func (g Guard) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	var found []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		found = []netip.Addr{ip}
	} else if found, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host); err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("%w: %s did not resolve", ErrBlocked, host)
	}
	for _, ip := range found {
		if Blocked(ip) || g.Also != nil && g.Also(carried(ip)) {
			return nil, fmt.Errorf("%w: refusing to dial blocked IP %s", ErrBlocked, ip)
		}
	}
	return found, nil
}

// Dial connects to exactly the addresses that were checked.
func (g Guard) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if g.Host != "" && !strings.EqualFold(address, g.Host) {
		return nil, fmt.Errorf("%w: refusing to dial another server than the cluster's own", ErrBlocked)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	found, err := g.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	for _, ip := range found {
		var c net.Conn
		if c, err = d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); err == nil {
			return c, nil
		}
	}
	return nil, err
}

// Transport returns a transport on which every connection is checked. It uses
// no proxy from the environment, which would connect without the check.
func (g Guard) Transport() *http.Transport {
	return &http.Transport{DialContext: g.Dial, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second, MaxIdleConnsPerHost: 8}
}

// hostPort returns the host and port an address calls.
func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80"}[u.Scheme]
		if port == "" {
			port = "443"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// serverURL reads the address of an API server, which must be https.
func serverURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return nil, errors.New("invalid server url")
	case u.Scheme != "https":
		return nil, errors.New("server url must be https")
	case u.Hostname() == "":
		return nil, errors.New("server url has no host")
	case u.User != nil:
		return nil, errors.New("server url has a user")
	}
	return u, nil
}
