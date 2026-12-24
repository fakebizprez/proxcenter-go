package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
)

// Resolver asks name servers. The server of the system is a bad witness for a
// new record: it remembers for a while that there was none. So the servers of
// the zone are asked themselves, all of them.
type Resolver struct {
	// Dial replaces the network in a test.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Every and Longest are how often and how long to look.
	Every, Longest time.Duration
}

func (r Resolver) system() *net.Resolver { return &net.Resolver{PreferGo: true, Dial: r.Dial} }

// at returns a resolver that asks one server.
func (r Resolver) at(address string) *net.Resolver {
	dial := r.Dial
	if dial == nil {
		dial = new(net.Dialer).DialContext
	}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dial(ctx, network, net.JoinHostPort(address, "53"))
	}}
}

// target follows the aliases of a name, as the authority does.
func (r Resolver) target(ctx context.Context, name string) (string, error) {
	for range 8 {
		next, err := r.system().LookupCNAME(ctx, name+".")
		if next = strings.TrimSuffix(next, "."); err != nil || next == "" || strings.EqualFold(next, name) {
			return name, nil
		}
		name = next
	}
	return "", fmt.Errorf("CNAME chain too long from %s", name)
}

type nameServer struct{ host, address string }

// servers returns the name servers of the zone that holds a name.
func (r Resolver) servers(ctx context.Context, name string) []nameServer {
	for _, zone := range candidates(name) {
		found, err := r.system().LookupNS(ctx, zone+".")
		if err != nil {
			continue
		}
		var out []nameServer
		for _, ns := range found {
			if addresses, err := r.system().LookupHost(ctx, ns.Host); err == nil && len(addresses) > 0 {
				out = append(out, nameServer{strings.TrimSuffix(ns.Host, "."), addresses[0]})
			}
		}
		if out != nil {
			return out
		}
	}
	return nil
}

// wait returns when every name server of the zone shows value at name. It is
// false when none can be asked: an install behind a firewall can still order.
func (r Resolver) wait(ctx context.Context, name, value string) (bool, error) {
	if r.Every == 0 {
		r.Every, r.Longest = 10*time.Second, 10*time.Minute
	}
	target, err := r.target(ctx, name)
	if err != nil {
		return false, err
	}
	servers := r.servers(ctx, target)
	if len(servers) == 0 {
		return false, ctx.Err()
	}
	for until := time.Now().Add(r.Longest); ; {
		var lagging []string
		away := 0
		for _, s := range servers {
			once, cancel := context.WithTimeout(ctx, 10*time.Second)
			values, err := r.at(s.address).LookupTXT(once, target+".")
			cancel()
			var none *net.DNSError
			if err != nil && !(errors.As(err, &none) && none.IsNotFound) {
				away++
			}
			if !slices.Contains(values, value) {
				lagging = append(lagging, s.host)
			}
		}
		switch {
		case ctx.Err() != nil:
			return false, ctx.Err()
		case len(lagging) == 0:
			return true, nil
		case away == len(servers):
			return false, nil
		case time.Now().Add(r.Every).After(until):
			return false, fmt.Errorf("the TXT record %s is still missing on %s after %v min", target, strings.Join(lagging, ", "), r.Longest.Minutes())
		}
		if err := sleep(ctx, r.Every); err != nil {
			return false, err
		}
	}
}
