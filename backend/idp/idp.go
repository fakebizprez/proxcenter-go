// Package idp reaches the identity providers that tenants set up themselves.
//
// This server calls the addresses a tenant administrator typed. Left open, they
// could point into the provider's network. So they must be https and public.
// That is checked when they are saved, and again on the address of every
// connection, because a name can later point somewhere else.
package idp

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Errors that say why an address is refused. They never tell what it resolved
// to.
var (
	ErrNotPublic = errors.New("The identity provider must be reachable over https on a public address")
	ErrProxied   = errors.New("An outbound proxy applies to this identity provider, so its addresses cannot be checked")
)

var notPublic = func() (out []netip.Prefix) {
	for _, s := range strings.Fields(`
		0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16
		198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4
		::/128 ::1/128 64:ff9b::/96 100::/64 2001:db8::/32 fc00::/7 fe80::/10 ff00::/8`) {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// Public reports whether an address is one of the internet.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	return ip.IsValid() && !slices.ContainsFunc(notPublic, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// Check returns nil when an address is https and every IP address of its host is
// public.
func Check(ctx context.Context, address string) error {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return ErrNotPublic
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		if !Public(ip) {
			return ErrNotPublic
		}
		return nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil || len(ips) == 0 || slices.ContainsFunc(ips, func(ip netip.Addr) bool { return !Public(ip) }) {
		return ErrNotPublic
	}
	return nil
}

// Discover reads the discovery document of an issuer. It follows no redirect
// and uses no proxy. The error is for the administrator, and says nothing about
// the network of this server.
func Discover(ctx context.Context, issuer string) (map[string]any, error) {
	d := net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
		at, err := netip.ParseAddrPort(address)
		if err != nil || !Public(at.Addr()) {
			return ErrNotPublic
		}
		return nil
	}}
	return discover(ctx, &http.Transport{DialContext: d.DialContext, ForceAttemptHTTP2: true, DisableKeepAlives: true}, issuer)
}

func discover(ctx context.Context, over http.RoundTripper, issuer string) (map[string]any, error) {
	unreadable := errors.New("The discovery document could not be read")
	u, err := url.Parse(strings.TrimSpace(issuer))
	if err != nil {
		return nil, ErrNotPublic
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	address := u.Scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/") + "/.well-known/openid-configuration"
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, unreadable
	}
	r.Header.Set("Accept", "application/json")
	client := http.Client{Transport: over, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirected") }}
	res, err := client.Do(r)
	if err != nil {
		return nil, unreadable
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return nil, fmt.Errorf("Discovery endpoint returned HTTP %d", res.StatusCode)
	}
	const longest = 1 << 20
	var doc map[string]any
	if json.NewDecoder(io.LimitReader(res.Body, longest)).Decode(&doc) != nil {
		return nil, unreadable
	}
	return doc, nil
}

var spaceOrComma = regexp.MustCompile(`[\s,]+`)

// Proxied reports whether calls to an address go through a proxy: the saved
// one, or else that of the environment. Both lists of exceptions count.
func Proxied(proxy, except, target string, getenv func(string) string) bool {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil {
		return false
	}
	env := func(name string) string {
		return strings.TrimSpace(cmp.Or(getenv(name), getenv(strings.ToLower(name))))
	}
	isProxy := func(s string) bool {
		p, err := url.Parse(s)
		return err == nil && (p.Scheme == "http" || p.Scheme == "https") && p.Host != ""
	}
	saved, _ := url.Parse(strings.TrimSpace(proxy))
	if !isProxy(strings.TrimSpace(proxy)) || saved.User != nil {
		fallback := env("HTTP_PROXY")
		if u.Scheme == "https" {
			fallback = cmp.Or(env("HTTPS_PROXY"), fallback)
		}
		if !isProxy(fallback) {
			return false
		}
	}
	exceptions := spaceOrComma.Split(strings.ToLower(except+","+env("NO_PROXY")), -1)
	return !slices.ContainsFunc(exceptions, func(e string) bool { return e != "" && matches(e, u) })
}

// matches reports whether an exception covers a host, as curl reads NO_PROXY: a
// name stands for its subdomains too, and may have a port.
func matches(exception string, u *url.URL) bool {
	if exception == "*" {
		return true
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443"}[u.Scheme]
		port = cmp.Or(port, "80")
	}
	if name, p, found := strings.Cut(exception, ":"); found && !strings.Contains(p, ":") && !strings.HasSuffix(exception, "]") && isDigits(p) {
		if p != port {
			return false
		}
		exception = name
	}
	exception = strings.TrimPrefix(strings.TrimPrefix(exception, "*"), ".")
	exception = strings.TrimSuffix(strings.TrimPrefix(exception, "["), "]")
	host := strings.ToLower(u.Hostname())
	return exception != "" && (host == exception || strings.HasSuffix(host, "."+exception))
}

func isDigits(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
}

// SecretAgain says why settings were not saved.
const SecretAgain = "The issuer or the token address changed: enter the client secret again"

// Moved reports whether a secret stored for one address would now go to
// another. A new address after none counts too.
func Moved(from, to string) bool { return to != "" && to != from }
