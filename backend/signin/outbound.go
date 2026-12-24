package signin

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// proxySettings is the proxy saved for calls to an identity provider. An empty
// address means the one of the environment.
type proxySettings struct{ url, user, password, bypass string }

// proxyRoute is a proxy in use.
type proxyRoute struct {
	url    *url.URL // with its credentials: never log it
	shown  string
	source string // settings or environment
}

func setting(getenv func(string) string, name string) string {
	return strings.TrimSpace(cmp.Or(getenv(name), getenv(strings.ToLower(name))))
}

func parseHTTP(s string) (*url.URL, bool) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" {
		return nil, false
	}
	return u, true
}

// shownAddress is scheme, host and port, without a port that says nothing.
func shownAddress(u *url.URL) string {
	host := strings.ToLower(u.Host)
	if u.Scheme == "http" {
		host = strings.TrimSuffix(host, ":80")
	} else {
		host = strings.TrimSuffix(host, ":443")
	}
	return u.Scheme + "://" + host
}

// checkProxy returns the address of a proxy as it is saved, or what is wrong.
func checkProxy(typed string) (address, problem string) {
	u, err := url.Parse(strings.TrimSpace(typed))
	switch {
	case err != nil || u.Scheme == "":
		return "", "Invalid proxy URL: expected http://host:port"
	case u.Scheme != "http" && u.Scheme != "https":
		return "", "Invalid proxy URL: only http:// and https:// proxies are supported"
	case u.Hostname() == "":
		return "", "Invalid proxy URL: expected http://host:port"
	case u.User != nil:
		return "", "Put the proxy credentials in the username and password fields, not in the URL"
	}
	return shownAddress(u), ""
}

// environmentProxy is the proxy of the environment as the settings show it.
func environmentProxy(getenv func(string) string) *string {
	u, ok := parseHTTP(cmp.Or(setting(getenv, "HTTPS_PROXY"), setting(getenv, "HTTP_PROXY")))
	if !ok {
		return nil
	}
	s := shownAddress(u)
	return &s
}

// proxyFor returns the proxy for an address, or nil for a direct connection.
func proxyFor(s proxySettings, target *url.URL, getenv func(string) string) *proxyRoute {
	var route *proxyRoute
	if address, problem := checkProxy(s.url); s.url != "" && problem == "" {
		u, _ := url.Parse(address)
		if s.user != "" {
			u.User = url.User(s.user)
			if s.password != "" {
				u.User = url.UserPassword(s.user, s.password)
			}
		}
		route = &proxyRoute{u, address, "settings"}
	} else {
		from := setting(getenv, "HTTP_PROXY")
		if target.Scheme == "https" {
			from = cmp.Or(setting(getenv, "HTTPS_PROXY"), from)
		}
		u, ok := parseHTTP(from)
		if !ok {
			return nil
		}
		route = &proxyRoute{u, shownAddress(u), "environment"}
	}
	if bypassed(target, s.bypass+","+setting(getenv, "NO_PROXY")) {
		return nil
	}
	return route
}

var portAtEnd = regexp.MustCompile(`^([^:]*):(\d+)$`)

// bypassed reports whether a host is on a list such as NO_PROXY holds. An entry
// also covers the names below it.
func bypassed(target *url.URL, list string) bool {
	host, port := strings.ToLower(target.Hostname()), target.Port()
	if port == "" {
		port = map[string]string{"https": "443"}[target.Scheme]
		port = cmp.Or(port, "80")
	}
	for _, entry := range strings.FieldsFunc(strings.ToLower(list), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' }) {
		if entry == "*" {
			return true
		}
		if m := portAtEnd.FindStringSubmatch(entry); m != nil {
			if m[2] != port {
				continue
			}
			entry = m[1]
		}
		entry = strings.Trim(strings.TrimPrefix(strings.TrimPrefix(entry, "*"), "."), "[]")
		if entry != "" && (host == entry || strings.HasSuffix(host, "."+entry)) {
			return true
		}
	}
	return false
}

const (
	notPublic     = "The identity provider must be reachable over https on a public address"
	proxyInTheWay = "An outbound proxy applies to this identity provider, so its addresses cannot be checked"
)

// refusedAddress is the error for an address a tenant may not make this server
// call. Its text is for the user.
type refusedAddress string

func (e refusedAddress) Error() string { return string(e) }

var private = func() (list []netip.Prefix) {
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
		"192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		list = append(list, netip.MustParsePrefix(s))
	}
	return list
}()

// public reports whether an address is one of the Internet: not of this host,
// the local network, a cloud's metadata service or anything reserved.
func public(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() {
		return false
	}
	for _, p := range private {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// lookUp returns the addresses of a host, which must all be public.
func lookUp(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !public(ip) {
			return nil, refusedAddress(notPublic)
		}
		return []netip.Addr{ip}, nil
	}
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for _, ip := range found {
		if !public(ip) {
			return nil, refusedAddress(notPublic)
		}
	}
	if len(found) == 0 {
		return nil, refusedAddress(notPublic)
	}
	return found, nil
}

// checkPublic refuses an address that is not https or not public.
func checkPublic(ctx context.Context, address string) error {
	u, ok := parseHTTP(address)
	if !ok || u.Scheme != "https" {
		return refusedAddress(notPublic)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := lookUp(ctx, u.Hostname()); err != nil {
		return refusedAddress(notPublic)
	}
	return nil
}

// dialPublic connects to a host after checking the very addresses it uses, so
// that a name cannot change its address in between.
func dialPublic(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	found, err := lookUp(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range found {
		var conn net.Conn
		if conn, err = new(net.Dialer).DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); err == nil {
			return conn, nil
		}
	}
	return nil, err
}

// proxyStatus is the answer of a proxy that does not connect.
type proxyStatus int

func (e proxyStatus) Error() string { return fmt.Sprintf("the proxy answered %d", int(e)) }

// moreRoots adds the certificates of NODE_EXTRA_CA_CERTS, which Node trusts.
var moreRoots = sync.OnceValue(func() *x509.CertPool {
	file := os.Getenv("NODE_EXTRA_CA_CERTS")
	if file == "" {
		return nil
	}
	pem, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM(pem)
	return pool
})

// call sends one request to an identity provider and reads the answer. A strict
// connection only reaches public addresses, and never through a proxy. Without
// follow, a redirect is the answer.
func call(ctx context.Context, r *http.Request, s proxySettings, strict, follow bool, getenv func(string) string) (status int, body []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: moreRoots()}, ForceAttemptHTTP2: true, DisableKeepAlives: true}
	if strict {
		if r.URL.Scheme != "https" {
			return 0, nil, refusedAddress(notPublic)
		}
		if proxyFor(s, r.URL, getenv) != nil {
			return 0, nil, refusedAddress(proxyInTheWay)
		}
		t.DialContext = dialPublic
	} else {
		t.Proxy = func(r *http.Request) (*url.URL, error) {
			if route := proxyFor(s, r.URL, getenv); route != nil {
				return route.url, nil
			}
			return nil, nil
		}
		t.OnProxyConnectResponse = func(_ context.Context, _ *url.URL, _ *http.Request, answer *http.Response) error {
			if answer.StatusCode != http.StatusOK {
				return proxyStatus(answer.StatusCode)
			}
			return nil
		}
	}
	client := http.Client{Transport: t}
	if !follow {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	answer, err := client.Do(r.WithContext(ctx))
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = answer.Body.Close() }()
	const most = 4 << 20
	body, err = io.ReadAll(io.LimitReader(answer.Body, most+1))
	if err == nil && len(body) > most {
		err = errors.New("the answer is too long")
	}
	return answer.StatusCode, body, err
}

// failure says in words why a call to an identity provider did not work.
type failure struct {
	code, message string
	host          *string
	status        *int
}

func describe(err error, target *url.URL, route *proxyRoute) failure {
	host, through := target.Host, ""
	at := host
	if route != nil {
		at, through = strings.SplitN(route.shown, "://", 2)[1], " through the proxy "+route.shown
	}
	var (
		refused proxyStatus
		dns     *net.DNSError
		number  syscall.Errno
		timeout interface{ Timeout() bool }
	)
	if errors.As(err, &refused) {
		n := int(refused)
		if n == http.StatusProxyAuthRequired {
			return failure{"proxy_auth", fmt.Sprintf("The proxy %s asks for authentication (HTTP 407): check the proxy username and password", route.shown), &at, &n}
		}
		return failure{"proxy_refused", fmt.Sprintf("The proxy %s refused the connection to %s (HTTP %d)", route.shown, host, n), &at, &n}
	}
	if errors.As(err, &dns) && !dns.IsTimeout {
		message := fmt.Sprintf("Cannot resolve %s from the ProxCenter server", dns.Name)
		if route == nil {
			message += ". If this server reaches the Internet through an HTTP proxy, set it under Outbound proxy"
		}
		return failure{"dns", message, &dns.Name, nil}
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return failure{"timeout", fmt.Sprintf("No answer from %s%s in time", host, through), &host, nil}
	}
	if code := certificateProblem(err); code != "" {
		return failure{"tls", fmt.Sprintf("The TLS certificate of %s is not trusted by the ProxCenter server (%s)", host, code), &host, nil}
	}
	if errors.As(err, &number) {
		if name := errnoNames[number]; name != "" {
			return failure{"unreachable", fmt.Sprintf("Cannot connect to %s (%s)", at, name), &at, nil}
		}
	}
	return failure{"other", "The identity provider did not give a usable answer", &host, nil}
}

var errnoNames = map[syscall.Errno]string{
	syscall.ECONNREFUSED: "ECONNREFUSED", syscall.ECONNRESET: "ECONNRESET", syscall.EHOSTUNREACH: "EHOSTUNREACH",
	syscall.ENETUNREACH: "ENETUNREACH", syscall.ETIMEDOUT: "ETIMEDOUT", syscall.EPIPE: "EPIPE",
}

// certificateProblem names a certificate error the way Node does.
func certificateProblem(err error) string {
	var (
		unknown x509.UnknownAuthorityError
		name    x509.HostnameError
		other   x509.CertificateInvalidError
	)
	switch {
	case errors.As(err, &unknown):
		if c := unknown.Cert; c != nil && c.Issuer.String() == c.Subject.String() {
			return "DEPTH_ZERO_SELF_SIGNED_CERT"
		}
		return "UNABLE_TO_VERIFY_LEAF_SIGNATURE"
	case errors.As(err, &name):
		return "ERR_TLS_CERT_ALTNAME_INVALID"
	case errors.As(err, &other):
		if other.Reason == x509.Expired {
			if other.Cert != nil && time.Now().Before(other.Cert.NotBefore) {
				return "CERT_NOT_YET_VALID"
			}
			return "CERT_HAS_EXPIRED"
		}
		return "UNABLE_TO_VERIFY_LEAF_SIGNATURE"
	}
	return ""
}

// EnvironmentProxy returns the proxy of the environment, for the Proxy field of
// an http.Transport.
func EnvironmentProxy(getenv func(string) string) func(*http.Request) (*url.URL, error) {
	return func(r *http.Request) (*url.URL, error) {
		if route := proxyFor(proxySettings{}, r.URL, getenv); route != nil {
			return route.url, nil
		}
		return nil, nil
	}
}
