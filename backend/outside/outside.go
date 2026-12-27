// Package outside calls servers on the internet, such as a catalogue of charts
// or the releases of a program. It follows HTTPS_PROXY and NO_PROXY, and never
// calls a private, loopback or link-local address, wherever a name or a redirect
// leads.
package outside

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// ThroughProxy follows HTTPS_PROXY and NO_PROXY as Node reads them.
func ThroughProxy(getenv func(string) string) func(*http.Request) (*url.URL, error) {
	first := func(names ...string) string {
		for _, name := range names {
			if v := getenv(name); v != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	proxy, except := first("HTTPS_PROXY", "https_proxy"), first("NO_PROXY", "no_proxy")
	return func(r *http.Request) (*url.URL, error) {
		host := strings.ToLower(r.URL.Hostname())
		for entry := range strings.SplitSeq(strings.ToLower(except), ",") {
			if entry = strings.TrimPrefix(strings.TrimSpace(entry), "."); entry != "" && (entry == "*" || host == entry || strings.HasSuffix(host, "."+entry)) {
				return nil, nil
			}
		}
		if proxy == "" {
			return nil, nil
		}
		return url.Parse(proxy)
	}
}

// Web is the way of a server to the internet.
type Web struct{ http.RoundTripper }

// Of returns the one of a server. A test puts its own RoundTripper there.
func Of(k *api.Kit) *Web {
	return api.Shared(k, func() *Web { return &Web{newWay(k.Getenv)} })
}

// way chooses for each request, also for one that follows a redirect.
type way struct {
	proxy           func(*http.Request) (*url.URL, error)
	direct, through *http.Transport
}

func newWay(getenv func(string) string) *way {
	proxy := ThroughProxy(getenv)
	return &way{proxy: proxy, direct: k8s.Guard{Also: inside}.Transport(),
		through: &http.Transport{Proxy: proxy, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second}}
}

// inside reports whether an address is not one of the internet.
func inside(ip netip.Addr) bool { return ip.IsPrivate() || !ip.IsGlobalUnicast() }

// Public reports whether an address is one of the internet, for who dials it
// without HTTP.
func Public(ip netip.Addr) bool {
	_, err := k8s.Guard{Also: inside}.Resolve(context.Background(), ip.String())
	return err == nil
}

var errNotHTTPS = errors.New("the address does not start with https")

func (w *way) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		return nil, errNotHTTPS
	}
	proxy, err := w.proxy(r)
	if err != nil {
		return nil, fmt.Errorf("the proxy in HTTPS_PROXY has no valid address: %w", err)
	}
	if proxy == nil {
		return w.direct.RoundTrip(r)
	}
	// The proxy makes the connection, so this can only refuse what this server
	// knows. A name it does not know is for the proxy.
	host := r.URL.Hostname()
	found, err := net.DefaultResolver.LookupNetIP(r.Context(), "ip", host)
	if ip, bad := netip.ParseAddr(host); bad == nil {
		found, err = []netip.Addr{ip}, nil
	}
	for _, ip := range found {
		if ip = ip.Unmap(); err == nil && (k8s.Blocked(ip) || inside(ip)) {
			return nil, fmt.Errorf("%w: %s is not on the internet", k8s.ErrBlocked, host)
		}
	}
	return w.through.RoundTrip(r)
}

// StatusError is an answer that is not a success.
type StatusError struct {
	Host   string
	Status int
}

func (e *StatusError) Error() string { return fmt.Sprintf("%s answered %d", e.Host, e.Status) }

// ErrTooLarge says that an answer has more than its limit.
var ErrTooLarge = errors.New("the answer is too large")

// Get reads an address, up to a limit of bytes.
func (w *Web) Get(ctx context.Context, address string, header http.Header, limit int64) ([]byte, http.Header, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, nil, err
	}
	for name, v := range header {
		r.Header[name] = v
	}
	r.Header.Set("User-Agent", "proxcenter")
	client := &http.Client{Transport: w, Timeout: 5 * time.Minute, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if len(via) > 5 {
			return errors.New("too many redirects")
		}
		if next.URL.Host != via[0].URL.Host {
			next.Header.Del("Authorization")
		}
		return nil
	}}
	res, err := client.Do(r)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, res.Header, &StatusError{r.URL.Host, res.StatusCode}
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err == nil && int64(len(raw)) > limit {
		err = ErrTooLarge
	}
	return raw, res.Header, err
}
