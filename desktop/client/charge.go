package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Server is one of the servers that share a database. One is in charge.
type Server struct {
	Name    string    `json:"name"`
	Address string    `json:"address"`
	Version string    `json:"version"`
	Started time.Time `json:"started"`
	Beat    time.Time `json:"beat"` // when it last showed that it lives
	Lives   bool      `json:"lives"`
	Leads   bool      `json:"leads"`
}

const servers = "/api/v1/servers"

// Servers lists the servers.
func (c *Client) Servers(ctx context.Context) ([]Server, error) {
	return read[[]Server](ctx, c, servers)
}

// HandOver asks a server that stands by to take over.
func (c *Client) HandOver(ctx context.Context, name string) error {
	_, err := Send[any](ctx, c, http.MethodPost, servers+"/"+url.PathEscape(name)+"/charge", nil)
	return err
}

// ForgetServer takes a server that is gone off the list.
func (c *Client) ForgetServer(ctx context.Context, name string) error {
	_, err := Send[any](ctx, c, http.MethodDelete, servers+"/"+url.PathEscape(name), nil)
	return err
}

// ServerAddresses returns where the servers are.
func (c *Client) ServerAddresses(ctx context.Context) ([]string, error) {
	return read[[]string](ctx, c, servers+"/addresses")
}

// Others tells the client where else the server in charge may be. Take them
// only from the server itself: the client signs in there with its session.
func (c *Client) Others(addresses []string) {
	c.moving.Lock()
	defer c.moving.Unlock()
	c.known = c.known[:1]
	for _, a := range addresses {
		u, err := url.Parse(a)
		if err != nil || u.Host == "" || u.User != nil || u.Scheme != "https" && (u.Scheme != "http" || c.known[0].Scheme == "https") {
			continue
		}
		at := &url.URL{Scheme: u.Scheme, Host: u.Host}
		if !slices.ContainsFunc(c.known, func(k *url.URL) bool { return *k == *at }) {
			c.known = append(c.known, at)
		}
	}
}

// standsBy is the code in the answer of a server that is not in charge.
const standsBy = "STANDBY"

// elsewhere reports whether a request can go to another server: this one did
// not take it, it changes nothing, or it has a key and so is done only once.
func (c *Client) elsewhere(res *http.Response, err error, q request) bool {
	if err == nil {
		if res.StatusCode != http.StatusServiceUnavailable {
			return false
		}
		raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		_ = res.Body.Close()
		res.Body = io.NopCloser(strings.NewReader(string(raw)))
		return strings.Contains(string(raw), `"code":"`+standsBy+`"`)
	}
	return !errors.As(err, new(*Untrusted)) && (unsent(err) || q.method == http.MethodGet || q.lost != nil)
}

// unsent reports whether a request surely did not reach a server.
func unsent(err error) bool {
	var dial *net.OpError
	return errors.As(err, &dial) && dial.Op == "dial" || errors.As(err, new(*Untrusted))
}

// rewind makes a request ready to be sent again.
func (q request) rewind() bool {
	if q.body == nil {
		return true
	}
	s, ok := q.body.(io.Seeker)
	if !ok {
		return false
	}
	_, err := s.Seek(0, io.SeekStart)
	return err == nil
}

const (
	lookTime  = 5 * time.Second
	lookAgain = 3 * time.Second // a server needs a moment to take over
)

// move finds the server in charge when the one at an address is not.
func (c *Client) move(ctx context.Context, from *url.URL) bool {
	c.moving.Lock()
	defer c.moving.Unlock()
	if *c.base.Load() != *from { // another request was faster
		return true
	}
	if len(c.known) == 1 && *c.known[0] == *from {
		return false
	}
	for round := range 2 {
		if round > 0 {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(lookAgain):
			}
		}
		for _, at := range c.known {
			if (*at != *from || round > 0) && c.leads(ctx, at) {
				if *at != *from {
					c.restore(at, c.jar.Cookies(from))
					c.base.Store(at)
				}
				return true
			}
		}
	}
	return false
}

func (c *Client) leads(ctx context.Context, at *url.URL) bool {
	ctx, cancel := context.WithTimeout(ctx, lookTime)
	defer cancel()
	res, err := c.send(ctx, at, request{method: http.MethodGet, path: "/api/health", accept: "application/json"})
	if err != nil {
		return false
	}
	_ = res.Body.Close()
	return res.StatusCode == http.StatusOK
}

// lanes keeps a transport for each server, because each checks the certificate
// for its own name.
type lanes struct {
	fingerprint string
	mu          sync.Mutex
	to          map[string]*http.Transport
}

func (l *lanes) RoundTrip(r *http.Request) (*http.Response, error) {
	l.mu.Lock()
	t := l.to[r.URL.Host]
	if t == nil {
		t = http.DefaultTransport.(*http.Transport).Clone()
		t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		t.TLSClientConfig = trusting(r.URL.Hostname(), l.fingerprint)
		l.to[r.URL.Host] = t
	}
	l.mu.Unlock()
	return t.RoundTrip(r)
}
