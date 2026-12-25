package k8s

import (
	"fmt"
	"net/http"
)

// Address returns the URL of the API server, for another library that sends its
// requests through RoundTrip.
func (c *Client) Address() string { return c.base.String() }

// RoundTrip sends a request of another library as this client: over connections
// with the same checks, to no other server, and as the same user.
func (c *Client) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || hostPort(r.URL) != hostPort(c.base) {
		return nil, fmt.Errorf("%w: refusing to call another server than the cluster's own", ErrBlocked)
	}
	own := r.Clone(r.Context())
	for name := range own.Header {
		if name == "Authorization" || len(name) >= 11 && name[:11] == "Impersonate" {
			own.Header.Del(name)
		}
	}
	for name, v := range c.header() {
		own.Header[name] = v
	}
	return c.http.Transport.RoundTrip(own)
}
