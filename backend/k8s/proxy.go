package k8s

import (
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

// Proxy passes a request on to the API server, with the credential and the
// identity of the client, and streams the answer back. It also carries upgraded
// connections, such as an exec. path is the one to call, as it is sent, and the
// caller has checked it. Everything goes on until the context of r ends.
func (c *Client) Proxy(w http.ResponseWriter, r *http.Request, path string, answer func(*http.Response) error, fail func(http.ResponseWriter)) {
	p := httputil.ReverseProxy{
		Transport:      c.http.Transport,
		FlushInterval:  -1,
		ModifyResponse: answer,
		ErrorHandler:   func(w http.ResponseWriter, _ *http.Request, _ error) { fail(w) },
		Rewrite: func(p *httputil.ProxyRequest) {
			raw := strings.TrimRight(c.base.EscapedPath(), "/") + path
			clear, err := url.PathUnescape(raw)
			if err != nil {
				clear = raw
			}
			p.Out.URL = &url.URL{Scheme: c.base.Scheme, Host: c.base.Host, Path: clear, RawPath: raw, RawQuery: p.In.URL.RawQuery}
			p.Out.Host = c.base.Host
			for name := range p.Out.Header {
				if ownHeader(name) {
					delete(p.Out.Header, name)
				}
			}
			for name, values := range c.header() {
				p.Out.Header[name] = values
			}
		},
	}
	p.ServeHTTP(w, r)
}

// ownHeader reports whether a header would name who is calling, or give the
// cluster what belongs to ProxCenter.
func ownHeader(name string) bool {
	name = strings.ToLower(name)
	switch name {
	case "authorization", "proxy-authorization", "cookie", "x-api-key", "forwarded", "x-real-ip", "x-tenant-id":
		return true
	}
	for _, prefix := range []string{"impersonate-", "x-remote-", "x-forwarded-", "x-actor-", "x-pxc-"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
