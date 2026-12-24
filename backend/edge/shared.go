package edge

import (
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// shared is the virtual address of a high availability install. It follows the
// node that is in charge, so a browser on the address of a node goes there.
type shared struct {
	address string // empty when nothing is redirected
	origin  string
	dial    string
	exempt  map[string]bool
	lost    func() bool

	mu      sync.Mutex
	checked time.Time
	answers bool
}

func newShared(getenv func(string) string, lost func() bool) *shared {
	s := &shared{lost: lost, exempt: map[string]bool{"localhost": true, "127.0.0.1": true}}
	address := getenv("VIP")
	if getenv("HA_ENABLED") != "true" || getenv("HA_REDIRECT_DISABLED") == "true" || address == "" {
		return s
	}
	if strings.Contains(address, ":") && address[0] != '[' {
		address = "[" + address + "]"
	}
	s.address = address
	s.origin, s.dial = "http://"+address+":3000", net.JoinHostPort(strings.Trim(address, "[]"), "3000")
	if u, err := url.Parse(getenv("APP_URL")); err == nil && u.Scheme == "https" {
		port := u.Port()
		if s.origin = "https://" + address; port == "" || port == "443" {
			port = "443"
		} else {
			s.origin += ":" + port
		}
		s.dial = net.JoinHostPort(strings.Trim(address, "[]"), port)
	}
	// The public name of the install, and what an administrator adds, stay.
	if u, err := url.Parse(getenv("NEXTAUTH_URL")); err == nil && u.Hostname() != "" {
		s.exempt[strings.ToLower(u.Hostname())] = true
	}
	for name := range strings.SplitSeq(getenv("HA_REDIRECT_EXEMPT_HOSTS"), ",") {
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
			s.exempt[name] = true
		}
	}
	return s
}

var portAtEnd = regexp.MustCompile(`:\d+$`)

// redirect returns where a request goes instead, or "".
//
// The health checks, the certificate authority and the nodes themselves mean
// this very node. So does an administrator who enters the recovery key: while
// it is missing, no node holds the shared address.
func (s *shared) redirect(r *http.Request) string {
	if s.address == "" || s.lost() {
		return ""
	}
	host := strings.ToLower(portAtEnd.ReplaceAllString(r.Host, ""))
	if host == strings.ToLower(s.address) || s.exempt[host] || within(r.URL.EscapedPath(), "/api/health", "/api/v1/ha/", "/.well-known/acme-challenge/", "/api/acme/challenge/",
		"/ws/", "/api/internal/ws/", "/k8s-relay/", "/_next/static", "/_next/image", "/images/", "/favicon.ico") || !s.up() {
		return ""
	}
	return s.origin + target(r)
}

// up reports whether anything answers on the address. It asks once in five
// seconds, however many requests come.
func (s *shared) up() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.checked) < 5*time.Second {
		return s.answers
	}
	c, err := net.DialTimeout("tcp", s.dial, time.Second)
	if s.checked, s.answers = time.Now(), err == nil; err == nil {
		_ = c.Close()
	}
	return s.answers
}
