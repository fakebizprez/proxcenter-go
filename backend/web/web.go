// Package web holds what every route Go serves has in common: the checks that
// run before it, and the form of an answer.
package web

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// MaxBody is the largest request body accepted.
const MaxBody = 100 << 20

// Error is the body of an answer that reports a failure.
type Error struct {
	Error string `json:"error"`
}

// JSON writes an answer.
func JSON(w http.ResponseWriter, status int, body any) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(body); err != nil {
		slog.Error("cannot encode an answer", "error", err)
		b.Reset()
		b.WriteString(`{"error":"Server error"}`)
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(bytes.TrimSuffix(b.Bytes(), []byte("\n")))
}

// Fail writes an answer that reports a failure.
func Fail(w http.ResponseWriter, status int, message string) { JSON(w, status, Error{message}) }

// ServerError logs err and answers without its text, which can hold internals.
func ServerError(w http.ResponseWriter, r *http.Request, log *slog.Logger, err error) {
	log.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	Fail(w, http.StatusInternalServerError, "Server error")
}

// Protect sets the security headers, and refuses oversized bodies and writes
// that a page of another site started. exempt, when not nil, names requests a
// browser cannot send for another site. ownURLs are the public addresses of
// this server.
func Protect(next http.Handler, log *slog.Logger, exempt func(*http.Request) bool, ownURLs ...string) http.Handler {
	own := origins(ownURLs)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")

		if r.ContentLength > MaxBody {
			Fail(w, http.StatusRequestEntityTooLarge, "Request body too large")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
		if foreignWrite(r, own) && (exempt == nil || !exempt(r)) {
			log.Warn("write from another origin refused", "method", r.Method, "path", r.URL.Path, "origin", r.Header.Get("Origin"), "sec-fetch-site", r.Header.Get("Sec-Fetch-Site"))
			JSON(w, http.StatusForbidden, struct {
				Error string `json:"error"`
				Code  string `json:"code"`
			}{"Cross-origin request refused", "CROSS_ORIGIN_REQUEST"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func foreignWrite(r *http.Request, own []string) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	// Repeated headers count as one list, as in Node.
	if site := strings.ToLower(strings.TrimSpace(strings.Join(r.Header.Values("Sec-Fetch-Site"), ", "))); site != "" {
		return site != "same-origin" && site != "none"
	}
	sent := strings.Join(r.Header.Values("Origin"), ", ")
	if sent == "" {
		return false // not a browser
	}
	return !ownOrigin(r, sent, own, origin.matches)
}

func ownOrigin(r *http.Request, sent string, own []string, matches func(origin, string) bool) bool {
	o, ok := parseOrigin(sent)
	if !ok {
		return false
	}
	hosts := append([]string{r.Host}, strings.Split(strings.Join(r.Header.Values("X-Forwarded-Host"), ","), ",")...)
	return slices.Contains(own, o.String()) || slices.ContainsFunc(hosts, func(host string) bool { return matches(o, host) })
}

// ForeignSocket reports whether a page of another site asks for a WebSocket. A
// browser sends the session cookie along whatever the page is, and has no
// other protection for them. The rules are those for a write, but a Host
// header without a port matches any port of its name.
func ForeignSocket(r *http.Request, ownURLs ...string) bool {
	sent := strings.Join(r.Header.Values("Origin"), ", ")
	if sent == "" {
		return false // not a browser
	}
	if site := strings.ToLower(strings.TrimSpace(strings.Join(r.Header.Values("Sec-Fetch-Site"), ", "))); site != "" {
		return site != "same-origin" && site != "none"
	}
	return !ownOrigin(r, sent, origins(ownURLs), func(o origin, host string) bool {
		m := hostHeader.FindStringSubmatch(strings.TrimSpace(host))
		return o.matches(host) || m != nil && m[3] == "" && strings.EqualFold(m[1]+m[2], o.host)
	})
}

// ForeignOrigin reports whether a request says that it comes from a page that is
// not on one of ownURLs. It does not compare with the Host header: a page whose
// name was turned to our address has that name in both.
func ForeignOrigin(r *http.Request, ownURLs ...string) bool {
	sent := r.Header.Values("Origin")
	if len(sent) == 0 {
		return false // not a browser
	}
	o, ok := parseOrigin(strings.Join(sent, ", "))
	return !ok || !slices.Contains(origins(ownURLs), o.String())
}

// FromOwnPage reports whether a link or a form on a page of this server led to a
// request. A browser leaves out Sec-Fetch-Site over plain HTTP. Then the page has to
// be in Referer, which the page of another site cannot write as it likes.
func FromOwnPage(r *http.Request, ownURLs ...string) bool {
	if site := strings.Join(r.Header.Values("Sec-Fetch-Site"), ", "); site != "" {
		return site == "same-origin"
	}
	return ownOrigin(r, r.Referer(), origins(ownURLs), origin.matches)
}

func origins(urls []string) []string {
	var out []string
	for _, u := range urls {
		if o, ok := parseOrigin(u); ok {
			out = append(out, o.String())
		}
	}
	return out
}

// origin is an http or https origin in one form: lower case, with its port.
type origin struct{ scheme, host, port string }

func (o origin) String() string { return o.scheme + "://" + o.host + ":" + o.port }

func (o origin) defaultPort() string {
	if o.scheme == "https" {
		return "443"
	}
	return "80"
}

func parseOrigin(s string) (origin, bool) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Hostname() == "" {
		return origin{}, false
	}
	o := origin{strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()}
	if o.scheme != "http" && o.scheme != "https" {
		return origin{}, false
	}
	if o.port == "" {
		o.port = o.defaultPort()
	}
	n, err := strconv.Atoi(o.port)
	if err != nil || n > 65535 {
		return origin{}, false
	}
	o.port = strconv.Itoa(n)
	return o, true
}

var hostHeader = regexp.MustCompile(`(?i)^(?:\[([0-9a-f:.]+)\]|([^\s:/\[\]@]+))(?::(\d{1,5}))?$`)

// matches compares with a Host header. A header without a port says nothing
// about the scheme, so it matches only an origin on its default port.
func (o origin) matches(header string) bool {
	m := hostHeader.FindStringSubmatch(strings.TrimSpace(header))
	if m == nil || !strings.EqualFold(m[1]+m[2], o.host) {
		return false
	}
	if m[3] == "" {
		return o.port == o.defaultPort()
	}
	n, _ := strconv.Atoi(m[3])
	return strconv.Itoa(n) == o.port
}
