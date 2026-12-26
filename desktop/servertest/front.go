package servertest

import (
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// Front starts another way to a server, as a proxy before it. treat gets each
// request and passes it on, or lets something go wrong.
func Front(t testing.TB, server *httptest.Server, treat func(w http.ResponseWriter, r *http.Request, on http.Handler)) *httptest.Server {
	t.Helper()
	to, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(to)
	between := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // the server of a test on this computer
	proxy.Transport, proxy.ErrorLog = between, log.New(output(t), "", 0)
	out := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = to.Host
		treat(w, r, proxy)
	}))
	out.Config.ErrorLog = proxy.ErrorLog
	out.StartTLS()
	t.Cleanup(func() { out.CloseClientConnections(); out.Close(); between.CloseIdleConnections() })
	return out
}

// Lose passes a request on, and breaks the connection instead of answering.
func Lose(r *http.Request, on http.Handler) {
	on.ServeHTTP(httptest.NewRecorder(), r)
	panic(http.ErrAbortHandler)
}

// Shaky is a way to a server on which answers get lost, although the server did
// what it was asked.
type Shaky struct {
	*httptest.Server

	mu    sync.Mutex
	path  string
	times int
	page  bool
	sent  []string
}

// NewShaky starts one that loses nothing yet.
func NewShaky(t testing.TB, server *httptest.Server) *Shaky {
	t.Helper()
	v := &Shaky{}
	v.Server = Front(t, server, v.treat)
	return v
}

// Loses lets the next answers get lost of requests that make something at a path
// with this end. With page, a proxy says instead that it got no answer.
func (v *Shaky) Loses(path string, times int, page bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.path, v.times, v.page, v.sent = path, times, page, nil
}

// Sent returns what came to that path since then: the key of each request and
// its body, with a space between them.
func (v *Shaky) Sent() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.sent
}

func (v *Shaky) treat(w http.ResponseWriter, r *http.Request, on http.Handler) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	v.mu.Lock()
	lost, page := false, v.page
	if r.Method == http.MethodPost && v.path != "" && strings.HasSuffix(r.URL.Path, v.path) {
		v.sent = append(v.sent, r.Header.Get("Idempotency-Key")+" "+string(body))
		lost = v.times > 0
		v.times--
	}
	v.mu.Unlock()
	switch {
	case lost && page:
		on.ServeHTTP(httptest.NewRecorder(), r)
		w.WriteHeader(http.StatusGatewayTimeout)
		_, _ = io.WriteString(w, "<html>504 Gateway Time-out</html>")
	case lost:
		Lose(r, on)
	default:
		on.ServeHTTP(w, r)
	}
}
