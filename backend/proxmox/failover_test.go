package proxmox

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// cluster is two nodes, 10.0.0.1 (the usual one) and 10.0.0.2, whose
// addresses lead to local servers. A node without a server refuses.
type cluster struct {
	*Client
	conn Connection

	mu    sync.Mutex
	nodes map[string]string // address to local address
	hits  map[string][]string
}

func newCluster(t *testing.T) *cluster {
	k := &cluster{Client: newClient(), nodes: map[string]string{}, hits: map[string][]string{}}
	k.timeouts.PVE = 300 * time.Millisecond
	k.conn = Connection{ID: "c1", BaseURL: "http://10.0.0.1:8006", Token: token}
	k.nodeIPs = func(context.Context, string) ([]string, error) { return []string{"10.0.0.1", "10.0.0.2"}, nil }
	tr := newTransport(transportKey{})
	tr.DisableKeepAlives = true
	tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		k.mu.Lock()
		to := k.nodes[strings.TrimSuffix(addr, ":8006")]
		k.mu.Unlock()
		if to == "" {
			return nil, networkError(&net.OpError{Op: "dial", Addr: &net.TCPAddr{IP: net.ParseIP(strings.TrimSuffix(addr, ":8006")), Port: 8006}, Err: syscall.ECONNREFUSED})
		}
		return dial(ctx, to, nil)
	}
	k.transports[transportKey{}] = tr
	return k
}

func ok(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"data":"ok"}`) }

func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", code) }
}

func reset(w http.ResponseWriter, _ *http.Request) {
	c, _, _ := w.(http.Hijacker).Hijack()
	_ = c.(*net.TCPConn).SetLinger(0)
	_ = c.Close()
}

func stuck(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

// aliveBut answers the probe and does h for the rest.
func aliveBut(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api2/json/version" {
			ok(w, r)
			return
		}
		h(w, r)
	}
}

func (k *cluster) up(t *testing.T, ip string, h http.HandlerFunc) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		k.mu.Lock()
		k.hits[ip] = append(k.hits[ip], r.Method+" "+strings.TrimPrefix(r.URL.Path, "/api2/json"))
		k.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(func() { s.CloseClientConnections(); s.Close() })
	k.mu.Lock()
	defer k.mu.Unlock()
	k.nodes[ip] = s.Listener.Addr().String()
}

func (k *cluster) call(method, path string) (served string, err error) {
	_, err = k.PVE(context.Background(), k.conn, Request{Method: method, Path: path, Answered: func(s string) { served = s }})
	return served, err
}

func (k *cluster) wantHits(t *testing.T, ip string, want ...string) {
	t.Helper()
	k.mu.Lock()
	defer k.mu.Unlock()
	if !slices.Equal(k.hits[ip], want) {
		t.Errorf("%s got %q, want %q", ip, k.hits[ip], want)
	}
	k.hits[ip] = nil
}

func (k *cluster) forget() {
	k.mu.Lock()
	defer k.mu.Unlock()
	clear(k.hits)
}

func (k *cluster) failures() (n int) {
	k.with("c1", func(s *circuit) { n = s.failures })
	return n
}

// moved puts the cluster on its second node.
func (k *cluster) moved(t *testing.T) *fallback {
	t.Helper()
	k.with("c1", func(s *circuit) { s.failures = 1 })
	if served, err := k.call("GET", "/nodes"); err != nil || served != second {
		t.Fatalf("not moved: %q, %v", served, err)
	}
	k.forget()
	return k.Client.fallback("c1")
}

// due makes the next request probe the usual node.
func (k *cluster) due(f *fallback, good int) {
	k.with("c1", func(*circuit) { f.checked, f.good = time.Now().Add(-time.Hour), good })
}

const first, second = "http://10.0.0.1:8006", "http://10.0.0.2:8006"

func TestPeerServesBelowThreshold(t *testing.T) {
	k := newCluster(t)
	k.up(t, "10.0.0.2", ok)
	served, err := k.call("POST", "/nodes/pve2/qemu/100/vncproxy")
	if err != nil || served != second || k.failures() != 1 || k.Client.fallback("c1") != nil {
		t.Errorf("served by %q, %v, %d failures", served, err, k.failures())
	}
	k.wantHits(t, "10.0.0.2", "GET /version", "POST /nodes/pve2/qemu/100/vncproxy")

	// The second failure moves the connection, and the change goes out once.
	if _, err := k.call("POST", "/x"); err != nil {
		t.Error(err)
	}
	k.wantHits(t, "10.0.0.2", "GET /version", "POST /x")
	if f := k.Client.fallback("c1"); f == nil || f.url != second {
		t.Errorf("fallback is %+v", f)
	}
	// From then on requests go straight there.
	if _, err := k.call("POST", "/y"); err != nil {
		t.Error(err)
	}
	k.wantHits(t, "10.0.0.2", "POST /y")
}

func TestNoOtherNode(t *testing.T) {
	k := newCluster(t)
	const refused = "connect ECONNREFUSED 10.0.0.1:8006"
	if _, err := k.call("GET", "/x"); err == nil || err.Error() != refused || k.failures() != 1 {
		t.Errorf("%v, %d failures", err, k.failures())
	}
	const all = "PVE connection c1: all cluster nodes unreachable (tried 2 nodes). Original error: " + refused
	if _, err := k.call("GET", "/x"); err == nil || err.Error() != all {
		t.Errorf("%v, want %s", err, all)
	}

	alone := newCluster(t)
	alone.nodeIPs = func(context.Context, string) ([]string, error) { return []string{"10.0.0.1"}, nil }
	unknown := newCluster(t)
	unknown.nodeIPs = func(context.Context, string) ([]string, error) { return nil, errors.New("no database") }
	for _, k := range []*cluster{alone, unknown} {
		for range 3 {
			if _, err := k.call("GET", "/x"); err == nil || err.Error() != refused || k.failures() != 0 {
				t.Errorf("%v, %d failures", err, k.failures())
			}
		}
	}

	for name, change := range map[string]func(*Connection){
		"behind a proxy": func(c *Connection) { c.BehindProxy = true },
		"without an id":  func(c *Connection) { c.ID = "" },
	} {
		k := newCluster(t)
		k.up(t, "10.0.0.2", ok)
		change(&k.conn)
		for range 3 {
			if _, err := k.call("GET", "/x"); err == nil {
				t.Errorf("%s: another node served the request", name)
			}
		}
		k.wantHits(t, "10.0.0.2")
	}
}

// What counts as a dead node, and what never does.
func TestEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, method string
		node         http.HandlerFunc
		request      Request
		counts       int
	}{
		{"an answer that refuses", "GET", status(500), Request{}, 0},
		{"a slow read", "GET", stuck, Request{}, 1},
		{"a slow read with exactly the usual time", "GET", stuck, Request{Timeout: 300 * time.Millisecond}, 1},
		{"a slow read with more time", "GET", stuck, Request{Timeout: 301 * time.Millisecond}, 0},
		{"a slow POST", "POST", stuck, Request{}, 0},
		{"a slow PUT", "PUT", stuck, Request{}, 0},
		{"a slow DELETE", "DELETE", stuck, Request{}, 0},
		{"a reset change", "POST", reset, Request{}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := newCluster(t)
			k.up(t, "10.0.0.1", tc.node)
			k.up(t, "10.0.0.2", ok)
			tc.request.Method, tc.request.Path = tc.method, "/x"
			if _, err := k.PVE(t.Context(), k.conn, tc.request); err == nil {
				t.Error("no error")
			}
			if k.failures() != tc.counts {
				t.Errorf("%d failures, want %d", k.failures(), tc.counts)
			}
			k.wantHits(t, "10.0.0.2")
		})
	}
}

// Node repeats the change on another node in all but the first of these.
func TestChangeIsNeverRepeated(t *testing.T) {
	k := newCluster(t)
	k.up(t, "10.0.0.1", reset)
	k.up(t, "10.0.0.2", ok)
	for range 3 {
		k.with("c1", func(s *circuit) { s.fallback = nil })
		var e *ConnError
		if _, err := k.call("POST", "/x"); !errors.As(err, &e) || !e.Sent || err.Error() != "read ECONNRESET" {
			t.Fatalf("error %v", err)
		}
		// The search still runs, for the requests to come.
		for wait := true; wait; time.Sleep(time.Millisecond) {
			k.with("c1", func(s *circuit) { wait = s.scan != nil })
		}
	}
	k.mu.Lock()
	if n := slices.Index(k.hits["10.0.0.2"], "POST /x"); n >= 0 {
		t.Error("the change was sent to a second node")
	}
	k.mu.Unlock()
	if k.Client.fallback("c1") == nil {
		t.Error("the connection did not move")
	}

	// The same from a fallback that breaks.
	k = newCluster(t)
	k.up(t, "10.0.0.2", ok)
	k.nodeIPs = func(context.Context, string) ([]string, error) {
		return []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}, nil
	}
	k.moved(t)
	k.up(t, "10.0.0.2", reset)
	k.up(t, "10.0.0.3", ok)
	if _, err := k.call("POST", "/x"); err == nil {
		t.Error("no error")
	}
	k.wantHits(t, "10.0.0.2", "POST /x")
	k.wantHits(t, "10.0.0.3")
	// A read may move on.
	k.with("c1", func(s *circuit) { s.fallback = newFallback(second) })
	if _, err := k.call("GET", "/x"); err != nil {
		t.Error(err)
	}
	k.wantHits(t, "10.0.0.3", "GET /version", "GET /x")
}

func TestReturnToUsualNode(t *testing.T) {
	k := newCluster(t)
	k.up(t, "10.0.0.2", ok)
	f := k.moved(t)
	k.up(t, "10.0.0.1", ok)
	for i := 1; i < recoveryProbes; i++ {
		k.due(f, i-1)
		if served, err := k.call("GET", "/nodes"); err != nil || served != second || f.good != i || f.wait != confirmWait {
			t.Errorf("probe %d: served by %q, %v, %+v", i, served, err, f)
		}
		k.wantHits(t, "10.0.0.1", "GET /version")
		// Not due yet, so no probe.
		_, _ = k.call("GET", "/nodes")
		k.wantHits(t, "10.0.0.1")
	}
	k.due(f, recoveryProbes-1)
	if served, err := k.call("POST", "/x"); err != nil || served != first {
		t.Errorf("served by %q, %v", served, err)
	}
	k.wantHits(t, "10.0.0.1", "GET /version", "POST /x")
	if k.Client.fallback("c1") != nil || k.failures() != 0 {
		t.Error("the fallback is still in use")
	}
}

func TestUsualNodeFailsAfterItsProbe(t *testing.T) {
	k := newCluster(t)
	k.up(t, "10.0.0.2", ok)
	f := k.moved(t)
	k.up(t, "10.0.0.1", aliveBut(reset))
	k.due(f, recoveryProbes-1)
	if served, err := k.call("GET", "/nodes"); err != nil || served != second {
		t.Errorf("a read was served by %q, %v", served, err)
	}
	k.forget()
	k.due(f, recoveryProbes-1)
	if _, err := k.call("POST", "/x"); err == nil {
		t.Error("the change was repeated")
	}
	k.wantHits(t, "10.0.0.1", "GET /version", "POST /x")
	k.wantHits(t, "10.0.0.2")
	if k.Client.fallback("c1") != f {
		t.Error("the fallback was dropped")
	}
}

func TestProbeWaitGrows(t *testing.T) {
	f := newFallback(second)
	f.note(true)
	for _, want := range []time.Duration{2, 4, 8, 8, 8} {
		if f.note(false) || f.good != 0 || f.wait != want*time.Minute {
			t.Errorf("%+v, want %d minutes", f, want)
		}
	}
}

func TestOneProbeAtATime(t *testing.T) {
	k := newCluster(t)
	k.up(t, "10.0.0.2", ok)
	f := k.moved(t)
	probed, release := make(chan struct{}, 10), make(chan struct{})
	k.up(t, "10.0.0.1", func(w http.ResponseWriter, r *http.Request) {
		probed <- struct{}{}
		<-release
		status(503)(w, r)
	})
	k.due(f, 0)
	done := make(chan error)
	go func() { _, err := k.call("GET", "/slow"); done <- err }()
	<-probed
	for range 3 {
		if served, err := k.call("GET", "/nodes"); err != nil || served != second {
			t.Errorf("served by %q, %v", served, err)
		}
	}
	close(release)
	if err := <-done; err != nil {
		t.Error(err)
	}
	k.wantHits(t, "10.0.0.1", "GET /version")
}

func TestFallbackChangesMeanwhile(t *testing.T) {
	k := newCluster(t)
	k.up(t, "10.0.0.2", ok)
	f := k.moved(t)
	k.up(t, "10.0.0.3", ok)
	replace := func() { k.with("c1", func(s *circuit) { s.fallback = newFallback("http://10.0.0.3:8006") }) }
	k.up(t, "10.0.0.1", func(w http.ResponseWriter, r *http.Request) { replace(); status(503)(w, r) })
	k.due(f, 0)
	if served, err := k.call("GET", "/x"); err != nil || served != "http://10.0.0.3:8006" {
		t.Errorf("served by %q, %v", served, err)
	}
	k.wantHits(t, "10.0.0.2")

	k.with("c1", func(s *circuit) { s.fallback = newFallback(second) })
	k.up(t, "10.0.0.2", func(w http.ResponseWriter, r *http.Request) { replace(); reset(w, r) })
	if served, err := k.call("GET", "/x"); err != nil || served != "http://10.0.0.3:8006" {
		t.Errorf("served by %q, %v", served, err)
	}
	if f := k.Client.fallback("c1"); f == nil || f.url != "http://10.0.0.3:8006" {
		t.Errorf("fallback is %+v", f)
	}
}

func TestCallerLeaves(t *testing.T) {
	// During the search for a peer.
	k := newCluster(t)
	ctx, leave := context.WithCancel(t.Context())
	k.up(t, "10.0.0.2", func(w http.ResponseWriter, r *http.Request) { leave(); <-r.Context().Done() })
	if _, err := k.PVE(ctx, k.conn, Request{Method: "POST", Path: "/x"}); err == nil || !strings.Contains(err.Error(), "ECONNREFUSED") {
		t.Errorf("error %v", err)
	}
	k.wantHits(t, "10.0.0.2", "GET /version")

	// During the search for a fallback, which goes on without the caller.
	ctx, leave = context.WithCancel(t.Context())
	k.up(t, "10.0.0.2", func(w http.ResponseWriter, r *http.Request) { leave(); time.Sleep(20 * time.Millisecond); ok(w, r) })
	if _, err := k.PVE(ctx, k.conn, Request{Method: "POST", Path: "/x"}); err == nil {
		t.Error("no error")
	}
	for i := 0; k.Client.fallback("c1") == nil; i++ {
		if i > 1000 {
			t.Fatal("the connection did not move")
		}
		time.Sleep(2 * time.Millisecond)
	}
	k.wantHits(t, "10.0.0.2", "GET /version")
}

func TestManyFailTogether(t *testing.T) {
	k := newCluster(t)
	k.up(t, "10.0.0.2", ok)
	var wait sync.WaitGroup
	for range 30 {
		wait.Go(func() {
			if _, err := k.call("POST", "/x"); err != nil {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for _, hit := range k.hits["10.0.0.2"] {
		if hit == "POST /x" {
			n++
		}
	}
	if n != 30 {
		t.Errorf("%d changes arrived, want 30", n)
	}
}

func TestNameLookupIsRetried(t *testing.T) {
	k := newCluster(t)
	k.up(t, "10.0.0.1", ok)
	k.dnsWaits = []time.Duration{time.Millisecond, time.Millisecond}
	tr := k.transports[transportKey{}]
	real := tr.DialContext
	fails, tries := 0, 0
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if tries++; tries <= fails {
			return nil, networkError(&net.OpError{Op: "dial", Err: &net.DNSError{Name: "pve.lan", IsTemporary: true}})
		}
		return real(ctx, network, addr)
	}
	for _, tc := range []struct {
		fails, tries int
		err          string
	}{{2, 3, ""}, {9, 3, "getaddrinfo EAI_AGAIN pve.lan"}} {
		fails, tries = tc.fails, 0
		_, err := k.call("POST", "/x")
		if tries != tc.tries || (err == nil) != (tc.err == "") || err != nil && err.Error() != tc.err {
			t.Errorf("%d tries, %v", tries, err)
		}
	}
	k.wantHits(t, "10.0.0.1", "POST /x")

	// Not once the caller has left, and not for an answer that quotes the error.
	k.dnsWaits = []time.Duration{time.Hour}
	ctx, leave := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer leave()
	fails, tries = 9, 0
	if _, err := k.PVE(ctx, k.conn, Request{Path: "/x"}); classOf(err) != NoAnswer || tries != 1 {
		t.Errorf("%d tries, %v", tries, err)
	}
	fails = 0
	k.up(t, "10.0.0.1", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "getaddrinfo EAI_AGAIN nfs01 ECONNREFUSED", 500)
	})
	k.forget()
	if _, err := k.call("GET", "/x"); classOf(err) != Other {
		t.Error(err)
	}
	k.wantHits(t, "10.0.0.1", "GET /x")
}

func TestHiddenHosts(t *testing.T) {
	k := newCluster(t)
	k.up(t, "10.0.0.1", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(500)
		_, _ = io.WriteString(w, "VM 124 is locked on node 'pve2'")
	})
	const path = "/nodes/pve2/qemu/124/status/current"
	if _, err := k.call("GET", path); err.Error() != "PVE 500 "+path+": VM 124 is locked on node 'pve2'" {
		t.Error(err)
	}
	k.conn.HideHosts = []string{"pve1", "pve2"}
	if _, err := k.call("GET", path); err.Error() != "PVE 500 /nodes/(host)/qemu/124/status/current: VM 124 is locked on node '(host)'" {
		t.Error(err)
	}
	names := []string{"pve1", "pve1-b", "", "é1"}
	for in, want := range map[string]string{
		"pve1":                  "(host)",
		"pve10 pve1.lab mypve1": "pve10 pve1.lab mypve1",
		"pve1. pve1-b pve1-":    "(host). (host) (host)-",
		"UPID%3Apve1%3A00":      "UPID%3A(host)%3A00",
		"%2fpve1 Apve1 x.pve1":  "%2f(host) Apve1 x.pve1",
		"pve1-c pve1_ é1é1":     "pve1-c pve1_ (host)é1",
	} {
		if got := HideHosts(in, names); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
}
