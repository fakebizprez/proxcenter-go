package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// from is the request of a browser that also has a token, which must not
// happen, through a proxy.
func (m *maker) from(t *testing.T) *http.Request {
	t.Helper()
	r := m.request(t, "/api/v1/outer", "")
	r.Host, r.RemoteAddr, r.TLS = "pxc.example.test", "127.0.0.1:4711", &tls.ConnectionState{}
	for name, value := range map[string]string{
		"User-Agent": "Browser/1", "Accept-Language": "de", "X-Forwarded-For": "192.0.2.7", "X-Forwarded-Proto": "https",
		"Origin": "https://pxc.example.test", "Sec-Fetch-Site": "same-origin", "Referer": "https://pxc.example.test/x", "Authorization": "Bearer pxc_of_the_page", "X-Secret": "s",
	} {
		r.Header.Set(name, value)
	}
	return r
}

func TestAskKeepsTheCaller(t *testing.T) {
	m := newMaker(t)
	type other struct{}
	var got *http.Request
	m.Path("/api/v1/seen", map[string]Route{
		"GET":  {Do: func(c *Call) error { got = c.R; return c.JSON(200, "ok") }, Public: "a test"},
		"POST": {Do: func(c *Call) error { got = c.R; return made(c) }, Public: "a test", NoAudit: "a test"},
	})
	from := m.from(t)
	cookie := from.Header.Get("Cookie")
	for name, tt := range map[string]struct {
		as            Credential
		cookie, token string
	}{
		"the cookie": {TheCookie, cookie, ""}, "a token": {Bearer("pxc_mine"), "", "Bearer pxc_mine"}, "nobody": {},
	} {
		a := m.Ask(context.WithValue(t.Context(), other{}, "x"), from, Question{Method: "POST", Path: "/api/v1/seen?a=1", Body: []byte(`{"n":1}`), As: tt.as,
			Header: http.Header{"Idempotency-Key": {"k"}, "Cookie": {"forged=1"}, "Authorization": {"Bearer pxc_forged"}, "X-Forwarded-For": {"198.51.100.1"}}})
		if a.Status != 201 || string(a.Body) != `{"got":"{\"n\":1}"}` || a.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("%s: %d %s", name, a.Status, a.Body)
		}
		want := http.Header{"User-Agent": {"Browser/1"}, "Accept-Language": {"de"}, "X-Forwarded-For": {"192.0.2.7"}, "X-Forwarded-Proto": {"https"},
			"Content-Type": {"application/json"}, "Idempotency-Key": {"k"}}
		if tt.cookie != "" {
			want["Cookie"] = []string{tt.cookie}
		}
		if tt.token != "" {
			want["Authorization"] = []string{tt.token}
		}
		if len(got.Header) != len(want) {
			t.Errorf("%s: the route sees %v, want %v", name, got.Header, want)
		}
		for key, values := range want {
			if !slices.Equal(got.Header[key], values) {
				t.Errorf("%s: %s is %q, want %q", name, key, got.Header[key], values)
			}
		}
		if got.Host != from.Host || got.RemoteAddr != from.RemoteAddr || got.TLS != from.TLS || got.URL.RawQuery != "a=1" {
			t.Errorf("%s: %s from %s, %v, TLS %v", name, got.Host, got.RemoteAddr, got.URL, got.TLS != nil)
		}
		if _, known := principal.From(got.Context()); known || got.Context().Value(other{}) != nil {
			t.Errorf("%s: the route sees more than its own request", name)
		}
	}
	// What the client did not say, the question does not make up.
	bare := httptest.NewRequest("GET", "/", nil)
	m.Ask(t.Context(), bare, Question{Method: "GET", Path: "/api/v1/seen", Header: http.Header{"X-Forwarded-For": {"198.51.100.1"}}, As: TheCookie})
	if len(got.Header) != 0 {
		t.Errorf("a bare request: %v", got.Header)
	}
}

func TestAskGoesThroughEveryCheck(t *testing.T) {
	m := newMaker(t)
	changed := []string{}
	m.OnChange(func(method, path string) { changed = append(changed, method+" "+path) })
	who := func(c *Call) error { return c.JSON(200, c.Caller) }
	m.Path("/api/v1/vms", map[string]Route{"GET": {Do: who, Token: "vms-list"}})
	m.Path("/api/v1/inner", map[string]Route{"POST": {Do: func(c *Call) error { return c.JSON(200, "ok") }, Audit: &audit.Route{Category: "settings", Action: "inner"}}})
	m.Path("/api/v1/cookies", map[string]Route{"GET": {Do: func(c *Call) error {
		http.SetCookie(c.W, &http.Cookie{Name: "a", Value: "1"})
		http.SetCookie(c.W, &http.Cookie{Name: "b", Value: "2"})
		c.W.WriteHeader(http.StatusNoContent)
		return nil
	}, Public: "a test"}})
	_, secret, err := m.Tokens.Create(t.Context(), "default", apitoken.Request{Name: "t", Scopes: []string{"vms:read"}, Connections: principal.Connections{All: true}, RateLimit: 9, WriteRateLimit: 9}, "u1", "")
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		as     Credential
		status int
		kind   principal.Kind
	}{"the cookie": {TheCookie, 200, principal.Session}, "a token": {Bearer(secret), 200, principal.Token}, "a dead token": {Bearer("pxc_dead"), 401, ""}, "nobody": {Credential{}, 401, ""}} {
		a := m.Ask(t.Context(), m.from(t), Question{Method: "GET", Path: "/api/v1/vms", As: tt.as})
		var caller principal.Principal
		_ = json.Unmarshal(a.Body, &caller)
		if a.Status != tt.status || caller.Kind != tt.kind {
			t.Errorf("%s: %d %s", name, a.Status, a.Body)
		}
	}
	if a := m.Ask(t.Context(), m.from(t), Question{Method: "GET", Path: "/api/v1/cookies"}); a.Status != 204 || len(a.Header.Values("Set-Cookie")) != 2 {
		t.Errorf("cookies: %d %v", a.Status, a.Header)
	}
	if a := m.Ask(t.Context(), m.from(t), Question{Method: "GET", Path: "/api/v1/nothing"}); a.Status != 404 {
		t.Errorf("no route: %d", a.Status)
	}

	// The context of a request knows of a row for its own route, so a second
	// change made from it could lose its row.
	m.Path("/api/v1/outer", map[string]Route{"POST": {Audit: &audit.Route{Category: "settings", Action: "outer"}, Do: func(c *Call) error {
		ctx, done := audit.WithAssistant(c.Context(), "conv", "act")
		defer done()
		for range 2 {
			if a := c.Ask(ctx, c.R, Question{Method: "POST", Path: "/api/v1/inner", As: TheCookie}); a.Status != 200 {
				t.Errorf("a change: %d %s", a.Status, a.Body)
			}
		}
		return c.JSON(200, "ok")
	}}})
	r := m.request(t, "/api/v1/outer", "")
	r.RemoteAddr = "192.0.2.9:1"
	r.Header.Set("User-Agent", "Browser/1")
	send(m.Kit, r).is(t, "the request", 200, "", "")
	for sql, want := range map[string]int{
		`SELECT count(*) FROM audit_logs WHERE action = 'inner' AND details->>'via' = 'assistant' AND details->>'actionId' = 'act' AND user_id = 'u1' AND ip_address = '192.0.2.9' AND user_agent = 'Browser/1'`: 2,
		`SELECT count(*) FROM audit_logs WHERE action = 'outer' AND details->>'via' IS NULL`:                                                                                                                     1,
		`SELECT count(*) FROM audit_logs WHERE action IN ('inner', 'outer')`:                                                                                                                                     3,
	} {
		if n := m.count(t, sql); n != want {
			t.Errorf("%d rows, want %d: %s", n, want, sql)
		}
	}
	if want := []string{"POST /api/v1/inner", "POST /api/v1/inner", "POST /api/v1/outer"}; !slices.Equal(changed, want) {
		t.Errorf("told of %v, want %v", changed, want)
	}
}

func TestAskEnds(t *testing.T) {
	m := newMaker(t)
	ask := func(ctx context.Context, method string) *Answered {
		t.Helper()
		return m.Ask(ctx, m.from(t), Question{Method: method, Path: "/api/v1/slow", As: TheCookie})
	}
	inside, goOn, ended := make(chan struct{}, 1), make(chan struct{}), make(chan error, 1)
	slow := func(c *Call) error {
		inside <- struct{}{}
		select {
		case <-c.Context().Done():
		case <-goOn:
		}
		err := c.Context().Err()
		ended <- err
		if err != nil {
			return err
		}
		return c.JSON(200, "ok")
	}
	m.Path("/api/v1/slow", map[string]Route{"GET": {Do: slow}, "POST": {Do: slow, Audit: &audit.Route{Category: "settings", Action: "slow"}}, "PUT": {Do: slow, NoAudit: "a test"}})

	// Who left needs no answer, so the reading ends.
	ctx, leave := context.WithCancel(t.Context())
	go func() { <-inside; leave() }()
	if a := ask(ctx, "GET"); a.Status < 500 {
		t.Errorf("a reading nobody waits for: %d %s", a.Status, a.Body)
	}
	if err := <-ended; err == nil {
		t.Error("the reading went on")
	}

	// A change is not cut in half. Who asked hears that nobody knows yet.
	for _, method := range []string{"POST", "PUT"} {
		ctx, done := audit.WithAssistant(t.Context(), "conv", "act")
		ctx, stop := context.WithTimeout(ctx, 100*time.Millisecond)
		if a := ask(ctx, method); a.Status != http.StatusGatewayTimeout || len(a.Body) == 0 {
			t.Errorf("a change that takes long: %d %s", a.Status, a.Body)
		}
		stop()
		done()
		<-inside
		goOn <- struct{}{}
		if err := <-ended; err != nil {
			t.Errorf("the change was stopped: %v", err)
		}
	}
	for range 500 {
		if m.count(t, `SELECT count(*) FROM audit_logs WHERE action = 'slow'`) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := m.count(t, `SELECT count(*) FROM audit_logs WHERE action = 'slow' AND status = 'success' AND details->>'via' = 'assistant'`); n != 1 {
		t.Errorf("%d rows say that the change was made for the assistant, want 1", n)
	}

	// Nothing starts for who has left already.
	left, stop := context.WithCancel(t.Context())
	stop()
	if a := ask(left, "POST"); a.Status != http.StatusGatewayTimeout || len(inside) != 0 {
		t.Errorf("a change nobody waits for was started: %d", a.Status)
	}

	// Over HTTP a crash ends one request. Here it would end the server.
	m.Path("/api/v1/crash", map[string]Route{"POST": {Do: func(*Call) error { panic("boom") }, Audit: &audit.Route{Category: "settings", Action: "crash"}}})
	a := m.Ask(t.Context(), m.from(t), Question{Method: "POST", Path: "/api/v1/crash", As: TheCookie})
	if a.Status != 500 || string(a.Body) != `{"error":"Server error"}` {
		t.Errorf("a crash: %d %s", a.Status, a.Body)
	}
	if n := m.count(t, `SELECT count(*) FROM audit_logs WHERE action = 'crash' AND status = 'failure'`); n != 1 {
		t.Errorf("%d rows of the crash", n)
	}
	if a := m.Ask(t.Context(), m.from(t), Question{Method: "POST", Path: "http://[", As: TheCookie}); a.Status != 500 {
		t.Errorf("a path that is none: %d", a.Status)
	}
}

// Who counts what is at work must know when a route has returned, which can be
// long after the answer.
func TestAskTellsWhenTheRouteHasReturned(t *testing.T) {
	m := newMaker(t)
	inside, goOn := make(chan struct{}), make(chan struct{})
	m.Path("/api/v1/quick", map[string]Route{"POST": {Do: func(c *Call) error { return c.JSON(200, "ok") }, NoAudit: "a test"}})
	m.Path("/api/v1/crash", map[string]Route{"POST": {Do: func(*Call) error { panic("boom") }, NoAudit: "a test"}})
	m.Path("/api/v1/slow", map[string]Route{"POST": {Do: func(c *Call) error { close(inside); <-goOn; return c.JSON(200, "ok") }, NoAudit: "a test"}})
	var told atomic.Int32
	ask := func(ctx context.Context, path string) int {
		return m.Ask(ctx, m.from(t), Question{Method: "POST", Path: path, As: TheCookie, Returned: func() { told.Add(1) }}).Status
	}
	left, leave := context.WithCancel(t.Context())
	leave()
	for i, tt := range []struct {
		ctx    context.Context
		path   string
		status int
	}{{t.Context(), "/api/v1/quick", 200}, {t.Context(), "/api/v1/crash", 500}, {t.Context(), "/api/v1/nothing", 404}, {t.Context(), "http://[", 500}, {left, "/api/v1/quick", 504}} {
		// It is told before the answer, so that the next question finds it counted.
		if status := ask(tt.ctx, tt.path); status != tt.status || told.Load() != int32(i+1) {
			t.Errorf("%s: %d, and told %d times, want %d", tt.path, status, told.Load(), i+1)
		}
	}

	told.Store(0)
	ctx, stop := context.WithCancel(t.Context())
	go func() { <-inside; stop() }()
	if status := ask(ctx, "/api/v1/slow"); status != 504 || told.Load() != 0 {
		t.Errorf("a route that goes on: %d, and told %d times", status, told.Load())
	}
	close(goOn)
	for range 500 {
		if told.Load() == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("nobody was told that it has returned")
}
