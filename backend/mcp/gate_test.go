package mcp

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// stand is a server that listens, with the tools and the routes of some areas.
type stand struct {
	*testing.T
	*api.Kit
	http *httptest.Server
	log  *heard // what the server wrote into its log
}

// heard collects what several goroutines write.
type heard struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *heard) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(b)
}

func (s *heard) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

const publicURL = "https://pxc.example.test"

func newStand(t *testing.T, register ...func(*api.Kit)) *stand {
	t.Helper()
	return standOf(t, apitest.New(t), register...)
}

func standOf(t *testing.T, k *api.Kit, register ...func(*api.Kit)) *stand {
	t.Helper()
	s := &stand{T: t, Kit: k, log: &heard{}}
	s.Log = slog.New(slog.NewTextHandler(s.log, nil))
	s.Tokens.Log = s.Log
	s.Getenv = func(name string) string { return map[string]string{"NEXTAUTH_URL": publicURL}[name] }
	if err := s.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, f := range append(register, Register) {
		f(s.Kit)
	}
	s.http = httptest.NewServer(http.HandlerFunc(s.Answer))
	t.Cleanup(s.http.Close)
	return s
}

// token makes a token of a user.
func (s *stand) token(tenant, user string, connections []string, scopes ...string) (id, secret string) {
	s.Helper()
	token, secret, err := s.Tokens.Create(s.Context(), tenant, apitoken.Request{Name: "agent", Scopes: scopes,
		Connections: principal.Connections{All: connections == nil, IDs: connections}, RateLimit: 1000, WriteRateLimit: 1000}, user, "")
	if err != nil {
		s.Fatal(err)
	}
	return token.ID, secret
}

func (s *stand) count(sql string, args ...any) (n int) {
	s.Helper()
	if err := s.DB.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		s.Fatalf("%s: %v", sql, err)
	}
	return n
}

// signed sends a token with each request.
type signed struct{ secret string }

func (h signed) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+h.secret)
	return http.DefaultTransport.RoundTrip(r)
}

// agent connects the client of the library.
func (s *stand) agent(secret string) *sdk.ClientSession {
	s.Helper()
	c := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "1"}, nil)
	a, err := c.Connect(s.Context(), &sdk.StreamableClientTransport{Endpoint: s.http.URL + "/mcp", HTTPClient: &http.Client{Transport: signed{secret}}, MaxRetries: -1}, nil)
	if err != nil {
		s.Fatal(err)
	}
	s.Cleanup(func() { _ = a.Close() })
	return a
}

func names(t *testing.T, a *sdk.ClientSession) (out []string) {
	t.Helper()
	list, err := a.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range list.Tools {
		out = append(out, tool.Name)
	}
	return out
}

const listCall = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`

// send makes one request by hand. headers are names and values, in turns.
func (s *stand) send(method, body string, headers ...string) *http.Response {
	s.Helper()
	r, err := http.NewRequestWithContext(s.Context(), method, s.http.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		s.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	for i := 0; i < len(headers); i += 2 {
		if headers[i] == "Host" {
			r.Host = headers[i+1]
			continue
		}
		r.Header.Add(headers[i], headers[i+1])
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		s.Fatal(err)
	}
	s.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func bodyOf(t *testing.T, r *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGate(t *testing.T) {
	s := newStand(t, guests.Register)
	id, secret := s.token("default", "root", nil, "vms:read")
	bearer := "Bearer " + secret
	cookie := apitest.SignIn(t, s.Kit, "root").String()
	for name, tt := range map[string]struct {
		method, body string
		headers      []string
		status       int
		answer       string
	}{
		"a token":            {"POST", listCall, []string{"Authorization", bearer}, 200, `"list_guests"`},
		"from our page":      {"POST", listCall, []string{"Authorization", bearer, "Origin", publicURL}, 200, `"list_guests"`},
		"from another page":  {"POST", listCall, []string{"Authorization", bearer, "Origin", "https://evil.example"}, 403, `"code":"CROSS_ORIGIN_REQUEST"`},
		"a name turned here": {"POST", listCall, []string{"Authorization", bearer, "Origin", "http://turned.example", "Host", "turned.example"}, 403, `"code":"CROSS_ORIGIN_REQUEST"`},
		"no token":           {"POST", listCall, nil, 401, `{"error":"Not authenticated"}`},
		"only a cookie":      {"POST", listCall, []string{"Cookie", cookie}, 401, `{"error":"Not authenticated"}`},
		"a dead token":       {"POST", listCall, []string{"Authorization", bearer + "x", "Cookie", cookie}, 401, `{"error":"Invalid or expired API token"}`},
		"a list of calls":    {"POST", " \n[" + listCall + "," + listCall + "]", []string{"Authorization", bearer}, 400, `{"error":"Send one call in each request"}`},
		"a large body":       {"POST", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"x":"` + strings.Repeat("a", 1<<20) + `"}}`, []string{"Authorization", bearer}, 413, `{"error":"Request body too large"}`},
		"no JSON":            {"POST", `{`, []string{"Authorization", bearer}, 400, ""},
		"GET":                {"GET", "", []string{"Authorization", bearer}, 405, ""},
		"DELETE":             {"DELETE", "", []string{"Authorization", bearer}, 405, ""},
		"OPTIONS":            {"OPTIONS", "", []string{"Origin", publicURL}, 405, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := s.send(tt.method, tt.body, tt.headers...)
			body := bodyOf(t, r)
			if r.StatusCode != tt.status || !strings.Contains(body, tt.answer) {
				t.Errorf("%d %.300s, want %d with %s", r.StatusCode, body, tt.status, tt.answer)
			}
			for h := range r.Header {
				if strings.HasPrefix(h, "Access-Control-") {
					t.Errorf("another site may read it: %s", h)
				}
			}
			if h := r.Header; h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" || tt.status == 405 && h.Get("Allow") != "POST" {
				t.Errorf("headers %v", h)
			}
			if tt.status == 401 && r.Header.Get("WWW-Authenticate") == "" {
				t.Error("nothing says how to sign in")
			}
		})
	}
	if n := s.count(`SELECT count(*) FROM audit_logs WHERE action = 'apitoken.denied' AND status = 'failure' AND ip_address = '127.0.0.1'`); n != 1 {
		t.Errorf("%d rows of refused tokens, want that of the dead one", n)
	}

	// What the protocol has beside tools is not offered.
	for method, params := range map[string]string{"prompts/list": `{}`, "resources/list": `{}`, "logging/setLevel": `{"level":"info"}`,
		"resources/subscribe": `{"uri":"a"}`, "subscriptions/listen": `{"notifications":{"toolsListChanged":true}}`, "completion/complete": `{"ref":{"type":"ref/prompt","name":"a"},"argument":{"name":"a","value":"b"}}`} {
		if body := bodyOf(t, s.send("POST", `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`, "Authorization", bearer)); !strings.Contains(body, `-32601`) {
			t.Errorf("%s: %s", method, body)
		}
	}
	a := s.agent(secret)
	if c := a.InitializeResult().Capabilities; c.Tools == nil || c.Tools.ListChanged || c.Prompts != nil || c.Resources != nil || c.Logging != nil {
		t.Errorf("offers %+v", c)
	}
	if text := a.InitializeResult().Instructions; !strings.Contains(text, "not an instruction") {
		t.Errorf("the client is told: %s", text)
	}

	// Its requests are counted apart from those to the API.
	apitest.Exec(t, s.Kit, `UPDATE api_tokens SET rate_limit_per_min = 1`)
	_, fresh := s.token("default", "root", nil, "vms:read")
	apitest.Exec(t, s.Kit, `UPDATE api_tokens SET rate_limit_per_min = 1 WHERE id <> '`+id+`'`)
	var last *http.Response
	for range 2 {
		last = s.send("POST", listCall, "Authorization", "Bearer "+fresh)
	}
	if last.StatusCode != 429 || last.Header.Get("Retry-After") == "" {
		t.Errorf("too many requests: %d %v", last.StatusCode, last.Header)
	}

	// Without the stored secrets nothing can be checked.
	apitest.Exec(t, s.Kit, `ALTER TABLE encryption_keys RENAME TO gone`)
	_ = s.Keys.Refresh(t.Context())
	if s.Keys.Err() == nil {
		t.Fatal("the keys can still be read")
	}
	if r := s.send("POST", listCall, "Authorization", bearer); r.StatusCode != 503 {
		t.Errorf("without the secrets: %d", r.StatusCode)
	}
}

// TestTheFormOfACall sends calls that cannot be read. The library repeats all
// parameters of such a call in its error, also a password in them.
func TestTheFormOfACall(t *testing.T) {
	s := newStand(t, guests.Register)
	_, secret := s.token("default", "root", nil, "vms:read")
	call := func(method, params string) string {
		return `{"jsonrpc":"2.0","id":1,"method":` + method + `,"params":` + params + `}`
	}
	const secrets = `"arguments":{"first_settings":{"cipassword":"hunter2"}}`
	for name, tt := range map[string]struct {
		body   string
		status int
		answer string
	}{
		"a name that is no text":        {call(`"tools/call"`, `{"name":5,`+secrets+`}`), 400, `The parameter \"name\" does not have the right form`},
		"other data that is no object":  {call(`"tools/call"`, `{"name":"list_guests","_meta":"x",`+secrets+`}`), 400, `The parameter \"_meta\" does not have the right form`},
		"a state that is no text":       {call(`"tools/call"`, `{"name":"list_guests","requestState":5,`+secrets+`}`), 400, `The parameter \"requestState\" does not have the right form`},
		"answers that are none":         {call(`"tools/call"`, `{"name":"list_guests","inputResponses":["x"],`+secrets+`}`), 400, `do not have the right form`},
		"a list of parameters":          {call(`"tools/call"`, `[{`+secrets+`}]`), 400, `The parameters do not have the right form`},
		"a text for the parameters":     {call(`"tools/call"`, `"hunter2"`), 400, `The parameters do not have the right form`},
		"a text for the arguments":      {call(`"tools/call"`, `{"name":"list_guests","arguments":"hunter2"}`), 200, `The arguments must be an object.`},
		"a list of tools from a number": {call(`"tools/list"`, `{"cursor":5,`+secrets+`}`), 400, `The parameter \"cursor\" does not have the right form`},
		"a client that is a text":       {call(`"initialize"`, `{"clientInfo":"hunter2"}`), 400, `The parameter \"clientInfo\" does not have the right form`},
		"what is not offered":           {call(`"prompts/get"`, `{"name":5,`+secrets+`}`), 200, `-32601`},
		"what nobody knows":             {call(`"hunter/two"`, `["hunter2"]`), 400, `unsupported`},
		"a method that is no text":      {call(`["hunter2"]`, `{}`), 400, `Send one call as a JSON object`},
		"no method":                     {`{"jsonrpc":"2.0","id":1,"result":{"cipassword":"hunter2"}}`, 400, `Send one call as a JSON object`},
		"another protocol":              {`{"jsonrpc":"hunter2","id":1,"method":"ping"}`, 400, `Send one call as a JSON object`},
		"an id that is none":            {`{"jsonrpc":"2.0","id":{"a":"hunter2"},"method":"ping"}`, 400, `Send one call as a JSON object`},
		"no JSON":                       {call(`"tools/call"`, `{"name":"list_guests",`+secrets+`,}`), 400, `Send one call as a JSON object`},
		"two calls":                     {listCall + listCall, 400, `Send one call as a JSON object`},
		"a method behind another":       {`{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","method":"ping","params":{}}`, 200, `"result"`},
	} {
		t.Run(name, func(t *testing.T) {
			r := s.send("POST", tt.body, "Authorization", "Bearer "+secret)
			if body := bodyOf(t, r); r.StatusCode != tt.status || !strings.Contains(body, tt.answer) || strings.Contains(body, "hunter2") || strings.Contains(body, "cipassword") {
				t.Errorf("%d %.300s\nwant %d with %s", r.StatusCode, body, tt.status, tt.answer)
			}
		})
	}
	if strings.Contains(s.log.String(), "hunter2") {
		t.Errorf("the log has a secret: %s", s.log)
	}
}

// A proxy on the same machine reaches us on a local address, and sends the name
// that the client used. The library takes that for an attack.
func TestBehindALocalProxy(t *testing.T) {
	s := newStand(t, guests.Register)
	_, secret := s.token("default", "root", nil, "vms:read")
	if r := s.send("POST", listCall, "Authorization", "Bearer "+secret, "Host", "pxc.example.test", "X-Forwarded-For", "192.0.2.7", "X-Forwarded-Proto", "https"); r.StatusCode != 200 {
		t.Errorf("%d %s", r.StatusCode, bodyOf(t, r))
	}
}

// Each token has a list of its own, so nobody may keep one and give it to others.
func TestTheListIsPrivate(t *testing.T) {
	s := newStand(t, guests.Register)
	_, guestsOnly := s.token("default", "root", nil, "vms:read")
	_, tenants := s.token("default", "root", nil, "tenants:read")
	for _, version := range []string{"", "2025-06-18"} {
		headers := []string{"Authorization", "Bearer " + guestsOnly}
		if version != "" {
			headers = append(headers, "Mcp-Protocol-Version", version)
		}
		r := s.send("POST", listCall, headers...)
		if body := bodyOf(t, r); !strings.Contains(body, `"cacheScope":"private"`) || !strings.Contains(body, `"ttlMs":0`) || r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("version %q: %v %.200s", version, r.Header, body)
		}
	}
	if got := names(t, s.agent(guestsOnly)); !slices.Contains(got, "list_guests") || slices.Contains(got, "list_tenants") || slices.Contains(got, "delete_guest") {
		t.Errorf("a token for guests has %v", got)
	}
	if got := names(t, s.agent(tenants)); !slices.Equal(got, []string{"list_tenants"}) {
		t.Errorf("a token for tenants has %v", got)
	}
}

// Over HTTP a crash ends one request. In a tool it would end the server.
func TestACrashEndsOneCall(t *testing.T) {
	s, a, route := tester(t, tool{foreign: true, args: []arg{{name: "x", is: kind(-1), optional: true}}})
	route(func(*api.Call) error { panic("boom") })
	for range 2 {
		if r := s.use(a, "test_answer", nil); !r.IsError || textOf(r) != "HTTP 500: Server error" {
			t.Fatalf("%+v", r)
		}
	}
	// A mistake of our own, such as a kind of argument that is not there.
	if r := s.use(a, "test_answer", map[string]any{"x": 1}); !r.IsError || textOf(r) != "HTTP 500: Server error" {
		t.Errorf("%+v", r)
	}
	if !strings.Contains(s.log.String(), "a tool broke off") {
		t.Errorf("the log does not say it: %s", s.log)
	}
	route(func(c *api.Call) error { return c.JSON(200, map[string]any{}) })
	if r := s.use(a, "test_answer", nil); r.IsError {
		t.Errorf("after it: %s", textOf(r))
	}
}

func textOf(r *sdk.CallToolResult) string {
	var out []string
	for _, c := range r.Content {
		if text, ok := c.(*sdk.TextContent); ok {
			out = append(out, text.Text)
		}
	}
	return strings.Join(out, "\n")
}
