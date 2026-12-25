// Package proxmox talks to Proxmox VE and Proxmox Backup Server, and loads the
// connections that say how. Ported from legacy/frontend/src/lib/proxmox.
//
// Three differences from Node are intended. A change that Proxmox may have
// received is never sent again; Node repeats one after a reset connection once
// it has met two failures. A caller whose context has ended gets no request
// sent on its behalf; Node still sends it after a search for another node. And
// connections and node addresses are read from the database when they are
// needed; Node keeps them in memory, where a change made by the other server
// would not show.
package proxmox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Token is an API token. It hides itself from logs and JSON.
type Token string

const hidden = "(hidden)"

func (Token) String() string   { return hidden }
func (Token) GoString() string { return hidden }

// MarshalText hides the token.
func (Token) MarshalText() ([]byte, error) { return []byte(hidden), nil }

// Connection is a server and how to reach it.
type Connection struct {
	// ID names the connection for failover. Without one, a request goes to
	// BaseURL or nowhere.
	ID          string
	Name        string
	BaseURL     string
	Token       Token
	InsecureTLS bool   // no certificate check at all
	Trust       *Trust // nil for the authorities of the system
	BehindProxy bool   // the address already leads to any node: no failover
	Tenant      string // the owner
	// HideHosts are node names to take out of error messages, for a tenant
	// that must not know them.
	HideHosts []string
}

// Request is one call to the API.
type Request struct {
	Method string // GET when empty
	Path   string // after /api2/json, with its query; see Escape
	// Body is a Form, a string, a []byte, or a value to send as JSON.
	Body        any
	ContentType string // replaces the usual one; a string or []byte counts as JSON
	Timeout     time.Duration
	Slow        bool // a read that is slow by nature gets the longer time
	// Envelope asks for the whole answer of Proxmox VE, not its "data" alone.
	Envelope bool
	// Answered gets the base URL of the node that answered. A console ticket
	// is good on that node only.
	Answered func(baseURL string)
}

// Timeouts are how long a request may take.
type Timeouts struct{ PVE, PVESlow, PBS, PBSSlow time.Duration }

// TimeoutsFromEnv reads the variables Node reads. getenv is os.Getenv.
func TimeoutsFromEnv(getenv func(string) string, log *slog.Logger) Timeouts {
	read := func(name string, fallback time.Duration) time.Duration {
		raw := getenv(name)
		if raw == "" {
			return fallback
		}
		ms, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil || !(ms > 0) || math.IsInf(ms, 0) || strings.Contains(raw, "_") {
			log.Warn("ignoring an invalid time limit", "name", name, "value", raw, "using", fallback)
			return fallback
		}
		return time.Duration(min(ms, math.MaxUint32) * float64(time.Millisecond))
	}
	return Timeouts{
		PVE:     read("PVE_TIMEOUT_MS", 8*time.Second),
		PVESlow: read("PVE_SLOW_READ_TIMEOUT_MS", 30*time.Second),
		PBS:     read("PBS_TIMEOUT_MS", 15*time.Second),
		PBSSlow: read("PBS_SLOW_READ_TIMEOUT_MS", 45*time.Second),
	}
}

// Client sends requests. Use one for the whole server: it remembers which
// nodes are down.
type Client struct {
	db       *pgxpool.Pool
	log      *slog.Logger
	timeouts Timeouts
	dnsWaits []time.Duration
	nodeIPs  func(ctx context.Context, connection string) ([]string, error)

	mu         sync.Mutex
	transports map[transportKey]*http.Transport
	circuits   map[string]*circuit
}

// New returns a client.
func New(db *pgxpool.Pool, log *slog.Logger, t Timeouts) *Client {
	c := &Client{
		db: db, log: log, timeouts: t,
		dnsWaits:   []time.Duration{time.Second, 3 * time.Second},
		transports: map[transportKey]*http.Transport{},
		circuits:   map[string]*circuit{},
	}
	c.nodeIPs = c.storedNodeIPs
	return c
}

// Transport sends HTTP requests with the certificate check of a connection,
// for uploads and other streams. It adds no token and never tries another node.
// Like PVE and PBS, it refuses a path that climbs.
func (c *Client) Transport(conn Connection) http.RoundTripper {
	k := transportKey{insecure: conn.InsecureTLS}
	if !k.insecure && conn.Trust != nil {
		k.anchored, k.trust = true, *conn.Trust
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.transports[k]
	if t == nil {
		t = newTransport(k)
		c.transports[k] = t
	}
	return level{t}
}

// level refuses requests with a "." or ".." segment in their path.
type level struct{ http.RoundTripper }

func (l level) RoundTrip(r *http.Request) (*http.Response, error) {
	if climbs(r.URL.EscapedPath()) {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, errClimbs
	}
	return l.RoundTripper.RoundTrip(r)
}

// call is a request ready to go to any node.
type call struct {
	server   string // "PVE" or "PBS"
	method   string
	path     string
	header   http.Header
	body     []byte
	conn     Connection
	budget   time.Duration
	long     bool // the caller asked for more than the usual time
	envelope bool
	answered func(string)
}

// encoding/json always escapes these two separators and JSON.stringify never
// does. The first pair steps over an escaped backslash.
var plainSeparators = strings.NewReplacer(`\\`, `\\`, `\u2028`, "\u2028", `\u2029`, "\u2029")

var errClimbs = errors.New("a path to Proxmox cannot hold a . or .. segment")

func newCall(server string, conn Connection, r Request, usual, slow time.Duration) (*call, error) {
	fetch := strings.ToLower(server) + "Fetch"
	if conn.BaseURL == "" {
		return nil, errors.New(fetch + ": missing baseUrl")
	}
	if conn.Token == "" {
		return nil, errors.New(fetch + ": missing apiToken")
	}
	if climbs(r.Path) {
		return nil, errClimbs
	}
	if strings.ContainsFunc(string(conn.Token), func(c rune) bool { return c < ' ' && c != '\t' || c == 0x7f }) {
		return nil, errors.New("invalid Authorization header")
	}
	q := &call{server: server, method: strings.ToUpper(r.Method), path: r.Path, conn: conn, envelope: r.Envelope, answered: r.Answered}
	if q.method == "" {
		q.method = http.MethodGet
	}
	q.budget = r.Timeout
	if q.budget <= 0 {
		q.budget = usual
		if r.Slow {
			q.budget = slow
		}
	}
	q.long = q.budget > usual
	// No User-Agent, as Node.
	q.header = http.Header{"Authorization": {server + "APIToken=" + string(conn.Token)}, "User-Agent": {""}}
	kind := "application/json"
	switch body := r.Body.(type) {
	case nil:
		kind = ""
	case Form:
		if server == "PBS" {
			// Node sends "{}" here and loses the fields.
			return nil, errors.New("a Proxmox Backup Server request takes no form")
		}
		q.body, kind = []byte(body.Encode()), "application/x-www-form-urlencoded"
	case string:
		q.body = []byte(body)
	case []byte:
		q.body = body
	default:
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		if err := e.Encode(body); err != nil {
			return nil, fmt.Errorf("encode a request body: %w", err)
		}
		q.body = []byte(plainSeparators.Replace(strings.TrimSuffix(b.String(), "\n")))
	}
	if r.ContentType != "" {
		kind = r.ContentType
	}
	if kind != "" {
		q.header.Set("Content-Type", kind)
	}
	return q, nil
}

// read reports whether the request changes nothing.
func (q *call) read() bool {
	return q.method == http.MethodGet || q.method == http.MethodHead || q.method == http.MethodOptions
}

// mayRepeat reports whether the request can be sent again after err.
func (q *call) mayRepeat(err error) bool {
	var e *ConnError
	return q.read() || errors.As(err, &e) && !e.Sent
}

// probe is the read that tells whether a node is alive.
func (q *call) probe() *call {
	p := *q
	p.method, p.path, p.body, p.envelope, p.answered = http.MethodGet, "/version", nil, false, nil
	p.budget = 5 * time.Second
	return &p
}

// PVE calls Proxmox VE and returns the "data" of its answer, nil when it has
// none. When the node cannot be reached, another node of the cluster may serve
// the request. Errors from the server are a *StatusError or a *ConnError.
func (c *Client) PVE(ctx context.Context, conn Connection, r Request) (json.RawMessage, error) {
	q, err := newCall("PVE", conn, r, c.timeouts.PVE, c.timeouts.PVESlow)
	if err != nil {
		return nil, err
	}
	if conn.ID == "" {
		return c.send(ctx, q, conn.BaseURL)
	}
	return c.sendToCluster(ctx, q)
}

// PBS calls Proxmox Backup Server and returns the "data" of its answer.
func (c *Client) PBS(ctx context.Context, conn Connection, r Request) (json.RawMessage, error) {
	q, err := newCall("PBS", conn, r, c.timeouts.PBS, c.timeouts.PBSSlow)
	if err != nil {
		return nil, err
	}
	return c.send(ctx, q, conn.BaseURL)
}

// Get reads a path of Proxmox VE into a T. No data gives the zero T.
func Get[T any](ctx context.Context, c *Client, conn Connection, path string) (T, error) {
	var out T
	data, err := c.PVE(ctx, conn, Request{Path: path})
	if err != nil || data == nil {
		return out, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, fmt.Errorf("unexpected answer from Proxmox: %w", err)
	}
	return out, nil
}

// send makes the request to one server.
func (c *Client) send(ctx context.Context, q *call, baseURL string) (json.RawMessage, error) {
	a, err := parseAddress(strings.TrimSuffix(baseURL, "/") + "/api2/json" + q.path)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(a.target, "//") {
		return nil, errBadURL // a path that climbs out and could name another host
	}
	for attempt := 0; ; attempt++ {
		status, text, err := c.roundTrip(ctx, q, a)
		if err == nil {
			data, err := q.result(status, text)
			q.tell(ctx, status, err)
			if err == nil && q.answered != nil {
				q.answered(baseURL)
			}
			return data, err
		}
		q.tell(ctx, 0, err)
		// A name server that did not answer in time: nothing was sent, so even
		// a change can be tried again. Node does this for Proxmox VE only.
		if q.server != "PVE" || err.code != "EAI_AGAIN" || attempt >= len(c.dnsWaits) {
			return nil, err
		}
		c.log.Warn("host name lookup failed, trying again", "attempt", attempt+1)
		select {
		case <-ctx.Done():
			return nil, contextError(ctx.Err())
		case <-time.After(c.dnsWaits[attempt]):
		}
	}
}

func (c *Client) roundTrip(caller context.Context, q *call, a address) (int, string, *ConnError) {
	ctx, cancel := context.WithTimeout(caller, q.budget)
	defer cancel()
	// The transport itself repeats a change only when it wrote none of it. It
	// then asks for a connection again, which clears the mark.
	var sent atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { sent.Store(false) },
		GotConn: func(httptrace.GotConnInfo) { sent.Store(true) },
	})
	failed := func(err error) (int, string, *ConnError) {
		var e ConnError
		switch {
		case caller.Err() != nil:
			e = *contextError(caller.Err())
		case ctx.Err() != nil:
			e = *contextError(ctx.Err())
			if q.server == "PBS" {
				e.Message = fmt.Sprintf("PBS timeout after %vms %s", float64(q.budget)/float64(time.Millisecond), q.path)
			}
		default:
			e = *networkError(err)
		}
		e.Sent = sent.Load()
		return 0, "", &e
	}
	r := (&http.Request{
		Method: q.method,
		// Opaque goes out as it is.
		URL:    &url.URL{Scheme: a.scheme, Host: a.host + ":" + a.portOrDefault(), Opaque: a.target},
		Host:   a.host,
		Header: q.header.Clone(),
	}).WithContext(ctx)
	if a.port != "" {
		r.Host += ":" + a.port
	}
	if len(q.body) > 0 {
		r.ContentLength = int64(len(q.body))
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(q.body)), nil }
		r.Body, _ = r.GetBody()
	}
	res, err := c.Transport(q.conn).RoundTrip(r)
	if err != nil {
		return failed(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return failed(err)
	}
	return res.StatusCode, validText(string(bytes.TrimPrefix(body, []byte("\ufeff")))), nil
}

// Proxmox VE writes NaN and Infinity, which are not JSON. As in Node, the
// words are replaced inside text too, and -Infinity stays invalid.
var (
	nanWord      = regexp.MustCompile(`\bNaN\b`)
	infinityWord = regexp.MustCompile(`\b-?Infinity\b`)
	pbsRefusal   = regexp.MustCompile(`^PBS \d{3} [^:]*: ((?s:.*))$`)
)

func (q *call) result(status int, text string) (json.RawMessage, error) {
	if status < 200 || status >= 300 {
		message := fmt.Sprintf("%s %d %s: %s", q.server, status, q.path, text)
		if q.server == "PVE" {
			message = HideHosts(message, q.conn.HideHosts)
		}
		return nil, &StatusError{Status: status, Message: message}
	}
	body := text
	if q.server == "PVE" {
		body = infinityWord.ReplaceAllString(nanWord.ReplaceAllString(text, "null"), "null")
	}
	raw := json.RawMessage(body)
	if !json.Valid(raw) {
		return nil, &StatusError{Status: status, Message: fmt.Sprintf("%s invalid JSON (%d): %s", q.server, status, firstUnits(text, 200))}
	}
	if q.envelope {
		return raw, nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, errors.New("Cannot read properties of null (reading 'data')")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil, nil // valid JSON, but not an object
	}
	return fields["data"], nil
}

// firstUnits cuts text where JavaScript would, at n UTF-16 units.
func firstUnits(s string, n int) string {
	units := utf16.Encode([]rune(s))
	return string(utf16.Decode(units[:min(n, len(units))]))
}

func messageOf(body string) string {
	var parsed map[string]any
	_ = json.Unmarshal([]byte(body), &parsed)
	text, _ := parsed["message"].(string)
	return text
}

// HideHosts replaces every whole occurrence of a node name with "(host)". A
// longer word that contains a name, such as pve10 or pve1.lab, stays.
func HideHosts(text string, names []string) string {
	word := func(c byte) bool { return alphanumeric(c) || c == '_' }
	var b strings.Builder
	for i := 0; i < len(text); {
		found := 0
		starts := i == 0 || !word(text[i-1]) && text[i-1] != '.' && text[i-1] != '-' ||
			i >= 3 && (strings.EqualFold(text[i-3:i], "%3a") || strings.EqualFold(text[i-3:i], "%2f"))
		for _, name := range names {
			end := i + len(name)
			if !starts || len(name) <= found || !strings.HasPrefix(text[i:], name) {
				continue
			}
			if end == len(text) || !word(text[end]) && !((text[end] == '.' || text[end] == '-') && end+1 < len(text) && alphanumeric(text[end+1])) {
				found = len(name)
			}
		}
		if found > 0 {
			b.WriteString("(host)")
			i += found
			continue
		}
		b.WriteByte(text[i])
		i++
	}
	return b.String()
}
