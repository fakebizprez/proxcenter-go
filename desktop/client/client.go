// Package client talks to the Go server. It is the only way from the desktop
// app to a server, and it calls no other host.
package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	deadline  = 60 * time.Second
	maxAnswer = 64 << 20
)

// Client is the connection to one server, with its sign-in. Others can stand by
// for it, see charge.go.
type Client struct {
	base     atomic.Pointer[url.URL]
	jar      *cookiejar.Jar
	http     *http.Client
	moving   sync.Mutex
	known    []*url.URL    // where the server in charge may be
	patience time.Duration // how long SendOnce asks
	turn     atomic.Pointer[turn]
}

// ErrAddress says that the address of a server cannot be used.
var ErrAddress = errors.New("enter an address such as https://proxcenter.example.com")

// New returns a client for a server. fingerprint is the certificate the user
// trusts although no authority vouches for it, or empty.
func New(server, fingerprint string) (*Client, error) {
	server = strings.TrimSpace(server)
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	u, err := url.Parse(server)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" || u.User != nil {
		return nil, ErrAddress
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	c := &Client{jar: jar, known: []*url.URL{{Scheme: u.Scheme, Host: u.Host}}, patience: asksFor}
	c.base.Store(c.known[0])
	c.turn.Store(newTurn())
	c.http = &http.Client{Jar: jar, Transport: &lanes{fingerprint: fingerprint, to: map[string]*http.Transport{}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return c, nil
}

// Server returns the address of the server.
func (c *Client) Server() string { return c.base.Load().String() }

// Untrusted is the error for a certificate that no authority vouches for. The
// user may trust it by its fingerprint.
type Untrusted struct {
	Fingerprint string // SHA-256
	Reason      error
}

func (e *Untrusted) Error() string {
	return "the certificate of the server is not trusted: " + e.Reason.Error()
}
func (e *Untrusted) Unwrap() error { return e.Reason }

// trusting checks certificates as usual, and lets in the one with the
// fingerprint.
func trusting(host, fingerprint string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // VerifyConnection does it
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 {
				return errors.New("the server has no certificate")
			}
			leaf := s.PeerCertificates[0]
			sum := sha256.Sum256(leaf.Raw)
			own := hex.EncodeToString(sum[:])
			if fingerprint != "" && strings.EqualFold(strings.ReplaceAll(fingerprint, ":", ""), own) {
				return nil
			}
			between := x509.NewCertPool()
			for _, more := range s.PeerCertificates[1:] {
				between.AddCert(more)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: between}); err != nil {
				return &Untrusted{Fingerprint: own, Reason: err}
			}
			return nil
		},
	}
}

// Error is a refusal of the server.
type Error struct {
	Status  int
	Code    string
	Message string
	Body    json.RawMessage // the whole answer
	// Location is where the server sends a browser instead.
	Location string
	header   http.Header
	cut      bool // the end of the answer is missing
}

func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("the server answered %d", e.Status)
	}
	return e.Message
}

// SignedOut reports whether the user must sign in again.
func SignedOut(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusUnauthorized
}

// Forbidden reports whether an error says that the user lacks a right.
func Forbidden(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusForbidden
}

// request is what do sends.
type request struct {
	method, path string
	body         io.Reader
	kind         string // of the body
	accept       string
	token        string            // of the first setup
	header       map[string]string // more of them
	// lost is for a request with a key, which can be sent again. It hears each
	// time an answer got lost, also when the request went on to another server.
	lost func()
}

// do sends a request. An answer other than success is an *Error.
func (c *Client) do(ctx context.Context, q request) (*http.Response, error) {
	if !strings.HasPrefix(q.path, "/") || strings.HasPrefix(q.path, "//") {
		return nil, fmt.Errorf("%q is no path of the server", q.path)
	}
	at := c.base.Load()
	res, err := c.send(ctx, at, q)
	if c.elsewhere(res, err, q) && c.move(ctx, at) && q.rewind() {
		if res != nil {
			_ = res.Body.Close()
		}
		res, err = c.send(ctx, c.base.Load(), q)
	}
	if err != nil {
		return nil, err
	}
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return res, nil
	}
	defer func() { _ = res.Body.Close() }()
	e := &Error{Status: res.StatusCode, Location: res.Header.Get("Location"), header: res.Header}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	e.Body, e.cut = raw, err != nil
	var said struct {
		Error, Message, Code, URL any
		Details                   struct {
			FormErrors  []string
			FieldErrors map[string][]string
		}
	}
	if json.Unmarshal(raw, &said) == nil {
		e.Code, _ = said.Code.(string)
		if e.Message, _ = said.Error.(string); e.Message == "" {
			e.Message, _ = said.Message.(string)
		}
		// What is wrong with the input is only in the details.
		why := said.Details.FormErrors
		for _, field := range slices.Sorted(maps.Keys(said.Details.FieldErrors)) {
			why = append(why, said.Details.FieldErrors[field]...)
		}
		if len(why) > 0 {
			e.Message = strings.TrimPrefix(e.Message+": "+strings.Join(why, ", "), ": ")
		}
		// A failed sign-in names the page that would show why.
		if page, _ := said.URL.(string); e.Message == "" && page != "" {
			if u, err := url.Parse(page); err == nil {
				e.Message = u.Query().Get("error")
			}
		}
	}
	return nil, e
}

// send sends a request to a server.
func (c *Client) send(ctx context.Context, to *url.URL, q request) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, q.method, to.String()+q.path, q.body)
	if err != nil {
		return nil, err
	}
	r.Header.Set("User-Agent", "ProxCenter Desktop")
	r.Header.Set("Accept", q.accept)
	if q.body != nil {
		r.Header.Set("Content-Type", q.kind)
	}
	if q.token != "" {
		r.Header.Set("X-Setup-Token", q.token)
	}
	for name, v := range q.header {
		r.Header.Set(name, v)
	}
	res, err := c.http.Do(r)
	if err != nil && q.lost != nil && !unsent(err) {
		q.lost()
	}
	return res, err
}

// Get reads a path into a T.
func Get[T any](ctx context.Context, c *Client, path string) (T, error) {
	return Send[T](ctx, c, http.MethodGet, path, nil)
}

// Send sends a body as JSON, or none when it is nil, and reads the answer into
// a T.
func Send[T any](ctx context.Context, c *Client, method, path string, body any) (out T, err error) {
	return sendWithin[T](ctx, c, deadline, method, path, body)
}

// sendWithin is Send for a request that may take longer, or less.
func sendWithin[T any](ctx context.Context, c *Client, most time.Duration, method, path string, body any) (out T, err error) {
	ctx, cancel := context.WithTimeout(ctx, most)
	defer cancel()
	q := request{method: method, path: path, kind: "application/json", accept: "application/json"}
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return out, err
		}
		q.body = bytes.NewReader(raw)
	}
	return answer[T](ctx, c, q)
}

func answer[T any](ctx context.Context, c *Client, q request) (out T, err error) {
	res, err := c.do(ctx, q)
	if err != nil {
		return out, err
	}
	return decode[T](res, q.path)
}

// decode reads an answer into a T.
func decode[T any](res *http.Response, path string) (out T, err error) {
	raw, err := whole(res)
	if err != nil {
		return out, err
	}
	return parse[T](raw, path)
}

// whole reads an answer to its end.
func whole(res *http.Response) ([]byte, error) {
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err == nil && len(raw) > maxAnswer {
		err = errors.New("the answer of the server is too large")
	}
	return raw, err
}

func parse[T any](raw []byte, path string) (out T, err error) {
	if len(raw) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fmt.Errorf("the server answered %s with something else than expected: %w", path, err)
	}
	return out, nil
}

// Event is one message of a live stream.
type Event struct {
	Name string
	Data json.RawMessage
}

// Events follows a live stream until it ends or ctx does. It returns nil when
// the server ended it.
func (c *Client) Events(ctx context.Context, path string, each func(Event)) error {
	res, err := c.do(ctx, request{method: http.MethodGet, path: path, accept: "text/event-stream"})
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	lines := bufio.NewScanner(res.Body)
	lines.Buffer(nil, maxAnswer)
	var name string
	var data []byte
	for lines.Scan() {
		line := lines.Text()
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch {
		case line == "":
			if data != nil {
				each(Event{name, data})
			}
			name, data = "", nil
		case field == "event":
			name = value
		case field == "data":
			if data != nil {
				data = append(data, '\n')
			}
			data = append(data, value...)
		}
	}
	return lines.Err()
}
