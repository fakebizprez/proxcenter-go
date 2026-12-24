// Package k8s is what every Kubernetes route is built on: the clusters of a
// tenant, a client for them, who may do what in which namespace, and the
// hiding of secrets.
//
// The client is a small one on net/http. client-go would bring typed objects,
// while these routes show and change whatever a cluster holds, and its dialer,
// proxy and redirect rules would each need the address checks of this package.
package k8s

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
)

const (
	// Deadline is how long one call of an operation may take.
	Deadline = 10 * time.Second
	// listDeadline is for a list, which may be large.
	listDeadline = 45 * time.Second

	maxAnswer = 256 << 20
)

// The kinds of a stored credential.
const (
	Token      = "token"
	ClientCert = "client_cert"
)

// Credential is how ProxCenter gets into a cluster. Never log it.
type Credential struct {
	Server     string // the address of the API server
	CA         string // PEM, or empty
	ServerName string // the name to expect in the certificate, or empty
	Insecure   bool   // do not check the certificate
	Kind       string // Token or ClientCert
	Secret     string // the token, or the certificate and its key as PEM
	Context    string
}

// Format keeps the secret out of a log.
func (c Credential) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "k8s.Credential("+c.Server+")")
}

// Identity is who a client acts as in the cluster.
type Identity struct {
	User   string
	Groups []string
}

// Client talks to one API server and to no other host.
type Client struct {
	base  *url.URL
	http  *http.Client
	token string
	as    *Identity
}

var pemBlock = regexp.MustCompile(`(?s)-----BEGIN ([^-]+)-----.*?-----END [^-]+-----`)

// SplitPEM returns the certificates and the private keys of a text.
func SplitPEM(text string) (cert, key string) {
	var certs, keys []string
	for _, m := range pemBlock.FindAllStringSubmatch(text, -1) {
		switch {
		case strings.Contains(m[1], "CERTIFICATE"):
			certs = append(certs, m[0])
		case strings.HasSuffix(m[1], "PRIVATE KEY"):
			keys = append(keys, m[0])
		}
	}
	return strings.Join(certs, "\n"), strings.Join(keys, "\n")
}

// ErrConfig says that a stored credential cannot be used.
var ErrConfig = errors.New("the credential of the cluster cannot be used")

// Connect returns a client. It calls nothing yet.
func Connect(cred Credential) (*Client, error) {
	u, err := serverURL(cred.Server)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	conf := &tls.Config{ServerName: cred.ServerName, InsecureSkipVerify: cred.Insecure, MinVersion: tls.VersionTLS12}
	if cred.CA != "" {
		conf.RootCAs = x509.NewCertPool()
		if !conf.RootCAs.AppendCertsFromPEM([]byte(cred.CA)) && !cred.Insecure {
			return nil, fmt.Errorf("%w: no certificate in the CA", ErrConfig)
		}
	}
	c := &Client{base: u}
	switch cred.Kind {
	case Token:
		c.token = cred.Secret
	case ClientCert:
		certPEM, keyPEM := SplitPEM(cred.Secret)
		pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if err != nil {
			return nil, fmt.Errorf("%w: the client certificate does not fit its key", ErrConfig)
		}
		conf.Certificates = []tls.Certificate{pair}
	default:
		return nil, fmt.Errorf("%w: unknown kind", ErrConfig)
	}
	t := Guard{Host: hostPort(u)}.Transport()
	t.TLSClientConfig = conf
	c.http = &http.Client{Transport: t, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || hostPort(r.URL) != hostPort(u) || len(via) > 5 {
			return fmt.Errorf("%w: refusing a redirect to another server", ErrBlocked)
		}
		return nil
	}}
	return c, nil
}

// plain is a header value without a space or a line break.
var plain = regexp.MustCompile(`^[\x21-\x7e]+$`)

// As returns a client that acts as someone else, so that Kubernetes applies
// their rights and not those of ProxCenter's credential.
func (c *Client) As(id Identity) (*Client, error) {
	if !plain.MatchString(id.User) || len(id.Groups) == 0 || slices.ContainsFunc(id.Groups, func(g string) bool { return !plain.MatchString(g) }) {
		return nil, fmt.Errorf("%w: invalid identity", ErrConfig)
	}
	other := *c
	other.as = &Identity{id.User, slices.Clone(id.Groups)}
	return &other, nil
}

// Close ends the connections nobody uses.
func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) header() http.Header {
	h := http.Header{}
	if c.token != "" {
		h.Set("Authorization", "Bearer "+c.token)
	}
	if c.as != nil {
		h.Set("Impersonate-User", c.as.User)
		for _, g := range c.as.Groups {
			h.Add("Impersonate-Group", g)
		}
	}
	return h
}

// Error is a refusal of the API server.
type Error struct {
	Status  int
	Reason  string
	Message string // from the cluster: show it only where Node does
}

func (e *Error) Error() string { return fmt.Sprintf("the cluster answered %d", e.Status) }

// The codes of a failed call, as routes answer them.
const (
	AuthFailed  = "auth_failed"
	Forbidden   = "forbidden"
	NotFound    = "not_found"
	Conflict    = "conflict"
	Unreachable = "unreachable"
	Config      = "config"
)

// Code returns the code of an error, or "" for none.
func Code(err error) string {
	var e *Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrConfig):
		return Config
	case errors.As(err, &e):
		switch e.Status {
		case http.StatusUnauthorized:
			return AuthFailed
		case http.StatusForbidden:
			return Forbidden
		case http.StatusNotFound:
			return NotFound
		case http.StatusConflict:
			return Conflict
		}
	}
	return Unreachable
}

// IsNotFound reports whether the cluster does not have what was asked.
func IsNotFound(err error) bool { return Code(err) == NotFound }

// The content types of a patch.
const (
	MergePatch     = "application/merge-patch+json"
	StrategicPatch = "application/strategic-merge-patch+json"
	JSONPatch      = "application/json-patch+json"
	ApplyPatch     = "application/apply-patch+yaml"
)

// Request is one call.
type Request struct {
	Method string // GET when empty
	Path   string // from Path
	Query  url.Values
	Body   any    // sent as JSON when not nil
	Type   string // of the body, application/json when empty
	Accept string
	// Timeout is Deadline when zero.
	Timeout time.Duration
	// Stay follows no redirect. It is for what a service inside the cluster
	// answers, which may not send ProxCenter's credential elsewhere.
	Stay bool
}

// Path puts the parts of an address together. A part that would move in the
// path makes it empty, which no call accepts.
func Path(parts ...string) string {
	var b strings.Builder
	for i, p := range parts {
		if i == 0 {
			b.WriteString(p) // such as /api/v1
			continue
		}
		if p == "" || p == "." || p == ".." || strings.ContainsAny(p, "/\\%?#") {
			return ""
		}
		b.WriteString("/" + url.PathEscape(p))
	}
	return b.String()
}

func (c *Client) address(path string, q url.Values) (string, error) {
	if !strings.HasPrefix(path, "/") {
		return "", &Error{Status: http.StatusNotFound, Reason: "NotFound", Message: "not a path of the API"}
	}
	address := c.base.Scheme + "://" + c.base.Host + strings.TrimRight(c.base.EscapedPath(), "/") + path
	if len(q) > 0 {
		address += "?" + q.Encode()
	}
	return address, nil
}

// Raw sends a request and returns the answer as it came. An answer of more
// than limit bytes is an error.
func (c *Client) Raw(ctx context.Context, r Request, limit int64) ([]byte, error) {
	address, err := c.address(r.Path, r.Query)
	if err != nil {
		return nil, err
	}
	var body io.Reader
	if r.Body != nil {
		raw, err := json.Marshal(r.Body)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(raw)
	}
	timeout := r.Timeout
	if timeout == 0 {
		timeout = Deadline
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, address, body)
	if err != nil {
		return nil, err
	}
	req.Header = c.header()
	req.Header.Set("Accept", "application/json")
	if r.Accept != "" {
		req.Header.Set("Accept", r.Accept)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		if r.Type != "" {
			req.Header.Set("Content-Type", r.Type)
		}
	}
	hc := *c.http
	if r.Stay {
		hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	res, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		e := &Error{Status: res.StatusCode}
		if v, err := Decode(raw); err == nil {
			e.Reason, e.Message = Text(v, "reason"), Text(v, "message")
		}
		return nil, e
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("the answer of the cluster is too large")
	}
	return raw, nil
}

// Do sends a request and returns the object in the answer.
func (c *Client) Do(ctx context.Context, r Request) (Object, error) {
	raw, err := c.Raw(ctx, r, maxAnswer)
	if err != nil {
		return nil, err
	}
	v, err := Decode(raw)
	if err != nil {
		return nil, fmt.Errorf("the answer of the cluster is not JSON: %w", err)
	}
	o, ok := v.(Object)
	if !ok {
		return nil, errors.New("the answer of the cluster is not an object")
	}
	return o, nil
}

// Get reads an object.
func (c *Client) Get(ctx context.Context, path string) (Object, error) {
	return c.Do(ctx, Request{Path: path})
}

// Send changes something. contentType is only for a patch.
func (c *Client) Send(ctx context.Context, method, path string, body any, contentType string) (Object, error) {
	return c.Do(ctx, Request{Method: method, Path: path, Body: body, Type: contentType})
}

// Delete deletes an object. One that is gone is an error: see IsNotFound.
func (c *Client) Delete(ctx context.Context, path string) error {
	_, err := c.Do(ctx, Request{Method: http.MethodDelete, Path: path})
	return err
}

// List is the answer to a list.
type List struct {
	Items []any
	// More reports that the cluster has more than it gave.
	More bool
	// Remaining is how many more, or -1 when it does not say.
	Remaining int64

	next string
}

// List reads one page of a list.
func (c *Client) List(ctx context.Context, path string, q url.Values) (List, error) {
	o, err := c.Do(ctx, Request{Path: path, Query: q, Timeout: listDeadline})
	if err != nil {
		return List{}, err
	}
	return listOf(o), nil
}

func listOf(o Object) List {
	l := List{Items: Items(o, "items"), next: Text(o, "metadata", "continue"), Remaining: -1}
	l.More = l.next != ""
	if n, ok := At(o, "metadata", "remainingItemCount").(json.Number); ok {
		l.Remaining, _ = n.Int64()
	}
	return l
}

// The limits of All.
const (
	pageSize     = 500
	pageDeadline = 15 * time.Second
)

// All reads a list page by page, up to 5000 objects. More is set when the
// cluster still had more.
func (c *Client) All(ctx context.Context, path string, q url.Values) (List, error) {
	ctx, cancel := context.WithTimeout(ctx, listDeadline)
	defer cancel()
	query := url.Values{}
	for k, v := range q {
		query[k] = v
	}
	query.Set("limit", strconv.Itoa(pageSize))
	var all List
	for page := range 10 {
		o, err := c.Do(ctx, Request{Path: path, Query: query, Timeout: pageDeadline})
		if err != nil {
			if page > 0 && ctx.Err() == context.DeadlineExceeded {
				all.More = true
				return all, nil
			}
			return List{}, err
		}
		l := listOf(o)
		all.Items = append(all.Items, l.Items...)
		if all.More = l.More; !l.More {
			return all, nil
		}
		query.Set("continue", l.next)
	}
	return all, nil
}

// Dial opens a WebSocket to the API server, such as a pod exec. A refusal is
// an *Error.
func (c *Client) Dial(ctx context.Context, path string, q url.Values, protocol string) (*websocket.Conn, error) {
	address, err := c.address(path, q)
	if err != nil {
		return nil, err
	}
	hc := *c.http
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	conn, res, err := websocket.Dial(ctx, address, &websocket.DialOptions{HTTPClient: &hc, HTTPHeader: c.header(), Subprotocols: []string{protocol}})
	if err != nil {
		if res != nil && res.StatusCode != http.StatusSwitchingProtocols {
			return nil, &Error{Status: res.StatusCode}
		}
		return nil, err
	}
	return conn, nil
}
