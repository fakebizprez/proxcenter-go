package k8sregistry

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const (
	quiet     = 10 * time.Second // how long a registry may say nothing
	longest   = 30 * time.Second // for one call
	maxAnswer = 5 << 20
)

// The codes of a registry that does not do its part.
const (
	badURL      = "invalid_url"
	blocked     = "blocked"
	unreachable = "unreachable"
	late        = "timeout"
	badTLS      = "tls"
	noAccess    = "auth_failed"
	notFound    = "not_found"
	tooLarge    = "too_large"
	badAnswer   = "bad_response"
)

// failure is why a registry gave nothing.
type failure struct {
	code   string
	status int // of its answer, or 0
}

func (f *failure) Error() string { return "the registry failed: " + f.code }

// client sends requests to a registry, and to the servers it names for a token.
type client struct{ http *http.Client }

func newClient(r remote, guard k8s.Guard) *client {
	t := guard.Transport()
	t.TLSClientConfig = &tls.Config{InsecureSkipVerify: r.Insecure, MinVersion: tls.VersionTLS12}
	t.ResponseHeaderTimeout, t.DisableCompression = quiet, true
	if deref(r.CA) != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM([]byte(*r.CA))
		t.TLSClientConfig.RootCAs = pool
	}
	return &client{&http.Client{Transport: t, Timeout: longest, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

type answer struct {
	status int
	header http.Header
	body   []byte
}

// header is one or more headers, as pairs.
type header []string

func (cl *client) send(ctx context.Context, method, address string, h header, body any) (*answer, error) {
	origin, _, err := proxmox.SplitURL(address)
	if err != nil || !strings.HasPrefix(origin, "https://") {
		return nil, &failure{code: badURL}
	}
	var sent io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		sent = bytes.NewReader(raw)
	}
	q, err := http.NewRequestWithContext(ctx, method, address, sent)
	if err != nil {
		return nil, &failure{code: badURL}
	}
	q.Header.Set("User-Agent", "ProxCenter")
	for i := 0; i < len(h); i += 2 {
		q.Header.Set(h[i], h[i+1])
	}
	res, err := cl.http.Do(q)
	if err != nil {
		return nil, network(ctx, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		return nil, network(ctx, err)
	}
	if len(raw) > maxAnswer {
		return nil, &failure{code: tooLarge}
	}
	return &answer{res.StatusCode, res.Header, raw}, nil
}

func (cl *client) close() { cl.http.CloseIdleConnections() }

func network(ctx context.Context, err error) error {
	var slow net.Error
	var untrusted *tls.CertificateVerificationError
	switch {
	case ctx.Err() != nil:
		return ctx.Err() // the caller left
	case errors.Is(err, k8s.ErrBlocked):
		return &failure{code: blocked}
	case errors.As(err, &untrusted):
		return &failure{code: badTLS}
	case errors.As(err, &slow) && slow.Timeout():
		return &failure{code: late}
	}
	return &failure{code: unreachable}
}

// ok refuses an answer that is no success.
func (a *answer) ok() error {
	switch {
	case a.status >= 200 && a.status < 300:
		return nil
	case a.status == http.StatusUnauthorized, a.status == http.StatusForbidden:
		return &failure{noAccess, a.status}
	case a.status == http.StatusNotFound:
		return &failure{notFound, a.status}
	}
	return &failure{badAnswer, a.status}
}

func (a *answer) json() (any, error) {
	if err := a.ok(); err != nil {
		return nil, err
	}
	v, err := k8s.Decode(a.body)
	if err != nil {
		return nil, &failure{code: badAnswer}
	}
	return v, nil
}

// next returns the address of the next page in a Link header, or "". An address
// at another server than base is an error: the credentials are not for it.
func (a *answer) next(base string) (string, error) {
	for part := range strings.SplitSeq(strings.Join(a.header.Values("Link"), ", "), ",") {
		target, params, _ := strings.Cut(part, ";")
		target = strings.TrimSpace(target)
		isNext := false
		for p := range strings.SplitSeq(params, ";") {
			isNext = isNext || strings.ReplaceAll(strings.ToLower(strings.TrimSpace(p)), `"`, "") == "rel=next"
		}
		if !isNext || !strings.HasPrefix(target, "<") || !strings.HasSuffix(target, ">") {
			continue
		}
		from, err := url.Parse(base)
		if err != nil {
			return "", nil
		}
		to, err := from.Parse(target[1 : len(target)-1])
		if err != nil {
			return "", nil
		}
		if to.Scheme != from.Scheme || !strings.EqualFold(to.Host, from.Host) || to.User != nil {
			return "", errElsewhere
		}
		return to.String(), nil
	}
	return "", nil
}

var errElsewhere = errors.New("the next page is at another server")

func basic(r remote) string {
	if deref(r.Username) == "" && r.Secret == "" {
		return ""
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(deref(r.Username)+":"+r.Secret))
}

// distribution speaks the API that every registry has. A call that is refused
// says where to get a token, so a public repository needs no credentials.
type distribution struct {
	*client
	remote
	base   string
	tokens map[string]string // by scope
}

func (d *distribution) get(ctx context.Context, address, scope string) (*answer, error) {
	ask := func(authorization string) (*answer, error) {
		h := header{"Accept", "application/json"}
		if authorization != "" {
			h = append(h, "Authorization", authorization)
		}
		return d.send(ctx, http.MethodGet, address, h, nil)
	}
	authorization := ""
	if token := d.tokens[scope]; token != "" {
		authorization = "Bearer " + token
	}
	a, err := ask(authorization)
	if err != nil || a.status != http.StatusUnauthorized {
		return a, err
	}
	scheme, params := challenge(a.header.Get("WWW-Authenticate"))
	switch {
	case scheme == "bearer" && params["realm"] != "":
		token, err := d.token(ctx, params, scope)
		if err != nil {
			return nil, err
		}
		d.tokens[scope] = token
		return ask("Bearer " + token)
	case scheme == "basic" && basic(d.remote) != "":
		return ask(basic(d.remote))
	}
	return a, nil
}

func (d *distribution) token(ctx context.Context, params map[string]string, scope string) (string, error) {
	u, err := url.Parse(params["realm"])
	if err != nil {
		return "", &failure{code: badURL}
	}
	q := u.Query()
	if params["service"] != "" {
		q.Set("service", params["service"])
	}
	if s, ok := params["scope"]; ok {
		scope = s
	}
	q.Set("scope", scope)
	u.RawQuery = q.Encode()
	var h header
	if own := basic(d.remote); own != "" {
		h = header{"Authorization", own}
	}
	a, err := d.send(ctx, http.MethodGet, u.String(), h, nil)
	if err != nil {
		return "", err
	}
	v, err := a.json()
	if err != nil {
		return "", err
	}
	for _, name := range []string{"token", "access_token"} {
		if token := k8s.Text(v, name); token != "" {
			return token, nil
		}
	}
	return "", &failure{code: badAnswer}
}

// challenge reads a WWW-Authenticate header. A value in quotes may hold commas.
func challenge(text string) (scheme string, params map[string]string) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(text), " ")
	params = map[string]string{}
	for {
		key, value, ok := strings.Cut(rest, "=")
		if !ok {
			return strings.ToLower(scheme), params
		}
		if quoted, isQuoted := strings.CutPrefix(value, `"`); isQuoted {
			value, rest, _ = strings.Cut(quoted, `"`)
		} else {
			value, rest, _ = strings.Cut(value, ",")
			value = strings.TrimSpace(value)
		}
		if key = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(key, ",", " "))); key != "" {
			params[key] = value
		}
	}
}

// pages reads a list of names, page by page.
func (d *distribution) pages(ctx context.Context, path, scope, field string, limit int) (listing, error) {
	out := listing{items: []item{}}
	at := d.base + path
	for at != "" && len(out.items) < limit {
		a, err := d.get(ctx, at, scope)
		if err != nil {
			return listing{}, err
		}
		v, err := a.json()
		if err != nil {
			return listing{}, err
		}
		names, isList := k8s.At(v, field).([]any)
		if !isList && k8s.At(v, field) != nil {
			return listing{}, &failure{code: badAnswer}
		}
		for _, name := range names {
			text, ok := name.(string)
			if !ok {
				return listing{}, &failure{code: badAnswer}
			}
			out.items = append(out.items, item{"name": text})
		}
		if len(names) == 0 {
			at = ""
		} else if at, err = a.next(at); err != nil {
			out.cut = true
		}
	}
	out.cut = out.cut || at != ""
	return out.limit(limit), nil
}
