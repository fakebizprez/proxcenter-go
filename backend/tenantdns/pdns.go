package tenantdns

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/fakebizprez/proxcenter-go/backend/modelhost"
)

// client speaks to the API of a PowerDNS server.
type client struct {
	base, key string
	http      *http.Client
}

const (
	patience  = 15 * time.Second
	maxAnswer = 16 << 20
)

var errNoTLS = errors.New("without https the server must have a private address, or the key could be read on the way")

// address checks where the API of a server is, and returns it without a slash
// or the path of the API at its end.
func address(raw string) (string, error) {
	at, err := modelhost.Address(raw)
	if err != nil {
		return "", err
	}
	at = strings.TrimSuffix(strings.TrimSuffix(at, "/api/v1"), "/api")
	return at, nil
}

// near reports whether an address is in a private network or on this machine.
func near(ip netip.Addr) bool { return ip.IsPrivate() || ip.IsLoopback() }

// open returns a client. It never uses a proxy and follows no redirect, so the
// key goes nowhere else. ca is the only authority that counts when it is given.
func open(at, key, serverID, ca string) (*client, error) {
	at, err := address(at)
	if err != nil {
		return nil, err
	}
	var also func(netip.Addr) error
	if strings.HasPrefix(at, "http://") {
		also = func(ip netip.Addr) error {
			if !near(ip) {
				return errNoTLS
			}
			return nil
		}
	}
	t := &http.Transport{DialContext: modelhost.Dialer(also).DialContext, TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true}
	if ca != "" {
		t.TLSClientConfig = &tls.Config{RootCAs: x509.NewCertPool()}
		if !t.TLSClientConfig.RootCAs.AppendCertsFromPEM([]byte(ca)) {
			return nil, errors.New("the certificate authority is no certificate in PEM form")
		}
	}
	return &client{at + "/api/v1/servers/" + url.PathEscape(serverID), key, &http.Client{
		Transport: t, Timeout: patience, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// failure is a request that did not work.
type failure struct {
	status int    // 0 without an answer
	said   string // by PowerDNS
	sent   bool   // the request may have arrived
	err    error
}

func (f *failure) Error() string {
	if f.err != nil {
		return "the DNS server gives no answer: " + f.err.Error()
	}
	return strings.TrimSuffix(fmt.Sprintf("the DNS server answers %d: %s", f.status, f.said), ": ")
}

func (f *failure) Unwrap() error { return f.err }

// maybeDone reports whether a change that failed may be there all the same, or
// may still come.
func maybeDone(err error) bool {
	var f *failure
	if !errors.As(err, &f) {
		return false
	}
	return f.sent && (f.status == 0 || f.status < 300 || f.status >= 500)
}

// answered returns the status of an answer that was an error, or 0.
func answered(err error) int {
	var f *failure
	if !errors.As(err, &f) {
		return 0
	}
	return f.status
}

// words returns what PowerDNS says in an answer, in a form that can be shown.
func words(raw []byte) string {
	var body struct{ Error string }
	if json.Unmarshal(raw, &body) != nil {
		body.Error = string(raw)
	}
	clean := []rune(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(body.Error, "")))
	return strings.TrimSpace(string(clean[:min(len(clean), 300)]))
}

// send makes a request. out gets the answer, unless it is nil.
func (c *client) send(ctx context.Context, method, path string, body, out any) error {
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
	}
	f := &failure{}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { f.sent = true }})
	r, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	r.Header.Set("X-API-Key", c.key)
	r.Header.Set("Accept", "application/json")
	if _, ok := out.(*string); ok {
		r.Header.Set("Accept", "text/plain") // or the text of a zone comes inside JSON
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(r)
	if err != nil {
		f.err = err
		return f
	}
	defer res.Body.Close()
	f.status = res.StatusCode
	answer, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	switch {
	case res.StatusCode < 200 || res.StatusCode > 299:
		f.said = words(answer)
		return f
	case out == nil:
		return nil
	case err != nil:
		f.err = err
	case len(answer) > maxAnswer:
		f.err = errors.New("the answer is too large")
	default:
		if text, ok := out.(*string); ok {
			*text = string(answer)
			return nil
		}
		f.err = json.Unmarshal(answer, out)
	}
	if f.err != nil {
		return f
	}
	return nil
}

func (c *client) version(ctx context.Context) (string, error) {
	var out struct{ Version string }
	err := c.send(ctx, http.MethodGet, "", nil, &out)
	return cmp.Or(words([]byte(out.Version)), "?"), err
}

// remote is a zone as PowerDNS has it, with its name in our form.
type remote struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Account string `json:"account"`
	// Only the answer about one zone has these.
	Signed  bool    `json:"dnssec"`
	SOAEdit string  `json:"soa_edit_api"` // how the serial grows with a change
	Sets    []rrset `json:"rrsets"`
}

type rrset struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	Records []record `json:"records"`
}

type record struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

// canon returns the name of a zone or record in our form: small letters and no
// dot at the end. A variant such as example.org..inside answers for some
// visitors in place of example.org, so it counts as that.
func canon(name string) string {
	name, _, _ = strings.Cut(strings.ToLower(name), "..")
	return strings.TrimSuffix(name, ".")
}

// zones lists all zones of the server, without their records. A list that is
// cut off is an error, or a name that is taken would look free.
func (c *client) zones(ctx context.Context) ([]remote, error) {
	var all []remote
	if err := c.send(ctx, http.MethodGet, "/zones?dnssec=false", nil, &all); err != nil {
		return nil, err
	}
	if all == nil {
		return nil, &failure{sent: true, err: errors.New("the answer has no list of zones")}
	}
	for i := range all {
		if all[i].Name == "" {
			return nil, &failure{sent: true, err: errors.New("the list has a zone without a name")}
		}
		all[i].Name = canon(all[i].Name)
	}
	return all, nil
}

func (c *client) at(name string) string { return "/zones/" + url.PathEscape(name+".") }

// zone reads a zone with all its records, or nil when there is none. It never
// asks for a single set: PowerDNS 4.8 then leaves out the records that are
// switched off, and who writes the set back would delete them.
func (c *client) zone(ctx context.Context, name string) (*remote, error) {
	var z remote
	err := c.send(ctx, http.MethodGet, c.at(name), nil, &z)
	if answered(err) == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if z.Name != name+"." || z.Sets == nil {
		return nil, &failure{sent: true, err: errors.New("the answer is not about the zone")}
	}
	z.Name = canon(z.Name)
	return &z, nil
}

// mark writes the mark of a zone that was read whole, and leaves the rest of it as
// it is. Only a zone whose serial does not grow gets the usual setting for that.
// Other name servers would never fetch what a tenant writes there.
func (c *client) mark(ctx context.Context, z remote, mark string) error {
	body := map[string]string{"account": mark}
	if z.SOAEdit == "" {
		body["soa_edit_api"] = usualSOAEdit
	}
	return c.send(ctx, http.MethodPut, c.at(z.Name), body, nil)
}

const usualSOAEdit = "DEFAULT"
