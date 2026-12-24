// Package dns proves to a certificate authority that a name is ours, by a TXT
// record that a name server publishes. Ported from
// legacy/frontend/src/lib/tls/dns.
//
// Intended difference from Node: a record is also removed when it never became
// visible, or when a later name of the same order failed.
package dns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Field is one field of the form of a provider.
type Field struct {
	Key              string
	Secret, Required bool
}

// Provider is a kind of name server that can be driven.
type Provider struct {
	ID, Label string
	Fields    []Field
	open      func(credentials map[string]string, client *http.Client) (server, error)
}

// Providers are the kinds there are.
var Providers = []Provider{
	{"powerdns", "PowerDNS", []Field{{Key: "apiUrl", Required: true}, {Key: "apiKey", Secret: true, Required: true}, {Key: "serverId"}}, openPowerDNS},
	{"rfc2136", "RFC 2136 (nsupdate, BIND)", []Field{{Key: "server", Required: true}, {Key: "keyName", Required: true}, {Key: "keyAlgorithm", Required: true}, {Key: "keySecret", Secret: true, Required: true}, {Key: "zone"}}, openUpdate},
	{"acmedns", "acme-dns", []Field{{Key: "apiUrl", Required: true}, {Key: "username", Required: true}, {Key: "password", Secret: true, Required: true}, {Key: "subdomain", Required: true}}, openACMEDNS},
}

// Find returns the provider with an id, or nil.
func Find(id string) *Provider {
	if i := slices.IndexFunc(Providers, func(p Provider) bool { return p.ID == id }); i >= 0 {
		return &Providers[i]
	}
	return nil
}

// Secret reports whether a field of the provider is a secret.
func (p *Provider) Secret(key string) bool {
	return p != nil && slices.ContainsFunc(p.Fields, func(f Field) bool { return f.Key == key && f.Secret })
}

// server is one name server. It changes TXT records only, and only the value
// it is given: others at the same name belong to someone else.
type server interface {
	add(ctx context.Context, name, value string) error
	remove(ctx context.Context, name, value string) error
	// check proves without a change that the credentials can manage the zone of
	// a name, as far as the server lets it.
	check(ctx context.Context, name string) error
}

// Zone is the name server of an install.
type Zone struct {
	server server
	mu     sync.Mutex // a wildcard and its base name share one record

	// Delay is how long to wait after a record is visible.
	Delay time.Duration
	// Public answers questions about the names of the Internet. Its zero value
	// is the resolver of the system.
	Public Resolver
	// Log gets a note when nobody could tell whether a record is visible.
	Log func(message string)
}

// Open returns the name server of a provider. Every field is in clear.
func Open(id string, credentials map[string]string, client *http.Client) (*Zone, error) {
	p := Find(id)
	if p == nil {
		return nil, errors.New("no DNS provider selected for DNS-01")
	}
	var missing []string
	clean := map[string]string{}
	for _, f := range p.Fields {
		if clean[f.Key] = strings.TrimSpace(credentials[f.Key]); clean[f.Key] == "" && f.Required {
			missing = append(missing, f.Key)
		}
	}
	if missing != nil {
		return nil, fmt.Errorf("%s: missing %s", p.Label, strings.Join(missing, ", "))
	}
	s, err := p.open(clean, client)
	if err != nil {
		return nil, err
	}
	return &Zone{server: s, Log: func(string) {}}, nil
}

// Check proves without a change that the credentials can manage the zone of a
// domain.
func (z *Zone) Check(ctx context.Context, domain string) error {
	return z.server.check(ctx, recordName(domain))
}

// Publish publishes a value for a domain, and returns when every name server
// of the zone shows it.
func (z *Zone) Publish(ctx context.Context, domain, value string) error {
	name := recordName(domain)
	z.mu.Lock()
	err := z.server.add(ctx, name, value)
	z.mu.Unlock()
	if err != nil {
		return err
	}
	checked, err := z.Public.wait(ctx, name, value)
	if err != nil {
		return err
	}
	if !checked {
		z.Log("no authoritative server of " + name + " answers from here; relying on the validation delay alone")
	}
	return sleep(ctx, z.Delay)
}

// Remove takes back what Publish did. A value that is gone is no error.
func (z *Zone) Remove(ctx context.Context, domain, value string) error {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.server.remove(ctx, recordName(domain), value)
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// recordName is where the proof for a domain goes. A wildcard shares it with
// its base name.
func recordName(domain string) string {
	return "_acme-challenge." + strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(domain, "*."), "."))
}

// candidates are the names that can be the zone of a name, the longest first.
func candidates(name string) []string {
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(name, ".")), ".")
	out := []string{}
	for i := range len(labels) - 1 {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}

// requestTime bounds one request. A server that goes quiet would hold the
// lease of the renewal otherwise.
const requestTime = 30 * time.Second

// api is the HTTP interface of a name server.
type api struct {
	label  string
	root   string
	header http.Header
	client *http.Client
}

func apiRoot(label, address string) (*url.URL, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme == "" || u.Host == "" && (u.Scheme == "http" || u.Scheme == "https") {
		return nil, fmt.Errorf("%s: the API URL is not a valid URL", label)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%s: the API URL must start with http:// or https://", label)
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host, Path: strings.TrimRight(u.Path, "/")}, nil
}

var spaces = regexp.MustCompile(`\s+`)

// send makes one request and reads its answer into out, which may be nil. It
// returns the status when it is a good one or one of allowed.
func (a api) send(ctx context.Context, method, path string, body, out any, allowed ...int) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTime)
	defer cancel()
	var in io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		in = strings.NewReader(string(raw))
	}
	r, err := http.NewRequestWithContext(ctx, method, a.root+path, in)
	if err != nil {
		return 0, err
	}
	r.Header = a.header.Clone()
	res, err := a.client.Do(r)
	if err != nil {
		var with *url.Error
		if errors.As(err, &with) {
			err = with.Err // without the address, which is named below
		}
		return 0, fmt.Errorf("%s: %s unreachable (%w)", a.label, r.URL.Host, err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	if err != nil {
		return 0, fmt.Errorf("%s: %s unreachable (%w)", a.label, r.URL.Host, err)
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		if slices.Contains(allowed, res.StatusCode) {
			return res.StatusCode, nil
		}
		detail := strings.TrimSpace(spaces.ReplaceAllString(string(raw), " "))
		if text := []rune(detail); len(text) > 300 {
			detail = string(text[:300])
		}
		if detail != "" {
			detail = " (" + detail + ")"
		}
		return res.StatusCode, fmt.Errorf("%s: HTTP %d on %s %s%s", a.label, res.StatusCode, method, r.URL.EscapedPath(), detail)
	}
	if out != nil && len(raw) > 0 && json.Unmarshal(raw, out) != nil {
		return 0, fmt.Errorf("%s: the answer of %s %s cannot be read", a.label, method, r.URL.EscapedPath())
	}
	return res.StatusCode, nil
}
