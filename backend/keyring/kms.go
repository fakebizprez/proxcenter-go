package keyring

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// The remote key services. Errors carry the kind of provider and the HTTP
// status, never a secret or an address.

const (
	kmsTimeout  = 10 * time.Second
	kmsAttempts = 3
	kmsMaxBody  = 1 << 20
	// kmsContext binds a wrapped key to this use where the service allows it.
	kmsContext = "proxcenter/kek/v1"
)

// require returns the named settings, or an error naming the first that is
// missing.
func (s settings) require(names ...string) ([]string, error) {
	var out []string
	for _, name := range names {
		v := s.trimmed(name)
		if v == "" {
			return nil, fmt.Errorf("%s is required", name)
		}
		out = append(out, v)
	}
	return out, nil
}

// credential returns a reader for the setting name, or for the file that
// name_FILE points to. The file is read at each call, so a renewed credential
// is picked up.
func (s settings) credential(name string) (func() (string, error), error) {
	if plain := s.trimmed(name); plain != "" {
		return func() (string, error) { return plain, nil }, nil
	}
	path := s.trimmed(name + "_FILE")
	if path == "" {
		return nil, fmt.Errorf("%s or %s_FILE is required", name, name)
	}
	return func() (string, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("%s_FILE cannot be read", name)
		}
		if v := trim(string(raw)); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("%s_FILE is empty", name)
	}, nil
}

// kmsClient trusts the public authorities, or only the given ones.
func kmsClient(caFile, caPEM string) (*http.Client, error) {
	config := &tls.Config{}
	ca := []byte(caPEM)
	if caPEM == "" && caFile != "" {
		var err error
		if ca, err = os.ReadFile(caFile); err != nil {
			return nil, errors.New("the CA file cannot be read")
		}
	}
	if caPEM != "" || caFile != "" {
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(ca) {
			return nil, errors.New("the CA file holds no certificate")
		}
	}
	// Like Node: HTTP/1.1 only, and no proxy from the environment.
	return &http.Client{Transport: &http.Transport{TLSClientConfig: config, IdleConnTimeout: 90 * time.Second}}, nil
}

// post sends body and reads the answer into out. It tries again after a
// network error or a 5xx.
func post(ctx context.Context, client *http.Client, kind, address string, header map[string]string, body, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("%s: %w", kind, err)
	}
	for range kmsAttempts {
		if ctx.Err() != nil {
			return fmt.Errorf("%s: %w", kind, ctx.Err())
		}
		var again bool
		if again, err = postOnce(ctx, client, kind, address, header, raw, out); !again {
			return err
		}
	}
	return err
}

func postOnce(ctx context.Context, client *http.Client, kind, address string, header map[string]string, body []byte, out any) (again bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, kmsTimeout)
	defer cancel()
	failed := fmt.Errorf("%s: request failed", kind)
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return false, failed
	}
	r.Header.Set("Content-Type", "application/json")
	for name, value := range header {
		r.Header.Set(name, value)
	}
	res, err := client.Do(r)
	if err != nil {
		return true, failed
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		return res.StatusCode >= 500, fmt.Errorf("%s: HTTP %d", kind, res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, kmsMaxBody))
	if err != nil || json.Unmarshal(raw, out) != nil {
		return false, fmt.Errorf("%s: unreadable answer", kind)
	}
	return false, nil
}

func encode(clear []byte) string { return base64.StdEncoding.EncodeToString(clear) }

func ciphertext(kind, value string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("%s: no ciphertext in the answer", kind)
	}
	return value, nil
}

func plaintext(kind, value string) ([]byte, error) {
	if value == "" {
		return nil, fmt.Errorf("%s: no plaintext in the answer", kind)
	}
	clear, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("%s: unreadable plaintext in the answer", kind)
	}
	return clear, nil
}

// bearer is a service whose calls carry a fixed credential: OVHcloud KMS and
// Scaleway Key Manager.
type bearer struct {
	name, kind string
	client     *http.Client
	base       string
	header     string // the name of the header, and what precedes the credential
	prefix     string
	credential func() (string, error)
	extra      map[string]string // sent with every call
}

func newOVH(s settings) (provider, error) {
	v, err := s.require("PROXCENTER_KEK_OVH_ENDPOINT", "PROXCENTER_KEK_OVH_OKMS_ID", "PROXCENTER_KEK_OVH_KEY_ID")
	if err != nil {
		return nil, err
	}
	b := &bearer{
		name: "ovh:" + v[1] + "/" + v[2], kind: "ovh kms",
		base:   strings.TrimRight(v[0], "/") + "/api/" + url.PathEscape(v[1]) + "/v1/servicekey/" + url.PathEscape(v[2]),
		header: "Authorization", prefix: "Bearer ",
		extra: map[string]string{"context": kmsContext},
	}
	return b.finish(s, "PROXCENTER_KEK_OVH_TOKEN")
}

func newScaleway(s settings) (provider, error) {
	v, err := s.require("PROXCENTER_KEK_SCALEWAY_KEY_ID", "PROXCENTER_KEK_SCALEWAY_REGION")
	if err != nil {
		return nil, err
	}
	api := s.trimmed("PROXCENTER_KEK_SCALEWAY_API")
	if api == "" {
		api = "https://api.scaleway.com"
	}
	b := &bearer{
		name: "scaleway:" + v[1] + "/" + v[0], kind: "scaleway",
		base:   strings.TrimRight(api, "/") + "/key-manager/v1alpha1/regions/" + url.PathEscape(v[1]) + "/keys/" + url.PathEscape(v[0]),
		header: "X-Auth-Token",
		extra:  map[string]string{"associated_data": encode([]byte(kmsContext))},
	}
	return b.finish(s, "PROXCENTER_KEK_SCALEWAY_SECRET_KEY")
}

func (b *bearer) finish(s settings, credential string) (provider, error) {
	var err error
	if b.credential, err = s.credential(credential); err != nil {
		return nil, err
	}
	if b.client, err = kmsClient("", ""); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *bearer) ref() string { return b.name }

func (b *bearer) wrap(ctx context.Context, clear []byte) (string, error) {
	var out struct{ Ciphertext string }
	if err := b.call(ctx, "/encrypt", "plaintext", encode(clear), &out); err != nil {
		return "", err
	}
	return ciphertext(b.kind, out.Ciphertext)
}

func (b *bearer) unwrap(ctx context.Context, wrapped string) ([]byte, error) {
	var out struct{ Plaintext string }
	if err := b.call(ctx, "/decrypt", "ciphertext", wrapped, &out); err != nil {
		return nil, err
	}
	return plaintext(b.kind, out.Plaintext)
}

func (b *bearer) call(ctx context.Context, path, field, value string, out any) error {
	credential, err := b.credential()
	if err != nil {
		return err
	}
	body := map[string]string{field: value}
	for name, v := range b.extra {
		body[name] = v
	}
	return post(ctx, b.client, b.kind, b.base+path, map[string]string{b.header: b.prefix + credential}, body, out)
}

// vault is the Transit engine of Vault or OpenBao, with an AppRole login.
type vault struct {
	client                               *http.Client
	address, mount, key, role, namespace string
	secretID                             func() (string, error)

	// One login serves the calls until its token nears its end.
	mu    sync.Mutex
	token string
	until time.Time
}

func newVault(s settings) (provider, error) {
	v, err := s.require("PROXCENTER_KEK_VAULT_ADDR", "PROXCENTER_KEK_VAULT_KEY", "PROXCENTER_KEK_VAULT_ROLE_ID")
	if err != nil {
		return nil, err
	}
	p := &vault{address: strings.TrimRight(v[0], "/"), key: v[1], role: v[2], namespace: s.trimmed("PROXCENTER_KEK_VAULT_NAMESPACE")}
	if p.mount = strings.Trim(s.trimmed("PROXCENTER_KEK_VAULT_MOUNT"), "/"); p.mount == "" {
		p.mount = "transit"
	}
	if p.secretID, err = s.credential("PROXCENTER_KEK_VAULT_SECRET_ID"); err != nil {
		return nil, err
	}
	if p.client, err = kmsClient(s.trimmed("PROXCENTER_KEK_VAULT_CA_FILE"), s.trimmed("PROXCENTER_KEK_VAULT_CA_PEM")); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *vault) ref() string { return "vault:" + p.mount + "/" + p.key }

func (p *vault) wrap(ctx context.Context, clear []byte) (string, error) {
	var out struct{ Data struct{ Ciphertext string } }
	if err := p.call(ctx, "encrypt", map[string]string{"plaintext": encode(clear)}, &out); err != nil {
		return "", err
	}
	return ciphertext("vault", out.Data.Ciphertext)
}

func (p *vault) unwrap(ctx context.Context, wrapped string) ([]byte, error) {
	var out struct{ Data struct{ Plaintext string } }
	if err := p.call(ctx, "decrypt", map[string]string{"ciphertext": wrapped}, &out); err != nil {
		return nil, err
	}
	return plaintext("vault", out.Data.Plaintext)
}

func (p *vault) call(ctx context.Context, op string, body, out any) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	reused := time.Now().Before(p.until)
	if !reused {
		if err := p.login(ctx); err != nil {
			return err
		}
	}
	address := p.address + "/v1/" + p.mount + "/" + op + "/" + url.PathEscape(p.key)
	err := post(ctx, p.client, "vault", address, p.header(p.token), body, out)
	if err == nil || !reused {
		return err
	}
	// The token may have been revoked: one new login, once.
	p.until = time.Time{}
	if err := p.login(ctx); err != nil {
		return err
	}
	return post(ctx, p.client, "vault", address, p.header(p.token), body, out)
}

func (p *vault) header(token string) map[string]string {
	h := map[string]string{}
	if token != "" {
		h["X-Vault-Token"] = token
	}
	if p.namespace != "" {
		h["X-Vault-Namespace"] = p.namespace
	}
	return h
}

func (p *vault) login(ctx context.Context) error {
	secretID, err := p.secretID()
	if err != nil {
		return err
	}
	var out struct {
		Auth struct {
			Token string  `json:"client_token"`
			Lease float64 `json:"lease_duration"`
		}
	}
	body := map[string]string{"role_id": p.role, "secret_id": secretID}
	if err := post(ctx, p.client, "vault login", p.address+"/v1/auth/approle/login", p.header(""), body, &out); err != nil {
		return err
	}
	if out.Auth.Token == "" {
		return errors.New("vault login: no token in the answer")
	}
	p.token, p.until = out.Auth.Token, time.Now().Add(tokenReuse(out.Auth.Lease))
	return nil
}

// tokenReuse is how long a token serves: most of its lease, at most an hour.
func tokenReuse(leaseSeconds float64) time.Duration {
	if leaseSeconds <= 0 || leaseSeconds > 3600 {
		return time.Hour
	}
	return time.Duration(leaseSeconds * 0.8 * float64(time.Second))
}
