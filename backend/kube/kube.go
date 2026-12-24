// Package kube reads the Kubernetes clusters that tenants registered. The
// address of a cluster comes from a user, so a client connects to no address
// of this machine or of the network around it, and follows no redirect.
package kube

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Cluster is a registered cluster with its opened credential.
type Cluster struct {
	ID, Name string
	// Version changes with the credential and the address.
	Version    int
	Server     string
	CA         string // PEM
	ServerName string
	Insecure   bool   // the certificate is not checked
	Token      string // or else
	Pair       string // a client certificate and its key, as PEM
}

// ErrUnknown is the error for a cluster the tenant does not have.
var ErrUnknown = errors.New("Cluster not found") //nolint:staticcheck // it is the text of the answer

// Load reads a cluster of a tenant.
func Load(ctx context.Context, db *pgxpool.Pool, open func(string) (string, error), tenant, id string) (Cluster, error) {
	c := Cluster{ID: id}
	var sealed, kind string
	err := db.QueryRow(ctx, `SELECT name, credential_version, api_server_url, coalesce(ca_data_pem, ''), coalesce(tls_server_name, ''), insecure_skip_tls_verify, credential_enc, credential_type::text
		FROM kubernetes_clusters WHERE id = $1 AND tenant_id = $2`, id, tenant).Scan(&c.Name, &c.Version, &c.Server, &c.CA, &c.ServerName, &c.Insecure, &sealed, &kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrUnknown
	}
	if err != nil {
		return c, fmt.Errorf("read a Kubernetes cluster: %w", err)
	}
	secret, err := open(sealed)
	if err != nil {
		return c, fmt.Errorf("open the credential of a Kubernetes cluster: %w", err)
	}
	if kind == "token" {
		c.Token = secret
	} else {
		c.Pair = secret
	}
	return c, nil
}

// Error is why a cluster did not answer. Its code is what the API shows.
type Error struct {
	Code   string // auth_failed, forbidden, not_found, conflict, unreachable or config
	Status int    // zero without an answer
	// Message is the text of the cluster. It is not for the user.
	Message string
}

func (e *Error) Error() string { return "the Kubernetes cluster answered: " + e.Code }

func refusal(status int, message string) *Error {
	code := map[int]string{401: "auth_failed", 403: "forbidden", 404: "not_found", 409: "conflict"}[status]
	if code == "" {
		code = "unreachable"
	}
	return &Error{code, status, message}
}

const (
	longestCall = 15 * time.Second
	mostAnswer  = 32 << 20 // of one list, which has 500 objects at most
)

// Client calls the API of one cluster.
type Client struct {
	base, token string
	http        *http.Client
}

// New returns a client. It connects to nothing yet.
func New(c Cluster) (*Client, error) {
	u, err := url.Parse(c.Server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, &Error{Code: "config"}
	}
	how := &tls.Config{ServerName: c.ServerName, InsecureSkipVerify: c.Insecure} //nolint:gosec // the user chose so for this cluster
	if c.CA != "" {
		how.RootCAs = x509.NewCertPool()
		how.RootCAs.AppendCertsFromPEM([]byte(c.CA))
	}
	if c.Token == "" {
		pair, err := readPair(c.Pair)
		if err != nil {
			return nil, &Error{Code: "unreachable"} // as Node, which finds out when it connects
		}
		how.Certificates = []tls.Certificate{pair}
	}
	u.RawQuery, u.Fragment, u.User = "", "", nil
	return &Client{strings.TrimRight(u.String(), "/"), c.Token, &http.Client{
		Transport: &http.Transport{
			DialContext:     (&net.Dialer{Timeout: longestCall, Control: guard}).DialContext,
			TLSClientConfig: how, TLSHandshakeTimeout: longestCall, IdleConnTimeout: 30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Close ends the connections that are kept open.
func (k *Client) Close() { k.http.CloseIdleConnections() }

func readPair(text string) (tls.Certificate, error) {
	var cert, key []byte
	for rest := []byte(text); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			cert = append(cert, pem.EncodeToMemory(b)...)
		} else if strings.HasSuffix(b.Type, "PRIVATE KEY") {
			key = append(key, pem.EncodeToMemory(b)...)
		}
	}
	return tls.X509KeyPair(cert, key)
}

// guard refuses an address right before the connection to it, so a name that
// leads there is refused too.
func guard(_, address string, _ syscall.RawConn) error {
	at, err := netip.ParseAddrPort(address)
	if err != nil || !Allowed(at.Addr()) {
		return errors.New("a Kubernetes cluster cannot have this address")
	}
	return nil
}

var (
	notAllowed = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("255.255.255.255/32"),
	}
	// These carry an IPv4 address in their last bytes.
	carriers = []netip.Prefix{netip.MustParsePrefix("::/96"), netip.MustParsePrefix("64:ff9b::/96")}
)

// Allowed reports whether a cluster may be at an address. Private networks are
// allowed, since most clusters are there.
func Allowed(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return false
	}
	for _, p := range notAllowed {
		if p.Contains(ip) {
			return false
		}
	}
	for _, p := range carriers {
		if p.Contains(ip) {
			b := ip.As16()
			return Allowed(netip.AddrFrom4([4]byte(b[12:])))
		}
	}
	return true
}

// Get reads a path of the API into v. An error is an *Error.
func (k *Client) Get(ctx context.Context, path string, v any) error {
	raw, err := k.call(ctx, http.MethodGet, path, nil, nil)
	if err == nil && json.Unmarshal(raw, v) != nil {
		err = &Error{Code: "unreachable"}
	}
	return err
}

// Try sends an object that must not be stored: the server only says whether
// it would accept it. It acts as the given user and groups.
func (k *Client) Try(ctx context.Context, path string, object any, user string, groups ...string) error {
	body, err := json.Marshal(object)
	if err != nil {
		return fmt.Errorf("write a Kubernetes object: %w", err)
	}
	_, err = k.call(ctx, http.MethodPost, path+"?dryRun=All", body, http.Header{"Impersonate-User": {user}, "Impersonate-Group": groups})
	return err
}

func (k *Client) call(ctx context.Context, method, path string, body []byte, header http.Header) ([]byte, error) {
	ctx, stop := context.WithTimeout(ctx, longestCall)
	defer stop()
	req, err := http.NewRequestWithContext(ctx, method, k.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, &Error{Code: "config"}
	}
	for name, values := range header {
		req.Header[name] = values
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if k.token != "" {
		req.Header.Set("Authorization", "Bearer "+k.token)
	}
	res, err := k.http.Do(req)
	if err != nil {
		return nil, &Error{Code: "unreachable"}
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, mostAnswer))
	if res.StatusCode >= 300 {
		var status struct{ Message string }
		_ = json.Unmarshal(raw, &status)
		return nil, refusal(res.StatusCode, status.Message)
	}
	if err != nil {
		return nil, &Error{Code: "unreachable"}
	}
	return raw, nil
}
