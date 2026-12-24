package proxmox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Kinds of trust an operator can confirm for a connection.
const (
	ClusterCA   = "cluster_ca"  // only the cluster's own authority vouches for a node
	Certificate = "certificate" // exactly this certificate, whatever its name
)

// Trust is what an operator confirmed about the certificate of a connection.
// Without one, the authorities of the system decide. Node carries its own list
// of authorities instead, so the two can differ for a rare public one.
type Trust struct {
	Kind        string `json:"kind"`
	PEM         string `json:"pem"`
	Fingerprint string `json:"fingerprint"` // SHA-256, as AA:BB:...
	// CheckName is false only for a cluster authority, when the address is not
	// in the certificates of the nodes.
	CheckName bool `json:"checkName"`
}

var notHex = regexp.MustCompile(`[^0-9A-F]`)

// NormalizeFingerprint writes a fingerprint as AA:BB:...
func NormalizeFingerprint(s string) string {
	hex := notHex.ReplaceAllString(strings.ToUpper(s), "")
	var pairs []string
	for ; len(hex) >= 2; hex = hex[2:] {
		pairs = append(pairs, hex[:2])
	}
	return strings.Join(pairs, ":")
}

func fingerprint(c *x509.Certificate) string {
	return NormalizeFingerprint(fmt.Sprintf("%x", sha256.Sum256(c.Raw)))
}

func parsePEM(s string) (*x509.Certificate, error) {
	for rest := []byte(s); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return nil, errors.New("not a PEM certificate")
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
}

func toPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func trustCertificate(c *x509.Certificate) *Trust {
	return &Trust{Kind: Certificate, PEM: toPEM(c), Fingerprint: fingerprint(c), CheckName: true}
}

// View describes the certificate that was confirmed.
func (t Trust) View() (CertificateView, error) {
	c, err := parsePEM(t.PEM)
	if err != nil {
		return CertificateView{}, fmt.Errorf("read a trusted certificate: %w", err)
	}
	return viewCertificate(c), nil
}

// Vouches reports whether the trust covers a certificate shown by host.
func (t Trust) Vouches(leafPEM, host string) bool {
	leaf, err := parsePEM(leafPEM)
	if err != nil {
		return false
	}
	if t.Kind == Certificate {
		return fingerprint(leaf) == t.Fingerprint
	}
	ca, err := parsePEM(t.PEM)
	now := time.Now()
	return err == nil && !now.Before(leaf.NotBefore) && !now.After(leaf.NotAfter) &&
		issuedBy(leaf, ca) && (!t.CheckName || namesHost(leaf, host))
}

// issuedBy checks the name, the key identifier, the key's purpose and the signature.
func issuedBy(leaf, ca *x509.Certificate) bool {
	return bytes.Equal(leaf.RawIssuer, ca.RawSubject) &&
		(len(leaf.AuthorityKeyId) == 0 || len(ca.SubjectKeyId) == 0 || bytes.Equal(leaf.AuthorityKeyId, ca.SubjectKeyId)) &&
		(ca.KeyUsage == 0 || ca.KeyUsage&x509.KeyUsageCertSign != 0) &&
		ca.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
}

func selfSigned(c *x509.Certificate) bool { return issuedBy(c, c) }

// namesHost reports whether a certificate is for host, a bare name or address.
// As in Node, the common name counts for a name when the certificate lists no
// other name; Go alone would refuse such a certificate.
func namesHost(c *x509.Certificate, host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return c.VerifyHostname(ip.String()) == nil
	}
	if len(c.DNSNames) == 0 && c.Subject.CommonName != "" {
		c = &x509.Certificate{DNSNames: []string{c.Subject.CommonName}}
	}
	return c.VerifyHostname(host) == nil
}

func nameError(c *x509.Certificate, host string) error {
	why := ""
	var alt, ips []string // Node keeps the order of the certificate; Proxmox puts addresses first
	for _, ip := range c.IPAddresses {
		ips = append(ips, ip.String())
		alt = append(alt, "IP Address:"+ip.String())
	}
	for _, name := range c.DNSNames {
		alt = append(alt, "DNS:"+name)
	}
	switch _, err := netip.ParseAddr(host); {
	case err == nil:
		why = fmt.Sprintf("IP: %s is not in the cert's list: %s", host, strings.Join(ips, ", "))
	case len(c.DNSNames) > 0:
		why = fmt.Sprintf("Host: %s. is not in the cert's altnames: %s", host, strings.Join(alt, ", "))
	case c.Subject.CommonName != "":
		why = fmt.Sprintf("Host: %s. is not cert's CN: %s", host, c.Subject.CommonName)
	default:
		why = "Cert does not contain a DNS name"
	}
	return errors.New("Hostname/IP does not match certificate's altnames: " + why)
}

// check decides whether to go on with a server, before anything is sent to it.
// t is nil for the authorities of the system.
func (t *Trust) check(host string, chain []*x509.Certificate) error {
	if len(chain) == 0 {
		return errors.New("no certificate presented")
	}
	leaf := chain[0]
	options := x509.VerifyOptions{Intermediates: x509.NewCertPool()}
	for _, c := range chain[1:] {
		options.Intermediates.AddCert(c)
	}
	var anchor *x509.Certificate
	if t != nil {
		// Never nil, which would mean the system's authorities. An anchor that
		// cannot be read leaves the pool empty, so nothing passes.
		options.Roots = x509.NewCertPool()
		options.Roots.AppendCertsFromPEM([]byte(t.PEM))
		anchor, _ = parsePEM(t.PEM)
	}
	chains, err := leaf.Verify(options)
	if err != nil {
		return chainError(t, leaf, anchor, err)
	}
	if t == nil {
		if !namesHost(leaf, host) {
			return nameError(leaf, host)
		}
		return nil
	}
	switch t.Kind {
	case Certificate:
		if got := fingerprint(leaf); got != t.Fingerprint {
			return fmt.Errorf("The server certificate changed (expected SHA-256 %s, got %s). Verify the certificate of this connection in Settings > Connections.", t.Fingerprint, got)
		}
		return nil
	case ClusterCA:
		// Go stops at any certificate in the pool. Node needs a real authority,
		// one that signed itself.
		rooted := false
		for _, c := range chains {
			rooted = rooted || selfSigned(c[len(c)-1])
		}
		if !rooted {
			if len(chains[0]) == 1 {
				return errors.New("unable to verify the first certificate")
			}
			return errors.New("unable to get issuer certificate")
		}
		if t.CheckName && !namesHost(leaf, host) {
			return nameError(leaf, host)
		}
		return nil
	}
	return errors.New("unknown kind of certificate trust")
}

// chainError words a refusal as Node does, without its advice about Node's options.
func chainError(t *Trust, leaf, anchor *x509.Certificate, err error) error {
	var invalid x509.CertificateInvalidError
	pinned := t != nil && t.Kind == Certificate
	switch now := time.Now(); {
	case now.After(leaf.NotAfter):
		return errors.New("certificate has expired")
	case now.Before(leaf.NotBefore):
		return errors.New("certificate is not yet valid")
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return errors.New("certificate has expired")
	case errors.As(err, &invalid) && invalid.Reason == x509.IncompatibleUsage:
		return errors.New("unsuitable certificate purpose")
	case bytes.Equal(leaf.RawIssuer, leaf.RawSubject):
		return errors.New("self-signed certificate")
	case pinned && len(leaf.ExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny):
		return errors.New("unsuitable certificate purpose")
	case pinned:
		return errors.New("unable to get local issuer certificate")
	case anchor != nil && bytes.Equal(leaf.RawIssuer, anchor.RawSubject):
		return errors.New("certificate signature failure")
	}
	return errors.New("unable to verify the first certificate")
}

// TLSConfig returns the settings to open a TLS connection to host, a bare name
// or address, with the trust of this connection. Consoles need it; the clients
// here use it by themselves.
func (c Connection) TLSConfig(host string) *tls.Config {
	return transportKey{c.InsecureTLS, c.Trust != nil, deref(c.Trust)}.config(host)
}

// transportKey names a pool of connections. Two servers share a pool only
// with identical trust. The zero value checks with the system's authorities.
type transportKey struct {
	insecure bool
	anchored bool
	trust    Trust
}

func deref(t *Trust) Trust {
	if t == nil {
		return Trust{}
	}
	return *t
}

func (k transportKey) config(host string) *tls.Config {
	config := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		// The check is ours, in VerifyConnection.
		InsecureSkipVerify: true,
	}
	if k.insecure {
		return config // left unverified by its operator
	}
	config.VerifyConnection = func(s tls.ConnectionState) error {
		var t *Trust
		if k.anchored {
			t = &k.trust
		}
		return t.check(host, s.PeerCertificates)
	}
	return config
}

// A host that is down must fail fast.
const connectTimeout = 5 * time.Second

// newTransport speaks HTTP/1.1 only, ignores proxy settings and does not ask
// for compression, as Node's client.
func newTransport(k transportKey) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return dial(ctx, addr, nil) },
		DialTLSContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return dial(ctx, addr, k.config(host))
		},
		DisableCompression:  true,
		MaxIdleConnsPerHost: 64,
		// Shorter than the 5 seconds pveproxy waits, so an old connection is
		// seldom used while the server closes it.
		IdleConnTimeout: 4 * time.Second,
		TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
}

func dial(caller context.Context, addr string, config *tls.Config) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(caller, connectTimeout)
	defer cancel()
	failed := func(err error) error {
		switch {
		case caller.Err() != nil:
			return contextError(caller.Err())
		case ctx.Err() != nil:
			return &ConnError{Class: ConnectTimeout, cause: err,
				Message: fmt.Sprintf("Connect Timeout Error (attempted address: %s, timeout: %dms)", addr, connectTimeout.Milliseconds())}
		}
		return networkError(err)
	}
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, failed(err)
	}
	if config == nil {
		return conn, nil
	}
	secured := tls.Client(conn, config)
	if err := secured.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		if ctx.Err() == nil && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
			return nil, &ConnError{Class: Unreachable, code: "ECONNRESET", cause: err,
				Message: "Client network socket disconnected before secure TLS connection was established"}
		}
		return nil, failed(err)
	}
	return secured, nil
}

// HypervisorClient is for the API of another hypervisor, such as Nutanix or
// XCP-ng: HTTP/1.1, no compression, and certificates checked unless insecure.
func HypervisorClient(insecure bool) *http.Client {
	return &http.Client{Transport: uncompressed{newTransport(transportKey{insecure: insecure})}}
}

// uncompressed asks for a plain answer, as Node does, because without the
// header a server may choose to compress.
type uncompressed struct{ *http.Transport }

func (t uncompressed) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Header.Get("Accept-Encoding") == "" {
		r = r.Clone(r.Context())
		r.Header.Set("Accept-Encoding", "identity")
	}
	return t.Transport.RoundTrip(r)
}
