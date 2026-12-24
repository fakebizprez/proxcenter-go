package proxmox

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"
)

const pveAuthority = "PVE Cluster Manager CA"

// CertificateView is what an operator sees of a certificate before trusting it.
type CertificateView struct {
	CommonName         string  `json:"commonName"`
	IssuerCommonName   string  `json:"issuerCommonName"`
	IssuerOrganization string  `json:"issuerOrganization"`
	ClusterID          *string `json:"clusterId"` // of a Proxmox VE authority
	Fingerprint        string  `json:"fingerprint"`
	ValidTo            string  `json:"validTo"`
	SelfSigned         bool    `json:"selfSigned"`
	PVENode            bool    `json:"pveNode"` // signed by a Proxmox VE cluster
}

func viewCertificate(c *x509.Certificate) CertificateView {
	first := func(values []string) string {
		if len(values) == 0 {
			return ""
		}
		return values[0]
	}
	v := CertificateView{
		CommonName:         c.Subject.CommonName,
		IssuerCommonName:   c.Issuer.CommonName,
		IssuerOrganization: first(c.Issuer.Organization),
		Fingerprint:        fingerprint(c),
		ValidTo:            c.NotAfter.UTC().Format("2006-01-02T15:04:05.000Z"),
		SelfSigned:         selfSigned(c),
	}
	v.PVENode = v.IssuerOrganization == pveAuthority
	if id := first(c.Issuer.OrganizationalUnit); v.PVENode && id != "" {
		v.ClusterID = &id
	}
	return v
}

// ProbeError is an address whose certificate cannot be read.
type ProbeError struct{ message string }

func (e *ProbeError) Error() string { return e.message }

// Probe is what a server presents.
type Probe struct {
	Host            string
	Port            string
	TrustedBySystem bool // the system's authorities vouch for it, name included
	NameMatches     bool
	Certificate     CertificateView
	PEM             string

	leaf *x509.Certificate
}

// ProbeTLS reads the certificate of a server. It sends nothing after the
// handshake, so no token leaves before an operator has seen the certificate.
func ProbeTLS(ctx context.Context, baseURL string) (*Probe, error) {
	const limit = 8 * time.Second
	a, err := parseAddress(baseURL)
	switch {
	case errors.Is(err, errBadScheme) || err == nil && a.scheme != "https":
		return nil, &ProbeError{"The address must start with https://"}
	case err != nil:
		return nil, &ProbeError{"Invalid address: " + baseURL}
	}
	p := &Probe{Host: a.bareHost(), Port: a.portOrDefault()}
	at := p.Host + ":" + p.Port
	timed, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	unreachable := func(err error) error {
		message := networkError(err).Message
		if ctx.Err() == nil && timed.Err() != nil {
			message = fmt.Sprintf("TLS handshake timeout after %dms", limit.Milliseconds())
		}
		return &ProbeError{"Unable to reach " + at + ": " + message}
	}
	conn, err := new(net.Dialer).DialContext(timed, "tcp", net.JoinHostPort(p.Host, p.Port))
	if err != nil {
		return nil, unreachable(err)
	}
	defer conn.Close()
	secured := tls.Client(conn, transportKey{insecure: true}.config(p.Host))
	if err := secured.HandshakeContext(timed); err != nil {
		return nil, unreachable(err)
	}
	chain := secured.ConnectionState().PeerCertificates
	if len(chain) == 0 {
		return nil, &ProbeError{"Unable to read the certificate of " + at}
	}
	p.leaf = chain[0]
	p.PEM = toPEM(p.leaf)
	p.Certificate = viewCertificate(p.leaf)
	p.NameMatches = namesHost(p.leaf, p.Host)
	p.TrustedBySystem = (*Trust)(nil).check(p.Host, chain) == nil
	return p, nil
}

// Confirmation is what an operator must confirm before a token is sent.
type Confirmation struct {
	Address     string           `json:"address"`
	NameMatches bool             `json:"nameMatches"`
	Presented   CertificateView  `json:"presented"`
	Authority   *CertificateView `json:"authority"` // of the cluster, when it could be read
	Kind        string           `json:"proposedKind"`
	Fingerprint string           `json:"confirmFingerprint"`
	// ChangedFrom is the fingerprint trusted until now.
	ChangedFrom *string `json:"changedFrom"`
	// AuthorityUnreadable means the token cannot read the cluster's authority,
	// so the certificate of the node itself is trusted instead.
	AuthorityUnreadable bool `json:"authorityUnreadable"`
}

// ConfirmationRequired is returned until the operator confirms a fingerprint.
type ConfirmationRequired struct{ View Confirmation }

func (*ConfirmationRequired) Error() string {
	return "The server certificate is not trusted yet: confirm its fingerprint"
}

// Body is the answer of a route to this error.
func (e *ConfirmationRequired) Body() any {
	return struct {
		Error string       `json:"error"`
		Code  string       `json:"code"`
		TLS   Confirmation `json:"tls"`
	}{e.Error(), "tls_confirmation_required", e.View}
}

// TrustRequest asks for the trust to store with a connection.
type TrustRequest struct {
	PBS       bool // a Backup Server, whose certificate is trusted as it is
	BaseURL   string
	Token     Token
	Confirmed string // the fingerprint the operator confirmed, empty at first
	// TokenInUse means the token already goes to this same address, so the
	// cluster's authority may be read before the operator confirms.
	TokenInUse bool
	Previous   *string // the fingerprint trusted until now
}

// EstablishTrust returns the trust to store, nil when the system's authorities
// vouch for the server, or a *ConfirmationRequired. An address whose
// certificate cannot be read gives a *ProbeError.
func (c *Client) EstablishTrust(ctx context.Context, r TrustRequest) (*Trust, error) {
	p, err := ProbeTLS(ctx, r.BaseURL)
	if err != nil {
		return nil, err
	}
	if p.TrustedBySystem {
		return nil, nil
	}
	confirmed := NormalizeFingerprint(r.Confirmed)
	seen := confirmed == p.Certificate.Fingerprint
	// The token goes out only to a certificate the operator confirmed, or to a
	// server that already gets it. This is checked again at each connection,
	// because reading the authority accepts exactly the certificate probed.
	if !seen && !r.TokenInUse {
		return nil, &ConfirmationRequired{p.confirmation(r, nil, false)}
	}
	trust, unreadable := c.resolveTrust(ctx, p, r)
	// The window may have shown the authority instead of the certificate.
	if !seen && confirmed != trust.Fingerprint {
		return nil, &ConfirmationRequired{p.confirmation(r, trust, unreadable)}
	}
	return trust, nil
}

func (p *Probe) confirmation(r TrustRequest, t *Trust, unreadable bool) Confirmation {
	v := Confirmation{
		Address: r.BaseURL, NameMatches: p.NameMatches, Presented: p.Certificate,
		Kind: Certificate, Fingerprint: p.Certificate.Fingerprint, ChangedFrom: r.Previous, AuthorityUnreadable: unreadable,
	}
	if t == nil && p.Certificate.PVENode && !p.Certificate.SelfSigned {
		v.Kind = ClusterCA
	}
	if t != nil && t.Kind == ClusterCA {
		if ca, err := parsePEM(t.PEM); err == nil {
			authority := viewCertificate(ca)
			v.Kind, v.Authority, v.Fingerprint = ClusterCA, &authority, authority.Fingerprint
		}
	}
	return v
}

// resolveTrust prefers the authority of the cluster, so that a renewed node
// certificate stays trusted. pveproxy does not present that authority. Only a
// call with the token returns it, and it counts only if it really signed the
// certificate of the node.
func (c *Client) resolveTrust(ctx context.Context, p *Probe, r TrustRequest) (t *Trust, unreadable bool) {
	leaf := trustCertificate(p.leaf)
	if r.PBS || p.Certificate.SelfSigned || !p.Certificate.PVENode {
		return leaf, false
	}
	for _, text := range c.nodeCertificates(ctx, Connection{BaseURL: r.BaseURL, Token: r.Token, Trust: leaf}) {
		if ca, err := parsePEM(text); err == nil && ca.IsCA && issuedBy(p.leaf, ca) {
			return &Trust{Kind: ClusterCA, PEM: toPEM(ca), Fingerprint: fingerprint(ca), CheckName: p.NameMatches}, false
		}
	}
	return leaf, true
}

// nodeCertificates lists the certificates of the first node that shows them.
func (c *Client) nodeCertificates(ctx context.Context, conn Connection) []string {
	type node struct{ Node, Status string }
	nodes, err := Get[[]node](ctx, c, conn, "/nodes")
	if err != nil {
		return nil
	}
	rank := func(n node) int {
		if n.Status == "online" {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(nodes, func(a, b node) int { return rank(a) - rank(b) })
	for _, n := range nodes {
		files, err := Get[[]struct{ PEM string }](ctx, c, conn, "/nodes/"+Escape(n.Node)+"/certificates/info")
		var out []string
		for _, f := range files {
			if f.PEM != "" {
				out = append(out, f.PEM)
			}
		}
		if err == nil && len(out) > 0 {
			return out
		}
	}
	return nil
}
