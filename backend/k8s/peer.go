package k8s

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"time"
)

// Peer returns the certificate the API server shows. One that fails the check,
// such as an expired one, is read again without the check and without showing the
// credential.
func Peer(ctx context.Context, cred Credential) (*x509.Certificate, error) {
	if cred.Kind == Token {
		cred.Secret = "" // the handshake needs none
	}
	cert, err := peer(ctx, cred)
	if bad := (*tls.CertificateVerificationError)(nil); errors.As(err, &bad) {
		return peer(ctx, Credential{Server: cred.Server, ServerName: cred.ServerName, Insecure: true, Kind: Token})
	}
	return cert, err
}

func peer(ctx context.Context, cred Credential) (*x509.Certificate, error) {
	c, err := Connect(cred)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	address, err := c.address("/version", nil)
	if err != nil {
		return nil, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	res, err := c.http.Do(r)
	if err != nil {
		return nil, err
	}
	_ = res.Body.Close()
	if res.TLS == nil || len(res.TLS.PeerCertificates) == 0 {
		return nil, errors.New("no certificate")
	}
	return res.TLS.PeerCertificates[0], nil
}
