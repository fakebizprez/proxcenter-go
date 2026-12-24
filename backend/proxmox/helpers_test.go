package proxmox

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"
)

var sprintf = fmt.Sprintf

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

type certOptions struct {
	cn                  string
	issuerOrg, issuerOU string
	names               []string
	by                  *testCert
	ca, expired, client bool
}

func issue(t *testing.T, o certOptions) *testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const day = 24 * time.Hour
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: o.cn},
		NotBefore: time.Now().Add(-9 * day), NotAfter: time.Now().Add(9 * day),
		BasicConstraintsValid: true, IsCA: o.ca,
	}
	if o.issuerOrg != "" {
		template.Subject.Organization, template.Subject.OrganizationalUnit = []string{o.issuerOrg}, []string{o.issuerOU}
	}
	if o.expired {
		template.NotAfter = time.Now().Add(-day)
	}
	if o.client {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	for _, name := range o.names {
		if ip := net.ParseIP(name); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, name)
		}
	}
	parent, signer := template, key
	if o.by != nil {
		parent, signer = o.by.cert, o.by.key
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &testCert{cert, key}
}

type tlsServer struct {
	url, port string
	mu        sync.Mutex
	calls     []string
}

func (s *tlsServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// serveTLS answers over TLS with a certificate, by default {"data":{}}.
func serveTLS(t *testing.T, c *testCert, h http.HandlerFunc) *tlsServer {
	t.Helper()
	s := &tlsServer{}
	hs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.calls = append(s.calls, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		s.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"data":{}}`)
	}))
	hs.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{c.cert.Raw}, PrivateKey: c.key}}}
	hs.Config.ErrorLog = log.New(io.Discard, "", 0)
	hs.StartTLS()
	t.Cleanup(hs.Close)
	s.url = hs.URL
	_, s.port, _ = net.SplitHostPort(hs.Listener.Addr().String())
	return s
}
