package certs

import (
	"cmp"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"slices"
	"time"
)

// newKey makes an RSA key, which every client accepts, and its PEM form.
func newKey() (*rsa.PrivateKey, string, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// subject is a name for a certificate. One of more than 64 characters does not
// fit, and stands only among the other names.
func subject(name string) pkix.Name {
	if len(name) > 64 {
		return pkix.Name{}
	}
	return pkix.Name{CommonName: name}
}

func split(names []string) (dns []string, ips []net.IP) {
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, name)
		}
	}
	return dns, ips
}

// selfSigned makes a certificate that vouches for itself. Browsers refuse one
// for more than 825 days.
func selfSigned(names []string, days int) (cert, key string, err error) {
	private, key, err := newKey()
	if err != nil {
		return "", "", err
	}
	var number [16]byte
	_, _ = rand.Read(number[:])
	number[0] = number[0]&0x7f | 1
	extension, err := altNameExtension(names)
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	model := &x509.Certificate{SerialNumber: new(big.Int).SetBytes(number[:]), Subject: subject(names[0]), NotBefore: now, NotAfter: now.Add(time.Duration(days) * 24 * time.Hour),
		SignatureAlgorithm: x509.SHA256WithRSA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, ExtraExtensions: []pkix.Extension{extension}}
	der, err := x509.CreateCertificate(rand.Reader, model, model, private.Public(), private)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), key, nil
}

// ownNames are the names of this server: that of APP_URL first, then those a
// direct connection can use.
func ownNames(getenv func(string) string) []string {
	name := ""
	if u, err := url.Parse(getenv("APP_URL")); err == nil {
		name = u.Hostname()
	}
	host, _ := os.Hostname()
	var out []string
	for _, n := range []string{cmp.Or(name, host, "proxcenter.local"), host, "localhost", "127.0.0.1"} {
		if n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// hostAddresses are the addresses others reach this host at.
func hostAddresses() []string {
	all, _ := net.InterfaceAddrs()
	var out []string
	for _, a := range all {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			out = append(out, n.IP.String())
		}
	}
	return out
}

// signingRequest makes a key and asks for a certificate for names.
func signingRequest(names []string) (request []byte, key string, err error) {
	private, key, err := newKey()
	if err != nil {
		return nil, "", err
	}
	dns, ips := split(names)
	request, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject(names[0]), DNSNames: dns, IPAddresses: ips, SignatureAlgorithm: x509.SHA256WithRSA}, private)
	return request, key, err
}
