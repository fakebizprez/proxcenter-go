package servertest

import (
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

// The logins the stand-ins take.
const (
	RegistryUser     = "robot"
	RegistryPassword = "registry-secret"
)

// NewRegistry starts a registry with one image, and returns its address and its
// certificate.
func NewRegistry(t testing.TB) (address, ca string) {
	t.Helper()
	s := outside(t, func(w http.ResponseWriter, r *http.Request) {
		if user, password, _ := r.BasicAuth(); user != RegistryUser || password != RegistryPassword {
			w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/", "/v2":
			_, _ = io.WriteString(w, `{}`)
		case "/v2/_catalog":
			_, _ = io.WriteString(w, `{"repositories":["shop/web"]}`)
		case "/v2/shop/web/tags/list":
			_, _ = io.WriteString(w, `{"name":"shop/web","tags":["1","2"]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	return s.URL, pemOf(s)
}

// NewBucket starts an S3 server with the bucket “backups”, and returns its host.
// It takes any key but “wrong”.
func NewBucket(t testing.TB) (host string) {
	t.Helper()
	s := outside(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.Header.Get("Authorization"), "Credential=wrong/"):
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `<Error><Code>InvalidAccessKeyId</Code></Error>`)
		case !strings.HasPrefix(r.URL.Path, "/backups"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `<Error><Code>NoSuchBucket</Code></Error>`)
		default:
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>backups</Name><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>`)
		}
	})
	return s.Listener.Addr().String()
}

// outside starts a server on an address of this machine's network, because the
// real server refuses to talk to a loopback address.
func outside(t testing.TB, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	all, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p.Addr().IsPrivate() {
			l, err := net.Listen("tcp", net.JoinHostPort(p.Addr().String(), "0"))
			if err != nil {
				t.Fatal(err)
			}
			s := httptest.NewUnstartedServer(h)
			_ = s.Listener.Close()
			s.Listener = l
			s.StartTLS()
			t.Cleanup(s.Close)
			return s
		}
	}
	t.Skip("this machine has no private address")
	return nil
}

func pemOf(s *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
}
