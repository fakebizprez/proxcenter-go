package kube

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestAllowed(t *testing.T) {
	for address, want := range map[string]bool{
		"10.0.0.1": true, "172.16.0.1": true, "192.168.1.1": true, "8.8.8.8": true, "fd00::1": true, "2001:db8::1": true, "::ffff:10.0.0.1": true, "64:ff9b::a00:1": true,
		"127.0.0.1": false, "127.9.9.9": false, "0.0.0.0": false, "0.1.2.3": false, "169.254.169.254": false, "224.0.0.1": false, "100.64.0.1": false, "198.18.0.1": false, "192.0.2.1": false,
		"255.255.255.255": false, "::1": false, "::": false, "fe80::1": false, "fe80::1%en0": false, "ff02::1": false, "::ffff:127.0.0.1": false, "::7f00:1": false, "64:ff9b::7f00:1": false,
		"64:ff9b::a9fe:a9fe": false,
	} {
		if got := Allowed(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s: got %v", address, got)
		}
	}
}

// The server runs here, so a client must not reach it, by address or by name.
func TestClientStaysAway(t *testing.T) {
	asked := false
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer s.Close()
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	for _, server := range []string{s.URL, "https://localhost:" + port, "https://[::ffff:7f00:1]:" + port} {
		k, err := New(Cluster{Server: server, Insecure: true, Token: "x"})
		if err != nil {
			t.Fatal(err)
		}
		var e *Error
		if err := k.Get(t.Context(), "/api", new(any)); !errors.As(err, &e) || e.Code != "unreachable" {
			t.Errorf("%s: %v", server, err)
		}
	}
	if asked {
		t.Error("the client reached this machine")
	}
}

func TestServerAddress(t *testing.T) {
	for _, server := range []string{"", "http://10.0.0.1", "10.0.0.1:6443", "https://", "ftp://x"} {
		var e *Error
		if _, err := New(Cluster{Server: server, Token: "x"}); !errors.As(err, &e) || e.Code != "config" {
			t.Errorf("%q: %v", server, err)
		}
	}
}
