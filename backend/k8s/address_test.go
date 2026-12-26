package k8s

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestBlocked(t *testing.T) {
	for ip, want := range map[string]bool{
		"127.0.0.1": true, "127.9.9.9": true, "0.0.0.0": true, "169.254.169.254": true, "224.0.0.1": true, "100.64.0.1": true, "100.128.0.1": false,
		"198.18.0.1": true, "198.20.0.1": false, "192.0.2.1": true, "198.51.100.1": true, "203.0.113.9": true, "255.255.255.255": true,
		"10.0.0.1": false, "172.16.0.1": false, "192.168.1.1": false, "8.8.8.8": false,
		"::": true, "::1": true, "::ffff:127.0.0.1": true, "::ffff:7f00:1": true, "::127.0.0.1": true, "64:ff9b::7f00:1": true, "64:ff9b::a9fe:a9fe": true, "64:ff9b::a00:1": false, "0.1.2.3": true,
		"::ffff:10.0.0.1": false, "fe80::1": true, "fe80::1%en0": true, "febf::1": true, "fec0::1": false, "ff02::1": true, "fd00::1": false, "2001:db8::1": false,
	} {
		if got := Blocked(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
	if !Blocked(netip.Addr{}) {
		t.Error("no address is allowed")
	}
	for net, want := range map[string]bool{"10.0.0.0/8": false, "172.16.0.0/12": false, "127.0.8.0/24": true, "169.0.0.0/8": true, "0.0.0.0/0": true, "203.0.113.128/25": true, "203.0.112.0/24": false} {
		if got := BlockedRange(netip.MustParsePrefix(net)); got != want {
			t.Errorf("%s: %v", net, got)
		}
	}
}

func TestDial(t *testing.T) {
	dial := func(g Guard, address string) error {
		c, err := g.Dial(context.Background(), "tcp", address)
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	s := httptest.NewServer(http.NotFoundHandler())
	defer s.Close()
	if err := dial(Guard{}, strings.TrimPrefix(s.URL, "http://")); !errors.Is(err, ErrBlocked) {
		t.Errorf("a loopback address: %v", err)
	}
	if err := dial(Guard{}, "localhost:1"); !errors.Is(err, ErrBlocked) {
		t.Errorf("a name for it: %v", err)
	}
	if err := dial(Guard{Host: "10.0.0.1:6443"}, "10.0.0.1:443"); !errors.Is(err, ErrBlocked) {
		t.Errorf("another port: %v", err)
	}
	if err := dial(Guard{Also: func(ip netip.Addr) bool { return ip == netip.MustParseAddr("10.0.0.1") }}, net.JoinHostPort("::ffff:10.0.0.1", "1")); !errors.Is(err, ErrBlocked) {
		t.Errorf("a host of the provider: %v", err)
	}
}
