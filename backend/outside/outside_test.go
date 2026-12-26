package outside

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

func TestThroughProxy(t *testing.T) {
	env := map[string]string{"https_proxy": "http://proxy:3128", "NO_PROXY": "lab.test, .example.test"}
	proxy := ThroughProxy(func(name string) string { return env[name] })
	for host, want := range map[string]string{"vendor.test": "http://proxy:3128", "lab.test": "", "a.lab.test": "", "xlab.test": "http://proxy:3128", "example.test": "", "a.example.test": ""} {
		u, err := proxy(httptest.NewRequest("GET", "https://"+host+"/x", nil))
		got := ""
		if u != nil {
			got = u.String()
		}
		if err != nil || got != want {
			t.Errorf("%s: %s %v", host, got, err)
		}
	}
}

// Nothing on this machine or in a private network is ever called, whether a proxy
// is set or not.
func TestStaysOutside(t *testing.T) {
	called := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called++ }))
	defer s.Close()
	port := s.URL[strings.LastIndex(s.URL, ":"):]
	for _, env := range []map[string]string{nil, {"HTTPS_PROXY": s.URL}} {
		web := &Web{newWay(func(name string) string { return env[name] })}
		for _, address := range []string{s.URL, "https://localhost" + port, "https://10.0.0.1/", "https://192.168.1.1/", "https://169.254.169.254/latest", "https://[::1]" + port, "https://[fd00::1]/", "https://[::ffff:10.0.0.1]/"} {
			if _, _, err := web.Get(t.Context(), address, nil, 100); !errors.Is(err, k8s.ErrBlocked) {
				t.Errorf("%s with %v: %v", address, env, err)
			}
		}
		if _, _, err := web.Get(t.Context(), "http://example.com/", nil, 100); !errors.Is(err, errNotHTTPS) {
			t.Errorf("without TLS: %v", err)
		}
	}
	if called > 0 {
		t.Errorf("the server of this machine was called %d times", called)
	}
}

func TestPublic(t *testing.T) {
	for address, want := range map[string]bool{
		"1.1.1.1": true, "50.0.0.1": true, "2606:4700::1111": true, "::ffff:1.1.1.1": true,
		"10.0.0.1": false, "172.16.0.1": false, "192.168.1.1": false, "100.64.0.1": false, "127.0.0.1": false, "169.254.169.254": false, "0.0.0.0": false, "255.255.255.255": false, "224.0.0.1": false,
		"::1": false, "::": false, "fe80::1": false, "fd00::1": false, "ff02::1": false, "::ffff:10.0.0.1": false, "64:ff9b::10.0.0.1": false,
	} {
		if got := Public(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
	if Public(netip.Addr{}) {
		t.Error("no address is public")
	}
}
