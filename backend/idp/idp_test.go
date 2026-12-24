package idp

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestPublic(t *testing.T) {
	for ip, want := range map[string]bool{
		"93.184.216.34": true, "8.8.8.8": true, "2606:4700::1111": true, "::ffff:8.8.8.8": true,
		"0.0.0.0": false, "10.1.2.3": false, "100.100.100.200": false, "127.0.0.1": false, "169.254.169.254": false, "172.31.0.1": false, "192.168.0.1": false, "224.0.0.1": false, "255.255.255.255": false,
		"::": false, "::1": false, "::ffff:127.0.0.1": false, "64:ff9b::7f00:1": false, "fd00:ec2::254": false, "fe80::1%en0": false, "2001:db8::1": false,
	} {
		if got := Public(netip.MustParseAddr(ip)); got != want {
			t.Errorf("Public(%s) = %t", ip, got)
		}
	}
}

func TestCheck(t *testing.T) {
	for address, ok := range map[string]bool{
		"https://93.184.216.34/realms/a": true, " HTTPS://93.184.216.34:8443 ": true, "https://[2606:4700::1111]/": true,
		"http://93.184.216.34": false, "https://": false, "": false, "93.184.216.34": false, "https://127.0.0.1": false, "https://[::1]": false, "https://localhost": false, "https://user@10.0.0.1/": false, "https://idp.invalid": false,
	} {
		if err := Check(t.Context(), address); (err == nil) != ok {
			t.Errorf("Check(%q) = %v", address, err)
		}
	}
}

func TestDiscover(t *testing.T) {
	inside := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok/.well-known/openid-configuration":
			w.Write([]byte(`{"issuer": "https://idp"}`))
		case "/moved/.well-known/openid-configuration":
			http.Redirect(w, r, "/ok/.well-known/openid-configuration", http.StatusFound)
		case "/text/.well-known/openid-configuration":
			w.Write([]byte(`hello`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer inside.Close()
	for path, want := range map[string]string{
		"/ok//":  "",
		"/moved": "The discovery document could not be read",
		"/text":  "The discovery document could not be read",
		"/none":  "Discovery endpoint returned HTTP 404",
	} {
		doc, err := discover(t.Context(), inside.Client().Transport, inside.URL+path)
		got := ""
		if err != nil {
			got = err.Error()
		} else if doc["issuer"] != "https://idp" {
			t.Errorf("%s: %v", path, doc)
		}
		if got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}

	// The check at the time of the connection stops a call into this network,
	// whatever the name was when it was saved.
	called := false
	secret := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer secret.Close()
	if _, err := Discover(t.Context(), strings.Replace(secret.URL, "127.0.0.1", "localhost", 1)); err == nil || called {
		t.Errorf("a private address was called: %v", err)
	}
}

func TestProxied(t *testing.T) {
	const target = "https://idp.example.com/realm"
	for name, tc := range map[string]struct {
		proxy, except, env, noProxy string
		want                        bool
	}{
		"none":              {},
		"saved":             {proxy: "http://p:3128", want: true},
		"environment":       {env: "http://p:3128", want: true},
		"saved is broken":   {proxy: "p:3128"},
		"broken, then env":  {proxy: "ftp://p", env: "http://p", want: true},
		"all excepted":      {proxy: "http://p", except: "*"},
		"domain":            {proxy: "http://p", except: "a.b, example.com"},
		"dot domain":        {proxy: "http://p", except: ".example.com"},
		"star domain":       {proxy: "http://p", except: "*.example.com"},
		"other domain":      {proxy: "http://p", except: "ample.com", want: true},
		"port":              {proxy: "http://p", except: "example.com:443"},
		"other port":        {proxy: "http://p", except: "example.com:8443", want: true},
		"NO_PROXY":          {proxy: "http://p", noProxy: "IDP.example.com"},
		"credentials in it": {proxy: "http://u:p@p"},
	} {
		env := func(key string) string { return map[string]string{"https_proxy": tc.env, "NO_PROXY": tc.noProxy}[key] }
		if got := Proxied(tc.proxy, tc.except, target, env); got != tc.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}
