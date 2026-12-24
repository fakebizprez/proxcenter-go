package templates

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
)

func TestPointRelease(t *testing.T) {
	for _, tc := range []struct{ sums, version, want string }{
		{"SHA256 (Rocky-9-GenericCloud-Base-9.8-20260525.0.x86_64.qcow2) = ab", "9", "9.8"},
		{"a-9.7-x\nb-9.10-x\nc-10.1-x", "9", "9.10"},
		{"CentOS-Stream-GenericCloud-9-20260526.0.x86_64.qcow2", "9", ""},
		{"x-9.8.1", "9", ""},
		{"x-19.8", "9", ""},
	} {
		got := ""
		if p := pointRelease(tc.sums, tc.version); p != nil {
			got = *p
		}
		if got != tc.want {
			t.Errorf("%s in %q: got %q, want %q", tc.version, tc.sums, got, tc.want)
		}
	}
}

func TestProbe(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "ProxCenter/1.2.3" {
			t.Errorf("asked as %q", r.Header.Get("User-Agent"))
		}
		switch r.Method + " " + r.URL.Path {
		case "HEAD /image":
			w.Header().Set("Last-Modified", "Sun, 06 Sep 2026 23:30:00 GMT")
		case "GET /sums":
			_, _ = w.Write([]byte("ab  Rocky-9.8-1.qcow2"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer s.Close()
	k := &api.Kit{Tokens: &apitoken.Tokens{Config: apitoken.Config{Version: "1.2.3"}}}
	sums, gone := s.URL+"/sums", s.URL+"/gone"
	b := probe(t.Context(), k, cloudImage{Version: "9", URL: s.URL + "/image", Sums: &sums})
	if b.Date == nil || *b.Date != "2026-09-06" || b.Release == nil || *b.Release != "9.8" {
		t.Errorf("got %+v", b)
	}
	if b := probe(t.Context(), k, cloudImage{Version: "9", URL: gone, Sums: &gone}); b.Date != nil || b.Release != nil {
		t.Errorf("a server that has neither gave %+v", b)
	}
}

func TestTrustedURL(t *testing.T) {
	host := hostOf(embedded.Images[0].URL)
	for address, want := range map[string]bool{
		"https://" + host + "/a.img":                      true,
		"https://" + host + ":8443/a.img?x=1":             true,
		"http://" + host + "/a.img":                       false,
		"https://" + host + "@evil.example/a.img":         false,
		"https://" + host + `\@evil.example/a.img`:        false,
		"https://evil.example/" + host:                    false,
		"https://" + host + ".evil.example/a.img":         false,
		"https://evil.example#https://" + host + "/a.img": false,
	} {
		if trustedURL(address) != want {
			t.Errorf("%s: got %v", address, !want)
		}
	}
}
