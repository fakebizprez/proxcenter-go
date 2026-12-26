package modelhost

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestAddress(t *testing.T) {
	for in, want := range map[string]string{
		"http://Ollama.lan:11434/": "http://ollama.lan:11434", "https://user:pw@x.test/v1//?a=b#c": "https://x.test/v1", "http://127.0.0.1": "http://127.0.0.1",
		"http://127.1:80": "http://127.0.0.1:80", "http://0x7f.0.0.1": "http://127.0.0.1", "http://[::1]:11434": "http://[::1]:11434", "http://1.2.3.4.5": "http://1.2.3.4.5",
		"http://169.254.169.254/latest": "", "http://[FD00:EC2::254]/": "", "http://[::ffff:169.254.169.254]/": "", "http://2852039166": "", "http://0xa9fea9fe": "", "http://0251.0376.0251.0376": "",
		"http://169.254.43518/": "", "http://169.254.169.254./": "", "ftp://x.test": "", "x.test": "", "": "", "http://": "",
	} {
		if got, err := Address(in); got != want || (err != nil) != (want == "") {
			t.Errorf("%s: %q, %v", in, got, err)
		}
	}
}

// A name or a redirect that leads to a cloud is refused when it is dialed.
func TestClient(t *testing.T) {
	s := httptest.NewServer(http.RedirectHandler("http://169.254.169.254/latest", http.StatusFound))
	defer s.Close()
	for _, address := range []string{"http://169.254.169.254/", s.URL} {
		if _, err := Client.Get(address); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s was dialed: %v", address, err)
		}
	}
}

// A server that sends the request on must not have the key go along, also not
// to another port of its own machine.
func TestARedirectDoesNotTakeTheKey(t *testing.T) {
	var got http.Header
	elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header }))
	defer elsewhere.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/there" {
			got = r.Header
			return
		}
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusTemporaryRedirect)
	}))
	defer s.Close()
	for to, kept := range map[string]string{elsewhere.URL: "", "/there": "secret"} {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.URL+"/?to="+to, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "secret")
		r.Header.Set("X-Api-Key", "secret")
		got = nil
		res, err := Client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if got == nil || got.Get("Authorization") != kept || got.Get("X-Api-Key") != kept {
			t.Errorf("%s got %v", to, got)
		}
	}
	loop := httptest.NewServer(http.RedirectHandler("/", http.StatusFound))
	defer loop.Close()
	if res, err := Client.Get(loop.URL); err == nil {
		_ = res.Body.Close()
		t.Error("followed redirects without an end")
	}
}

// Another package can use the way to these servers, and refuse more.
func TestDial(t *testing.T) {
	s := httptest.NewServer(http.NotFoundHandler())
	defer s.Close()
	at := s.Listener.Addr().String()
	c, err := Dialer(nil).DialContext(t.Context(), "tcp", at)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	no, asked := errors.New("not there"), netip.Addr{}
	if _, err := Dialer(func(ip netip.Addr) error { asked = ip; return no }).DialContext(t.Context(), "tcp", strings.Replace(at, "127.0.0.1", "localhost", 1)); !errors.Is(err, no) || !asked.IsLoopback() {
		t.Errorf("%v was dialed: %v", asked, err)
	}
	if _, err := Dialer(func(netip.Addr) error { return nil }).DialContext(t.Context(), "tcp", "169.254.169.254:80"); !errors.Is(err, ErrForbidden) {
		t.Errorf("a cloud was dialed: %v", err)
	}
}
