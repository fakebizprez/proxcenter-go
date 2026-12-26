package portal

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/portal/static"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

func fetch(k *api.Kit, method, address string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	k.Answer(w, httptest.NewRequest(method, address, nil))
	return w
}

func TestHeaders(t *testing.T) {
	shows := func(path string, contents templ.Component) area {
		return area{path: path, title: "Test", open: true, pages: []page{{show: func(v *visit) templ.Component {
			v.status = http.StatusTeapot
			return contents
		}}}}
	}
	s := newStage(t, shows("page", ui.State(ui.On, "Running")), shows("broken", templ.ComponentFunc(func(_ context.Context, w io.Writer) error {
		_, _ = io.WriteString(w, "half a page")
		return errors.New("the reason")
	})), area{path: "file", title: "File", open: true, pages: []page{{show: func(v *visit) templ.Component { return v.gives("image/jpeg", []byte("a picture")) }}}})
	files(s.Kit)
	k := s.Kit

	const policy = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	for _, tt := range []struct {
		method, path string
		status       int
		kind, cache  string
	}{
		{"GET", "/portal/page", 418, "text/html; charset=utf-8", "no-store"},
		{"HEAD", "/portal/page", 418, "text/html; charset=utf-8", "no-store"},
		{"GET", "/portal/broken", 500, "application/json", "no-store"},
		{"GET", "/portal/file", 200, "image/jpeg", "no-store"},
		{"GET", static.Address("portal.css"), 200, "text/css; charset=utf-8", "public, max-age=31536000, immutable"},
		{"HEAD", static.Address("next.woff2"), 200, "font/woff2", "public, max-age=31536000, immutable"},
		{"GET", static.Folder + "0000000000000000/portal.css", 404, "text/plain; charset=utf-8", "no-store"},
		{"GET", static.Folder + "0000000000000000/a/b.js", 404, "text/plain; charset=utf-8", "no-store"},
		{"GET", static.ColorAddress("#00ECB2"), 200, "text/css; charset=utf-8", "public, max-age=86400"},
		{"GET", "/portal/look/red.css", 404, "text/plain; charset=utf-8", "no-store"},
	} {
		w := fetch(k, tt.method, tt.path)
		h := w.Header()
		if w.Code != tt.status || h.Get("Content-Type") != tt.kind || h.Get("Cache-Control") != tt.cache {
			t.Errorf("%s %s: %d, %q, %q", tt.method, tt.path, w.Code, h.Get("Content-Type"), h.Get("Cache-Control"))
		}
		for name, want := range map[string]string{
			"Content-Security-Policy": policy,
			"Referrer-Policy":         "same-origin", // see "Signing in" in docs/portal.md
			"X-Frame-Options":         "DENY",
			"X-Content-Type-Options":  "nosniff",
		} {
			if got := h.Values(name); len(got) != 1 || got[0] != want {
				t.Errorf("%s %s: %s is %q", tt.method, tt.path, name, got)
			}
		}
	}
	if got := fetch(k, "GET", "/portal/page").Body.String(); !strings.Contains(got, `<span class="state is-on">`) {
		t.Errorf("the page: %s", got)
	}
	if got := fetch(k, "GET", "/portal/file").Body.String(); got != "a picture" {
		t.Errorf("the file: %s", got)
	}
	// Nobody gets a page that ends in the middle, or reads why.
	if got := fetch(k, "GET", "/portal/broken").Body.String(); got != `{"error":"Server error"}` {
		t.Errorf("a page that cannot be made: %s", got)
	}
	if got := fetch(k, "POST", static.Address("portal.css")).Code; got != 405 {
		t.Errorf("a write to a file: %d", got)
	}
}
