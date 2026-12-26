package portal

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// real are the areas that every server has.
func real() []area { return append([]area{}, areas...) }

// TestFormOfAnotherSite sends a form as a page of another site would. The cookie
// of the visitor goes along, so nothing but this check stops it.
func TestFormOfAnotherSite(t *testing.T) {
	asked := 0
	s := newStage(t, tried([]string{"POST /api/v1/change"}, func(*visit) templ.Component { return ui.Text("The form.") }, func(v *visit) templ.Component {
		_, _ = ask[none](v, post("/api/v1/change"))
		return v.goTo(home)
	}))
	s.route("POST", "/api/v1/change", func(c *api.Call) error { asked++; return c.JSON(200, "ok") })
	for _, tt := range []struct {
		origin, site string
		status       int
	}{
		{"http://px.example", "same-origin", 303}, {"http://px.example", "", 303},
		{"https://evil.example", "cross-site", 403}, {"https://evil.example", "", 403}, {"http://other.px.example", "same-site", 403},
		{"null", "", 403}, // what a browser sends with Referrer-Policy: no-referrer
	} {
		asked = 0
		w := s.visits("/portal/try", url.Values{"tenant": {"acme"}}, func(r *http.Request) {
			r.Header.Set("Origin", tt.origin)
			if tt.site != "" {
				r.Header.Set("Sec-Fetch-Site", tt.site)
			}
		})
		if w.Code != tt.status || (asked == 1) != (tt.status == 303) {
			t.Errorf("a form from %s (%s): %d, and %d routes were asked", tt.origin, tt.site, w.Code, asked)
		}
	}
}

func TestUnknownPage(t *testing.T) {
	s := newStage(t, real()...)
	for _, path := range []string{"/portal/nothing", "/portal/nothing/at/all", "/portal/nothing%2Fat%2Fall?x=<script>"} {
		for _, form := range []url.Values{nil, {}} {
			w := s.visits(path, form)
			if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "There is no such page") || !strings.Contains(w.Body.String(), `<a href="/portal">`) || strings.Contains(w.Body.String(), "<script>") {
				t.Errorf("%s: %d %s", path, w.Code, w.Body)
			}
			if w.Header().Get("Content-Security-Policy") != policy || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s: %v", path, w.Header())
			}
		}
	}
	w := httptest.NewRecorder()
	s.Answer(w, httptest.NewRequest("PUT", "/portal/nothing", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("a method that pages do not have: %d", w.Code)
	}
}
