package portal

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui/uitest"
)

// stage is a server with pages of a test, and with routes that it adds.
type stage struct {
	*testing.T
	*api.Kit
	portal *portal
	log    *journal
}

// journal keeps the log, which work that goes on also writes to.
type journal struct {
	sync.Mutex
	text strings.Builder
}

func (j *journal) Write(p []byte) (int, error) {
	j.Lock()
	defer j.Unlock()
	return j.text.Write(p)
}

func (j *journal) take() string {
	j.Lock()
	defer j.Unlock()
	defer j.text.Reset()
	return j.text.String()
}

func newStage(t *testing.T, areas ...area) *stage {
	t.Helper()
	s := &stage{T: t, Kit: apitest.New(t), log: &journal{}}
	if err := s.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.Log = slog.New(slog.NewTextHandler(s.log, nil))
	s.portal = newPortal(s.Kit, areas)
	s.portal.register(s.Kit)
	return s
}

// route adds a route that anybody may call.
func (s *stage) route(method, path string, do func(*api.Call) error) {
	r := api.Route{Public: "a test", Do: do}
	if method != "GET" {
		r.Audit = &audit.Route{Category: "settings", Action: strings.TrimPrefix(path, "/api/v1/")}
	}
	s.Path(path, map[string]api.Route{method: r})
}

// says adds a route that always answers the same.
func (s *stage) says(method, path string, status int, body string) {
	s.route(method, path, func(c *api.Call) error {
		c.W.Header().Set("Content-Type", "application/json")
		c.W.WriteHeader(status)
		_, _ = io.WriteString(c.W, body)
		return nil
	})
}

// visits sends a request as a browser does. A form makes it a POST.
func (s *stage) visits(address string, form url.Values, change ...func(*http.Request)) *httptest.ResponseRecorder {
	s.Helper()
	method, body := "GET", io.Reader(nil)
	if form != nil {
		method, body = "POST", strings.NewReader(form.Encode())
	}
	r := httptest.NewRequestWithContext(s.Context(), method, "http://px.example"+address, body)
	r.RemoteAddr = "192.0.2.9:1"
	r.Header.Set("User-Agent", "Browser/1")
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://px.example")
	}
	for _, f := range change {
		f(r)
	}
	w := httptest.NewRecorder()
	s.Answer(w, r)
	if html := w.Body.String(); w.Header().Get("Content-Type") == "text/html; charset=utf-8" {
		for _, wrong := range uitest.Check(html) {
			s.Errorf("%s: %s", address, wrong)
		}
	}
	return w
}

func (s *stage) count(sql string) (n int) {
	s.Helper()
	if err := s.DB.QueryRow(context.Background(), sql).Scan(&n); err != nil {
		s.Fatal(err)
	}
	return n
}

// becomes waits until a query counts n rows.
func (s *stage) becomes(n int, sql string) {
	s.Helper()
	for range 500 {
		if s.count(sql) == n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.Errorf("%d, want %d: %s", s.count(sql), n, sql)
}

// tried is a page of a test, for anybody. It shows what show returns.
func tried(asks []string, show, send func(*visit) templ.Component) area {
	return area{path: "try", title: "Try", open: true, pages: []page{{at: "", show: show, send: send, asks: asks}}}
}

// TestCookies is about who gets to see a cookie of the portal: no script, no other
// site with a form, and nobody on the way once the browser uses https.
func TestCookies(t *testing.T) {
	s := newStage(t, tried(nil, func(v *visit) templ.Component {
		v.note(ui.Note{Title: "secret"})
		return ui.Text("A page.")
	}, nil))
	https := func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https") }
	cookie := func(public string, change ...func(*http.Request)) *http.Cookie {
		t.Helper()
		s.portal.public = public
		all := s.visits("/portal/try", nil, change...).Result().Cookies()
		if len(all) != 1 {
			t.Fatalf("the cookies are %v", all)
		}
		return all[0]
	}
	for what, c := range map[string]*http.Cookie{"a proxy with https": cookie("", https), "a public address with https": cookie("https://px.example")} {
		if !c.Secure {
			t.Errorf("behind %s it also goes over http: %s", what, c)
		}
	}
	// Otherwise a browser that uses http would not keep it.
	c := cookie("http://px.example")
	if c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != home || c.MaxAge != 60 || strings.Contains(c.Value, "secret") {
		t.Errorf("the cookie is %s", c)
	}
}

func TestAsk(t *testing.T) {
	type got struct{ Got string }
	quiet := func(*visit) templ.Component { return ui.Text("The form.") }

	t.Run("cookies there and back", func(t *testing.T) {
		s := newStage(t, tried([]string{"GET /api/v1/sets", "GET /api/v1/sees"}, func(v *visit) templ.Component {
			_, _ = ask[none](v, get("/api/v1/sets"))
			seen, _ := ask[got](v, get("/api/v1/sees"))
			return ui.Text(seen.Got)
		}, nil))
		s.route("GET", "/api/v1/sets", func(c *api.Call) error {
			http.SetCookie(c.W, &http.Cookie{Name: "new", Value: "1", Path: "/", HttpOnly: true})
			http.SetCookie(c.W, &http.Cookie{Name: "changed", Value: "2", Path: "/"})
			http.SetCookie(c.W, &http.Cookie{Name: "changed", Value: "3", Path: "/"})
			http.SetCookie(c.W, &http.Cookie{Name: "gone", Path: "/", MaxAge: -1})
			return c.JSON(200, "ok")
		})
		s.route("GET", "/api/v1/sees", func(c *api.Call) error {
			return c.JSON(200, got{c.R.Header.Get("Cookie") + ";" + c.R.Header.Get("Authorization") + ";" + c.R.Header.Get("User-Agent")})
		})
		w := s.visits("/portal/try", nil, func(r *http.Request) {
			r.Header.Set("Cookie", "kept=0; changed=0; gone=0")
			r.Header.Set("Authorization", "Bearer pxc_of_the_page")
		})
		if html := w.Body.String(); !strings.Contains(html, "kept=0; new=1; changed=3;;Browser/1") {
			t.Errorf("the second route sees other cookies: %s", html)
		}
		if want, sent := []string{"new=1; Path=/; HttpOnly", "changed=3; Path=/", "gone=; Path=/; Max-Age=0"}, w.Header().Values("Set-Cookie"); !slices.Equal(sent, want) {
			t.Errorf("the browser gets %q, want %q", sent, want)
		}
	})

	t.Run("two changes", func(t *testing.T) {
		changes := []string{"POST /api/v1/one", "POST /api/v1/two/{id}"}
		s := newStage(t, tried(changes, quiet, func(v *visit) templ.Component {
			for _, q := range []question{post("/api/v1/one").with(map[string]string{"name": v.typed("name")}).once(), post("/api/v1/two/", "a/b c")} {
				if _, no := ask[none](v, q); no != nil {
					return v.again(no)
				}
			}
			return v.done("/portal/try", "Both are done.", "")
		}))
		s.route("POST", "/api/v1/one", func(c *api.Call) error {
			body, _ := io.ReadAll(c.R.Body)
			if string(body) != `{"name":"x"}` || c.R.Header.Get("Idempotency-Key") != "k1" || c.R.Header.Get("Origin") != "" {
				t.Errorf("the first route got %s, %v", body, c.R.Header)
			}
			return c.JSON(200, "ok")
		})
		s.route("POST", "/api/v1/two/{id}", func(c *api.Call) error {
			if c.Param("id") != "a/b c" || c.R.Header.Get("Idempotency-Key") != "" {
				t.Errorf("the second route got %q, %v", c.Param("id"), c.R.Header)
			}
			return c.JSON(200, "ok")
		})
		w := s.visits("/portal/try", url.Values{"name": {"x"}, "key": {"k1"}})
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/portal/try" {
			t.Errorf("after both: %d %v", w.Code, w.Header())
		}
		if n := s.count(`SELECT count(*) FROM audit_logs WHERE action IN ('one', 'two/{id}') AND ip_address = '192.0.2.9' AND user_agent = 'Browser/1' AND status = 'success'`); n != 2 {
			t.Errorf("%d rows for two changes", n)
		}
		// The page after it says so, once.
		cookies := w.Result().Cookies()
		next := s.visits("/portal/try", nil, func(r *http.Request) {
			for _, c := range cookies {
				r.AddCookie(c)
			}
		})
		if !strings.Contains(next.Body.String(), "Both are done.") || len(next.Result().Cookies()) != 1 || next.Result().Cookies()[0].MaxAge >= 0 {
			t.Errorf("the note: %v %s", next.Header(), next.Body)
		}
		if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/portal" || cookies[0].MaxAge > 60 || strings.Contains(cookies[0].Value, "Both") {
			t.Errorf("the cookie of the note: %+v", cookies)
		}
	})

	t.Run("a part that fails", func(t *testing.T) {
		s := newStage(t, tried([]string{"GET /api/v1/slow", "GET /api/v1/crash", "GET /api/v1/nonsense", "GET /api/v1/good"}, func(v *visit) templ.Component {
			_, slow := ask[got](v, get("/api/v1/slow"))
			_, crash := ask[got](v, get("/api/v1/crash"))
			_, nonsense := ask[got](v, get("/api/v1/nonsense"))
			good, no := ask[got](v, get("/api/v1/good").where("a", "1 2", "b", "3"))
			if slow == nil || crash == nil || nonsense == nil || no != nil {
				t.Errorf("slow %v, crash %v, nonsense %v, good %v", slow, crash, nonsense, no)
			}
			return templ.Join(slow, crash, nonsense, ui.Text(good.Got))
		}, nil))
		s.portal.reading = 50 * time.Millisecond
		ended := make(chan error, 1)
		s.route("GET", "/api/v1/slow", func(c *api.Call) error { <-c.Context().Done(); ended <- c.Context().Err(); return c.Context().Err() })
		s.route("GET", "/api/v1/crash", func(*api.Call) error { panic("boom") })
		s.route("GET", "/api/v1/nonsense", func(c *api.Call) error { return c.JSON(200, []string{"a"}) })
		s.route("GET", "/api/v1/good", func(c *api.Call) error { return c.JSON(200, got{"good " + c.R.URL.RawQuery}) })
		w := s.visits("/portal/try", nil)
		if html := w.Body.String(); w.Code != 200 || strings.Count(html, "This could not be read") != 3 || !strings.Contains(html, "good a=1+2&amp;b=3") {
			t.Errorf("%d %s", w.Code, html)
		}
		if err := <-ended; err == nil {
			t.Error("the reading went on")
		}
	})

	t.Run("a change that takes too long", func(t *testing.T) {
		s := newStage(t, tried([]string{"POST /api/v1/slow"}, quiet, func(v *visit) templ.Component {
			_, no := ask[none](v, post("/api/v1/slow"))
			return v.again(no)
		}))
		s.portal.changing = 50 * time.Millisecond
		goOn := make(chan struct{})
		s.route("POST", "/api/v1/slow", func(c *api.Call) error { <-goOn; return c.JSON(200, c.Context().Err()) })
		w := s.visits("/portal/try", url.Values{})
		if html := w.Body.String(); w.Code != http.StatusGatewayTimeout || !strings.Contains(html, "Nobody knows whether this was done") || strings.Contains(html, "<form") {
			t.Errorf("%d %s", w.Code, html)
		}
		close(goOn)
		s.becomes(1, `SELECT count(*) FROM audit_logs WHERE action = 'slow' AND status = 'success'`)
	})

	t.Run("a visitor who leaves", func(t *testing.T) {
		inside, goOn := make(chan struct{}), make(chan struct{})
		s := newStage(t, tried([]string{"POST /api/v1/slow", "POST /api/v1/after"}, quiet, func(v *visit) templ.Component {
			_, _ = ask[none](v, post("/api/v1/slow"))
			_, no := ask[none](v, post("/api/v1/after"))
			return v.again(no)
		}))
		s.route("POST", "/api/v1/slow", func(c *api.Call) error {
			close(inside)
			<-goOn
			return c.JSON(200, c.Context().Err())
		})
		s.says("POST", "/api/v1/after", 200, `{}`)
		ctx, leave := context.WithCancel(t.Context())
		go func() { <-inside; leave() }()
		s.visits("/portal/try", url.Values{}, func(r *http.Request) { *r = *r.WithContext(ctx) })
		close(goOn)
		s.becomes(1, `SELECT count(*) FROM audit_logs WHERE action = 'slow' AND status = 'success'`)
		if n := s.count(`SELECT count(*) FROM audit_logs WHERE action = 'after'`); n != 0 {
			t.Error("another change was started for somebody who had left")
		}
	})

	t.Run("a route that the page does not list", func(t *testing.T) {
		called := false
		var asked []question
		s := newStage(t, tried([]string{"GET /api/v1/things/{id}/parts", "POST /api/v1/other/{id}"}, func(v *visit) templ.Component {
			var parts []templ.Component
			for _, q := range asked {
				_, no := ask[none](v, q)
				if no == nil {
					t.Errorf("%s was asked", q.path)
					continue
				}
				parts = append(parts, no)
			}
			return templ.Join(parts...)
		}, nil))
		hit := func(c *api.Call) error { called = true; return c.JSON(200, "ok") }
		s.route("GET", "/api/v1/things/{id}/parts", hit)
		s.route("GET", "/api/v1/other/{id}", hit)
		s.route("GET", "/api/v1/things/{id}", hit)
		for what, q := range map[string]question{
			"another method":  get("/api/v1/other/", "1"),
			"another route":   get("/api/v1/things/", "1"),
			"a value as text": get("/api/v1/things/1/parts"),
			"half a part":     get("/api/v1/things/x", "1", "/parts"),
		} {
			called, asked = false, []question{q}
			w, log := s.visits("/portal/try", nil), ""
			if log = s.log.take(); called || !strings.Contains(w.Body.String(), "This could not be read") || !strings.Contains(log, "level=ERROR") || !strings.Contains(log, "a page of the portal has a mistake") {
				t.Errorf("%s: %v, %s, %s", what, called, log, w.Body)
			}
		}
		// These are no mistake of the page, but there is nothing with such a name.
		for _, value := range []string{"", ".", ".."} {
			called, asked = false, []question{get("/api/v1/things/", value, "/parts")}
			if w := s.visits("/portal/try", nil); called || !strings.Contains(w.Body.String(), "This is gone, or it is not yours") {
				t.Errorf("the value %q: %v, %s", value, called, w.Body)
			}
		}
	})
}
