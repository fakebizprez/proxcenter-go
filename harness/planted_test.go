package harness

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const plant = "X-Harness-Plant"

// planted are mistakes a port could make. Each happens on one step of one side.
var planted = []struct {
	step   string
	place  string // where it must show up
	answer func(*http.Response, []byte) []byte
	after  func(*Side) error
	twice  bool // the request reaches Node twice
}{
	{step: "visitor is refused", place: "status", answer: func(r *http.Response, b []byte) []byte { r.StatusCode = 403; return b }},
	{step: "add a user", place: "database.users.added.0.id", answer: func(_ *http.Response, b []byte) []byte {
		return regexp.MustCompile(`"id":"[^"]+"`).ReplaceAll(b, []byte(`"id":"V1StGXR8_Z5jdHi6B-myT"`)) // the id of nobody
	}},
	{step: "second setup is refused", place: "headers.X-Frame-Options", answer: func(r *http.Response, b []byte) []byte { r.Header.Del("X-Frame-Options"); return b }},
	{step: "admin signs in", place: "cookies.0.httpOnly", answer: func(r *http.Response, b []byte) []byte {
		for i, c := range r.Header["Set-Cookie"] {
			r.Header["Set-Cookie"][i] = strings.Replace(c, "; HttpOnly", "", 1)
		}
		return b
	}},
	{step: "admin reads the session", place: "body.expires", answer: func(_ *http.Response, b []byte) []byte {
		return regexp.MustCompile(`\.\d{3}Z`).ReplaceAll(b, []byte("Z")) // Go's usual time format
	}},
	{step: "wrong password is refused", place: "database.audit_logs", after: func(s *Side) error {
		return run(s, `DELETE FROM audit_logs WHERE ctid = (SELECT max(ctid) FROM audit_logs)`)
	}},
	{step: "read a connection", place: "body.data.name", answer: func(_ *http.Response, b []byte) []byte {
		return bytes.Replace(b, []byte(`"name":"lab"`), []byte(`"name":null`), 1)
	}},
	{step: "start a guest", place: "proxmox", twice: true},
	{step: "unlock a guest over SSH", place: "ssh", twice: true},
	{step: "list users", place: "database.Connection", after: func(s *Side) error { // a password sealed wrongly
		keys, err := s.Keyring()
		if err != nil {
			return err
		}
		sealed, err := keys.Encrypt("another password")
		if err != nil {
			return err
		}
		return run(s, `UPDATE "Connection" SET "sshPassEnc" = $1`, sealed)
	}},
}

func run(s *Side, sql string, args ...any) error {
	tag, err := s.DB.Exec(context.Background(), sql, args...)
	if err == nil && tag.RowsAffected() != 1 {
		return fmt.Errorf("%s changed %d rows", sql, tag.RowsAffected())
	}
	return err
}

// The harness must catch every planted bug, and report nothing else.
func testPlantedBugs(t *testing.T, lab *Lab) {
	steps := core()
	for i, p := range planted {
		found := false
		for j := range steps {
			if steps[j].Name == p.step {
				steps[j].Header, found = map[string]string{plant: strconv.Itoa(i)}, true
			}
		}
		if !found {
			t.Fatalf("no step is called %q", p.step)
		}
	}
	seen := Observe(t, lab.Start(t, "planted", plantBugs), steps)
	differences := Compare(t, "core", steps, seen, false)
	expected := map[string]bool{"remove the connection": true} // shows the wrong password again
	for _, p := range planted {
		expected[p.step] = true
		caught := false
		for _, d := range differences {
			caught = caught || d.Step == p.step && (d.Place == p.place || strings.HasPrefix(d.Place, p.place+"."))
		}
		if !caught {
			t.Errorf("missed the bug planted in %q", p.step)
		}
	}
	for _, d := range differences {
		if !expected[d.Step] {
			t.Errorf("reported a bug nobody planted: %s", d)
		}
	}
}

func plantBugs(node string, s *Side) (http.Handler, error) {
	target, err := url.Parse(node)
	if err != nil {
		return nil, err
	}
	proxy := &httputil.ReverseProxy{
		ErrorLog: log.New(io.Discard, "", 0), // Node is not up yet at first
		Rewrite:  func(r *httputil.ProxyRequest) { r.SetURL(target); r.Out.Host = r.In.Host },
		ModifyResponse: func(r *http.Response) error {
			i, err := strconv.Atoi(r.Request.Header.Get(plant))
			if err != nil || planted[i].answer == nil {
				return nil
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return err
			}
			body = planted[i].answer(r, body)
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
			r.Header.Set("Content-Length", strconv.Itoa(len(body)))
			return nil
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i, err := strconv.Atoi(r.Header.Get(plant))
		if err != nil {
			proxy.ServeHTTP(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		again := func() *http.Request {
			c := r.Clone(r.Context())
			c.Body = io.NopCloser(bytes.NewReader(body))
			return c
		}
		if planted[i].twice {
			proxy.ServeHTTP(&discard{header: http.Header{}}, again())
		}
		proxy.ServeHTTP(w, again())
		if planted[i].after != nil {
			if err := planted[i].after(s); err != nil {
				log.Printf("planting a bug: %v", err)
			}
		}
	}), nil
}

type discard struct{ header http.Header }

func (d *discard) Header() http.Header         { return d.header }
func (d *discard) Write(p []byte) (int, error) { return len(p), nil }
func (d *discard) WriteHeader(int)             {}

// The usual mistake of a Go handler is null for an empty list. A rule that takes
// names out of a list must not hide it, so this plants it in the Go server.
func testPlantedNull(t *testing.T, lab *Lab) {
	const scenario = "rbac-reads"
	empty := map[string]string{ // the step, and where its empty list is
		"viewer lists the assignments of another user": "body.data",
		"a grant on one connection lists assignments":  "body.data",
		"list assignments of a protected role":         "body.data",
	}
	steps := rbacReads()
	for i, step := range steps {
		if empty[step.Name] != "" {
			rule := oursOut("costs.view", empty[step.Name])
			rule.used = true // there is nothing for it to take out
			steps[i].Header, steps[i].Rewrites = map[string]string{plant: "null"}, []*Rewrite{rule}
		}
	}
	front := func(node string, s *Side) (http.Handler, error) {
		server, err := goServer(node, s)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(plant) == "" {
				server.ServeHTTP(w, r)
				return
			}
			answer := httptest.NewRecorder()
			server.ServeHTTP(answer, r)
			maps.Copy(w.Header(), answer.Header())
			w.WriteHeader(answer.Code)
			_, _ = w.Write(bytes.ReplaceAll(answer.Body.Bytes(), []byte("[]"), []byte("null")))
		}), err
	}
	for _, d := range Compare(t, scenario, steps, Observe(t, lab.For(t, scenario).Start(t, "planted null", front), steps), true) {
		if d.Place != empty[d.Step] || d.Got != "null" {
			t.Errorf("reported a bug nobody planted: %s", d)
		}
		delete(empty, d.Step)
	}
	for step := range empty {
		t.Errorf("missed the null planted in %q", step)
	}
}

func TestRewriteKeepsEmpty(t *testing.T) {
	drop := &Rewrite{Place: "body.data", Match: regexp.MustCompile("^ours$"), Drop: true}
	for text, want := range map[string]string{
		`{"data":[]}`:              `{"data":[]}`,
		`{"data":null}`:            `{"data":null}`,
		`{"data":["ours"]}`:        `{"data":[]}`,
		`{"data":["ours","node"]}`: `{"data":["node"]}`,
		`{}`:                       `{}`,
	} {
		v, err := decode([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		drop.apply(obj{"body": v}, "body.data")
		if got := encode(v); got != want {
			t.Errorf("%s became %s, want %s", text, got, want)
		}
	}
}
