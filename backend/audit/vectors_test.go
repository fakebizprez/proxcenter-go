package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

const vectors = "testdata/vectors.json"

// TestNodeVectors compares with rows the real Node code wrote and read. To
// make them again, with Node on the path, after harness/setup-reference.sh:
//
//	UPDATE_VECTORS=1 go test ./backend/audit -run TestNodeVectors
func TestNodeVectors(t *testing.T) {
	db := pgtest.New(t)
	ctx := context.Background()
	if os.Getenv("UPDATE_VECTORS") != "" {
		script, _ := filepath.Abs("testdata/vectors.mts")
		cmd := exec.Command("node", "--import", "tsx", script)
		cmd.Dir = "../../.reference/legacy/frontend"
		cmd.Env = append(os.Environ(), "DATABASE_URL="+pgtest.URL(db), "TSX_TSCONFIG_PATH=tsconfig.json", "NODE_ENV=production", "TZ=UTC")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v\n%s", err, stderr.String())
		}
		if err := os.WriteFile(vectors, out, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `DELETE FROM audit_logs`); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(vectors)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Written []struct {
			Name, URL, Method, Type, AnswerType string
			Spec                                Route
			Params                              map[string]string
			Body, Answer                        *string
			Status                              int
			Row                                 map[string]any
		}
		Seed []struct {
			ID, Action           string
			Email, Name, Details *string
		}
		Read []struct {
			Filter struct {
				Limit, Offset                                        int
				Action, Category, Status, Search, StartDate, EndDate string
			}
			Page any
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Written) < 25 || len(v.Read) < 15 {
		t.Fatal("the vectors are incomplete")
	}
	l := New(db, slog.New(slog.DiscardHandler))
	plain := func(v any) (out any) { // the form JSON gives it
		b, _ := json.Marshal(v)
		_ = json.Unmarshal(b, &out)
		return out
	}

	for _, c := range v.Written {
		var body io.Reader
		if c.Body != nil {
			body = strings.NewReader(*c.Body)
		}
		r := httptest.NewRequest(c.Method, "/", body)
		path, q, _ := strings.Cut(c.URL, "?")
		r.URL.RawPath, r.URL.RawQuery = path, q
		r.URL.Path = strings.ReplaceAll(path, "%20", " ")
		if c.Body != nil {
			r.Header.Set("Content-Type", orElse(c.Type, "application/json"))
		}
		for k, p := range c.Params {
			r.Pattern += "/{" + k + "}"
			r.SetPathValue(k, p)
		}
		w := httptest.NewRecorder()
		l.Wrap(c.Spec, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", orElse(c.AnswerType, "application/json"))
			w.WriteHeader(c.Status)
			if c.Answer != nil {
				_, _ = io.WriteString(w, *c.Answer)
			}
		})).ServeHTTP(w, r)
		if w.Code != c.Status || c.Answer != nil && w.Body.String() != *c.Answer {
			t.Errorf("%s: the answer changed: %d %s", c.Name, w.Code, w.Body)
		}
		page, err := l.List(ctx, Filter{Tenant: "default"})
		if err != nil {
			t.Fatal(err)
		}
		if c.Row == nil {
			if len(page.Data) != 0 {
				t.Errorf("%s: a row Node does not write", c.Name)
			}
			continue
		}
		if len(page.Data) != 1 {
			t.Fatalf("%s: %d rows", c.Name, len(page.Data))
		}
		got := plain(page.Data[0]).(map[string]any)
		delete(got, "id")
		delete(got, "timestamp")
		// Outside Next, the script has no request headers to read.
		got["user_agent"], got["ip_address"] = nil, nil
		if !reflect.DeepEqual(got, c.Row) {
			t.Errorf("%s:\n got %v\nwant %v", c.Name, got, c.Row)
		}
		if _, err := db.Exec(ctx, `DELETE FROM audit_logs`); err != nil {
			t.Fatal(err)
		}
	}

	for i, s := range v.Seed {
		_, err := db.Exec(ctx, `INSERT INTO audit_logs (id, timestamp, action, category, user_email, resource_name, details) VALUES ($1, $2, $3, 'vms', $4, $5, $6::text::jsonb)`,
			s.ID, time.Date(2026, 1, 1+i, 0, 0, 0, 0, time.UTC), s.Action, s.Email, s.Name, s.Details)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range v.Read {
		f := c.Filter
		page, err := l.List(ctx, Filter{Tenant: "default", Limit: f.Limit, Offset: f.Offset, Action: f.Action, Category: f.Category,
			Status: f.Status, Search: f.Search, Start: f.StartDate, End: f.EndDate})
		if c.Page == nil {
			if err == nil {
				t.Errorf("%+v: Node fails, Go does not", f)
			}
			continue
		}
		if err != nil {
			t.Errorf("%+v: %v", f, err)
			continue
		}
		if got := plain(page); !reflect.DeepEqual(got, c.Page) {
			t.Errorf("%+v:\n got %v\nwant %v", f, got, c.Page)
		}
	}
}

func orElse(s, other string) string {
	if s == "" {
		return other
	}
	return s
}
