package k8sruns

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
)

// A request with a key that starts a run is known as done, or as one that did
// nothing, unless the run was stored and could not begin.
func TestStartOnce(t *testing.T) {
	f := setUp(t)
	f.k.Path("/api/v1/test-runs", map[string]api.Route{"POST": {
		Do: func(c *api.Call) error {
			id, err := f.e.Start(c, New{Kind: "test", Title: "A test", Target: "it", Lock: "it", Steps: []Step{{"a", "First"}}}, nil)
			if err != nil {
				return err
			}
			return c.JSON(http.StatusAccepted, map[string]string{"run": id})
		},
		NoAudit: "a test",
		Once: &once.Route{Right: k8s.Manage, Makes: func(*http.Request, loose.Object) once.Thing {
			return once.Thing{Kind: "run", Name: "it"}
		}},
	}})
	type answer struct{ Run, Error, Code string }
	ask := func(what, key string, status int, code, replayed string) (a answer) {
		t.Helper()
		w := apitest.Ask(t, f.k, "root", "POST", "/api/v1/test-runs", "{}", once.Header, key)
		if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
			t.Fatal(err)
		}
		if w.Code != status || a.Code != code || w.Header().Get(once.Replayed) != replayed {
			t.Errorf("%s: %d %s, replayed %q", what, w.Code, w.Body, w.Header().Get(once.Replayed))
		}
		return a
	}
	runs := func(want int) {
		t.Helper()
		var n int
		if err := f.k.DB.QueryRow(t.Context(), `SELECT count(*) FROM k8s_runs`).Scan(&n); err != nil || n != want {
			t.Errorf("there are %d runs, want %d (%v)", n, want, err)
		}
	}

	goOn := make(chan struct{})
	f.do = func(*Run, string) error { <-goOn; return nil }
	first := ask("the first", "one", 202, "", "false")
	if again := ask("again, while it works", "one", 202, "", "true"); first.Run == "" || again != first {
		t.Errorf("the first answer is %+v and the next %+v", first, again)
	}
	if busy := ask("while the lock is held", "two", 409, "", "false"); busy.Error != "run_busy" {
		t.Errorf("it says %q", busy.Error)
	}
	runs(1)
	close(goOn)
	f.e.Wait()
	ask("once the lock is free, with the key of then", "two", 202, "", "false")
	f.e.Wait()
	runs(2)

	f.e.mu.Lock()
	f.e.ended = true
	f.e.mu.Unlock()
	ask("while the server stops", "three", 503, "ONCE_UNKNOWN", "false")
	ask("again", "three", 409, "ONCE_UNKNOWN", "false")
	runs(3)
}
