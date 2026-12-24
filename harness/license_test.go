package harness

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// licensed names the scenarios of paid features and API tokens. Node refuses
// those without a license, so its side of the comparison would be only a 403.
var licensed = map[string]bool{}

// For returns the lab a scenario needs. With a license, Node asks a stand-in for
// the closed orchestrator, which knows only the license and drops every other
// call, as an address where nothing listens does.
func (l *Lab) For(t testing.TB, scenario string) *Lab {
	if !licensed[scenario] {
		return l
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/license/status" {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(obj{"licensed": true, "edition": "enterprise", "options": list{"api_access"}})
	}))
	t.Cleanup(s.Close)
	return l.With(map[string]string{"ORCHESTRATOR_URL": s.URL})
}
