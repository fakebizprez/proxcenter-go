package harness

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// licensed names the scenarios of paid features and API tokens. Node refuses
// those without a license, so its recording would show only the refusal.
var licensed = map[string]bool{}

// For returns the lab a scenario needs. With a license, Node asks a stand-in for
// the closed orchestrator. It knows only the license and drops every other call,
// as an address where nothing listens does.
func (l *Lab) For(t testing.TB, scenario string) *Lab {
	if !licensed[scenario] {
		return l
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/license/status" {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"licensed":true,"expired":false,"edition":"enterprise_plus","features":[],"options":["api_access","kubernetes"],"option_quantities":{"kubernetes":100}}`)
	}))
	t.Cleanup(s.Close)
	lab := *l
	// Without a way out, asking for a new version does not depend on GitHub.
	lab.Settings = map[string]string{"ORCHESTRATOR_URL": s.URL, "PROXCENTER_OFFLINE": "true"}
	if machine, err := os.Hostname(); err == nil {
		lab.Mask = []string{machine, "<machine>"}
	}
	return &lab
}
