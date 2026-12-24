package harness

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// licensed names the scenarios of paid features and API tokens. Node refuses
// those without a license, so its recording would show only the refusal.
var licensed = map[string]bool{}

// prepared returns settings a scenario adds to the environment, such as the
// address of one more server.
var prepared = map[string]func(testing.TB) map[string]string{}

// For returns the lab a scenario needs.
func (l *Lab) For(t testing.TB, scenario string) *Lab {
	if licensed[scenario] {
		l = l.withLicense(t)
	}
	if prepare := prepared[scenario]; prepare != nil {
		lab := *l
		lab.Settings = prepare(t)
		maps.Copy(lab.Settings, l.Settings)
		l = &lab
	}
	return l
}

// withLicense makes Node ask a stand-in for the closed orchestrator. It knows
// only the license and drops every other call, as an address where nothing
// listens does. It refuses to run the commands of a migration, which Node then
// sends to the node itself, as it does without an orchestrator.
func (l *Lab) withLicense(t testing.TB) *Lab {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ssh/exec" {
			var command struct{ Op string }
			if json.NewDecoder(r.Body).Decode(&command) == nil && strings.HasPrefix(command.Op, "migration.") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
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
	maps.Copy(lab.Settings, l.Settings)
	if machine, err := os.Hostname(); err == nil {
		lab.Mask = []string{machine, "<machine>"}
	}
	return &lab
}
