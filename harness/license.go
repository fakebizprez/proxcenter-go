package harness

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// licensed gives Node a stand-in for the license part of the orchestrator. Node
// refuses paid features without it, and Go has no license check, so only a
// licensed Node shows the behavior to port. It is not for a scenario that Node
// was recorded in without it.
func licensed(t testing.TB) (environment []string) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/license/status" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"licensed":true,"expired":false,"edition":"enterprise","features":[],"options":["api_access","kubernetes"],"option_quantities":{"kubernetes":100}}`)
	}))
	t.Cleanup(server.Close)
	return []string{"ORCHESTRATOR_URL=" + server.URL}
}
