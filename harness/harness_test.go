package harness

import (
	"flag"
	"log/slog"
	"net/http"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/server"
	"github.com/fakebizprez/proxcenter-go/backend/session"
)

func report(t *testing.T, found []Difference) {
	t.Helper()
	for _, d := range found {
		t.Error(d)
	}
}

func goServer(node string, s *Side) (http.Handler, error) {
	return server.New(server.Config{NodeURL: node, AppURL: s.URL, Session: session.Config{Secret: sessionSecret, PublicURL: s.URL}}, s.DB, slog.New(slog.DiscardHandler))
}

var record = flag.String("record", "", "record this scenario from Node")

var scenarios = map[string][]Step{"core": core(), "favorites": favorites()}

// Record a scenario before its routes move: go test ./harness -run TestRecord -record favorites
func TestRecord(t *testing.T) {
	if *record == "" {
		t.Skip("nothing to record")
	}
	steps, ok := scenarios[*record]
	if !ok {
		t.Fatalf("no scenario is called %q", *record)
	}
	Record(t, *record, steps, Observe(t, NewLab(t).Start(t, "node", nil), steps))
}

func TestHarness(t *testing.T) {
	lab := NewLab(t)
	tests := map[string]func(*testing.T){
		// Node must match its recording, or a difference would prove nothing.
		"node matches itself": func(t *testing.T) {
			report(t, Compare(t, "core", core(), Observe(t, lab.Start(t, "node", nil), core()), false))
		},
		"planted bugs are caught": func(t *testing.T) { testPlantedBugs(t, lab) },
	}
	for name, steps := range scenarios {
		tests["go matches node in "+name] = func(t *testing.T) {
			report(t, Compare(t, name, steps, Observe(t, lab.Start(t, "go", goServer), steps), true))
		}
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test(t)
		})
	}
}
