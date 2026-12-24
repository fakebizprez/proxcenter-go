package harness

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/server"
)

func report(t *testing.T, found []Difference) {
	t.Helper()
	for _, d := range found {
		t.Error(d)
	}
}

func goServer(node string, s *Side) (http.Handler, error) {
	log := slog.New(slog.NewTextHandler(s.log, nil))
	g, err := server.New(server.Config{NodeURL: node, Getenv: s.Setting, Version: "1.6.0"}, s.DB, log)
	if err != nil {
		return nil, err
	}
	s.Background(func(ctx context.Context) { g.Run(ctx, log)() })
	return g, nil
}

var record = flag.String("record", "", "record this scenario from Node")

// scenarios holds the steps of each recording. Files add theirs in init.
var scenarios = map[string][]Step{"core": core(), "favorites": favorites()}

// nodeOnly holds the environment variables that only the Node of a scenario
// gets, such as licensed. Files add theirs in init.
var nodeOnly = map[string][]func(testing.TB) []string{}

// Record a scenario before its routes move: go test ./harness -run TestRecord -record favorites
func TestRecord(t *testing.T) {
	if *record == "" {
		t.Skip("nothing to record")
	}
	steps, ok := scenarios[*record]
	if !ok {
		t.Fatalf("no scenario is called %q", *record)
	}
	Record(t, *record, steps, Observe(t, NewLab(t).Start(t, "node", nil, nodeOnly[*record]...), steps))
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
			report(t, Compare(t, name, steps, Observe(t, lab.Start(t, "go", goServer, nodeOnly[name]...), steps), true))
		}
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test(t)
		})
	}
}
