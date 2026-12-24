package harness

import (
	"log/slog"
	"net/http"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/gateway"
)

func report(t *testing.T, found []Difference) {
	t.Helper()
	for _, d := range found {
		t.Error(d)
	}
}

func goServer(node string, _ *Side) (http.Handler, error) {
	return gateway.New(node, slog.New(slog.DiscardHandler))
}

func TestHarness(t *testing.T) {
	lab := NewLab(t)
	for name, test := range map[string]func(*testing.T){
		// Node must match itself, or a difference would prove nothing.
		"node matches itself": func(t *testing.T) {
			report(t, Compare(t, lab.Start(t, "node", nil), lab.Start(t, "node again", nil), core()))
		},
		"planted bugs are caught": func(t *testing.T) { testPlantedBugs(t, lab) },
		"go matches node": func(t *testing.T) {
			report(t, Compare(t, lab.Start(t, "node", nil), lab.Start(t, "go", goServer), core()))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test(t)
		})
	}
}
