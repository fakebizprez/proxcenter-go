package sflow

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestCollectorHost(t *testing.T) {
	for in, want := range map[string]string{"10.0.0.5:6343": "10.0.0.5", "name": "name", "[fd00::5]:6343": "fd00::5", "[fd00::5]": "fd00::5", "fd00::5": "fd00::5"} {
		if got := (samples{Collector: in}).host(); got != want {
			t.Errorf("%s: got %s", in, got)
		}
	}
}

// Nothing that was sent to the server reaches a command unless it has the form
// of an address.
func TestCollectorForm(t *testing.T) {
	k := apitest.New(t)
	for _, collector := range []string{"a b:1", "a;b:1", "$(x):1", "`x`:1", `a"b:1`, "a'b:1", "a\\nb:1", "a|b", "a&b", strings.Repeat("a", 256)} {
		_, _, err := read(apitest.Call(t, k, `{"nodes": [{}], "collectorTarget": "`+strings.ReplaceAll(collector, `"`, `\"`)+`"}`))
		if err == nil || err.Error() != "Invalid collector target (expected ip:port)" {
			t.Errorf("%s: %v", collector, err)
		}
	}
	if line := (samples{Collector: "10.0.0.5:1"}).command("$(reboot)"); strings.Contains(line, "reboot") {
		t.Errorf("the address of a node is in the command: %s", line)
	}
}

// A reading that began before a node was set up is not kept.
func TestSetUpDuringAReading(t *testing.T) {
	k := apitest.New(t)
	a := &agents{kept: map[string]reading{}}
	if err := a.list(apitest.Call(t, k, "")); err != nil || len(a.kept) != 1 {
		t.Fatalf("a reading was not kept: %v", err)
	}
	a.forget("default")
	done := make(chan error, 1)
	err := pgx.BeginFunc(t.Context(), k.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `LOCK TABLE "ManagedHost"`); err != nil {
			return err
		}
		go func() { done <- a.list(apitest.Call(t, k, "")) }()
		for waits := false; !waits; {
			if err := k.DB.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock')`).Scan(&waits); err != nil {
				return err
			}
		}
		a.forget("default")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || len(a.kept) != 0 {
		t.Errorf("an old reading is kept: %v, %v", a.kept, err)
	}
}
