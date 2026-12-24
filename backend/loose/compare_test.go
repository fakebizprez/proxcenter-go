package loose

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// The order is the one of Node's localeCompare.
func TestCompare(t *testing.T) {
	names := []string{"zeta", "Acme", "acme", "Éclair", "eclair", "_x", "10", "9", "Zed", "a-b", "ab", "", "\ufffd", "中"}
	slices.SortFunc(names, Compare)
	if got, want := strings.Join(names, "|"), "|_x|10|9|a-b|ab|acme|Acme|eclair|Éclair|Zed|zeta|中|\ufffd"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

func TestDate(t *testing.T) {
	for text, want := range map[string]string{
		"2026":                       "2026-01-01T00:00:00Z",
		"2026-02":                    "2026-02-01T00:00:00Z",
		"2026-02-03":                 "2026-02-03T00:00:00Z",
		"2026-02-03T04:05Z":          "2026-02-03T04:05:00Z",
		"2026-02-03T04:05:06.1234Z":  "2026-02-03T04:05:06.123Z",
		"2026-02-03T04:05:06+02:00":  "2026-02-03T02:05:06Z",
		"2026-02-03T04:05:06.5":      time.Date(2026, 2, 3, 4, 5, 6, 5e8, time.Local).UTC().Format(time.RFC3339Nano),
		"2026-13-01":                 "",
		"yesterday":                  "",
		"":                           "",
		"2026-02-03T04:05:06 +02:00": "",
	} {
		at, ok := Date(text)
		if got := at.Format(time.RFC3339Nano); ok != (want != "") || ok && got != want {
			t.Errorf("Date(%q) = %s, %t, want %q", text, got, ok, want)
		}
	}
}

func TestCompareNatural(t *testing.T) {
	names := []string{"pve10", "pve2", "PVE1", "pve1a"}
	slices.SortFunc(names, CompareNatural)
	if got := strings.Join(names, " "); got != "PVE1 pve1a pve2 pve10" {
		t.Errorf("got %q", got)
	}
}
