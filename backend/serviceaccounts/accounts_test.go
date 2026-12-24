package serviceaccounts

import (
	"strings"
	"testing"
)

func TestParseName(t *testing.T) {
	for in, want := range map[any]string{" a ": "a", "": "", "  ": "", 5.0: "", nil: "", strings.Repeat("é", 64): strings.Repeat("é", 64), strings.Repeat("😀", 33): ""} {
		got, err := parseName(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("parseName(%v) = %q, %v", in, got, err)
		}
	}
}

func TestParseDescription(t *testing.T) {
	for in, want := range map[any]string{nil: "none", "  ": "none", " a ": "a", 5.0: "refused", strings.Repeat("x", 501): "refused"} {
		got, err := parseDescription(in)
		found := "none"
		if err != nil {
			found = "refused"
		} else if got != nil {
			found = *got
		}
		if found != want {
			t.Errorf("parseDescription(%v) = %s, want %s", in, found, want)
		}
	}
}
