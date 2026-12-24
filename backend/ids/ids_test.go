package ids

import (
	"regexp"
	"testing"
)

func TestIDs(t *testing.T) {
	seen := map[byte]bool{}
	for range 200 {
		id := Nano(21)
		if !regexp.MustCompile(`^[A-Za-z0-9_-]{21}$`).MatchString(id) {
			t.Fatal(id)
		}
		for i := range id {
			seen[id[i]] = true
		}
	}
	if len(seen) != 64 {
		t.Errorf("%d different characters, want 64", len(seen))
	}
	if id := UUID(); !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(id) || id == UUID() {
		t.Error(id)
	}
}
