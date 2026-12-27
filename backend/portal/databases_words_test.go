package portal

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestDatabasesAreWorded finds a code in the routes for databases that nobody thought of
// on the pages, and words for one that no route has any more.
func TestDatabasesAreWorded(t *testing.T) {
	files, err := filepath.Glob("../databases/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("the routes are not there: %v", err)
	}
	of := areas[slices.IndexFunc(areas, func(a area) bool { return a.path == "databases" })].words
	// These have a sentence of their own, or stand at the field that they name.
	known := []string{"INVALID", "NOT_FOUND", "DATABASE_LIMIT", "CONFIRM"}
	code, found := regexp.MustCompile(`refuse\(http\.Status\w+, "([A-Z_]+)"`), map[string]bool{}
	for _, name := range files {
		// Only the provider reads what these say.
		if slices.Contains([]string{"platforms.go", "settle.go", "provider.go", "check.go"}, filepath.Base(name)) || strings.HasSuffix(name, "_test.go") {
			continue
		}
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range code.FindAllStringSubmatch(string(text), -1) {
			if found[m[1]] = true; slices.Contains(known, m[1]) {
				continue
			}
			if _, ok := of[m[1]]; !ok {
				t.Errorf("%s: %s has no words", name, m[1])
			}
		}
	}
	for key := range of {
		if !found[key] {
			t.Errorf("no route answers with %s", key)
		}
	}
	if len(found) < 15 {
		t.Errorf("only %d codes were found", len(found))
	}
}
