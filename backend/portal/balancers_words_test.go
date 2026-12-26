package portal

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestBalancersAreWorded finds what backend/balancers says to a tenant and what nobody has
// put into words here: a code, the title of a step, and a sentence that is another one now.
func TestBalancersAreWorded(t *testing.T) {
	files, err := filepath.Glob("../balancers/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("the routes are not there: %v", err)
	}
	// These are for the provider, or come where the page asks for what is wrong itself.
	known := []string{"CONFIRM", "NODES_OFF", "NOT_FOUND", "NOT_PAUSED", "NOT_SET", "NOT_STARTED", "NOTHING_TO_START"}
	code := regexp.MustCompile(`refuse\(http\.\w+, "([A-Z_]+)"`)
	title := regexp.MustCompile(`Title: "([^"]+)"`)
	codes, titles, all := 0, 0, ""
	for _, name := range files {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		all += string(text)
		for _, m := range code.FindAllStringSubmatch(string(text), -1) {
			codes++
			_, area := balancerWords[m[1]]
			_, everywhere := common[m[1]]
			if !area && !everywhere && !slices.Contains(known, m[1]) {
				t.Errorf("%s: %s has no words", name, m[1])
			}
		}
		if !slices.Contains([]string{"make.go", "change.go", "renew.go", "delete.go"}, filepath.Base(name)) {
			continue
		}
		for _, m := range title.FindAllStringSubmatch(string(text), -1) {
			titles++
			if balancerDeeds[m[1]] == "" && !slices.ContainsFunc([]string{"Make", "Change", "Renew", "Delete"}, func(work string) bool { return balancerDeeds[work+" the balancer: "+m[1]] != "" }) {
				t.Errorf("%s: the step “%s” has no words", name, m[1])
			}
		}
	}
	if codes < 15 || titles < 12 {
		t.Errorf("only %d codes and %d titles were found", codes, titles)
	}
	for _, sentence := range []string{"There is no such guest", "This guest is a target already", "%s is not in the network of the balancer, %s", "%s belongs to a balancer, or"} {
		if !strings.Contains(all, sentence) {
			t.Errorf("the routes do not say %q any more, see targetSentences", sentence)
		}
	}
}
