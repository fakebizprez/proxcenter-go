package compliance

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// The clusters are random, and the results are those of Node.
func TestClusterChecksOfNode(t *testing.T) {
	raw, err := os.ReadFile("testdata/clusters.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Lists         []listed
		State, Reason string
		Checks        []any
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for i, v := range vectors {
		inv := arrange(v.Lists)
		inv.restriction, inv.reason = v.State, v.Reason
		text, err := json.Marshal(judge(inv))
		if err != nil {
			t.Fatal(err)
		}
		var found []any
		if err := json.Unmarshal(text, &found); err != nil {
			t.Fatal(err)
		}
		if len(found) != len(v.Checks) {
			t.Fatalf("%d checks, Node has %d", len(found), len(v.Checks))
		}
		for j := range found {
			if !reflect.DeepEqual(found[j], v.Checks[j]) {
				got, _ := json.Marshal(found[j])
				want, _ := json.Marshal(v.Checks[j])
				t.Fatalf("%d:\n got %s\nwant %s", i, got, want)
			}
		}
	}
}

// Every framework names only checks that exist, and each check has a name.
func TestClusterCheckNames(t *testing.T) {
	known := map[string]bool{}
	for _, r := range clusterRules {
		known[r.id] = true
		if (clusterCheck{check: check{ID: r.id}}).printed().Name == "" {
			t.Errorf("%s has no name", r.id)
		}
	}
	for _, f := range clusterFrameworks {
		for _, x := range f.ClusterChecks {
			if !known[x.Check] {
				t.Errorf("%s names the unknown check %s", f.ID, x.Check)
			}
		}
	}
	for id := range origins {
		if !known[id] {
			t.Errorf("an origin of the unknown check %s", id)
		}
	}
}
