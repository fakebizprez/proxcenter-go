package compliance

import (
	"encoding/json"
	"math/rand/v2"
	"os"
	"testing"
)

// spoil puts junk in random places of a value.
func spoil(r *rand.Rand, v any) any {
	if r.IntN(40) == 0 {
		return []any{nil, true, 0.0, -1.5, "", ":", "/", "@", "a:b@c/d", []any{}, []any{nil}, []any{[]any{}}, object{}, object{"": nil}}[r.IntN(14)]
	}
	switch v := v.(type) {
	case object:
		for k := range v {
			v[k] = spoil(r, v[k])
		}
	case []any:
		for i := range v {
			v[i] = spoil(r, v[i])
		}
	}
	return v
}

// What a node or a cluster says may have any form. The checks run in the
// background, where a panic would end the server.
func TestJunk(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	load := func(name string) (all []any) {
		raw, err := os.ReadFile("testdata/" + name)
		if err == nil {
			err = json.Unmarshal(raw, &all)
		}
		if err != nil {
			t.Fatal(err)
		}
		return all
	}
	read := func(from any, into any) bool {
		raw, err := json.Marshal(from)
		if err != nil {
			t.Fatal(err)
		}
		return json.Unmarshal(raw, into) == nil
	}
	seen := 0
	for range 40 {
		for _, v := range load("clusters.json") {
			lists := v.(object)["lists"].([]any)
			for i := range lists {
				lists[i].(object)["items"] = spoil(r, lists[i].(object)["items"])
			}
			var found []listed
			if !read(lists, &found) {
				continue
			}
			seen++
			_, plain := risks{}.standing(judge(arrange(found)), clusterCheck.printed)
			for _, f := range clusterFrameworks {
				assess(plain, f, f.ClusterChecks)
			}
		}
		for _, v := range load("checks.json") {
			data := v.(object)["Data"]
			if data == nil {
				data = v.(object)["data"]
			}
			for k, part := range data.(object) {
				data.(object)[k] = spoil(r, part)
			}
			var found vector
			if !read(v, &found) {
				continue
			}
			seen++
			e := found.evidence()
			runAll(e)
			perNodeViews(e)
		}
	}
	if seen < 100 {
		t.Errorf("only %d could be read", seen)
	}
}
