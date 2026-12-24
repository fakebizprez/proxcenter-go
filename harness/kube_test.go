package harness

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestKubeHooks(t *testing.T) {
	const group = "/apis/late.example.com/v1"
	kubeKinds[group], kubeLate[group] = []kubeKind{{"things", "Thing", true}}, true
	defer func() { delete(kubeKinds, group); delete(kubeLate, group) }()
	k := newKube(t)
	get := func(path string) (int, string) {
		t.Helper()
		r, _ := http.NewRequest("GET", k.URL+path, strings.NewReader("sent"))
		r.Header.Set("Authorization", "Bearer "+KubeToken)
		res, err := k.server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(raw)
	}
	for _, want := range []int{404, 200} {
		for _, path := range []string{group, group + "/things", group + "/namespaces/a/things"} {
			if status, _ := get(path); status != want {
				t.Errorf("%s: %d, want %d", path, status, want)
			}
		}
		if _, groups := get("/apis"); strings.Contains(groups, "late.example.com") != (want == 200) {
			t.Errorf("the groups: %s", groups)
		}
		k.Serve(group)
	}
	k.take()
	k.Noting(func(call obj) { call["path"] = "changed" })
	k.Answer(func(w http.ResponseWriter, r *http.Request) bool {
		raw, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/own" {
			_ = json.NewEncoder(w).Encode(string(raw))
		}
		return r.URL.Path == "/own"
	})
	if status, body := get("/own"); status != 200 || body != "\"sent\"\n" {
		t.Errorf("own answer: %d %s", status, body)
	}
	if status, _ := get("/version"); status != 200 {
		t.Errorf("an answer left to the cluster: %d", status)
	}
	if reads, _ := k.take(); len(reads) != 2 || !strings.Contains(reads[0], "changed") {
		t.Errorf("calls: %q", reads)
	}
}
