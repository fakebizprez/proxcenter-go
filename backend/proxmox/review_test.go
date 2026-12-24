package proxmox

import (
	"io"
	"net/http"
	"testing"
)

// JSON.stringify writes these two separators as they are. encoding/json does
// not, and a backslash before "u2028" in the text must not be taken for one.
func TestJSONBodyMatchesNode(t *testing.T) {
	q, err := newCall("PVE", Connection{BaseURL: "http://h", Token: token}, Request{Method: "PUT", Body: map[string]string{"a": "x\u2028y\u2029<&>\\u2028\\"}}, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if want := "{\"a\":\"x\u2028y\u2029<&>\\\\u2028\\\\\"}"; string(q.body) != want {
		t.Errorf("sent %q, want %q", q.body, want)
	}
}

func TestHypervisorClientAsksForNoCompression(t *testing.T) {
	s := listenHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("Accept-Encoding"))
	})
	res, err := HypervisorClient(false).Get(s)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if got, _ := io.ReadAll(res.Body); string(got) != "identity" {
		t.Errorf("Accept-Encoding is %q", got)
	}
}
