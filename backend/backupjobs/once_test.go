package backupjobs

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/once"
)

// TestCreateOnce sends the same new job twice. Proxmox chooses its id, so without a key
// there would be two that nobody can tell apart.
func TestCreateOnce(t *testing.T) {
	k := apitest.New(t)
	Register(k)
	made, lost := 0, false
	pve := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/cluster/backup") {
			if made++; lost {
				panic(http.ErrAbortHandler) // the connection breaks
			}
		}
		_, _ = io.WriteString(w, `{"data":null}`)
	}))
	defer pve.Close()
	apitest.Connect(t, k, "c1", pve.URL, "root@pam!t:x")
	send := func(key, comment string) *httptest.ResponseRecorder {
		return apitest.Ask(t, k, "root", "POST", "/api/v1/connections/c1/backup-jobs", `{"storage":"vault","selectionMode":"all","enabled":true,"comment":"`+comment+`"}`, once.Header, key)
	}

	first, second := send("k1", "Nightly"), send("k1", "Nightly")
	if first.Code != 200 || second.Code != 200 || first.Body.String() != second.Body.String() || made != 1 {
		t.Errorf("%d %s, then %d %s, and %d jobs", first.Code, first.Body, second.Code, second.Body, made)
	}
	if w := send("k1", "Weekly"); w.Code != 422 || !strings.Contains(w.Body.String(), `"look":{"kind":"backup job","name":"Nightly","connectionId":"c1"}`) || made != 1 {
		t.Errorf("another job with the same key: %d %s, and %d jobs", w.Code, w.Body, made)
	}
	if w := send("k2", "Nightly"); w.Code != 200 || made != 2 {
		t.Errorf("another key: %d %s, and %d jobs", w.Code, w.Body, made)
	}
	// Without an answer of Proxmox nobody knows whether the job is there.
	lost = true
	if w := send("k3", "Lost"); w.Code < 500 || !strings.Contains(w.Body.String(), "ONCE_UNKNOWN") || made != 3 {
		t.Errorf("a lost answer: %d %s, and %d jobs", w.Code, w.Body, made)
	}
	if w := send("k3", "Lost"); w.Code != 409 || !strings.Contains(w.Body.String(), "ONCE_UNKNOWN") || made != 3 {
		t.Errorf("after a lost answer: %d %s, and %d jobs", w.Code, w.Body, made)
	}
}
