package hypervisors

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// A disk must not be looked for outside the share, whatever the host calls it.
func TestMountStaysInTheShare(t *testing.T) {
	for path, want := range map[string]string{
		`D:\VMs\web\a.vhdx`: "/mnt/hyperv/web/a.vhdx", `D:\VMs\..\..\etc\shadow`: "/mnt/hyperv/shadow", `D:\VMs\web\..`: "/mnt/hyperv/", `E:\x\..`: "/mnt/hyperv/", `..`: "/mnt/hyperv/",
	} {
		if got := hypervMount(path, `D:\VMs`); got != want {
			t.Errorf("%s: %s, want %s", path, got, want)
		}
	}
}

// A host that says at once that it timed out must not be asked without a pause.
func TestWinRMWaits(t *testing.T) {
	var asked atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "<Text>OperationTimeout</Text>")
	}))
	defer server.Close()
	w := &winRM{newRemote("Hyper-V host", false), server.URL, ""}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = w.output(t.Context(), "", "c")
	}()
	select {
	case <-done:
		t.Error("the script counts as done")
	case <-time.After(300 * time.Millisecond):
	}
	if n := asked.Load(); n > 2 {
		t.Errorf("asked %d times", n)
	}
}

// A list that never ends is given up.
func TestEndlessPages(t *testing.T) {
	page := `{"metadata": {"total_matches": 1e15}, "entities": [` + strings.Repeat(`{},`, 499) + `{}]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, page) }))
	defer server.Close()
	k := apitest.New(t)
	secret, err := k.Keys.Encrypt("admin:x")
	if err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, `INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('source0001', 'default', 's', 'nutanix', '`+server.URL+`', '`+secret+`', now())`)
	done := make(chan error, 1)
	go func() { done <- nutanixList(apitest.Call(t, k, "", "id", "source0001")) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "too many") {
			t.Errorf("%v", err)
		}
	case <-time.After(20 * time.Second):
		t.Error("the list goes on")
	}
}
