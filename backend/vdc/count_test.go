package vdc

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// TestCountOnce checks that several requests at once count a vDC once, and that a page
// that does not show the figures asks no cluster.
func TestCountOnce(t *testing.T) {
	k := places(t)
	var asked atomic.Int64
	pve := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api2/json/pools/vdc-acme-shop" {
			asked.Add(1)
			time.Sleep(200 * time.Millisecond) // so that the others come meanwhile
		}
		_, _ = w.Write([]byte(`{"data": {"members": []}}`))
	}))
	defer pve.Close()
	apitest.Exec(t, k, `UPDATE "Connection" SET "baseUrl" = '`+pve.URL+`', "insecureTLS" = true WHERE id = 'c1'`)
	Register(k)
	list := func(more string) {
		if answer := apitest.Ask(t, k, "root", "GET", "/api/v1/vdcs?targetVdcId=v1"+more, ""); answer.Code != http.StatusOK {
			t.Errorf("%d %s", answer.Code, answer.Body)
		}
	}
	if list("&usage=stored"); asked.Load() != 0 {
		t.Errorf("a list with the stored figures asked the cluster %d times", asked.Load())
	}
	var work sync.WaitGroup
	for range 5 {
		work.Go(func() { list("") })
	}
	if work.Wait(); asked.Load() != 1 {
		t.Errorf("five lists at once counted %d times", asked.Load())
	}
}
