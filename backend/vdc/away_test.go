package vdc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// TestClusterAway checks that nobody reads that a vDC uses nothing because its
// cluster did not answer.
func TestClusterAway(t *testing.T) {
	k := places(t)
	var asked atomic.Int64
	var up atomic.Bool
	pve := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api2/json/pools/vdc-acme-shop" {
			asked.Add(1)
		}
		if !up.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"data": {"members": []}}`))
	}))
	defer pve.Close()
	apitest.Exec(t, k, `UPDATE "Connection" SET "baseUrl" = '`+pve.URL+`', "insecureTLS" = true WHERE id = 'c1'`)
	Register(k)
	usage := func() (out *struct {
		UsedVMs      float64
		LastSyncedAt time.Time
	}) {
		t.Helper()
		answer := apitest.Ask(t, k, "root", "GET", "/api/v1/vdcs?targetVdcId=v1", "")
		var list struct {
			Data []struct{ Usage json.RawMessage }
		}
		if err := json.Unmarshal(answer.Body.Bytes(), &list); err != nil || len(list.Data) != 1 {
			t.Fatalf("%d %s", answer.Code, answer.Body)
		}
		if err := json.Unmarshal(list.Data[0].Usage, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := usage(); got != nil {
		t.Errorf("never counted, and it says %+v", got)
	}
	// Each page of the portal reads this list, so a cluster that is away must not
	// hold up every one of them.
	if usage(); asked.Load() != 1 {
		t.Errorf("the cluster was asked %d times", asked.Load())
	}

	apitest.Exec(t, k, `INSERT INTO vdc_usage_cache (id, vdc_id, used_vcpus, used_ram_mb, used_storage_mb, used_vms, last_synced_at) VALUES ('u', 'v1', 1, 2, 3, 4, '2026-01-02 03:04:05')`)
	c := apitest.Call(t, k, "")
	v, err := List(t.Context(), k.DB, `v.id = 'v1'`)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Refresh(c, v[0]); err != nil || !got.counted.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Errorf("a count while the cluster is away: %v, %v", got.counted, err)
	}
	if got := usage(); got == nil || got.UsedVMs != 4 || got.LastSyncedAt.Year() != 2026 || got.LastSyncedAt.Month() != 1 {
		t.Errorf("the figures of before are gone: %+v", got)
	}
	up.Store(true)
	if got, err := Refresh(c, v[0]); err != nil || time.Since(*got.counted) > time.Minute {
		t.Errorf("the cluster is back: %v, %v", got.counted, err)
	}
	if got := usage(); got.UsedVMs != 0 {
		t.Errorf("a pool without guests: %+v", got)
	}
}
