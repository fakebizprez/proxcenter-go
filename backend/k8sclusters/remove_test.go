package k8sclusters

import (
	"sync"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
)

// Two requests to remove a cluster do the work once.
func TestRemoveOnce(t *testing.T) {
	k := apitest.New(t)
	k8stest.New(t).Register(t, k, "c1")
	errs := make([]error, 5)
	var all sync.WaitGroup
	for i := range errs {
		all.Go(func() { errs[i] = remove(apitest.Call(t, k, "", "id", "c1")) })
	}
	all.Wait()
	removed := 0
	for _, err := range errs {
		if err == nil {
			removed++
		} else if err != k8s.ErrNoCluster {
			t.Error(err)
		}
	}
	var rows int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_logs WHERE action = 'delete'`).Scan(&rows); err != nil || removed != 1 || rows != 1 {
		t.Errorf("removed %d times with %d rows, %v", removed, rows, err)
	}
}
