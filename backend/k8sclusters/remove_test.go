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

// Commands that an administrator runs as root have no word a cluster chose.
func TestCommands(t *testing.T) {
	good := identity{User: "pxc-csi-a@pve", Token: "pxc-csi-a@pve!csi", Storages: []string{"local"}, VMIDs: []int{100}}
	if got := good.commands(false); len(got) != 3 {
		t.Errorf("%q", got)
	}
	for _, change := range []func(*identity){
		func(i *identity) { i.User = "a@pve;id" }, func(i *identity) { i.Token = "b@pve!csi" }, func(i *identity) { i.Token += "'" },
		func(i *identity) { i.Storages = []string{"x y"} }, func(i *identity) { i.VMIDs = []int{0} },
	} {
		bad := good
		if change(&bad); bad.commands(false) != nil {
			t.Errorf("%+v: %q", bad, bad.commands(false))
		}
	}
}
