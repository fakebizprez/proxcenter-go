package k8sinfra

import "testing"

// Commands that an administrator runs as root have no word a cluster chose.
func TestCommands(t *testing.T) {
	good := Identity{User: "pxc-csi-a@pve", Token: "pxc-csi-a@pve!csi", Storages: []string{"local"}, VMIDs: []int{100}}
	if got := good.RemoveCommands(); len(got) != 3 || len(good.GrantCommands(good.Storages, good.VMIDs)) != 2 {
		t.Errorf("%q", got)
	}
	for _, change := range []func(*Identity){
		func(i *Identity) { i.User = "a@pve;id" }, func(i *Identity) { i.Token = "b@pve!csi" }, func(i *Identity) { i.Token += "'" },
		func(i *Identity) { i.Storages = []string{"x y"} }, func(i *Identity) { i.VMIDs = []int{0} },
	} {
		bad := good
		if change(&bad); bad.RemoveCommands() != nil || len(bad.GrantCommands(bad.Storages, bad.VMIDs)) > 0 {
			t.Errorf("%+v: %q", bad, bad.RemoveCommands())
		}
	}
}
