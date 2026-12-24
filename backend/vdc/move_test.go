package vdc

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

func TestShowsMove(t *testing.T) {
	node := "n2"
	m := move{From: "a", sourceNode: "n1", VMID: 100, To: "b", TargetNode: &node, TargetVMID: 200, pools: []string{"p"}}
	for scope, want := range map[authz.Scope]bool{
		{Type: "global"}: true, {Type: "connection", Target: "a"}: true, {Type: "connection", Target: "b"}: true, {Type: "connection", Target: "c"}: false, {Type: "connection"}: false,
		{Type: "node", Target: "a:n1"}: true, {Type: "node", Target: "b:n2"}: true, {Type: "node", Target: "b:n1"}: false,
		{Type: "vm", Target: "a:n1:qemu:100"}: true, {Type: "vm", Target: "b:n9:qemu:200"}: true, {Type: "vm", Target: "b:n2:qemu:100"}: false, {Type: "vm", Target: "a:n1"}: false,
		{Type: "pool", Target: "p"}: true, {Type: "pool", Target: "q"}: false, {Type: "tag", Target: "x"}: false, {Type: "new", Target: "a"}: false,
	} {
		if got := showsMove([]authz.Scope{scope}, m); got != want {
			t.Errorf("%+v: %v", scope, got)
		}
	}
}

func TestSafeError(t *testing.T) {
	for in, want := range map[string]string{"Copy failed: pve1 is down": "Copy failed", "Copy failed; (x)": "Copy failed", ": pve1": "The move failed", "Done, but": "Done, but"} {
		if got := safeError(&in); *got != want {
			t.Errorf("%q: %q", in, *got)
		}
	}
	empty := ""
	if safeError(nil) != nil || safeError(&empty) != nil {
		t.Error("an empty error is no error")
	}
}
