package ha

import (
	"errors"
	"maps"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

func TestMajor(t *testing.T) {
	for version, want := range map[string]int{"9.1.2": 9, "10": 10, "8.4": 8, "": 8, "x": 8, "9rc1.2": 9, "0.1": 8} {
		if got := major(version); got != want {
			t.Errorf("major(%q) = %d, want %d", version, got, want)
		}
	}
}

func TestAbsent(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{&proxmox.StatusError{Status: 404, Message: "PVE 404 /x: "}, true},
		{&proxmox.StatusError{Status: 500, Message: "PVE 500 /x: no such resource 'vm:1'"}, true},
		{&proxmox.StatusError{Status: 500, Message: "PVE 500 /cluster/ha/resources/vm%3A404: got timeout"}, false},
		{&proxmox.StatusError{Status: 500, Message: "PVE 500 /no such resource: got timeout"}, false},
		{&proxmox.ConnError{Message: "no such resource"}, false},
		{errors.New("does not exist"), false},
	} {
		if got := absent(tt.err, "does not exist", "no such resource"); got != tt.want {
			t.Errorf("absent(%v) = %v", tt.err, got)
		}
	}
}

func TestMerge(t *testing.T) {
	now := loose.Object{"enabled": true, "state": "started", "group": "g", "max_restart": 1.0, "max_relocate": 2.0, "comment": "c", "other": 1}
	got := merge(now, loose.Object{"enabled": "no", "state": "odd", "group": nil, "max_restart": 99.0, "max_relocate": -1.0, "comment": ""})
	want := map[string]any{"enabled": true, "state": "started", "group": "g", "max_restart": 10.0, "max_relocate": 0.0, "comment": ""}
	if !maps.Equal(got, want) {
		t.Error(got)
	}
}
