package guests

import (
	"reflect"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
)

func TestOlderThan(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want bool
	}{
		{"9.2.20", "9.2.21", true}, {"9.2.21", "9.2.21", false}, {"9.2", "9.2.0", false}, {"9.2.0", "9.2", false},
		{"9.10", "9.9", false}, {"6", "6.1.25", true}, {"10", "9.9.9", false},
	} {
		if got := olderThan(tt.a, tt.b); got != tt.want {
			t.Errorf("olderThan(%q, %q) = %v", tt.a, tt.b, got)
		}
	}
}

func TestCopies(t *testing.T) {
	for _, tt := range []struct {
		source, target string
		want           bool
	}{
		{"zfspool", "zfs", true}, {"zfspool", "rbd", false}, {"lvmthin", "zfspool", false}, {"lvm", "dir", true},
		{"rbd", "iscsidirect", false}, {"", "zfspool", true}, {"new", "zfspool", true},
	} {
		if got := copies(tt.source, tt.target); got != tt.want {
			t.Errorf("copies(%q, %q) = %v", tt.source, tt.target, got)
		}
	}
}

func TestFreeNumbers(t *testing.T) {
	for _, tt := range []struct {
		in           any
		lower, upper int
	}{
		{nil, 100, 1000000}, {"lower=200, upper=300", 200, 300}, {map[string]any{"upper": 500.0}, 100, 500}, {"lower=x", 100, 1000000},
	} {
		if lower, upper := freeNumbers(tt.in); lower != tt.lower || upper != tt.upper {
			t.Errorf("freeNumbers(%v) = %d, %d", tt.in, lower, upper)
		}
	}
}

func TestInspect(t *testing.T) {
	got := inspect(object{
		"scsi0": "ceph:vm-1-disk-0,size=1G", "scsi1": "file=ceph:x", "virtio0": "/dev/sdb", "ide2": "nas:iso/a.iso,media=cdrom",
		"ide0": "none,media=cdrom", "usb0": "spice,usb3=1", "usb1": "host=1:2", "lock": "backup", "unused0": "lvm:y", "name": "ceph:z",
	}, "qemu")
	want := inspected{storages: []string{"ceph", "lvm"}, volumes: map[string][]string{"ceph": {"ceph:vm-1-disk-0", "ceph:x"}, "lvm": {"lvm:y"}}, images: []string{"nas:iso/a.iso"}, tied: []string{"lock", "usb1", "virtio0"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("machine: %+v", got)
	}
	got = inspect(object{"rootfs": "ceph:x", "mp0": "/srv,mp=/srv,shared=1", "dev0": "/dev/a", "scsi0": "/dev/b"}, "lxc")
	want = inspected{storages: []string{"ceph"}, volumes: map[string][]string{"ceph": {"ceph:x"}}, tied: []string{"dev0", "mp0"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("container: %+v", got)
	}
}

// A refused token is an answer. A token that could not be checked is not.
func TestAllowedOr(t *testing.T) {
	for _, err := range []error{api.Refuse(403, "no"), &apitoken.Refusal{Status: 403}} {
		if may, err := allowedOr(err); may || err != nil {
			t.Errorf("a refusal gives %v, %v", may, err)
		}
	}
	if may, err := allowedOr(&apitoken.Refusal{Status: 503}); may || err == nil {
		t.Errorf("a failed check gives %v, %v", may, err)
	}
	if may, err := allowedOr(nil); !may || err != nil {
		t.Errorf("a grant gives %v, %v", may, err)
	}
}

// The number of the guest is in the message, and is no status.
func TestAFailureIsNotAGuestWithoutHighAvailability(t *testing.T) {
	k := apitest.New(t)
	_, conn := standIn(t, map[string]any{}) // answers 500
	if r, err := haOf(t.Context(), k.Proxmox, conn, "vm:404"); err == nil {
		t.Errorf("got %v and no error", r)
	}
}
