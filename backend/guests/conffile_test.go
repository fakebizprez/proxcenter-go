package guests

import (
	"reflect"
	"strings"
	"testing"
)

const confSample = `# net0: a note
name: web
net0: virtio=AA,bridge=vmbr0,tag=5
net1: bridge=vmbr1
ide2: nas:iso/a.iso,media=cdrom
scsi0: ceph:vm-1-disk-0,size=1G
scsi1: size=2G,file=lvm:vm-1-disk-1

[PENDING]
delete: scsi1
hostpci0: 0000:01:00
lock: backup

[old]
usb0: host=1:2
ide2: nas:iso/b.iso,media=cdrom
scsi0: ceph:vm-1-disk-9
vmstate: ceph:vm-1-state-old
`

func TestInspectLines(t *testing.T) {
	got := inspectLines(confLines(confSample), "qemu")
	want := inspected{
		storages: []string{"ceph", "lvm"},
		volumes:  map[string][]string{"ceph": {"ceph:vm-1-disk-0", "ceph:vm-1-disk-9", "ceph:vm-1-state-old"}, "lvm": {"lvm:vm-1-disk-1"}},
		images:   []string{"nas:iso/a.iso"},
		tied:     []string{"hostpci0"}, // not the USB device of a snapshot, nor a lock that is only pending
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
	if got := inspectLines(confLines("lxc.mount.entry: /a b\nmp0: /srv,mp=/x\nrootfs: ceph:x\n"), "lxc"); !reflect.DeepEqual(got.tied, []string{"lxc.mount.entry", "mp0"}) {
		t.Errorf("container tied by %v", got.tied)
	}
}

func TestRemap(t *testing.T) {
	conf, taken, err := remap(confSample, "qemu", map[string]string{"ceph": "pool", "lvm": "san"}, "vmbr9")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.NewReplacer(
		"bridge=vmbr0", "bridge=vmbr9", "bridge=vmbr1", "bridge=vmbr9", "ceph:", "pool:", "lvm:", "san:",
		"nas:iso/a.iso,", "none,", "nas:iso/b.iso,", "none,").Replace(confSample)
	if conf != want {
		t.Errorf("got:\n%s\nwant:\n%s", conf, want)
	}
	if !reflect.DeepEqual(taken, []string{"nas:iso/a.iso"}) {
		t.Errorf("taken out: %v", taken)
	}
	for storages, message := range map[string]string{
		"lvm":  `No target storage for "ceph" (scsi0)`,
		"none": `No target storage for "ceph" (scsi0)`,
		"ceph": `No target storage for "lvm" (scsi1)`,
	} {
		if _, _, err := remap(confSample, "qemu", map[string]string{storages: "x"}, "b"); err == nil || err.Error() != message {
			t.Errorf("with only %s: %v", storages, err)
		}
	}
	if _, _, err := remap("[old]\nscsi0: ceph:x", "qemu", nil, "b"); err == nil || err.Error() != `No target storage for "ceph" (old/scsi0)` {
		t.Errorf("a disk of a snapshot: %v", err)
	}
}
