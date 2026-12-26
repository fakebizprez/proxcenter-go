package blank

import (
	"maps"
	"testing"
)

func TestSettings(t *testing.T) {
	base := Plan{Cluster: "lab", Node: "pve1", Kind: "qemu", Name: "new", Cores: 2, Memory: 2048, Disk: 32, Storage: "disks"}
	usual := map[string]any{"name": "new", "cores": 2, "memory": 2048, "ostype": "l26", "cpu": "x86-64-v2-AES", "agent": "1", "scsihw": "virtio-scsi-single",
		"scsi0": "disks:32", "boot": "order=scsi0"}
	for name, tt := range map[string]struct {
		change func(*Plan)
		want   map[string]any // besides the usual ones. nil is one that is not there.
	}{
		"nothing but a disk": {},
		"a disc and a network": {func(p *Plan) { p.Source, p.Bridge, p.Start = "isos:iso/debian.iso", "front", true },
			map[string]any{"ide2": "isos:iso/debian.iso,media=cdrom", "boot": "order=scsi0;ide2", "net0": "virtio,bridge=front", "start": 1}},
		"Windows": {func(p *Plan) { p.Windows, p.Source, p.Bridge = true, "isos:iso/win.iso", "front" },
			map[string]any{"ostype": "win11", "bios": "ovmf", "machine": "q35", "scsi0": nil, "sata0": "disks:32", "ide2": "isos:iso/win.iso,media=cdrom", "boot": "order=sata0;ide2",
				"net0": "e1000e,bridge=front", "efidisk0": "disks:1,efitype=4m,pre-enrolled-keys=1", "tpmstate0": "disks:1,version=v2.0"}},
		"where the place chooses the processor": {func(p *Plan) { p.AnyCPU = true }, map[string]any{"cpu": nil}},
		"a container": {func(p *Plan) {
			p.Kind, p.Source, p.Password, p.Bridge = "lxc", "isos:vztmpl/debian.tar.zst", "secret", "front"
		},
			map[string]any{"name": nil, "ostype": nil, "cpu": nil, "agent": nil, "scsihw": nil, "scsi0": nil, "boot": nil,
				"hostname": "new", "ostemplate": "isos:vztmpl/debian.tar.zst", "password": "secret", "rootfs": "disks:32", "swap": 512, "unprivileged": 1, "features": "nesting=1",
				"net0": "name=eth0,bridge=front,ip=dhcp,ip6=auto"}},
	} {
		p, want := base, maps.Clone(usual)
		if tt.change != nil {
			tt.change(&p)
		}
		for key, v := range tt.want {
			if want[key] = v; v == nil {
				delete(want, key)
			}
		}
		if got := p.Settings(); !maps.Equal(got, want) {
			t.Errorf("%s:\n\tgot  %v\n\twant %v", name, got, want)
		}
	}
}
