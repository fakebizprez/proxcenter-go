// Package blank has the settings of a guest that is made without an image. The
// app and the portal both take them from here, so they make the same machine.
package blank

import "fmt"

// Plan is a guest to make: a machine with an empty disk, or a container from a
// template.
type Plan struct {
	Cluster, Node, Kind string // Kind is qemu or lxc
	Name                string
	Cores, Memory       int    // memory in MB
	Disk                int    // in GB
	Storage             string // of the disk
	Source              string // the disc or template, or ""
	Bridge              string // or "" for no network
	Windows             bool
	AnyCPU              bool   // the server chooses the processor, because the place allows only some
	Password            string // of root in a container
	Start               bool
}

// Settings are the fields of Proxmox for a plan. The number is not among them.
func (p Plan) Settings() map[string]any {
	out := map[string]any{"cores": p.Cores, "memory": p.Memory}
	if p.Start {
		out["start"] = 1
	}
	if p.Kind == "lxc" {
		out["hostname"], out["ostemplate"], out["password"] = p.Name, p.Source, p.Password
		out["rootfs"], out["swap"], out["unprivileged"], out["features"] = fmt.Sprintf("%s:%d", p.Storage, p.Disk), 512, 1, "nesting=1"
		if p.Bridge != "" {
			out["net0"] = "name=eth0,bridge=" + p.Bridge + ",ip=dhcp,ip6=auto"
		}
		return out
	}
	disk, card := "scsi0", "virtio"
	out["name"], out["ostype"], out["agent"] = p.Name, "l26", "1"
	out["scsihw"] = "virtio-scsi-single"
	if !p.AnyCPU {
		out["cpu"] = "x86-64-v2-AES"
	}
	if p.Windows {
		// Its installer has drivers for these, and Windows 11 wants the rest.
		disk, card = "sata0", "e1000e"
		out["ostype"], out["bios"], out["machine"] = "win11", "ovmf", "q35"
		out["efidisk0"], out["tpmstate0"] = p.Storage+":1,efitype=4m,pre-enrolled-keys=1", p.Storage+":1,version=v2.0"
	}
	out[disk] = fmt.Sprintf("%s:%d", p.Storage, p.Disk)
	order := disk
	if p.Source != "" {
		out["ide2"] = p.Source + ",media=cdrom"
		order += ";ide2"
	}
	out["boot"] = "order=" + order
	if p.Bridge != "" {
		out["net0"] = card + ",bridge=" + p.Bridge
	}
	return out
}
