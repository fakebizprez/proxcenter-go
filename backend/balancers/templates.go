package balancers

import (
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// isOn reads a switch of Proxmox.
func isOn(v any) bool { return v == 1.0 || v == "1" || v == true }

// agentOn reports whether Proxmox talks to the guest agent of a machine.
func agentOn(config object) bool {
	for i, part := range strings.Split(loose.Text(config["agent"]), ",") {
		if part = strings.TrimSpace(part); part == "enabled=1" || i == 0 && part == "1" {
			return true
		}
	}
	return false
}

// hasDrive reports whether a machine has a drive for cloud-init.
func hasDrive(config object) bool {
	for _, v := range config {
		if line, _ := v.(string); strings.Contains(line, "cloudinit") && strings.Contains(line, "media=cdrom") {
			return true
		}
	}
	return false
}

var buses = []string{"scsi", "virtio", "sata", "ide", "efidisk", "tpmstate"}

// sharedDisks reports whether every node reaches all disks of a machine.
func sharedDisks(config object, stores map[string]store) bool {
	disks := 0
	for key := range config {
		if !slices.Contains(buses, strings.TrimRight(key, "0123456789")) {
			continue
		}
		name, _, named := strings.Cut(loose.Text(config[key]), ":")
		if !named {
			continue // an empty drive
		}
		disks++
		if s, there := stores[name]; !there || !isOn(s.Shared) {
			return false
		}
	}
	return disks > 0
}
