package tasks

import "testing"

func TestLabel(t *testing.T) {
	text := func(s string) *string { return &s }
	id := 7
	for want, j := range map[string]job{
		"web (vCenter -> Proxmox)":   {VMName: text("web"), VM: "vm-1", SourceType: text("vcenter")},
		"vm-1 (weird -> Proxmox)":    {VMName: text(""), VM: "vm-1", SourceType: text("weird")},
		"7 (External -> Proxmox)":    {VMID: &id},
		" (Hyper-V -> Proxmox)":      {SourceType: text("hyperv")},
		"vm-1 (External -> Proxmox)": {VM: "vm-1", VMID: &id},
	} {
		if got := j.label(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
