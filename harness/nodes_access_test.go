package harness

import "strings"

func init() {
	scenarios["nodes-access-info"] = ndAccess([]ndRoute{
		{"GET", "/pve1/apt", nil}, {"GET", "/pve1/apt/repositories", nil}, {"GET", "/pve1/disks", nil}, {"GET", "/pve1/hardware/pci", nil}, {"GET", "/pve1/hardware/usb", nil},
		{"GET", "/pve1/local-vms", nil}, {"GET", "/pve1/maintenance", nil}, {"GET", "/pve1/notes", nil}, {"GET", "/pve1/report", nil}, {"GET", "/pve1/sensors", nil},
		{"GET", "/pve1/subscription", nil}, {"GET", "/pve1/syslog", nil}, {"GET", "/pve1/system", nil},
	})
	scenarios["nodes-access-more"] = ndAccess([]ndRoute{
		{"GET", "/pve1/updates", nil}, {"GET", "/pve1/upgrade", nil}, {"GET", "/pve1/check-sshfs", nil}, {"GET", "/pve1/network", nil}, {"GET", "/pve1/network/vmbr0", nil},
		{"GET", "/pve1/replication", nil}, {"GET", "/pve1/replication/100-0", nil}, {"GET", "/pve1/san-luns?storage=san", nil}, {"GET", "/pve1/storage/local/oci-tags?reference=nginx", nil},
		{"POST", "/trends", obj{"items": list{obj{"node": "pve1"}}}}, {"POST", "/pve1/storage-scan", obj{"type": "lvm"}}, {"POST", "/pve1/aplinfo", obj{"storage": "local", "template": "x"}},
	})
	scenarios["nodes-access-change"] = ndAccess([]ndRoute{
		{"POST", "/pve1/apt", nil}, {"POST", "/pve1/apt/upgrade", obj{}}, {"POST", "/pve1/maintenance", nil}, {"DELETE", "/pve1/maintenance", nil}, {"PUT", "/pve1/notes", obj{"notes": "x"}},
		{"POST", "/pve1/status", obj{"command": "reboot"}}, {"POST", "/pve1/subscription", nil}, {"PUT", "/pve1/subscription", obj{"key": "k"}}, {"DELETE", "/pve1/subscription", nil},
		{"PUT", "/pve1/system", obj{"section": "dns", "data": obj{"search": "x"}}}, {"POST", "/pve1/upgrade", obj{}}, {"POST", "/pve1/upgrade/reboot", nil},
	})
	scenarios["nodes-access-config"] = ndAccess([]ndRoute{
		{"POST", "/pve1/network", obj{"iface": "vmbr9", "type": "bridge"}}, {"PUT", "/pve1/network", nil}, {"DELETE", "/pve1/network", nil},
		{"PUT", "/pve1/network/vmbr0", obj{"type": "bridge"}}, {"DELETE", "/pve1/network/vmbr0", nil},
		{"POST", "/pve1/replication", obj{"guest": 100, "target": "pve2"}}, {"PUT", "/pve1/replication", obj{"jobId": "100-0"}}, {"DELETE", "/pve1/replication?jobId=100-0", nil},
		{"POST", "/pve1/replication/100-0", nil}, {"DELETE", "/pve1/replication/100-0", nil}, {"POST", "/pve1/replication/100-0/schedule_now", nil},
		{"POST", "/pve1/storage/local/oci-pull", obj{"reference": "nginx:latest"}},
	})
}

// ndAccess sends each route from people who may not use it. The tenant acme has
// a vDC on the cluster, with both nodes.
func ndAccess(routes []ndRoute) []Step {
	steps := ndStage("nobody", "elsewhere", "acme")
	first := len(steps)
	for _, r := range routes {
		anywhere := r.step("on another connection", "elsewhere", 403)
		if strings.HasSuffix(r.path, "/check-sshfs") {
			anywhere = r.step("on another connection", "elsewhere", 200).tnBut("status", tnRule1, "body", tnRule1, "ssh", tnRule1, "database", tnRule1)
		}
		tenant := 404
		if strings.Contains(r.path, "/san-luns") || strings.Contains(r.path, "/storage-scan") {
			tenant = 403
		}
		steps = append(steps, r.step("visitor", "", 401), r.step("no permission", "nobody", 403), anywhere, r.step("vDC tenant", "acme", tenant))
	}
	steps[first] = steps[first].tnBefore(tnSQL(append([]string{ndAddresses}, tnAcmeVDC...)...))
	return steps
}
