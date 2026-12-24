package harness

import (
	"regexp"
	"strings"
	"testing"
)

func init() {
	scenarios["migrations-batch-checks"] = mcBatchSteps()
	scenarios["migrations-preflight"] = mcPreflightSteps()
	scenarios["migrations-warm-check"] = mcWarmSteps()
	scenarios["migrations-installs"], licensed["migrations-installs"] = mcInstallSteps(), true
}

const (
	mcPreflight = mgAt + "/preflight"
	mcSetup     = mgAt + "/warm-node-setup"

	mcManage = "Changing a node needs node.manage on it. Node takes vm.migrate. See docs/security-fixes.md."
	mcSecret = "Go sends the password of the proxy as input, and not in the command, which everyone on the node can read."
	mcSure   = "Go makes sure which machine answers before it changes one, when the address is that of the whole cluster."
	mcRow    = "Go writes an audit row for a change of a node. Node writes none. See docs/security-fixes.md."
)

// mcStage adds to cnStage, on which the cluster is {{conn}} with SSH: scoped
// holds every permission on the source "vcsource01" and on the node pve1 alone,
// viewer may view connections and migrate everywhere, and nothing more. The
// node pve1 is at localhost, pve2 at the address of the cluster, and pve3 does
// not answer.
func mcStage(more ...func(testing.TB, *Side)) []Step {
	steps := append(cnStage("nobody", "elsewhere", "scoped", "viewer", "mia", "acme"), cnSSHOn())
	steps[len(steps)-1].Before = cnAll(append([]func(testing.TB, *Side){
		hyAddVSphere(mcVSphere()), hyXen, func(_ testing.TB, s *Side) {
			s.variables["vsphere name"] = strings.Replace(s.variables["vsphere"], "127.0.0.1", "localhost", 1)
			s.mask.hide("localhost:"+s.variables["ssh port"], "<ssh name>")
			s.SSH.ReplyWith(mcNode(true))
		},
		func(t testing.TB, s *Side) {
			for _, add := range []func(testing.TB, *Side){
				hySource("vcsource01", "vmware", "vcenter", "{{vsphere}}/vc", true), hySource("named00001", "vmware", "vcenter", "{{vsphere name}}/vc", true), hySource("esxsource1", "vmware", "", "{{vsphere}}/esxi", true),
				hySource("v5source01", "vmware", "", "{{vsphere}}/v5", true), hySource("v6source01", "vmware", "", "{{vsphere}}/v6", true), hySource("deafsource", "vmware", "", "{{vsphere}}/deaf", true),
				hySource("xensource1", "xcpng", "xapi", "{{pool}}", true), hySource("miasource1", "vmware", "", "https://127.0.0.1:1", true, "tenant", "mia"), hySource("miatarget1", "pve", "", "https://127.0.0.1:1", true, "tenant", "mia"),
			} {
				add(t, s)
			}
		},
		tnSQL(cnSSHPort, `DELETE FROM "ManagedHost"`, `INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "sshAddress", "sshPort", enabled, "updatedAt") VALUES
				('m1', '{{conn}}', 'pve1', '10.0.0.8', ' localhost ', NULL, true, now()), ('m2', '{{conn}}', 'pve2', '127.0.0.1', NULL, NULL, true, now()), ('m3', '{{conn}}', 'pve3', '127.0.0.1', NULL, 1, true, now())`,
			`INSERT INTO ssh_host_keys (id, host, key_type, key_data, confirmed_at, last_used_at) SELECT 'by name', replace(host, '127.0.0.1', 'localhost'), key_type, key_data, now(), now() FROM ssh_host_keys WHERE id = 'harness'`,
			`UPDATE rbac_user_roles SET scope_target = 'vcsource01' WHERE id = 'h2'`,
			`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r_move', 'Move', true, now(), now())`,
			`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_move', id FROM rbac_permissions WHERE name IN ('connection.view', 'vm.migrate')`,
			`UPDATE rbac_user_roles SET role_id = 'r_move' WHERE id = 'h1'`,
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('h5', 'scoped', 'r_all', 'node', '{{conn}}:pve1', 'default', now())`),
		cnPVE("GET /nodes/pve1/storage/local-lvm/status", obj{"avail": 20 << 30, "type": "lvmthin"}, "GET /nodes/pve2/storage/local-lvm/status", obj{"avail": "1073741824", "type": "lvmthin", "shared": 0},
			"GET /nodes/pve1/storage/ceph/status", obj{"avail": 30 << 30, "type": "rbd", "shared": 1}, "GET /nodes/pve2/storage/ceph/status", obj{"avail": 30 << 30, "type": "rbd", "shared": 1},
			"GET /nodes/pve1/storage/odd/status", obj{"avail": "much"}, "GET /cluster/options", obj{"http_proxy": "http://me:p%20w@proxy.lab:3128/path"}),
	}, more...)...)
	return steps
}

// mcVSphere has more machines to check. Those that are off can be exported.
func mcVSphere() *hyVSphere {
	h := newHyVSphere()
	off := func(host string) map[string]string {
		return map[string]string{"runtime.powerState": `<val xsi:type="VirtualMachinePowerState">poweredOff</val>`, "runtime.host": hyRef("HostSystem", host)}
	}
	for id, host := range map[string]string{"vm-5": "host-1", "vm-6": "host-1", "vm-7": "host-2", "vm-8": "host-8", "vm-9": "host-9"} {
		h.props["VirtualMachine"][id] = off(host)
	}
	disk := func(url string, disk string) string {
		return `<deviceUrl><key>k</key><url>` + url + `</url><disk>` + disk + `</disk><targetId>t</targetId><fileSize>5</fileSize></deviceUrl>`
	}
	lease := func(state, info string) map[string]string {
		return map[string]string{"state": `<val xsi:type="HttpNfcLeaseState">` + state + `</val>`, "info": `<val xsi:type="HttpNfcLeaseInfo">` + info + `</val>`}
	}
	h.props["HttpNfcLease"] = map[string]map[string]string{
		"lease-vm-5": lease("ready", disk("https://ESX1.lab/nfc/a/disk-0.vmdk", "true")+disk("https://esx1.lab:443/nfc/b/disk-1.vmdk", "true")+disk("https://10.0.0.5:8443/c.vmdk", "true")+disk("https://nvram.lab/n", "false")),
		"lease-vm-7": {"state": "error", "error": `<val xsi:type="LocalizedMethodFault"><localizedMessage>The host is busy</localizedMessage></val>`},
		"lease-vm-8": lease("ready", disk("not a url", "true")),
		"lease-vm-9": lease("ready", disk("http://10.0.0.66/d.vmdk", "false")+disk("https://unknown.lab/e.vmdk", "false")),
	}
	return h
}

var mcProbe = regexp.MustCompile(`if timeout 5 (.*?)(?: 2>/dev/null| >/dev/null); then echo "([^"]*)"; else echo "([^"]*)"; fi`)

// mcNode is the shell of a node with everything installed, or with nothing. It
// reaches every address but the closed ones, and knows no "unknown.lab".
func mcNode(ready bool) func(string) SSHReply {
	out := func(s string) SSHReply { return SSHReply{Output: s} }
	return func(command string) SSHReply {
		if probes := mcProbe.FindAllStringSubmatch(command, -1); probes != nil {
			var lines strings.Builder
			for _, p := range probes {
				answer := p[2]
				if strings.Contains(p[1], "unknown.lab") || strings.Contains(p[1], "/10.0.0.66/") || strings.Contains(p[1], "/10.0.0.1/902") || !ready && strings.Contains(p[1], "localhost") {
					answer = p[3]
				}
				lines.WriteString(answer + "\n")
			}
			return out(lines.String())
		}
		tool, isWhich := strings.CutPrefix(command, "which ")
		switch {
		case command == "echo ok":
			return out("ok\n")
		case command == "hostname -s":
			return out("pve2\n")
		case strings.HasPrefix(command, "find /mnt/hyperv"):
			return out("/mnt/hyperv/web 1.vhdx\n\nodd\n")
		case strings.Contains(command, "nbdkit-nbd-plugin"):
			if ready {
				return out("nbdkit=ok\nnbdkit-nbd-plugin=ok\nnbd-client=ok\nnbdinfo=ok\nnbd-module=ok\n")
			}
			return out("nbdkit=ok\nnbdkit-nbd-plugin=missing\nnbd-client=ok\nnbdinfo=missing\n")
		case strings.Contains(command, "vddk-plugin="):
			if ready {
				return out("nbdkit=/usr/bin/nbdkit\nnbd-client=/usr/sbin/nbd-client\nvddk-plugin=/usr/lib/nbdkit-vddk-plugin.so\nvddk-lib=/usr/lib/openvddk/lib64/libvixDiskLib.so\nvddk-real=/usr/lib/openvddk/lib/libvixDiskLib.so.8.0.3\nopenvddk-sha=d8256c7a19712a27f53702402250c9c52c97a1231479b0b398f57be3f401443b\ndebian-major=13\n")
			}
			return out("nbdkit=/usr/bin/nbdkit\nnbd-client=MISSING\nvddk-plugin=\nvddk-lib=\nvddk-real=\nopenvddk-sha=\ndebian-major=12\n")
		case strings.Contains(command, "v2v-in-place"):
			if ready {
				return out("v2v-in-place\nvirtio-win\nsrvany\nnbd-chain\nv2v-version=2.6.0\nv2v-probed\nv2v-knows=2k25\nv2v-space=/var/tmp,6442450944,/\nv2v-space=/tmp,1073741824,/tmp\n")
			}
			return out("v2v-version=2.6.0\nv2v-probed\nv2v-backport\nv2v-space=/var/tmp,1073741824,/\nv2v-space=/tmp,4294967296,/tmp\n")
		case !ready && isWhich && strings.Contains(tool, "&&"):
			return out("no\n")
		case !ready && (isWhich || strings.HasPrefix(command, "df ")):
			return SSHReply{Code: 1}
		case strings.HasPrefix(command, "df -B1 /tmp"):
			return out("5368709120\n")
		case strings.HasPrefix(command, "df -B1 --output"):
			return out("/var/lib/small|2147483648|3221225472|ext4\n/mnt/pve/big|10737418240|21474836480|nfs4\nodd\n")
		case isWhich && strings.Contains(tool, "&&"):
			return out("/usr/bin/x\nyes\n")
		case isWhich:
			return out("/usr/bin/" + tool + "\n")
		case strings.HasPrefix(command, "test -f") || strings.HasPrefix(command, "PLUGIN="):
			if ready {
				return out("yes\n")
			}
			return out("no\n")
		}
		return SSHReply{Error: "what is " + command, Code: 127}
	}
}

func mcShell(f func(string) SSHReply) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) { s.SSH.ReplyWith(f) }
}

func mcAnyOrder(_ testing.TB, s *Side) { s.SSH.AnyOrder(true) }

// mcRefusals are the callers who may not migrate between the two connections
// of a body.
func mcRefusals(what, path string, body any) []Step {
	return []Step{
		tnSend(what+" as a visitor", "", "POST", path, body, 401),
		tnSend(what+" without the permission", "nobody", "POST", path, body, 403),
		tnSend(what+" with a grant on another connection", "elsewhere", "POST", path, body, 403),
		tnSend(what+" of another tenant", "mia", "POST", path, body, 404),
		tnSend(what+" as a tenant with a virtual datacenter", "acme", "POST", path, body, 404),
	}
}

func mcWith(o obj, pairs ...any) obj {
	out := obj{}
	for k, v := range o {
		out[k] = v
	}
	for i := 0; i < len(pairs); i += 2 {
		if pairs[i+1] == nil {
			delete(out, pairs[i].(string))
		} else {
			out[pairs[i].(string)] = pairs[i+1]
		}
	}
	return out
}

func mcVMs(ids ...string) list {
	var out list
	for _, id := range ids {
		out = append(out, obj{"sourceVmId": id, "sourceVmName": "name of " + id})
	}
	return out
}

func mcBatchSteps() []Step {
	const (
		space = mgBatch + "/space-check"
		reach = mgBatch + "/copy-check"
		cold  = mgBatch + "/cold-source-check"
	)
	on := func(node, id string, bytes any) obj {
		return obj{"targetNode": node, "sourceVmId": id, "diskBytes": bytes}
	}
	ends := obj{"sourceConnectionId": "vcsource01", "targetConnectionId": "{{conn}}"}
	room := mcWith(ends, "targetStorage", "local-lvm", "vms", list{on("pve1", "vm-1", 5), on("pve2", "vm-1", 5)})
	copies := mcWith(ends, "nodes", list{"pve1"}, "vms", mcVMs("vm-1"))
	check := func(name, path string, body any, status int) Step {
		return tnSend(name, "admin", "POST", path, body, status)
	}
	return cnJoin(mcStage(mcAnyOrder),
		mcRefusals("space", space, room),
		tnSend("space with a grant on one node of the cluster", "scoped", "POST", space, room, 403),
		tnSend("space of machines on two nodes", "viewer", "POST", space, room, 200),
		tnRaw("space of nothing", "admin", "POST", space, "{", 400),
		check("space without machines", space, mcWith(room, "vms", list{}), 400),
		check("space on an odd storage", space, mcWith(room, "targetStorage", "a/b"), 400),
		check("space on an odd node", space, mcWith(room, "vms", list{on("a_b", "vm-1", 5)}), 400),
		check("space of an odd machine", space, mcWith(room, "vms", list{on("pve1", "<vm>", 5)}), 400),
		check("space of a machine that is null", space, mcWith(room, "vms", list{nil}), 400),
		check("space on a connection that is gone", space, mcWith(room, "sourceConnectionId", "nope-nope-1"), 200).tnBut("status", mgForm2, "body", mgForm2, "proxmox", mgForm2),
		check("space on a shared storage", space, mcWith(room, "targetStorage", "ceph", "vms", list{on("pve1", "vm-1", 5), on("pve2", "vm-1", 5)}), 200),
		check("space by estimate", space, mcWith(room, "vms", list{on("pve1", "vm-1", 5), on("pve2", "vm-gone", "3000000000"), on("pve2", "vm-lost", 2e9), on("pve1", "vm-gone", "x")}), 200),
		check("space for nothing", space, mcWith(room, "vms", list{on("pve1", "vm-2", 5)}), 200),
		check("space on a storage that cannot be read", space, mcWith(room, "targetStorage", "nope"), 200),
		check("space on a storage with an odd size", space, mcWith(room, "targetStorage", "odd", "vms", list{on("pve1", "vm-1", 5)}), 200),
		check("space of machines of a pool", space, mcWith(room, "sourceConnectionId", "xensource1", "vms", list{on("pve1", "u-2", 5), on("pve2", "u-9", 5e9)}), 200).tnBut("pool", mcXenLess),
		check("space of machines of a host that does not answer", space, mcWith(room, "sourceConnectionId", "deafsource", "vms", list{on("pve1", "vm-1", 5e12)}), 200),
		check("space on a cluster that does not answer", space, room, 200).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),

		mcRefusals("copy", reach, copies)[2:],
		check("copy without connections", reach, obj{}, 400).tnBefore(breakPVE(Healthy)),
		check("copy without nodes", reach, mcWith(copies, "nodes", list{}), 400),
		check("copy to an odd node", reach, mcWith(copies, "nodes", list{"a;b"}), 400),
		check("copy without machines", reach, mcWith(copies, "vms", "x"), 400),
		check("copy through an odd adapter", reach, mcWith(copies, "copyVmk", "eth0"), 400),
		tnSend("copy to a node that reaches it", "viewer", "POST", reach, copies, 200),
		check("copy through a named adapter", reach, mcWith(copies, "copyVmk", "vmk0", "vms", mcVMs("vm-1", "vm-2")), 200),
		check("copy through an adapter without address", reach, mcWith(copies, "copyVmk", "vmk2"), 200),
		check("copy to any node", reach, mcWith(copies, "auto", true, "nodes", list{"pve1", "pve3", "pve2"}, "vms", mcVMs("vm-1", "vm-1", "vm-gone", "vm-4")), 200),
		check("copy to any node with the same trouble", reach, mcWith(copies, "sourceConnectionId", "named00001", "auto", true, "nodes", list{"pve1", "pve2"}), 200).tnBefore(mcShell(mcNode(false))),
		check("copy to a node that does not reach the vCenter", reach, mcWith(copies, "sourceConnectionId", "named00001"), 200),
		check("copy from a host alone", reach, mcWith(copies, "sourceConnectionId", "esxsource1", "copyVmk", nil, "vms", mcVMs("vm-1", "vm-4")), 200).tnBefore(mcShell(mcNode(true))),
		check("copy from another platform", reach, mcWith(copies, "sourceConnectionId", "xensource1"), 200),
		check("copy from a host that does not answer", reach, mcWith(copies, "sourceConnectionId", "deafsource", "auto", true), 200),

		mcRefusals("source", cold, copies)[2:],
		check("source without connections", cold, nil, 400),
		check("source without nodes", cold, mcWith(copies, "nodes", list{5}), 400),
		check("source without machines", cold, mcWith(copies, "vms", list{}), 400),
		check("source of machines on five hosts", cold, mcWith(copies, "nodes", list{"pve1", "pve3"}, "vms", list{obj{"sourceVmId": "vm-5"}, obj{"sourceVmId": "vm-6", "sourceVmName": "six"}, obj{"sourceVmId": "vm-7"}, obj{"sourceVmId": "vm-8"}, obj{"sourceVmId": "vm-9"}, obj{"sourceVmId": "vm-1"}, obj{"sourceVmId": "vm-gone"}, obj{"sourceVmId": "vm-3"}}), 200),
		check("source that nothing can be read of", cold, mcWith(copies, "vms", mcVMs("vm-1")), 200),
		check("source that is a host alone", cold, mcWith(copies, "sourceConnectionId", "esxsource1"), 200),
		check("source that does not answer", cold, mcWith(copies, "sourceConnectionId", "deafsource"), 200),
	)
}

const (
	mgForm2   = "Node goes on without the source when the connection does not exist. Go says so, as for one of another tenant."
	mcXenLess = "Go reads only the disks of a machine for their size. Node also reads its network cards and the storage of each disk."
)

func mcPreflightSteps() []Step {
	at := obj{"targetConnectionId": "{{conn}}", "targetNode": "pve1"}
	check := func(name string, body any, status int) Step {
		return tnSend(name, "admin", "POST", mcPreflight, body, status)
	}
	do := func(action string, more ...any) obj { return mcWith(mcWith(at, "action", action), more...) }
	cold := do("cold-source-check", "sourceConnectionId", "vcsource01", "sourceVmId", "vm-5")
	need := func(storage any, bytes any) obj { return obj{"storage": storage, "requiredBytes": bytes} }
	return cnJoin(mcStage(mcAnyOrder),
		mcRefusals("preflight", mcPreflight, at),
		tnRaw("preflight without a body", "admin", "POST", mcPreflight, "{", 400),
		check("preflight of no node", obj{"targetConnectionId": "{{conn}}"}, 400),
		tnSend("preflight of a node with a grant on it", "scoped", "POST", mcPreflight, at, 200),
		tnSend("preflight of another node", "scoped", "POST", mcPreflight, mcWith(at, "targetNode", "pve2"), 403),
		tnSend("preflight from a source without a grant", "scoped", "POST", mcPreflight, mcWith(at, "sourceConnectionId", "esxsource1"), 403),
		check("preflight with a source of another tenant", mcWith(at, "sourceConnectionId", "miasource1"), 200),
		check("preflight with little room", mcWith(at, "requiredDiskBytes", 9e9, "sourceType", "vmware"), 200),
		check("preflight for a disk file", mcWith(at, "sourceType", "hyperv", "vmName", "web 1$(x)", "requiredDiskBytes", 5), 200),
		check("preflight of a bare node", at, 200).tnBefore(mcShell(mcNode(false))),
		check("preflight of a node that does not answer", mcWith(at, "targetNode", "pve3"), 200),
		check("preflight with an odd size", at, 200).tnBefore(mcShell(func(command string) SSHReply {
			if strings.HasPrefix(command, "df ") {
				return SSHReply{Output: "Filesystem\n"}
			}
			return mcNode(true)(command)
		})),
		check("processors", do("cpu-levels"), 200).tnBefore(cnPVE("GET /nodes", list{obj{"node": "pve1", "status": "online"}, obj{"node": "pve2"}, obj{"node": "pve3", "status": "offline"}, obj{"node": "pve4", "status": "online"}, obj{"node": "pve5"}},
			"GET /nodes/pve1/status", obj{"cpuinfo": obj{"flags": "cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c fma abm movbe xsave avx512f"}}, "GET /nodes/pve2/status", obj{"cpuinfo": obj{"flags": "cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3  avx"}}, "GET /nodes/pve4/status", obj{"cpuinfo": obj{}})),
		check("processors of a cluster that does not answer", do("cpu-levels"), 200).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		check("storages without a list", do("storage-space"), 400).tnBefore(breakPVE(Healthy)),
		check("storages with an odd name", do("storage-space", "needs", list{need("../x", 5)}), 400),
		check("storages with an odd size", do("storage-space", "needs", list{need("local-lvm", "5")}), 400),
		check("storages that are null", do("storage-space", "needs", list{nil}), 400),
		check("storages", do("storage-space", "needs", list{need("local-lvm", 5e9), need("ceph", 9e12), need("nope", 0)}), 200),
		check("source without a machine", do("cold-source-check", "sourceConnectionId", "vcsource01"), 400),
		tnSend("source with a grant", "scoped", "POST", mcPreflight, cold, 200),
		check("source of a machine that runs", mcWith(cold, "sourceVmId", "vm-1"), 200),
		check("source of a machine that is gone", mcWith(cold, "sourceVmId", "vm-gone"), 200),
		check("source of a machine that cannot be exported", mcWith(cold, "sourceVmId", "vm-3"), 200),
		check("source of a machine whose host is busy", mcWith(cold, "sourceVmId", "vm-7"), 200),
		check("source of a machine without disks", mcWith(cold, "sourceVmId", "vm-8"), 200),
		check("source that the node does not reach", mcWith(cold, "sourceVmId", "vm-9"), 200),
		check("source of a node that does not answer", mcWith(cold, "targetNode", "pve3"), 200),
		check("source that is a host alone", mcWith(cold, "sourceConnectionId", "esxsource1"), 200),
		check("source of another platform", mcWith(cold, "sourceConnectionId", "xensource1", "sourceVmId", "u-1"), 200),
		check("source that does not answer", mcWith(cold, "sourceConnectionId", "deafsource"), 200),
	)
}

func mcWarmSteps() []Step {
	warm := obj{"targetConnectionId": "{{conn}}", "targetNode": "pve1", "action": "warm-check"}
	check := func(name string, status int, more ...any) Step {
		return tnSend(name, "admin", "POST", mcPreflight, mcWith(warm, more...), status)
	}
	bare := mcShell(mcNode(false))
	kit := func(sha string) func(testing.TB, *Side) {
		return mcShell(func(command string) SSHReply {
			answer := mcNode(true)(command)
			if strings.Contains(command, "vddk-plugin=") {
				answer.Output = strings.Replace(answer.Output, "d8256c", sha, 1)
			}
			return answer
		})
	}
	return cnJoin(mcStage(mcAnyOrder),
		mcRefusals("warm check", mcPreflight, mcWith(warm, "sourceConnectionId", "vcsource01")),
		check("warm check of a node", 200),
		tnSend("warm check of a machine", "scoped", "POST", mcPreflight, mcWith(warm, "sourceConnectionId", "vcsource01", "sourceVmId", "vm-1", "targetStorage", "local-lvm", "requiredDiskBytes", 5e9), 200),
		tnSend("warm check through an adapter", "viewer", "POST", mcPreflight, mcWith(warm, "sourceConnectionId", "vcsource01", "sourceVmId", "vm-1", "copyVmk", "vmk0"), 200),
		check("warm check through an adapter of no machine", 400, "sourceConnectionId", "vcsource01", "copyVmk", "vmk0"),
		check("warm check through an odd adapter", 400, "sourceConnectionId", "vcsource01", "sourceVmId", "vm-1", "copyVmk", "eth0"),
		check("warm check through an adapter without address", 200, "sourceConnectionId", "vcsource01", "sourceVmId", "vm-1", "copyVmk", "vmk2"),
		check("warm check through an adapter of a machine that is gone", 200, "sourceConnectionId", "vcsource01", "sourceVmId", "vm-gone", "copyVmk", "vmk0"),
		check("warm check of a machine that is gone", 200, "sourceConnectionId", "vcsource01", "sourceVmId", "vm-gone"),
		check("warm check with a vCenter that has a name", 200, "sourceConnectionId", "named00001", "sourceVmId", "vm-1"),
		check("warm check with a host alone", 200, "sourceConnectionId", "esxsource1", "sourceVmId", "vm-4"),
		check("warm check with an old host", 200, "sourceConnectionId", "v6source01"),
		check("warm check with a host that is too old", 200, "sourceConnectionId", "v5source01"),
		check("warm check with a host that does not answer", 200, "sourceConnectionId", "deafsource", "sourceVmId", "vm-1"),
		check("warm check with a storage that is gone", 200, "targetStorage", "nope", "requiredDiskBytes", -5),
		check("warm check with an own library", 200, "vddkLibdir", "/opt/it's here"),
		check("warm check with an older kit", 200, "sourceConnectionId", "vcsource01").tnBefore(kit("000000")),
		check("warm check with an older kit of the operator", 200, "vddkLibdir", "/opt/vddk"),
		check("warm check of a bare node", 200, "sourceConnectionId", "vcsource01").tnBefore(bare),
		check("warm check of a bare node with an own library", 200, "vddkLibdir", "/opt/vddk").tnBefore(mcShell(func(command string) SSHReply {
			answer := mcNode(false)(command)
			answer.Output = strings.Replace(answer.Output, "debian-major=12", "debian-major=", 1)
			return answer
		})),
		check("warm check of a node that is not there", 200, "targetNode", "pve3", "sourceConnectionId", "vcsource01", "sourceVmId", "vm-1", "copyVmk", "vmk0"),
		check("warm check for a pool", 200, "sourceConnectionId", "xensource1", "targetStorage", "ceph", "requiredDiskBytes", "7").tnBefore(mcShell(mcNode(true))),
		check("warm check for a pool on a bare node", 200, "sourceConnectionId", "xensource1").tnBefore(bare),
		check("warm check for a pool on a node that is not there", 200, "sourceConnectionId", "xensource1", "targetNode", "pve3"),
	)
}

func mcInstallSteps() []Step {
	at := obj{"targetConnectionId": "{{conn}}", "targetNode": "pve1"}
	do := func(action string) obj { return mcWith(at, "action", action) }
	install := func(name, as, action string, status int) Step {
		return tnSend(name, as, "POST", mcPreflight, do(action), status)
	}
	did := func(s Step) Step { return s.tnBut("database.audit_logs", mcRow) }
	says := func(reply SSHReply) func(testing.TB, *Side) {
		return mcShell(func(string) SSHReply { return reply })
	}
	progress := func(exit, size string) func(testing.TB, *Side) {
		return mcShell(func(command string) SSHReply {
			switch {
			case strings.HasPrefix(command, "cat "):
				return SSHReply{Output: exit}
			case strings.HasPrefix(command, "stat "):
				return SSHReply{Output: size}
			}
			return SSHReply{}
		})
	}
	setup := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", mcSetup, body, status)
	}
	prepared := func(script SSHReply) func(testing.TB, *Side) {
		return mcShell(func(command string) SSHReply {
			if strings.HasPrefix(command, "bash -c ") {
				return script
			}
			return mcNode(true)(command)
		})
	}
	proxy := func(value any) func(testing.TB, *Side) {
		return cnPVE("GET /cluster/options", obj{"http_proxy": value})
	}
	const apt = "Get:1 http://deb\nW: slow\nproxcenter: The kit does not match.\nproxcenter: The kit does not match.\n"
	may := func(s Step) Step {
		return s.tnBut("status", mcManage, "body", mcManage, "ssh", mcManage, "proxmox", mcManage, "database.audit_logs", mcRow)
	}
	return cnJoin(mcStage(),
		mcRefusals("install", mcPreflight, do("install"))[0],
		install("install without the permission", "nobody", "install", 403),
		did(install("install without a proxy", "admin", "install", 200)).tnBefore(cnAll(proxy(""), says(SSHReply{Output: "done\n"}))),
		may(install("install by someone who only migrates", "viewer", "install", 200)),
		did(install("install", "scoped", "install", 200)).tnBefore(proxy("http://proxy.lab:3128/x")),
		did(install("install that fails", "admin", "install", 200)).tnBefore(says(SSHReply{Output: "some\n", Error: "E: no\n", Code: 100})),
		did(install("install through a proxy with a password", "admin", "install", 200)).cnAlso("ssh", mcSecret).tnBefore(cnAll(proxy("http://me:p%20w@proxy.lab"), says(SSHReply{Output: "done\n"}))),
		did(tnSend("install at the address of the cluster", "admin", "POST", mcPreflight, mcWith(do("install"), "targetNode", "pve2"), 200)).cnAlso("ssh", mcSure).tnBefore(cnAll(proxy(""), says(SSHReply{Output: "pve2\n"}))),
		did(tnSend("install at the address of another node", "admin", "POST", mcPreflight, mcWith(do("install"), "targetNode", "pve2"), 200)).cnAlso("ssh", mcSure, "status", mcSure, "body", mcSure).tnBefore(says(SSHReply{Output: "pve1\n"})),
		may(install("install the backport by someone who only migrates", "viewer", "install-virt-v2v-backport", 200)),
		did(install("install the backport", "admin", "install-virt-v2v-backport", 200)).tnBefore(proxy("http://proxy.lab")),
		may(install("download the drivers by someone who only migrates", "viewer", "install-virtio-win", 200)),
		did(install("download the drivers", "admin", "install-virtio-win", 200)).cnAlso("ssh", mcSecret).tnBefore(cnAll(proxy("http://user:it's@[fd00::1]:8080"), says(SSHReply{Output: "4242\n"}))),
		did(install("download the drivers through a proxy", "admin", "install-virtio-win", 200)).tnBefore(proxy("http://[fd00::1]:8080")),
		did(install("download the drivers with an odd proxy", "admin", "install-virtio-win", 200)).tnBefore(proxy("socks5://proxy")),
		tnSend("progress by someone who only migrates", "viewer", "POST", mcPreflight, do("check-virtio-win"), 200).tnBut("status", mcManage, "body", mcManage, "ssh", mcManage).tnBefore(progress("RUNNING\n", "367001600\n")),
		install("progress", "scoped", "check-virtio-win", 200),
		install("progress at the end", "admin", "check-virtio-win", 200).tnBefore(progress("0\n", "734003200\n")),
		install("progress after a failure", "admin", "check-virtio-win", 200).tnBefore(progress("22\n", "0\n")),
		install("progress with an odd size", "admin", "check-virtio-win", 200).tnBefore(progress("0\n", "x\n")),
		mcRefusals("setup", mcSetup, at),
		tnRaw("setup without a body", "admin", "POST", mcSetup, "{", 400),
		setup("setup of no node", "admin", obj{"targetNode": "pve1"}, 400),
		setup("setup of an odd node", "admin", mcWith(at, "targetNode", "a b"), 400),
		setup("setup by someone who only migrates", "viewer", at, 200).tnBefore(cnAll(proxy("http://proxy.lab:3128"), prepared(SSHReply{Output: "done\n"}))).
			tnBut("status", mcManage, "body", mcManage, "ssh", mcManage, "proxmox", mcManage, "database.audit_logs", mcManage),
		setup("setup", "scoped", at, 200),
		setup("setup in the usual folder", "admin", mcWith(at, "vddkLibdir", "/usr/lib/openvddk/"), 200).tnBefore(proxy("")),
		setup("setup in another folder", "admin", mcWith(at, "vddkLibdir", "/opt/vddk"), 500),
		setup("setup that fails with a reason", "admin", at, 500).tnBut("ssh", mcSecret).tnBefore(cnAll(proxy("http://a:b@proxy.lab:3128"), prepared(SSHReply{Output: "Hit:1\n", Error: apt, Code: 1}))),
		setup("setup that fails", "admin", at, 500).tnBefore(cnAll(proxy("http://proxy.lab:3128"), prepared(SSHReply{Output: "one\n\nW: two\nthree \n", Code: 1}))),
	)
}
