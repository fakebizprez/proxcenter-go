package harness

import (
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
)

func init() {
	scenarios["guest-shared-storage"] = guestSharedStorage()
	scenarios["guest-handover"] = guestHandover()
	scenarios["guest-handover-fails"] = guestHandoverFails()
	scenarios["guest-handover-who"], licensed["guest-handover-who"] = guestHandoverWho(), true
}

const (
	guShared     = guVM + "/remote-migrate/shared-storage"
	guSharedCT   = guCT + "/remote-migrate/shared-storage"
	guHandover   = guVM + "/remote-migrate/handover"
	guHandoverCT = guCT + "/remote-migrate/handover"
	guConfFile   = "/etc/pve/nodes/pve1/qemu-server/100.conf"
)

const guConf = `# a note: kept
agent: 1
boot: order=scsi0
ide2: nas:iso/debian.iso,media=cdrom,size=600M
name: web
net0: virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=5
scsi0: ceph:vm-100-disk-0,size=32G
scsi1: file=ceph:vm-100-disk-1,size=8G

[before]
#a snapshot
hostpci0: 0000:01:00
ide2: nas:iso/debian.iso,media=cdrom
net0: virtio=BC:24:11:00:00:01,bridge=vmbr0
scsi0: ceph:vm-100-disk-0,size=32G
vmstate: ceph:vm-100-state-before
`

// guCluster plays two clusters that share a Ceph pool. Both have the same
// address, so what is asked of one can be asked of the other.
type guCluster struct {
	mu     sync.Mutex
	names  []string // random, with what stands for them
	files  map[string]string
	fails  map[string]string // part of a command to its error
	probes bool              // the target sees a new volume
	full   bool              // the source takes no new volume
	holds  list              // the volumes it lists
}

var guStamp = regexp.MustCompile(`-(\d{8}T\d{6}Z)\.conf`)

func (g *guCluster) set(t testing.TB, s *Side) {
	s.mask.learn = func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		s.mask.hide(g.names...)
		g.names = nil
	}
	seen := ""
	s.PVE.Answer("POST /nodes/pve1/storage/ceph/content", PVEReply(func(form url.Values) any {
		name := form.Get("filename")
		g.mu.Lock()
		if regexp.MustCompile(`^vm-\d+-pxcprobe-[0-9a-f]{8}$`).MatchString(name) {
			g.names = append(g.names, name, "<probe>")
		}
		seen = name
		g.mu.Unlock()
		if g.full {
			return PVERefusal{403, "no\n"}
		}
		s.PVE.Answer("DELETE /nodes/pve1/storage/ceph/content/ceph:"+name, nil)
		return "ceph:" + name
	}))
	s.PVE.Answer("GET /nodes/pve2/storage/shared/content", PVEReply(func(url.Values) any {
		g.mu.Lock()
		defer g.mu.Unlock()
		out := append(list{}, g.holds...)
		if g.probes {
			out = append(out, obj{"volid": "shared:" + seen})
		}
		return out
	}))
	s.SSH.ReplyWith(func(command string) SSHReply {
		g.mu.Lock()
		defer g.mu.Unlock()
		if m := guStamp.FindStringSubmatch(command); m != nil {
			g.names = append(g.names, m[1], "<stamp>")
		}
		reply := SSHReply{ReadsInput: strings.Contains(command, "tee ")}
		for part, message := range g.fails {
			if strings.Contains(command, part) {
				reply.Error, reply.Code = message, 1
				return reply
			}
		}
		if strings.HasPrefix(command, "if [ -e '/etc/pve/nodes/pve2/") { // only Go looks
			reply.Output = "PXC_FW_ABSENT\n"
			return reply
		}
		if guStamp.MatchString(command) && strings.HasPrefix(command, "cat ") {
			reply.Output = g.files["100.conf"]
		}
		for part, text := range g.files {
			if strings.Contains(command, part) && (strings.HasPrefix(command, "cat ") || strings.HasPrefix(command, "if ")) {
				reply.Output = text
			}
		}
		return reply
	})
}

var guShares = guAll(guReady(), tnSQL(tnSecondConnection,
	`UPDATE "Connection" c SET "sshEnabled" = true, "sshUser" = o."sshUser", "sshPort" = o."sshPort", "sshAuthMethod" = o."sshAuthMethod", "sshPassEnc" = o."sshPassEnc" FROM "Connection" o WHERE c.id = 'c-two' AND o.id = '{{conn}}'`), guFree, guHandoverPVE)

var guHandoverPVE = guAnswers(
	"GET /storage", list{obj{"storage": "ceph", "type": "rbd"}, obj{"storage": "tank", "type": "zfspool"}, obj{"storage": "files", "type": "nfs"}},
	"GET /nodes/pve2/storage", list{
		obj{"storage": "ceph", "type": "rbd", "content": "images,rootdir", "active": 1, "enabled": 1}, obj{"storage": "shared", "type": "rbd", "content": "images,rootdir", "active": 1},
		obj{"storage": "off", "type": "rbd", "content": "images", "active": 0}, obj{"storage": "unused", "type": "rbd", "content": "images", "active": 1, "enabled": 0},
		obj{"storage": "isos", "type": "nfs", "content": "iso", "active": 1}},
	"GET /nodes/pve2/storage/ceph/content", list{},
	"GET /nodes/pve1/qemu/100/status/current", obj{"status": "stopped"}, "GET /nodes/pve2/lxc/200/status/current", obj{"status": "stopped"},
	"GET /cluster/resources", list{}, "GET /nodes/pve2/qemu/100/config", obj{"name": "web"},
	"POST /nodes/pve2/qemu/100/status/start", "UPID:pve2:0001A2B3:0C4D5E6F:6BCD1234:qmstart:100:root@pam!harness:",
)

func guHolds(names ...string) (out list) {
	for _, n := range names {
		out = append(out, obj{"volid": "shared:" + n})
	}
	return out
}

func guComplete() *guCluster {
	return &guCluster{probes: true, holds: guHolds("vm-100-disk-0", "vm-100-disk-1", "vm-100-state-before"), files: map[string]string{"100.conf": guConf, ".fw": "PXC_FW_ABSENT\n"}}
}

func guWith(change func(*guCluster)) func(testing.TB, *Side) {
	g := guComplete()
	change(g)
	return g.set
}

var guTarget = obj{"targetConnectionId": "c-two", "targetNode": "pve2"}

const guProofLogged = "The proof creates and deletes a volume, so Go writes an audit record. Node writes none."

func guestSharedStorage() []Step {
	on := func(name string, status int) Step { return guPost(name, "admin", guShared, guTarget, status) }
	conf := func(text string) func(testing.TB, *Side) {
		return guWith(func(g *guCluster) { g.files["100.conf"] = text })
	}
	steps := append(guStage(),
		on("a shared storage", 200).tnBefore(guAll(guShares, guComplete().set)),
		on("volumes that are missing", 200).tnBefore(guWith(func(g *guCluster) { g.holds = guHolds("vm-100-disk-0") })),
		on("a storage that is another one", 200).tnBefore(guWith(func(g *guCluster) { g.probes = false })),
		on("a storage that cannot be listed", 200).tnBefore(guAnswers("GET /nodes/pve2/storage/shared/content", PVERefusal{500, "no\n"})),
		on("a storage that takes no volume", 200).tnBefore(guWith(func(g *guCluster) { g.full = true })),
		on("a guest tied to its node", 200).tnBefore(conf("lock: backup\nusb0: host=1:2\nusb1: spice\nserial0: /dev/ttyS0\nscsi0: /dev/sdb\nide0: cdrom\nide1: none,media=cdrom\nide2: nas:iso/x.iso,media=cdrom\nscsi1: tank:vm-100-disk-0\nscsi2: files:100/a.qcow2\nscsi3: gone:x\nefidisk0: size=1\n")),
		on("a guest without disks", 200).tnBefore(conf("name: web\n")),
		on("a file that cannot be read", 200).tnBefore(guAll(guWith(func(g *guCluster) { g.fails = map[string]string{"cat ": "no such file"} }), guAnswers("GET /nodes/pve1/qemu/100/config", obj{"scsi0": "ceph:vm-100-disk-0", "cores": 2, "digest": "a"}))),
		on("without SSH", 200).tnBefore(tnSQL(`UPDATE "Connection" SET "sshEnabled" = false`)),
		on("without SSH and a configuration", 500).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/config", PVERefusal{500, "no\n"})),
		on("storages that cannot be read", 500).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/config", obj{"scsi0": "ceph:vm-100-disk-0"}, "GET /storage", PVERefusal{500, "no\n"})),
		guPost("a container", "admin", guSharedCT, guTarget, 200).tnBefore(guAnswers("GET /storage", list{obj{"storage": "tank", "type": "zfspool"}}, "GET /nodes/pve2/lxc/200/config", obj{"rootfs": "tank:x,size=8G", "mp0": "/srv,mp=/srv", "dev0": "/dev/a"})),
	)
	for i := range steps {
		if strings.HasSuffix(steps[i].Path, "/shared-storage") {
			steps[i] = steps[i].tnBut("database.audit_logs", guProofLogged)
		}
	}
	return steps
}

func guestHandover() []Step {
	do := func(name string, start bool, status int) Step {
		return guPost(name, "admin", guHandover, obj{"targetConnectionId": "c-two", "targetNode": "pve2", "targetBridge": "vmbr7", "start": start}, status)
	}
	return append(guStage(),
		do("move", false, 200).tnBefore(guAll(guShares, guComplete().set)),
		do("move and start", true, 200).tnBefore(guComplete().set),
		do("move with firewall rules", false, 200).tnBefore(guWith(func(g *guCluster) { g.files[".fw"] = "PXC_FW_PRESENT\n[OPTIONS]\nenable: 1\n" })),
		do("move with an image that is shared", false, 200).tnBefore(guWith(func(g *guCluster) {
			g.files["100.conf"] = "ide2: ceph:iso/x.iso,media=cdrom\nnet0: virtio=X,tag=1\nscsi0: ceph:vm-100-disk-0"
		})),
		do("move a guest without disks", false, 200).tnBefore(guWith(func(g *guCluster) { g.files["100.conf"] = "name: web\nnet1: bridge=a,bridge=b" })),
		do("move from a pool", true, 200).tnBefore(func(t testing.TB, s *Side) {
			guComplete().set(t, s)
			asked := 0
			s.PVE.Answer("PUT /pools/apps", nil)
			// The guest is in the source and not in the target.
			s.PVE.Answer("GET /cluster/resources", PVEReply(func(url.Values) any {
				if asked++; asked == 1 {
					return list{}
				}
				return list{guGuest("qemu", 100, "pve1", "apps", "")}
			}))
			s.PVE.Answer("POST /nodes/pve2/qemu/100/status/start", PVERefusal{500, "no memory\n"})
		}),
		do("a guest that runs", false, 409).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/status/current", obj{"status": "running"})),
		do("a guest under high availability", false, 409).tnBefore(guAll(guHandoverPVE, guAnswers("GET /cluster/ha/resources", list{obj{"sid": "vm:100"}}))),
		do("a guest that is replicated", false, 409).tnBefore(guAll(guFree, guAnswers("GET /cluster/replication", list{obj{"id": "100-0", "guest": 100}, obj{"id": "100-1", "guest": "100"}}))),
		do("a number that is taken", false, 409).tnBefore(guAll(guFree, guAnswers("GET /cluster/resources", list{guGuest("qemu", 100, "pve2", "", "")}))),
		do("a guest tied to its node", false, 409).tnBefore(guAll(guHandoverPVE, guWith(func(g *guCluster) { g.files["100.conf"] = "lock: backup\nhostpci0: x\n" }))),
		do("a storage that is another one", false, 409).tnBefore(guWith(func(g *guCluster) { g.probes = false })),
		do("a configuration that cannot be read", false, 500).tnBefore(guWith(func(g *guCluster) { g.fails = map[string]string{"cat ": "denied"} })),
		do("a configuration that is empty", false, 500).tnBefore(guWith(func(g *guCluster) { g.files = nil })),
		do("rules that cannot be read", false, 500).tnBefore(guWith(func(g *guCluster) { g.fails = map[string]string{"if [": "denied"} })),
		do("a status that cannot be read", false, 500).tnBefore(guAll(guComplete().set, guAnswers("GET /nodes/pve1/qemu/100/status/current", PVERefusal{500, "no\n"}))),
		do("without SSH", false, 409).tnBefore(tnSQL(`UPDATE "Connection" SET "sshEnabled" = false WHERE id = 'c-two'`)),
	)
}

func guestHandoverFails() []Step {
	do := func(name string, status int) Step {
		return guPost(name, "admin", guHandover, obj{"targetConnectionId": "c-two", "targetNode": "pve2", "targetBridge": "vmbr7", "start": true}, status)
	}
	fails := func(pairs ...string) func(testing.TB, *Side) {
		return guWith(func(g *guCluster) {
			g.files[".fw"], g.fails = "PXC_FW_PRESENT\n[OPTIONS]\n", map[string]string{}
			for i := 0; i < len(pairs); i += 2 {
				g.fails[pairs[i]] = pairs[i+1]
			}
		})
	}
	hidden := guAnswers("GET /nodes/pve2/qemu/100/config", PVERefusal{500, "no such guest\n"})
	const (
		looks = "A failed command may have done its work. Go finds out before it gives the guest back to the source."
		stays = "The target may still have the guest, so Go does not give it back to the source. Two clusters could run it from the same disk."
	)
	return append(guStage(),
		do("the source cannot be moved away", 500).tnBefore(guAll(guShares, fails("mkdir ", "read-only"))).tnBut("ssh.3", looks),
		do("the configuration changed", 409).tnBefore(guWith(func(g *guCluster) { g.fails = map[string]string{"cat '/var/lib": "gone"} })),
		do("the target refuses", 409).tnBefore(fails("qemu-server/100.conf' > /dev/null", "exists")).tnBut("ssh.5", looks, "ssh.6", looks),
		do("the target refuses the rules", 409).tnBefore(fails(".fw' > /dev/null", "full")).tnBut("ssh.6", "Go also removes the rules, which may be there in part."),
		do("the target does not show the guest", 500).tnBefore(guAll(fails(), hidden)),
		do("the source does not come back", 500).tnBefore(guAll(fails("mv '/var/lib/proxcenter/handover/", "full"), guWith(func(g *guCluster) {
			g.fails = map[string]string{"qemu-server/100.conf' > /dev/null": "exists", "mv '/var/lib": "full"}
		}))).tnBut("ssh.5", looks, "ssh.6", looks, "ssh.7", looks),
		do("nothing can be undone", 500).tnBefore(guAll(guWith(func(g *guCluster) { g.fails = map[string]string{"rm -f": "busy", "mv '/var/lib": "full"} }), hidden)).tnBut("ssh.6", stays, "body.manual", stays, "body.error", stays, "database.audit_logs.added.0.error_message", stays),
	)
}

func guestHandoverWho() []Step {
	body := func(more ...any) obj {
		o := obj{"targetConnectionId": "c-two", "targetNode": "pve2", "targetBridge": "vmbr7"}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return o
	}
	do := func(name, as string, body any, status int) Step { return guPost(name, as, guHandover, body, status) }
	ask := func(name, as string, status int) Step {
		step := guPost(name, as, guShared, guTarget, status)
		if as != "" { // for a token, Node writes one too
			step = step.tnBut("database.audit_logs", guProofLogged)
		}
		return step
	}
	guest := tnSQL(`UPDATE rbac_user_roles SET scope_type = 'vm', scope_target = '{{conn}}:pve1:qemu:100' WHERE id = 'g2'`)
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		guPost("another type", "admin", guConn+"/guests/other/pve1/100/remote-migrate/handover", body(), 400).tnBefore(guAll(guShares, tnTokens("mover: vms:migrate", "reader: vms:read"), tnSQL(`UPDATE "Connection" SET "sshEnabled" = false`))),
		guPost("a wrong number", "admin", guConn+"/guests/qemu/pve1/x/remote-migrate/handover", body(), 400),
		tnRaw("no JSON", "admin", "POST", guHandover, "{", 400),
		tnRaw("a list", "admin", "POST", guHandover, "[]", 400),
		do("without a target", "admin", obj{}, 400),
		do("a wrong node", "admin", body("targetNode", "a/b"), 400),
		do("an unknown node", "admin", body("targetNode", "pve9"), 400),
		do("an unknown target", "admin", body("targetConnectionId", "nope"), 500),
		do("a wrong bridge", "admin", body("targetBridge", "a b"), 400),
		do("without SSH", "admin", body(), 409),
		do("as a visitor", "", body(), 401),
		do("without the permission", "nobody", body(), 403),
		do("with a grant on another connection", "elsewhere", body(), 403),
		do("as the tenant", "acme", body("targetConnectionId", "{{conn}}"), 403),
		do("as the tenant with a grant elsewhere", "acme-else", body(), 403),
		do("as another tenant", "other", body(), 403),
		ask("ask as a visitor", "", 401),
		ask("ask without the permission", "nobody", 403),
		ask("ask with a grant on another connection", "elsewhere", 403),
		guPost("ask as the tenant", "acme", guShared, obj{"targetConnectionId": "{{conn}}", "targetNode": "pve2"}, 403).tnBut("database.audit_logs", guProofLogged),
		ask("ask as another tenant", "other", 403),
		do("with a grant on the guest only", "elsewhere", body(), 403).tnBefore(guest),
		ask("ask with a grant on the guest only", "elsewhere", 403),
		do("with a grant on both", "elsewhere", body(), 409).tnBefore(tnSQL(
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g9', 'elsewhere', 'r_all', 'connection', 'c-two', 'default', now())`)),
		do("with a token", "", body(), 409).tnWith("mover"),
		ask("ask with a token", "", 200).tnWith("mover"),
		do("with a token for reading", "", body(), 403).tnWith("reader"),
		ask("ask with a token for reading", "", 403).tnWith("reader"),
		do("while Proxmox is down", "admin", body(), 400).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		Step{Name: "without a database", As: "admin", Method: "POST", Path: guHandover, JSON: body(), NoDatabase: true}.tnBefore(guHealthy).tnBut("body.error", tnHidden),
	)
}
