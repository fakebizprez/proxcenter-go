package harness

import (
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func init() {
	for name, steps := range map[string][]Step{"vdc-move-options": pvMoveOptions(), "vdc-move-blocked": pvMoveBlocked(), "remote-migrate-fails": pvAcrossFails()} {
		scenarios[name], licensed[name] = steps, true
	}
	// With a license Node wants to use the orchestrator for SSH.
	scenarios["vdc-move"], scenarios["vdc-move-ends"], scenarios["vdc-move-fails"] = pvMove(), pvMoveEnds(), pvMoveFails()
	scenarios["remote-migrate"], scenarios["remote-migrate-ends"] = pvAcross(), pvAcrossEnds()
}

const (
	pvMovePath   = guVM + "/move-vdc"
	pvAcrossPath = guVM + "/remote-migrate"
	pvAcrossCT   = guConn + "/guests/lxc/pve1/200/remote-migrate"
	pvCopy       = pvDone + "qmigrate:100:root@pam!harness:"
	pvCopyCT     = pvDone + "vzmigrate:200:root@pam!harness:"

	// pvThere is where the second cluster answers. Its address has a path, so
	// that the stand-in can tell the two apart.
	pvThere = "/two/api2/json"
	pvBoard = "uuid=11111111-2222-3333-4444-555555555555"
)

// Intended differences.
const (
	pvReadOnce = "Go looks for the virtual datacenter in the list of guests that it read before the copy. Node reads the list again."
	pvSure     = "Go reads the guest on the target before it deletes the source. Node deletes whatever has the number by then."
	pvEarly    = "Go looks for the virtual datacenter before the copy starts, and Node afterwards, when the machine is gone already. Then it does not join."
	pvLateCopy = "A copy can start long after an answer was lost, so Go looks again later. Node takes the move as failed."
	pvLookedUp = "Node looks for a copy whose answer was lost only between virtual datacenters. Go does it here too."
	pvNotRead  = "Node takes what it cannot read as absent. Go refuses."
	pvNotZero  = "Node shows no use at all when it cannot read the pool. Go says that it does not know."
)

var pvAbsent = PVERefusal{500, "Configuration file 'nodes/pve1/qemu-server/100.conf' does not exist\n"}

// pvAt2 sets answers of the second cluster.
func pvAt2(pairs ...any) func(testing.TB, *Side) {
	out := append([]any{}, pairs...)
	for i := 0; i < len(out); i += 2 {
		method, path, _ := strings.Cut(out[i].(string), " ")
		out[i] = method + " " + pvThere + path
	}
	return guAnswers(out...)
}

// pvMoving is a guest that leaves the first cluster when a copy of it starts.
type pvMoving struct {
	mu   sync.Mutex
	gone bool
	// what the source shows once the copy has started. Nil means the guest is gone.
	after func() any
}

func (m *pvMoving) shows(before any) PVEReply {
	return func(url.Values) any {
		m.mu.Lock()
		defer m.mu.Unlock()
		switch {
		case !m.gone:
			return before
		case m.after == nil:
			return pvAbsent
		}
		return m.after()
	}
}

// starts answers the request for a copy.
func (m *pvMoving) starts(answer any) PVEReply {
	return func(url.Values) any {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.gone = true
		if answer == nil {
			panic(http.ErrAbortHandler) // it worked, and nobody hears of it
		}
		return answer
	}
}

// pvLeaver is what the first cluster knows of guest 100.
func pvLeaver(more ...any) obj {
	o := obj{"name": "web", "cores": 2, "sockets": 2, "memory": "4096", "digest": "d100", "cpu": "x86-64-v2-AES", "smbios1": pvBoard,
		"scsi0": "local-lvm:vm-100-disk-0,size=32G", "scsi1": "gold:vm-100-disk-1,iops_rd=5,size=10G", "tpmstate0": "local-lvm:vm-100-disk-2,size=4M",
		"net0": "virtio=" + pvMAC + "01,bridge=vmbr1,tag=12", "net1": "virtio=" + pvMAC + "02,bridge=acmenet,firewall=1"}
	for i := 0; i < len(more); i += 2 {
		if o[more[i].(string)] = more[i+1]; more[i+1] == nil {
			delete(o, more[i].(string))
		}
	}
	return o
}

// pvClusters plays both clusters, with guest 100 ready to leave the first.
func pvClusters(t testing.TB, s *Side) {
	pvLab(t, s)
	m := &pvMoving{}
	guAnswers(
		"GET /nodes/pve1/qemu/100/config", m.shows(pvLeaver()),
		"GET /nodes/pve1/qemu/100/status/current", obj{"status": "running", "running-machine": "pc-q35-9.2+pve1"},
		"GET /nodes/pve1/qemu/100/snapshot", list{obj{"name": "current"}},
		"GET /cluster/ha/resources", list{}, "GET /cluster/replication", list{},
		"GET /nodes/pve1/apt/versions", list{obj{"Package": "qemu-server", "Version": "9.2.24"}, obj{"Package": "pve-container", "Version": "6.1.26"}},
		"POST /nodes/pve1/qemu/100/remote_migrate", m.starts(pvCopy),
		"GET /nodes/pve1/tasks/"+pvCopy+"/status", obj{"status": "stopped", "exitstatus": "OK"},
		"PUT /pools/apps", nil,
	)(t, s)
	pvAt2(
		"GET /nodes", list{pveNode("pve2")},
		"GET /cluster/resources", list{obj{"type": "node", "node": "pve2", "status": "online", "maxmem": 68719476736, "mem": 1073741824}, obj{"type": "node", "node": "pve3", "status": "online", "maxmem": 999719476736, "mem": 0},
			obj{"type": "storage", "node": "pve2", "storage": "gold2", "status": "available"}, obj{"type": "storage", "node": "pve2", "storage": "lvm2", "status": "available"}, obj{"type": "storage", "node": "pve3", "storage": "lvm2", "status": "available"},
			guGuest("qemu", 700, "pve2", "apps2", "", "name", "there")},
		"GET /pools/apps2", obj{"members": list{guGuest("qemu", 700, "pve2", "apps2", "", "name", "there")}},
		"PUT /pools/apps2", nil,
		"GET /nodes/pve2/qemu/700/config", obj{"scsi0": "gold2:vm-700-disk-0,size=10G"},
		"GET /nodes/pve2/storage/gold2/content", list{obj{"volid": "gold2:vm-700-disk-0", "content": "images", "vmid": 700, "size": 10737418240}},
		"GET /nodes/pve2/capabilities/qemu/machines", list{obj{"id": "pc-q35-9.2"}, obj{"id": "pc-q35-10.0+pve1"}},
		"GET /nodes/pve2/capabilities/qemu/cpu", list{obj{"name": "fast", "custom": 1}},
		"GET /nodes/pve2/apt/versions", list{obj{"Package": "qemu-server", "Version": "9.2.24"}, obj{"Package": "pve-container", "Version": "6.1.26"}},
		"GET /nodes/pve2/certificates/info", list{obj{"filename": "pve-ssl.pem", "fingerprint": pvPrint(t, s)}},
		"GET /nodes/pve2/qemu/100/config", obj{"name": "web", "smbios1": pvBoard, "scsi0": "lvm2:vm-100-disk-0,size=32G", "scsi1": "gold2:vm-100-disk-1,iops_rd=5,size=10G", "ide2": "none,media=cdrom"},
		"PUT /nodes/pve2/qemu/100/config", nil,
	)(t, s)
}

// pvPrint is the fingerprint of the certificate the stand-in shows.
func pvPrint(t testing.TB, s *Side) string {
	address := strings.TrimPrefix(s.PVE.URL, "https://")
	conn, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sum := sha256.Sum256(conn.ConnectionState().PeerCertificates[0].Raw)
	return strings.ReplaceAll(fmt.Sprintf("% X", sum[:]), " ", ":")
}

// pvTwoSQL gives acme a second virtual datacenter, on the second cluster.
var pvTwoSQL = []string{
	`UPDATE "Connection" SET "baseUrl" = "baseUrl" || '/two' WHERE id = 'c-two'`,
	`INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "updatedAt") VALUES ('mh1', '{{conn}}', 'pve1', '127.0.0.1', now()), ('mh2', 'c-two', 'pve2', '127.0.0.1', now())
		ON CONFLICT ("connectionId", node) DO UPDATE SET ip = excluded.ip`,
	`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, primary_storage) VALUES ('v-two', 'acme', 'c-two', 'Acme two', 'acme-two', 'apps2', 'lvm2')`,
	`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('vn3', 'v-two', 'pve2')`,
	`INSERT INTO storage_policies (id, connection_id, name, storage_id, iops_rd, mbps_wr) VALUES ('p-gold2', 'c-two', 'gold', 'gold2', 300, 70)`,
	`INSERT INTO vdc_storage_policies (id, vdc_id, policy_id, quota_mb) VALUES ('vp2', 'v-two', 'p-gold2', 40960)`,
	`INSERT INTO vdc_quotas (id, vdc_id, max_vcpus, max_ram_mb, max_storage_mb, max_vms) VALUES ('vq2', 'v-two', 16, 16384, 204800, 5)`,
	`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('n4', 'v-two', 'twonet', 'Net two', 200)`,
	`INSERT INTO vdc_shared_bridges (id, vdc_id, bridge, label) VALUES ('b2', 'v-two', 'vmbr1', 'LAN')`,
	`INSERT INTO vdc_vlan_pools (id, vdc_id, bridge, range_start, range_end) VALUES ('vl2', 'v-two', 'vmbr1', 10, 20)`,
	`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni) VALUES ('tn1', 'acme', 'wide', 'wide', 9000)`,
	`INSERT INTO tenant_network_members (id, tenant_network_id, vdc_id, vnet_id) VALUES ('tm1', 'tn1', 'v-acme', 'n1'), ('tm2', 'tn1', 'v-two', 'n4')`,
}

// pvAddresses are what guest 100 has at the start.
const pvAddresses = `INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid, hostname) VALUES
	('a100', 'v-acme', 's1', 'n1', '{{conn}}', '10.0.0.3', 167772163, '` + pvMAC + `02', 100, 'web')`

// pvMoveReady is the start of every scenario of moves.
func pvMoveReady(more ...func(testing.TB, *Side)) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		pvReady(tnSQL(tnSecondConnection), tnSQL(pvTwoSQL...), tnSQL(pvAddresses), sql(`UPDATE "Connection" SET "sshPort" = $1, "sshEnabled" = true, "sshUser" = 'root', "sshAuthMethod" = 'password',
			"sshPassEnc" = (SELECT "sshPassEnc" FROM "Connection" WHERE "sshPassEnc" IS NOT NULL LIMIT 1)`, s.SSH.Port), pvClusters)(t, s)
		address, _ := url.Parse(s.PVE.URL)
		s.mask.hide("port="+address.Port(), "port=<pve port>")
		if host, err := os.Hostname(); err == nil {
			s.mask.hide(host, "<this host>") // who follows a move
		}
		s.SSH.Answer("qm unlock 100", "")
		s.SSH.Answer("pct unlock 200", "")
		guAll(more...)(t, s)
	}
}

// pvAgain forgets the moves so far and puts the guest back.
func pvAgain(more ...func(testing.TB, *Side)) func(testing.TB, *Side) {
	return guAll(append([]func(testing.TB, *Side){tnSQL(`DELETE FROM vdc_moves`, `DELETE FROM vdc_ipam_allocations WHERE vmid = 100`, pvAddresses), pvClusters, pvPatient(300 * time.Millisecond)}, more...)...)
}

// pvPatient lets the work after the answer to the next request end: nothing may
// be asked of the stand-ins for some time.
func pvPatient(quiet time.Duration) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		s.mask.learn = func() {
			s.mask.learn = nil
			calls := func() int {
				s.PVE.mu.Lock()
				defer s.PVE.mu.Unlock()
				s.SSH.mu.Lock()
				defer s.SSH.mu.Unlock()
				return len(s.PVE.calls) + len(s.SSH.commands)
			}
			for last, since, start := calls(), time.Now(), time.Now(); time.Since(since) < quiet && time.Since(start) < 25*time.Second; time.Sleep(20 * time.Millisecond) {
				if n := calls(); n != last {
					last, since = n, time.Now()
				}
			}
			s.PVE.mu.Lock()
			defer s.PVE.mu.Unlock()
			for _, call := range s.PVE.calls {
				if m := pvSince.FindStringSubmatch(call); m != nil {
					s.mask.hide(m[1], "<a moment ago>")
				}
			}
		}
	}
}

var pvSince = regexp.MustCompile(`"since":\["([0-9]+)"\]`)

func pvPlan(more ...any) obj {
	o := obj{"targetVdcId": "v-two", "storageMap": obj{"local-lvm": "lvm2", "gold": "gold2"}, "bridgeMap": obj{"vmbr1": "vmbr1", "acmenet": "twonet"}}
	for i := 0; i < len(more); i += 2 {
		if o[more[i].(string)] = more[i+1]; more[i+1] == nil {
			delete(o, more[i].(string))
		}
	}
	return o
}

func pvMoveStep(name, as string, status int, more ...any) Step {
	return guPost(name, as, pvMovePath, pvPlan(more...), status)
}

func pvMoveOptions() []Step {
	get := func(name, as string, status int) Step { return tnGet(name, as, pvMovePath, status) }
	active := func(vmid int) string {
		return fmt.Sprintf(`INSERT INTO vdc_moves (id, tenant_id, vmid, target_vmid, source_connection_id, source_node, source_vdc_id, target_connection_id, target_node, target_vdc_id, storage_map, bridge_map, status, heartbeat_at)
			VALUES ('mv%d', 'acme', %[1]d, %[1]d, '{{conn}}', 'pve1', 'v-acme', 'c-two', 'pve2', 'v-two', '{}', '{}', 'copying', '2100-01-01')`, vmid)
	}
	config := func(more ...any) func(testing.TB, *Side) {
		return guAnswers("GET /nodes/pve1/qemu/100/config", pvLeaver(more...))
	}
	const no = "GET /nodes/pve1/qemu/100/snapshot"
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		get("the choices", "admin", 200).tnBefore(pvMoveReady(pvTokens)),
		tnGet("the choices for a datacenter", "admin", pvMovePath+"?targetVdcId=v-two", 200),
		tnGet("an unknown datacenter", "admin", pvMovePath+"?targetVdcId=v-acme", 404),
		tnGet("a malformed datacenter", "admin", pvMovePath+"?targetVdcId=a/b", 400),
		tnGet("an empty datacenter", "admin", pvMovePath+"?targetVdcId=", 400),
		get("the choices of the tenant", "acme", 200),
		tnGet("a guest that is on another node", "admin", guConn+"/guests/qemu/pve2/100/move-vdc", 404),
		tnGet("a guest that does not exist", "admin", guConn+"/guests/qemu/pve1/999/move-vdc", 404),
		tnGet("a container", "admin", guConn+"/guests/lxc/pve1/200/move-vdc", 400),
		tnGet("a container called a machine", "admin", guConn+"/guests/qemu/pve1/200/move-vdc", 400),
		tnGet("a wrong number", "admin", guConn+"/guests/qemu/pve1/x/move-vdc", 400),
		tnGet("a wrong node", "admin", guConn+"/guests/qemu/a%20b/100/move-vdc", 400),
		tnGet("a guest outside every datacenter", "admin", guConn+"/guests/qemu/pve1/104/move-vdc", 400),
		tnGet("a guest of someone else", "acme", guConn+"/guests/qemu/pve1/104/move-vdc", 404),
		get("a guest that is held back", "admin", 200).tnBefore(guAll(config("lock", "backup", "ide2", "isos:iso/a.iso,media=cdrom", "ide0", "gold:vm-100-cloudinit,media=cdrom", "scsi2", "/dev/sdb", "scsi3", "what", "ide1", "none,media=cdrom", "hostpci0", "0000:01:00", "usb0", "host=1-2", "usb1", "spice"),
			guAnswers(no, list{obj{"name": "one"}, obj{"name": "current"}, obj{"name": "two"}}, "GET /cluster/ha/resources", list{obj{"sid": "vm:100"}}, "GET /cluster/replication", list{obj{"id": "100-0", "guest": 100, "target": "pve2"}}))),
		get("a guest with odd values", "admin", 200).tnBefore(guAll(pvClusters, config("cores", "x", "sockets", nil, "memory", nil, "vcpus", 3, "cpu", "cputype=host,flags=+aes", "net2", "virtio=X,bridge=vmbr1,tag=14,trunks=1;2", "net3", "virtio=Y", "scsi4", "gold:vm-100-disk-9", "unused0", "gold:vm-100-disk-8"))),
		get("a guest that is moving", "admin", 200).tnBefore(guAll(pvClusters, tnSQL(active(100)))),
		get("a guest while another moves", "acme", 200).tnBefore(tnSQL(`DELETE FROM vdc_moves`, active(105))),
		get("a guest while another moves, for the provider", "admin", 200),
		get("a guest while tenants may not move", "acme", 200).tnBefore(tnSQL(`INSERT INTO settings (key, tenant_id, value) VALUES ('vdc.moves', 'default', '{"tenantSelfService": false, "maxConcurrentPerTenant": 2}')`)),
		get("a guest with settings that are wrong", "acme", 200).tnBefore(tnSQL(`UPDATE settings SET value = '{"tenantSelfService": 5}' WHERE key = 'vdc.moves'`, `DELETE FROM vdc_moves`)),
		get("a full datacenter that cannot be measured", "admin", 200).tnBefore(pvAt2("GET /pools/apps2", PVERefusal{500, "no"})).tnBut("body.data.target.storages.0.usedMb", pvNotZero),
		get("a storage that cannot be measured", "admin", 200).tnBefore(guAll(pvClusters, pvAt2("GET /nodes/pve2/storage/gold2/content", PVERefusal{500, "no"}))),
		get("a guest whose snapshots cannot be read", "admin", 200).tnBefore(guAll(pvClusters, guAnswers(no, PVERefusal{500, "no"}))).tnBut("status", pvNotRead, "body", pvNotRead, onlyReads, pvNotRead),
		get("a guest whose configuration cannot be read", "admin", 500).tnBefore(guAll(pvClusters, guAnswers("GET /nodes/pve1/qemu/100/config", PVERefusal{500, "no"}))),
		get("as a visitor", "", 401).tnBefore(pvClusters),
		get("without the permission", "nobody", 403),
		get("with a grant on another connection", "elsewhere", 403),
		get("with a grant on the guest", "elsewhere", 200).tnBefore(pvProviderGrant("vm", "{{conn}}:pve1:qemu:100")),
		get("with a grant on another guest", "elsewhere", 403).tnBefore(pvProviderGrant("vm", "{{conn}}:pve1:qemu:105")),
		get("with little", "acme-else", 403),
		get("as another tenant", "other", 404),
		get("with a token", "", 401).tnWith("writer"),
		get("without another datacenter", "admin", 200).tnBefore(tnSQL(`UPDATE vdcs SET enabled = false WHERE id = 'v-two'`)),
		get("with a datacenter that is off", "acme", 404).tnBefore(tnSQL(`UPDATE vdcs SET enabled = false WHERE id = 'v-acme'`)),
		get("while Proxmox is down", "admin", 500).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		tnLost("without a database", "admin", pvMovePath).tnBefore(guHealthy).tnBut("body.error", tnHidden),
	)
}

func pvMove() []Step {
	do := pvMoveStep
	return append(guStage("acme"),
		do("move a running guest", "admin", 202).tnBefore(pvMoveReady(pvPatient(300*time.Millisecond))),
		do("move a running guest as the tenant", "acme", 202).tnBefore(pvAgain()),
		do("move a guest that is off", "acme", 202).tnBefore(pvAgain(guAnswers("GET /nodes/pve1/qemu/100/status/current", obj{"status": "stopped"}), tnSQL(`INSERT INTO settings (key, tenant_id, value) VALUES ('vdc.moves', 'default', '{"bwlimitMiBps": 10}')`))),
		do("stop a guest and move it", "admin", 202, "online", false).tnBefore(pvAgain(pvStops("stopped"), pvPatient(4*time.Second))),
		do("move a guest that does not stop", "admin", 202, "online", false).tnBefore(pvAgain(pvStops("running"), pvPatient(4*time.Second))),
		do("move a guest that may not stop", "admin", 202, "online", false).tnBefore(pvAgain(guAnswers("POST /nodes/pve1/qemu/100/status/shutdown", PVERefusal{500, "no"}))),
		do("move a guest to other networks", "admin", 202, "bridgeMap", obj{"acmenet": "vmbr1", "vmbr1": "vmbr1", "more": "x"}, "storageMap", obj{"local-lvm": "gold2", "gold": "gold2", "x": "y"}).tnBefore(pvAgain(pvOther("scsi0", "local-lvm:vm-100-disk-0,size=12G"),
			pvAt2("GET /nodes/pve2/qemu/100/config", obj{"scsi0": "gold2:vm-100-disk-0,size=12G,iops_rd=300,mbps_wr=70", "scsi1": "gold2:vm-100-disk-1,iops_rd=5,mbps=9"}))),
		do("move a guest without networks", "admin", 202, "bridgeMap", nil).tnBefore(pvAgain(pvOther("net0", nil, "net1", nil))),
		do("move to a storage without a policy", "admin", 202).tnBefore(pvAgain(tnSQL(`DELETE FROM vdc_storage_policies WHERE id = 'vp2'`, `UPDATE vdcs SET primary_storage = 'gold2' WHERE id = 'v-two'`), pvOther("scsi0", nil, "tpmstate0", nil))),
	)
}

// pvOther gives guest 100 another configuration, until it leaves.
func pvOther(more ...any) func(testing.TB, *Side) {
	m := &pvMoving{}
	return guAnswers("GET /nodes/pve1/qemu/100/config", m.shows(pvLeaver(more...)), "POST /nodes/pve1/qemu/100/remote_migrate", m.starts(pvCopy))
}

// pvStops lets guest 100 end in a state after it was told to stop.
func pvStops(state string) func(testing.TB, *Side) {
	const task = pvDone + "qmshutdown:100:root@pam!harness:"
	m := &pvMoving{after: func() any { return obj{"status": state} }}
	return guAnswers("GET /nodes/pve1/qemu/100/status/current", m.shows(obj{"status": "running"}), "POST /nodes/pve1/qemu/100/status/shutdown", m.starts(task),
		"GET /nodes/pve1/tasks/"+task+"/status", obj{"status": "stopped", "exitstatus": "OK"})
}

// pvStays leaves guest 100 on the first cluster after the copy, which ends with
// a warning.
func pvStays(after any, more ...any) func(testing.TB, *Side) {
	m := &pvMoving{after: func() any { return after }}
	return guAnswers(append([]any{"GET /nodes/pve1/qemu/100/config", m.shows(pvLeaver()), "POST /nodes/pve1/qemu/100/remote_migrate", m.starts(pvCopy),
		"GET /nodes/pve1/tasks/" + pvCopy + "/status", obj{"status": "stopped", "exitstatus": "migration problems"},
		"GET /nodes/pve1/tasks/" + pvCopy + "/log", list{obj{"n": 1, "t": "starting"}, obj{"n": 2, "t": "migration status: completed"}},
		"GET /nodes/pve1/storage", list{}, "DELETE /nodes/pve1/qemu/100", pvDone + "qmdestroy:100:root@pam!harness:"}, more...)...)
}

func pvMoveEnds() []Step {
	do := func(name string, before ...func(testing.TB, *Side)) Step {
		return pvMoveStep(name, "admin", 202).tnBefore(pvAgain(before...))
	}
	locked := pvLeaver("lock", "migrate")
	return append(guStage("acme"),
		pvMoveStep("the copy leaves the source", "admin", 202).tnBefore(pvMoveReady(pvStays(locked), pvPatient(500*time.Millisecond))).tnBut(onlyReads, pvSure),
		do("the source has no lock", pvStays(pvLeaver())).tnBut(onlyReads, pvSure),
		do("the source stays locked", pvStays(locked), func(_ testing.TB, s *Side) {
			s.SSH.ReplyWith(func(string) SSHReply { return SSHReply{Error: "no such lock", Code: 1} })
			delete(s.SSH.answers, "qm unlock 100")
		}),
		do("the source cannot be deleted", pvStays(pvLeaver(), "DELETE /nodes/pve1/qemu/100", PVERefusal{500, "VM is running"})).tnBut(onlyReads, pvSure),
		do("the source is deleted meanwhile", pvStays(pvLeaver(), "DELETE /nodes/pve1/qemu/100", PVERefusal{404, "not found"})).tnBut(onlyReads, pvSure),
		do("the source cannot be read", pvStays(PVERefusal{500, "no quorum"})),
		do("the copy fails", pvStays(pvLeaver(), "GET /nodes/pve1/tasks/"+pvCopy+"/log", list{obj{"n": 1, "t": "aborted"}})),
		do("the copy fails at once", guAnswers("GET /nodes/pve1/tasks/"+pvCopy+"/status", obj{"status": "stopped", "exitstatus": "storage 'gold2' is not available on node 'pve2'"})),
		do("the pool refuses the guest", pvAt2("PUT /pools/apps2", PVERefusal{500, "no"})),
		do("the pool has the guest already", func(t testing.TB, s *Side) {
			m := &pvMoving{after: func() any { return obj{"members": list{obj{"type": "qemu", "vmid": 100, "node": "pve2"}}} }}
			pvAt2("GET /pools/apps2", m.shows(obj{"members": list{}}), "PUT /pools/apps2", m.starts(PVERefusal{500, "no"}))(t, s)
		}),
		do("the limits cannot be written", pvAt2("PUT /nodes/pve2/qemu/100/config", PVERefusal{500, "no"}), guAnswers("PUT /pools/apps", PVERefusal{500, "no"})),
		do("the pool lets go by itself", guAnswers("PUT /pools/apps", PVERefusal{500, "VM 100 is not a pool member"})),
		do("the target has no limits to write", pvAt2("GET /nodes/pve2/qemu/100/config", obj{"scsi0": "lvm2:vm-100-disk-0,size=32G"})),
	)
}

func pvMoveBlocked() []Step {
	do := func(name string, status int, more ...any) Step { return pvMoveStep(name, "admin", status, more...) }
	config := func(more ...any) func(testing.TB, *Side) {
		return guAll(pvClusters, guAnswers("GET /nodes/pve1/qemu/100/config", pvLeaver(more...)))
	}
	reset := `UPDATE vdc_quotas SET max_vms = 5, max_vcpus = 16, max_ram_mb = 16384, max_storage_mb = 204800 WHERE id = 'vq2'`
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		do("a guest that is held back", 409).tnBefore(pvMoveReady(pvTokens, config("lock", "backup", "ide2", "isos:iso/a.iso,media=cdrom"),
			guAnswers("GET /nodes/pve1/qemu/100/snapshot", list{obj{"name": "one"}}, "GET /cluster/ha/resources", list{obj{"sid": "vm:100"}}, "GET /cluster/replication", list{obj{"id": "100-0", "guest": 100, "target": "pve2"}}))),
		do("nothing mapped", 409, "storageMap", obj{}, "bridgeMap", obj{}).tnBefore(pvClusters),
		do("foreign storages and networks", 409, "storageMap", obj{"local-lvm": "nope", "gold": "gold"}, "bridgeMap", obj{"vmbr1": "vmbr0", "acmenet": "vmbr0"}),
		do("a tag on a private network", 409, "bridgeMap", obj{"vmbr1": "twonet", "acmenet": "twonet"}),
		do("a tag that is not ours", 409).tnBefore(config("net0", "virtio=X,bridge=vmbr1,tag=30")),
		do("trunks", 409).tnBefore(config("net0", "virtio=X,bridge=vmbr1,trunks=11;12")),
		do("a number in use", 409).tnBefore(guAll(pvClusters, pvAt2("GET /cluster/resources", list{guGuest("lxc", 100, "pve2", "", "")}))),
		do("a target that cannot be read", 409).tnBefore(guAll(pvClusters, pvAt2("GET /cluster/resources", PVERefusal{500, "no"}))),
		do("a target that is old", 409).tnBefore(guAll(pvClusters, pvAt2("GET /nodes/pve2/capabilities/qemu/machines", list{obj{"id": "pc-q35-8.0"}}))),
		do("a processor that is not allowed", 409).tnBefore(guAll(pvClusters, tnSQL(`UPDATE vdcs SET cpu_model_mode = 'selected', cpu_allowed_models = '{host}', cpu_default_model = 'host' WHERE id = 'v-two'`))),
		do("the standard processor is not allowed", 409).tnBefore(config("cpu", nil)),
		do("a processor with flags", 409).tnBefore(guAll(config("cpu", "host,flags=+aes"), tnSQL(`UPDATE vdcs SET cpu_advanced_settings = false WHERE id = 'v-two'`))),
		do("a processor of its own", 409).tnBefore(guAll(config("cpu", "custom-slow"), tnSQL(`UPDATE vdcs SET cpu_model_mode = 'custom', cpu_allowed_models = '{}', cpu_advanced_settings = true WHERE id = 'v-two'`))),
		do("past every limit", 409).tnBefore(guAll(pvClusters, tnSQL(`UPDATE vdcs SET cpu_model_mode = 'unrestricted' WHERE id = 'v-two'`, `UPDATE vdc_quotas SET max_vms = 1, max_vcpus = 5, max_ram_mb = 5000, max_storage_mb = 50000 WHERE id = 'vq2'`, `UPDATE vdc_storage_policies SET quota_mb = 15000 WHERE id = 'vp2'`))),
		do("limits that cannot be checked", 503).tnBefore(pvAt2("GET /pools/apps2", PVERefusal{500, "no"})),
		do("a guest that is moving", 409).tnBefore(guAll(pvClusters, tnSQL(reset, `UPDATE vdc_storage_policies SET quota_mb = NULL WHERE id = 'vp2'`, `INSERT INTO vdc_moves (id, tenant_id, vmid, target_vmid, source_connection_id, source_node, source_vdc_id, target_connection_id, target_node, target_vdc_id, storage_map, bridge_map, status, heartbeat_at)
			VALUES ('mv1', 'acme', 100, 100, '{{conn}}', 'pve1', 'v-acme', 'c-two', 'pve2', 'v-two', '{}', '{}', 'queued', '2100-01-01')`))),
		pvMoveStep("while another moves", "acme", 409).tnBefore(tnSQL(`UPDATE vdc_moves SET vmid = 105`)),
		pvMoveStep("while tenants may not move", "acme", 409).tnBefore(tnSQL(`DELETE FROM vdc_moves`, `INSERT INTO settings (key, tenant_id, value) VALUES ('vdc.moves', 'default', '{"tenantSelfService": false}')`)),
		do("an unknown datacenter", 404, "targetVdcId", "v-none"),
		do("the same datacenter", 404, "targetVdcId", "v-acme"),
		do("a malformed datacenter", 400, "targetVdcId", "a b"),
		do("no datacenter", 400, "targetVdcId", nil),
		do("no storages", 400, "storageMap", nil),
		do("a list of storages", 400, "storageMap", list{"a"}),
		do("a malformed storage", 400, "storageMap", obj{"gold": "a,b"}),
		do("a malformed network", 400, "bridgeMap", obj{"vmbr1": 5}),
		tnRaw("broken JSON", "admin", "POST", pvMovePath, "{", 400),
		tnRaw("null", "admin", "POST", pvMovePath, "null", 400),
		do("a container", 400).pvAt(guConn+"/guests/lxc/pve1/200/move-vdc"),
		do("a guest outside every datacenter", 400).pvAt(guConn+"/guests/qemu/pve1/104/move-vdc"),
		pvMoveStep("as a visitor", "", 401),
		pvMoveStep("without the permission", "nobody", 403),
		pvMoveStep("with a grant on another connection", "elsewhere", 403),
		pvMoveStep("a guest of someone else", "acme", 404).pvAt(guConn+"/guests/qemu/pve1/104/move-vdc"),
		pvMoveStep("with little", "acme-else", 403),
		pvMoveStep("as another tenant", "other", 404),
		pvMoveStep("with a token", "", 401).tnWith("writer"),
		do("while Proxmox is down", 500).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		do("without a database", 0).tnBefore(guHealthy).pvLost().tnBut("body.error", tnHidden),
	)
}

// pvLostCopy starts a copy without an answer. The log of its task says where it
// goes.
func pvLostCopy(worker any) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		lines := list{obj{"n": 1, "t": "remote: started tunnel worker 'UPID:pve2:0001A2B3:0C4D5E6F:6BCD1234:qmtunnel:100:root@pam!x:'"}}
		if worker != nil {
			lines = list{obj{"n": 1, "t": worker}}
		}
		guAnswers("GET /nodes/pve1/tasks", PVEReply(func(url.Values) any {
			return list{obj{"upid": pvCopy, "type": "qmigrate", "id": "100", "starttime": time.Now().Unix()}, obj{"upid": "UPID:pve1:old", "type": "qmigrate", "id": "100", "starttime": 5}, obj{"upid": "UPID:pve1:x", "type": "vzdump", "id": "100", "starttime": time.Now().Unix()}}
		}), "GET /nodes/pve1/tasks/"+pvCopy+"/log", lines, "GET /nodes/pve1/qemu/100/config", pvLeaver())(t, s)
		s.PVE.Answer("POST /nodes/pve1/qemu/100/remote_migrate", PVEReply(func(url.Values) any {
			s.PVE.Answer("GET /nodes/pve1/qemu/100/config", pvAbsent)
			panic(http.ErrAbortHandler)
		}))
	}
}

func pvMoveFails() []Step {
	do := func(name, as string, status int, before ...func(testing.TB, *Side)) Step {
		return pvMoveStep(name, as, status).tnBefore(pvAgain(before...))
	}
	const tasks, start = "GET /nodes/pve1/tasks", "POST /nodes/pve1/qemu/100/remote_migrate"
	prints := func(print any) func(testing.TB, *Side) {
		return pvAt2("GET /nodes/pve2/certificates/info", list{obj{"filename": "pve-ssl.pem", "fingerprint": print}})
	}
	other := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	return append(guStage("acme"),
		pvMoveStep("the copy is refused", "admin", 502).tnBefore(pvMoveReady(guAnswers(start, PVERefusal{400, "bad parameter"}), tnSQL(`UPDATE vdc_quotas SET max_vms = 99, max_vcpus = 99, max_ram_mb = 99999, max_storage_mb = 999999 WHERE id = 'vq2'`, `UPDATE vdc_storage_policies SET quota_mb = 99999 WHERE id = 'vp2'`))),
		do("the copy is refused for a tenant", "acme", 502, guAnswers(start, PVERefusal{400, "bad parameter"})),
		do("the copy fails before it starts", "admin", 502, guAnswers(start, PVERefusal{500, "no"}, tasks, list{})),
		do("the answer is lost and the copy runs", "admin", 202, pvLostCopy(nil)),
		do("the answer is lost and another copy runs", "admin", 502, pvLostCopy("remote: started tunnel worker 'UPID:pve9:0001A2B3:0C4D5E6F:6BCD1234:qmtunnel:100:root@pam!x:'")).tnBut("body", pvLateCopy, "database", pvLateCopy),
		do("the answer is lost and the copy is unclear", "admin", 502, pvLostCopy("no content")),
		do("the answer is lost and the copy is unclear to a tenant", "acme", 502, pvLostCopy("no content")),
		do("the answer is lost and the tasks cannot be read", "admin", 502, pvLostCopy(nil), guAnswers(tasks, PVERefusal{500, "no"})),
		do("the copy answers oddly", "admin", 502, guAnswers(start, "what", tasks, list{})),
		do("the guest changes meanwhile", "admin", 409, func(_ testing.TB, s *Side) {
			n := 0
			s.PVE.Answer("GET /nodes/pve1/qemu/100/config", PVEReply(func(url.Values) any {
				if n++; n == 1 {
					return pvLeaver()
				}
				return pvLeaver("memory", "8192")
			}))
		}),
		do("the certificate is another", "admin", 502, prints(other)),
		do("the certificate is another for a tenant", "acme", 502, prints(other)),
		do("the certificate is known from the cluster", "admin", 502, prints("x"), pvAt2("GET /cluster/config/nodes", list{obj{"name": "pve2", "pve_fp": other}})),
		do("the certificate is not known", "admin", 202, prints("x"), pvAt2("GET /cluster/config/nodes", PVERefusal{500, "no"})),
		do("the target does not listen", "admin", 502, prints("x"), pvAt2("GET /cluster/config/nodes", list{}), tnSQL(`UPDATE "ManagedHost" SET "sshAddress" = '127.0.0.2' WHERE id = 'mh2' OR (node = 'pve2' AND "connectionId" = 'c-two')`)),
	)
}

func pvTo(more ...any) obj {
	return guTo(append([]any{"targetStorage", "lvm2", "targetVmid", nil}, more...)...)
}

func pvAcrossStep(name, as string, status int, more ...any) Step {
	return guPost(name, as, pvAcrossPath, pvTo(more...), status)
}

// pvFreely lets guest 100 leave without being part of a virtual datacenter.
func pvFreely(_ testing.TB, s *Side) {
	s.PVE.Answer("GET /cluster/resources", list{guGuest("qemu", 100, "pve1", "", "", "name", "web"), guGuest("lxc", 200, "pve1", "", "")})
}

// pvBox lets container 200 leave.
func pvBox(after any, more ...any) func(testing.TB, *Side) {
	m := &pvMoving{after: func() any { return after }}
	return guAnswers(append([]any{"GET /nodes/pve1/lxc/200/config", m.shows(obj{"hostname": "dns"}), "POST /nodes/pve1/lxc/200/remote_migrate", m.starts(pvCopyCT),
		"GET /nodes/pve1/tasks/" + pvCopyCT + "/status", obj{"status": "stopped", "exitstatus": "OK"}, "DELETE /nodes/pve1/lxc/200", nil, "GET /nodes/pve1/storage", list{}}, more...)...)
}

var pvCaptured = obj{"capture": obj{"ha": obj{"sid": "vm:100", "state": "started", "group": "g", "comment": "keep", "maxRestart": 2, "maxRelocate": 1, "failback": 1, "autoRebalance": 0},
	"replication": list{obj{"id": "100-0", "guest": 100, "target": "pve3", "schedule": "*/15", "rate": 10, "comment": "c", "disable": 1}, obj{"id": "100-1", "guest": 100, "target": "pve4"}}, "snapshotsDeleted": list{"one"}},
	"restoreHa": true, "haState": "stopped", "restoreReplication": true, "replicationTarget": "pve7", "replicationSchedule": "*/5", "replicationRate": 3}

func pvAcross() []Step {
	do := func(name string, more ...any) Step { return pvAcrossStep(name, "admin", 200, more...) }
	return append(guStage("elsewhere"),
		do("copy a guest").tnBefore(pvMoveReady(pvStays(pvLeaver("lock", "migrate")), pvFreely, pvPatient(500*time.Millisecond))).tnBut(onlyReads, pvReadOnce),
		do("move a guest", "delete", true, "targetVmid", "500", "bwlimit", 1000, "online", false).tnBefore(pvAgain(pvStays(pvLeaver("lock", "migrate")), pvFreely, pvAt2("GET /nodes/pve2/qemu/500/config", obj{"smbios1": pvBoard}))).tnBut(onlyReads, pvReadOnce+" "+pvSure),
		do("move a guest of a datacenter", "delete", true).tnBefore(pvAgain(pvStays(pvLeaver()))).tnBut(onlyReads, pvReadOnce+" "+pvSure),
		do("copy a guest of a datacenter").tnBefore(pvAgain(pvStays(pvLeaver()))).tnBut(onlyReads, pvReadOnce),
		do("move a guest of a datacenter elsewhere", "delete", true).tnBefore(pvAgain(pvStays(pvLeaver()), tnSQL(`UPDATE vdcs SET enabled = false WHERE id = 'v-two'`))).tnBut(onlyReads, pvReadOnce+" "+pvSure),
		guPost("copy a container", "admin", pvAcrossCT, pvTo(), 200).tnBefore(pvAgain(pvFreely, pvBox(obj{"hostname": "dns", "lock": "migrate"}), tnSQL(`UPDATE vdcs SET enabled = true WHERE id = 'v-two'`))),
		guPost("move a container", "admin", pvAcrossCT, pvTo("delete", true, "targetVmid", ""), 200).tnBefore(pvAgain(pvFreely, pvBox(obj{"hostname": "dns"}), pvAt2("GET /nodes/pve2/lxc/200/config", obj{"hostname": "dns"}))).tnBut(onlyReads, pvSure),
		guPost("move a container of a datacenter", "admin", pvAcrossCT, pvTo(), 409).tnBefore(pvAgain(pvBox(nil))),
		do("restore what was cleared", "restore", pvCaptured).tnBefore(pvAgain(pvStays(pvLeaver()), pvFreely, pvAt2("GET /cluster/ha/groups", list{obj{"group": "g"}}, "POST /cluster/ha/resources", nil, "GET /cluster/replication", list{obj{"id": "100-0", "guest": 100}, obj{"id": "100-2", "guest": 100}}, "POST /cluster/replication", nil))).tnBut(onlyReads, pvReadOnce),
		do("restore what is refused, with deletion", "restore", pvCaptured, "delete", true).tnBefore(pvAgain(pvStays(pvLeaver()), pvFreely, pvAt2("GET /cluster/ha/groups", list{}, "POST /cluster/ha/resources", PVERefusal{500, "no"}, "GET /cluster/replication", list{}, "POST /cluster/replication", nil))).tnBut(onlyReads, pvReadOnce),
		do("put back what was cleared", "restore", pvCaptured).tnBefore(pvAgain(pvFreely, guAnswers("GET /nodes/pve1/tasks/"+pvCopy+"/status", obj{"status": "stopped", "exitstatus": "aborted"}, "GET /cluster/ha/groups", PVERefusal{500, "ha groups have been migrated to rules"}, "POST /cluster/ha/resources", nil, "POST /cluster/replication", PVERefusal{500, "no"}))).tnBut(onlyReads, pvReadOnce),
		do("leave what was cleared", "restore", obj{"capture": obj{"ha": nil, "replication": list{}, "snapshotsDeleted": list{}}, "rollbackOnFailure": false}).tnBefore(pvAgain(pvFreely, guAnswers("GET /nodes/pve1/tasks/"+pvCopy+"/status", obj{"status": "stopped", "exitstatus": "aborted"}))).tnBut(onlyReads, pvReadOnce),
		do("restore something malformed", "restore", obj{"capture": obj{"ha": obj{"sid": 5}, "replication": list{}, "snapshotsDeleted": list{}}}).tnBefore(pvAgain(pvFreely, guAnswers("GET /cluster/replication", list{obj{"id": "100-0", "guest": 100, "target": "pve2"}}))).tnBut(onlyReads, pvReadOnce),
		pvAcrossStep("copy with a grant on the guest and the target", "elsewhere", 200).tnBefore(pvAgain(pvFreely, pvStays(pvLeaver()), pvProviderGrant("vm", "{{conn}}:pve1:qemu:100"),
			tnSQL(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g9', 'elsewhere', 'r_all', 'connection', 'c-two', 'default', now())`))).tnBut(onlyReads, pvReadOnce),
	)
}

// pvEdges is what a guest leaves behind when its own task deletes it.
var pvEdges = guAnswers(
	"GET /access/acl", list{obj{"path": "/vms/100", "type": "user", "ugid": "joe@pve", "roleid": "PVEVMUser"}, obj{"path": "/vms/100", "type": "group", "ugid": "ops", "roleid": "PVEVMAdmin"}, obj{"path": "/vms/100", "type": "odd", "ugid": "x", "roleid": "y"}, obj{"path": "/vms/1000", "type": "user", "ugid": "joe@pve", "roleid": "PVEVMUser"}},
	"PUT /access/acl", nil,
	"GET /nodes/pve1/qemu/100/firewall/rules", list{obj{"pos": 0}, obj{"pos": 1}}, "DELETE /nodes/pve1/qemu/100/firewall/rules/0", nil, "DELETE /nodes/pve1/qemu/100/firewall/rules/1", nil,
	"GET /nodes/pve1/qemu/100/firewall/aliases", list{obj{"name": "one"}}, "DELETE /nodes/pve1/qemu/100/firewall/aliases/one", nil,
	"GET /nodes/pve1/qemu/100/firewall/ipset", list{obj{"name": "set"}}, "DELETE /nodes/pve1/qemu/100/firewall/ipset/set", nil,
	"GET /nodes/pve1/qemu/100/firewall/options", obj{"enable": 1, "digest": "x"}, "PUT /nodes/pve1/qemu/100/firewall/options", nil,
	"GET /cluster/backup", list{obj{"id": "one", "type": "vzdump", "vmid": "100"}, obj{"id": "two", "vmid": "99,100;101"}, obj{"id": "three", "all": 1, "exclude": "100"}, obj{"id": "four", "exclude": "100,7"}, obj{"id": "five", "type": "other", "vmid": "100"}, obj{"id": "six", "vmid": "1001"}, obj{"id": "seven", "pool": "apps"}},
	"DELETE /cluster/backup/one", nil, "PUT /cluster/backup/two", nil, "PUT /cluster/backup/three", nil, "PUT /cluster/backup/four", PVERefusal{500, "no"},
)

func pvAcrossEnds() []Step {
	do := func(name string, before ...func(testing.TB, *Side)) Step {
		return pvAcrossStep(name, "admin", 200, "delete", true).tnBefore(pvAgain(append([]func(testing.TB, *Side){pvFreely}, before...)...))
	}
	noSSH := tnSQL(`UPDATE "Connection" SET "sshEnabled" = false`)
	// The list of guests no longer has 100 once it has left.
	leaves := func(pool string, back bool) func(testing.TB, *Side) {
		return func(t testing.TB, s *Side) {
			m := &pvMoving{}
			lists := &pvMoving{after: func() any {
				if back {
					return list{guGuest("qemu", 100, "pve1", pool, "")}
				}
				return list{guGuest("qemu", 105, "pve1", "", "")}
			}}
			guAnswers("GET /cluster/resources", lists.shows(list{guGuest("qemu", 100, "pve1", pool, "", "name", "web")}), "GET /nodes/pve1/qemu/100/config", m.shows(pvLeaver()),
				"POST /nodes/pve1/qemu/100/remote_migrate", PVEReply(func(f url.Values) any { lists.starts(pvCopy)(f); return m.starts(pvCopy)(f) }))(t, s)
		}
	}
	shared := guAnswers("GET /nodes/pve1/storage", list{obj{"storage": "gold", "shared": 1, "content": "images"}}, "GET /nodes/pve1/storage/gold/content", list{obj{"volid": "gold:vm-100-disk-1", "content": "images", "vmid": 100}, obj{"volid": "gold:vm-100-disk-77", "content": "images", "vmid": 100}})
	return append(guStage(),
		pvAcrossStep("the task deletes the source", "admin", 200, "delete", true).tnBefore(pvMoveReady(pvFreely, pvEdges, noSSH, leaves("free", false), pvPatient(500*time.Millisecond))).tnBut(onlyReads, pvReadOnce),
		do("the task deletes a source of a datacenter", noSSH, leaves("apps", false), pvEdges).tnBut("body.details.targetVdc", pvEarly, "database", pvEarly, "proxmox", pvEarly),
		do("the number is in use again", noSSH, leaves("free", true)).tnBut(onlyReads, pvReadOnce),
		do("the leftovers cannot be removed", noSSH, leaves("free", false), guAnswers("PUT /pools/free", PVERefusal{500, "no"}, "GET /access/acl", PVERefusal{500, "no"}, "GET /nodes/pve1/qemu/100/firewall/rules", PVERefusal{500, "no"}, "GET /cluster/backup", PVERefusal{500, "no"})).tnBut(onlyReads, pvReadOnce),
		do("the task cannot delete the source", noSSH, pvStays(pvLeaver("lock", "migrate"))).tnBut(onlyReads, pvReadOnce),
		do("the source goes away with SSH", tnSQL(`UPDATE "Connection" SET "sshEnabled" = true`), leaves("free", false)).tnBut(onlyReads, pvReadOnce),
		do("the source has disks that may be of another", pvStays(pvLeaver()), shared, pvAt2("GET /cluster/resources", list{guGuest("qemu", 100, "pve2", "", "")})).tnBut(onlyReads, pvReadOnce+" "+pvSure),
		do("the source has disks that nobody else has", pvStays(pvLeaver()), shared, pvAt2("GET /cluster/resources", list{})).tnBut(onlyReads, pvReadOnce+" "+pvSure),
		do("the source stays locked", pvStays(pvLeaver("lock", "migrate")), func(_ testing.TB, s *Side) {
			s.SSH.ReplyWith(func(string) SSHReply { return SSHReply{Error: "no", Code: 1} })
			delete(s.SSH.answers, "qm unlock 100")
		}).tnBut(onlyReads, pvReadOnce),
		do("the source cannot be deleted", pvStays(pvLeaver(), "DELETE /nodes/pve1/qemu/100", PVERefusal{500, "no"})).tnBut(onlyReads, pvReadOnce+" "+pvSure),
		do("the copy fails", guAnswers("GET /nodes/pve1/tasks/"+pvCopy+"/status", obj{"status": "stopped", "exitstatus": "aborted"})).tnBut(onlyReads, pvReadOnce),
		do("the copy of a datacenter fails", guAnswers("GET /cluster/resources", list{guGuest("qemu", 100, "pve1", "apps", "")}, "GET /nodes/pve1/tasks/"+pvCopy+"/status", obj{"status": "stopped", "exitstatus": "aborted"})).tnBut("database.vdc_moves.added.0.bridge_map", pvEarly, "database.vdc_moves.added.0.storage_map", pvEarly, onlyReads, pvReadOnce),
		pvAcrossStep("the answer is lost", "admin", 500).tnBefore(pvAgain(pvFreely, pvLostCopy(nil))).tnBut("status", pvLookedUp, "body", pvLookedUp, "database", pvLookedUp, onlyReads, pvLookedUp),
		do("Proxmox starts no task", guAnswers("POST /nodes/pve1/qemu/100/remote_migrate", nil)),
	)
}

func pvAcrossFails() []Step {
	do := func(name string, status int, more ...any) Step { return pvAcrossStep(name, "admin", status, more...) }
	const start = "POST /nodes/pve1/qemu/100/remote_migrate"
	refuse := func(text string) func(testing.TB, *Side) { return guAnswers(start, PVERefusal{500, text}) }
	msp := tnSQL(`UPDATE tenants SET operating_model = 'msp' WHERE id = 'globex'`, `DELETE FROM vdcs`, `DELETE FROM storage_policies`,
		`WITH mine AS (DELETE FROM provider_connections WHERE connection_id = '{{conn}}') UPDATE "Connection" SET tenant_id = 'globex' WHERE id = '{{conn}}'`)
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		do("no target", 400, "targetConnectionId", nil).tnBefore(pvMoveReady(pvTokens, pvFreely)),
		do("a target that is a number", 400, "targetConnectionId", 5),
		do("no node", 400, "targetNode", ""),
		do("a malformed node", 400, "targetNode", "a/b"),
		do("no storage", 400, "targetStorage", nil),
		do("no bridge", 400, "targetBridge", nil),
		do("another node", 400, "targetNode", "pve9"),
		do("an unknown target", 500, "targetConnectionId", "nope"),
		tnRaw("a list", "admin", "POST", pvAcrossPath, "[]", 400),
		tnRaw("broken JSON", "admin", "POST", pvAcrossPath, "{", 400),
		do("another type", 400).pvAt(guConn+"/guests/other/pve1/100/remote-migrate"),
		do("a wrong number", 400).pvAt(guConn+"/guests/qemu/pve1/x/remote-migrate"),
		do("nodes that cannot be listed", 400).tnBefore(pvAt2("GET /nodes", PVERefusal{500, "no"})),
		do("a replication that is not gone", 409, "restore", pvCaptured).tnBefore(guAll(pvClusters, pvFreely, guAnswers("GET /cluster/replication", list{obj{"id": "100-0", "guest": 100, "target": "pve2"}}))),
		do("a target that is too old", 409, "targetNode", "pve3").tnBefore(guAll(guAnswers("GET /cluster/replication", list{}), pvAt2("GET /nodes", list{pveNode("pve2"), pveNode("pve3")}, "GET /nodes/pve3/apt/versions", list{obj{"Package": "qemu-server", "Version": "9.2.1"}}))),
		do("a certificate that is another", 400).tnBefore(pvAt2("GET /nodes/pve2/certificates/info", list{obj{"filename": "pveproxy-ssl.pem", "fingerprint": strings.TrimSuffix(strings.Repeat("AB:", 32), ":")}})),
		do("a cloud-init drive", 500).tnBefore(guAll(pvClusters, pvFreely, refuse("no export formats for 'x'"))),
		do("a token without rights", 500).tnBefore(refuse("permission denied - invalid PVE ticket")),
		do("a storage that is not found", 500).tnBefore(refuse("storage 'x' not found")),
		do("a copy that is refused", 500).tnBefore(refuse("no")),
		pvAcrossStep("as a visitor", "", 401),
		pvAcrossStep("without the permission", "nobody", 403),
		pvAcrossStep("with a grant on another connection", "elsewhere", 403),
		pvAcrossStep("with a grant on the guest only", "elsewhere", 403).tnBefore(pvProviderGrant("vm", "{{conn}}:pve1:qemu:100")),
		pvAcrossStep("as a tenant", "acme", 403),
		pvAcrossStep("with little", "acme-else", 403),
		pvAcrossStep("as another tenant", "other", 403),
		do("with a token that reads", 403).tnWith("reader"),
		do("with a token for one connection", 403).tnWith("narrow"),
		do("delete with a token that may not", 403, "delete", true).tnWith("mover").tnBefore(tnTokens("mover: vms:migrate")),
		do("with a token", 200).tnWith("mover").tnBefore(guAll(pvClusters, pvFreely, pvStays(pvLeaver()), pvPatient(500*time.Millisecond))).tnBut(onlyReads, pvReadOnce),
		pvAcrossStep("to a cluster of the provider", "other", 403).tnBefore(msp),
		pvAcrossStep("between its own clusters", "other", 200).tnBefore(guAll(pvClusters, pvFreely, pvStays(pvLeaver()), pvPatient(500*time.Millisecond),
			tnSQL(`WITH mine AS (DELETE FROM provider_connections WHERE connection_id = 'c-two') UPDATE "Connection" SET tenant_id = 'globex' WHERE id = 'c-two'`))).tnBut(onlyReads, pvReadOnce),
		do("while Proxmox is down", 400).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		do("without a database", 0).tnBefore(guHealthy).pvLost().tnBut("body.error", tnHidden),
	)
}
