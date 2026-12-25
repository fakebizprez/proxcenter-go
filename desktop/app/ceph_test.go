package app

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness"
)

const cephTask = "UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:cephtask:x:root@pam!harness:"

// followed answers what the window asks about a task of Ceph.
func followed(pve *servertest.Cluster, calls ...string) {
	pve.Answer("GET /nodes/pve1/tasks/"+cephTask+"/status", map[string]any{"status": "stopped", "exitstatus": "OK", "upid": cephTask, "node": "pve1", "type": "cephtask"})
	pve.Answer("GET /nodes/pve1/tasks/"+cephTask+"/log", []any{map[string]any{"n": 1, "t": "all went well"}})
	for _, call := range calls {
		pve.Answer(call, cephTask)
	}
}

func sentOnce(t *testing.T, pve *servertest.Cluster, want ...string) {
	t.Helper()
	calls := strings.Join(pve.Calls(), "\n")
	for _, w := range want {
		if strings.Count(calls, w) != 1 {
			t.Errorf("%s was sent %d times:\n%s", w, strings.Count(calls, w), calls)
		}
	}
}

func TestCephPage(t *testing.T) {
	w, _, pve, _ := ada(t)
	followed(pve, "DELETE /nodes/pve1/ceph/mon/pve1", "DELETE /nodes/pve1/ceph/mgr/pve1", "POST /nodes/pve1/ceph/mds/pve1", "POST /nodes/pve1/ceph/pool", "PUT /nodes/pve1/ceph/pool/vms",
		"DELETE /nodes/pve1/ceph/pool/vms", "POST /nodes/pve1/ceph/fs/cephfs", "DELETE /nodes/pve1/ceph/fs/files", "POST /nodes/pve1/ceph/osd/0/out")
	pve.Answer("GET /nodes/pve1/ceph/mon", []any{map[string]any{"name": "pve1", "host": "pve1", "state": "leader", "ceph_version_short": "19.2.3"}, map[string]any{"name": "pve2", "host": "pve2", "state": "peon"}})
	pve.Answer("GET /nodes/pve1/ceph/mgr", []any{map[string]any{"name": "pve1", "host": "pve1", "state": "stopped"}})
	pve.Answer("GET /nodes/pve1/ceph/mds", []any{})
	pve.Answer("GET /nodes/pve1/ceph/rules", []any{map[string]any{"rule_id": 0, "name": "replicated_rule"}})
	pve.Answer("GET /nodes/pve1/ceph/fs", []any{map[string]any{"name": "files", "metadata_pool": "files_metadata", "data_pool": "files_data"}})
	pve.Answer("PUT /cluster/ceph/flags/noscrub", nil)
	pve.Answer("PUT /cluster/ceph/flags/nobackfill", nil)
	w.click("Ceph")
	w.until("1 osds down", true)
	w.until("Flags set: nobackfill", true)
	w.click("All flags")
	w.until("Flags of Ceph", true)
	w.picture("ceph-flags")
	w.click("No checks of data (noscrub)")
	w.click("No data is copied to fill disks (nobackfill)")
	pve.Calls()
	w.click("Save")
	w.until("The flags are saved", true)
	sentOnce(t, pve, `flags/noscrub","query":{}`, `flags/nobackfill","query":{}`)

	// Ceph does not agree that a disk goes out, and the user insists.
	w.click("Disks")
	w.click("osd.0")
	w.click("Take out")
	w.until("3 PGs are at risk", true)
	w.click("Take it out")
	w.until("osd.0 is out", false)
	w.click("Do it all the same")
	w.picture("ceph-out")
	pve.Calls()
	w.click("Take it out")
	w.until("osd.0 is out", true)
	sentOnce(t, pve, "ceph/osd/0/out")

	w.click("Services")
	w.until("Metadata server", false)
	w.until("Monitor", true)
	w.picture("ceph-services")
	w.click("mon.pve1")
	w.click("Destroy")
	w.until("3 PGs are at risk", true)
	w.until("Do it all the same", false) // never for a monitor
	w.fill("Type its name to go on", "pve1")
	pve.Calls()
	w.click("Destroy it") // does nothing
	w.until("3 PGs are at risk", true)
	if calls := strings.Join(pve.Calls(), "\n"); strings.Contains(calls, "DELETE") {
		t.Errorf("a monitor went against the word of Ceph:\n%s", calls)
	}
	w.click("Cancel")
	pve.Answer("GET /nodes/pve1/ceph/cmd-safety", map[string]any{"safe": true})
	w.click("Destroy")
	w.until("Ceph agrees.", true)
	w.fill("Type its name to go on", "pve1")
	w.picture("ceph-destroy")
	pve.Calls()
	w.click("Destroy it")
	w.until("all went well", true)
	sentOnce(t, pve, `"method":"DELETE","path":"/api2/json/nodes/pve1/ceph/mon/pve1"`)
	w.click("Close")
	w.click("Add a service")
	w.click("Metadata server")
	w.until("A filesystem needs one.", true)
	w.picture("ceph-add-service")
	w.click("Add it")
	w.until("all went well", true)
	w.click("Close")

	w.click("Pools")
	w.click("Add a pool")
	w.until("Rule for places", true)
	w.fill("Name", "fast")
	w.overwrite("Copies needed to write", "1")
	w.fill("Share it will take, 0 to 1", "0,5")
	w.picture("ceph-pool")
	w.click("Save")
	w.until("Write with a single copy?", true)
	pve.Calls()
	w.click("Go on")
	w.until("all went well", true)
	sentOnce(t, pve, `"min_size":["1"]`, `"target_size_ratio":["0.5"]`, `"name":["fast"]`)
	w.click("Close")
	w.click("vms")
	w.click("Change")
	w.until("Change the pool “vms”", true)
	w.overwrite("Copies", "2")
	w.click("Save")
	w.until("all went well", true)
	w.click("Close")
	w.click("vms")
	w.click("Destroy")
	w.until("Guests of other clusters", true)
	w.fill("Type its name to go on", "vms")
	pve.Calls()
	w.click("Destroy it")
	w.until("all went well", true)
	sentOnce(t, pve, `"remove_storages":["1"]`)
	w.click("Close")

	w.click("Filesystems")
	w.until("files_metadata", true)
	w.picture("ceph-filesystems")
	w.click("Add a filesystem")
	w.until("It needs a metadata server.", true)
	w.click("Add it")
	w.until("all went well", true)
	w.click("Close")
	w.click("files")
	w.click("Destroy")
	w.until("Every file in it is lost", true)
	w.fill("Type its name to go on", "files")
	w.click("Destroy its pools too: files_metadata, files_data")
	pve.Calls()
	w.click("Destroy it")
	w.until("all went well", true)
	calls := strings.Join(pve.Calls(), "\n")
	if !strings.Contains(calls, `"remove-storages":["1"]`) || strings.Contains(calls, "remove-pools") {
		t.Errorf("sent\n%s", calls)
	}
	w.click("Close")
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}
}

// overSSH gives the cluster a node that takes commands.
func overSSH(t *testing.T, w *window, c *client.Client, cluster string, reply func(command string) string) *harness.SSH {
	t.Helper()
	node := harness.NewSSH(t)
	node.ReplyWith(func(command string) harness.SSHReply {
		if command == "hostname -s" {
			return harness.SSHReply{Output: "pve1\n"}
		}
		return harness.SSHReply{Output: reply(command)}
	})
	if _, err := client.Send[struct{}](t.Context(), c, http.MethodPatch, "/api/v1/connections/"+cluster, map[string]any{"sshEnabled": true, "sshUser": "root", "sshPort": node.Port, "sshAuthMethod": "password", "sshPassword": harness.SSHPassword}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.db.Exec(t.Context(), `INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "sshAddress", "sshPort", "updatedAt") SELECT 'mh-' || n, $1, n, '10.0.0.1', '127.0.0.1', $2, now() FROM unnest(ARRAY['pve1', 'pve2']) n
		ON CONFLICT ("connectionId", node) DO UPDATE SET "sshAddress" = excluded."sshAddress", "sshPort" = excluded."sshPort"`, cluster, node.Port); err != nil {
		t.Fatal(err)
	}
	_, _ = c.CephPlaces(t.Context(), cluster) // the node shows its key, which a person must confirm
	if err := c.ConfirmHostKey(t.Context(), "127.0.0.1:"+strconv.Itoa(node.Port), ssh.FingerprintSHA256(node.HostKey)); err != nil {
		t.Fatal(err)
	}
	return node
}

// A cluster without Ceph gets one: the packages, the start, and a disk. One is
// taken out of it again.
func TestCephSetup(t *testing.T) {
	w, c, pve, cluster := ada(t)
	var installed, launched atomic.Bool
	node := overSSH(t, w, c, cluster, func(command string) string {
		switch {
		case strings.Contains(command, "sudo -n -l"):
			return "PXC_OK\n"
		case strings.Contains(command, "pgrep"):
			return "PXC_IDLE\n"
		case strings.Contains(command, "nohup"):
			installed.Store(installed.Load() || strings.Contains(command, "install"))
			launched.Store(!strings.Contains(command, "install"))
			return "PXC_STARTED\n"
		case strings.Contains(command, "ceph-install"):
			return "Setting up ceph\ninstalled ceph 19.2 squid successfully!\nPXC_EXIT:0\n"
		}
		return "PXC_NO_LOG\n"
	})
	followed(pve, "POST /nodes/pve1/ceph/mon/pve1")
	ready, disks := pve.Data("GET /nodes/pve1/ceph/status"), pve.Data("GET /nodes/pve1/ceph/osd")
	pve.Answer("GET /nodes/pve2/ceph/status", harness.PVERefusal{Status: 500, Message: "binary not installed: /usr/bin/ceph-mon"})
	pve.Answer("GET /nodes/pve1/ceph/status", harness.PVEReply(func(url.Values) any {
		if installed.Load() {
			return harness.PVERefusal{Status: 500, Message: "pveceph configuration not initialized"}
		}
		return harness.PVERefusal{Status: 500, Message: "binary not installed: /usr/bin/ceph-mon"}
	}))
	pve.Answer("POST /nodes/pve1/ceph/init", nil)
	pve.Answer("GET /nodes/pve1/network", []any{map[string]any{"iface": "vmbr0", "cidr": "10.0.0.1/24", "type": "bridge"}, map[string]any{"iface": "eth1", "cidr": "10.1.0.1/24", "type": "eth"}})
	w.click("Ceph")
	w.until("This cluster has no Ceph yet.", true)
	w.until("10.0.0.0/24, 10.1.0.0/24", true)
	w.until("no packages", true)
	w.picture("ceph-none")
	w.click("pve1")
	w.click("Install packages")
	w.until("Where the packages come from", true)
	w.choose("Release", "squid")
	w.picture("ceph-install")
	node.Commands()
	w.click("Install")
	w.until("installed ceph 19.2 squid successfully!", true)
	w.until("It is done.", true)
	if sent := strings.Join(node.Commands(), "\n"); !strings.Contains(sent, "'squid'") && !strings.Contains(sent, "squid") || !strings.Contains(sent, "no-subscription") {
		t.Errorf("sent %s", sent)
	}
	w.picture("ceph-installed")
	w.click("Close")
	w.until("packages are there", true)
	w.click("Start Ceph here")
	w.until("Network for copies between disks", true)
	w.choose("Network for copies between disks", "10.1.0.0/24 on eth1")
	w.picture("ceph-start")
	pve.Calls()
	w.click("Start")
	w.until("all went well", true)
	sentOnce(t, pve, `"cluster-network":["10.1.0.0/24"]`, "ceph/mon/pve1")
	pve.Answer("GET /nodes/pve1/ceph/status", ready)
	w.click("Close")
	w.until("1 osds down", true)

	pve.Answer("GET /nodes/pve1/disks/list", []any{
		map[string]any{"devpath": "/dev/sda", "size": 1 << 40, "used": "LVM"},
		map[string]any{"devpath": "/dev/sdb", "size": 1 << 40, "model": "Spinner", "type": "hdd"},
		map[string]any{"devpath": "/dev/nvme1n1", "size": 1 << 38, "type": "nvme"}})
	pve.Answer("GET /nodes/pve1/tasks", harness.PVEReply(func(q url.Values) any {
		if !launched.Load() {
			return []any{}
		}
		about := map[string]string{"cephcreateosd": "sdb", "cephdestroyosd": "osd.1"}[q.Get("typefilter")]
		return []any{map[string]any{"upid": cephTask, "type": q.Get("typefilter"), "id": about}}
	}))
	w.click("Disks")
	w.click("Add a disk")
	w.until("/dev/sdb, 1 TB, Spinner", true)
	w.until("/dev/sda", false)
	w.click("More")
	w.choose("Its database on", "/dev/nvme1n1, 256 GB")
	w.fill("Size in GB", "60")
	w.picture("ceph-disk")
	w.fill("Type the name of the disk to go on", "sdb")
	node.Commands()
	w.click("Add it")
	w.until("all went well", true)
	if sent := strings.Join(node.Commands(), "\n"); !strings.Contains(sent, "osd") || !strings.Contains(sent, "/dev/sdb") || !strings.Contains(sent, "/dev/nvme1n1") || !strings.Contains(sent, "60") || strings.Contains(sent, "/dev/sda") {
		t.Errorf("sent %s", sent)
	}
	w.click("Close")

	// osd.1 is stopped already. It goes out, and then away.
	launched.Store(false)
	root := disks.(map[string]any)["root"].(map[string]any)["children"].([]any)[0].(map[string]any)["children"].([]any)[0].(map[string]any)
	root["children"].([]any)[1].(map[string]any)["in"] = 0
	pve.Answer("GET /nodes/pve1/ceph/osd", disks)
	pve.Answer("GET /nodes/pve1/ceph/cmd-safety", map[string]any{"safe": true})
	w.click("Storage")
	w.click("Ceph")
	w.until("1 osds down", true)
	w.click("Disks")
	w.click("osd.1")
	w.click("Destroy")
	w.until("Ceph agrees.", true)
	w.fill("Type its name to go on", "osd.1")
	w.picture("ceph-disk-destroy")
	node.Commands()
	w.click("Destroy it")
	w.until("all went well", true)
	if sent := strings.Join(node.Commands(), "\n"); strings.Count(sent, "nohup") != 1 || !strings.Contains(sent, "destroy") || !strings.Contains(sent, "--cleanup") {
		t.Errorf("sent %s", sent)
	}
	w.click("Close")
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}
}
