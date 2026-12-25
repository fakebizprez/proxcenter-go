package servertest

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/fakebizprez/proxcenter-go/harness"
)

// Cluster stands in for a Proxmox VE cluster, with consoles.
type Cluster struct {
	*harness.PVE
	URL string
	// Play is the other end of a console.
	Play func(context.Context, *websocket.Conn)

	shell *Shell
}

// Connection is the body that adds the cluster to a server.
func (c *Cluster) Connection() map[string]any {
	body := map[string]any{"name": "lab", "type": "pve", "baseUrl": c.URL, "insecureTLS": true, "apiToken": harness.PVEToken}
	if c.shell != nil {
		body["sshEnabled"], body["sshPort"], body["sshUser"], body["sshAuthMethod"], body["sshPassword"] = true, c.shell.Port, "root", "password", harness.SSHPassword
	}
	return body
}

// files are the discs and templates of the cluster.
var files = map[string]string{"iso": "local:iso/debian-13.iso", "vztmpl": "local:vztmpl/debian-13.tar.zst"}

// NewCluster starts a stand-in.
func NewCluster(t testing.TB) *Cluster {
	t.Helper()
	c := &Cluster{PVE: harness.NewPVE(t)}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if file := files[r.URL.Query().Get("content")]; file != "" && strings.HasSuffix(r.URL.Path, "/storage/local/content") {
			_, _ = fmt.Fprintf(w, `{"data":[{"volid":%q}]}`, file)
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/vncwebsocket") {
			c.ServeHTTP(w, r)
			return
		}
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true, Subprotocols: []string{"binary"}})
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		conn.SetReadLimit(-1)
		c.Play(r.Context(), conn)
	}))
	t.Cleanup(s.Close)
	c.URL = s.URL
	const vm = "/nodes/pve1/qemu/100"
	task := "UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:qmstart:100:root@pam!harness:"
	nightly := map[string]any{"id": "nightly", "enabled": 1, "schedule": "01:00", "storage": "local", "mode": "snapshot", "vmid": "100", "comment": "web only", "next-run": 1798160400, "prune-backups": map[string]any{"keep-last": "3", "keep-hourly": "1"}}
	rules := []any{
		map[string]any{"pos": 0, "type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "22", "source": "10.0.0.0/24", "comment": "office", "digest": "abc"},
		map[string]any{"pos": 1, "type": "in", "action": "DROP", "enable": 0, "macro": "HTTP", "digest": "abc"},
	}
	for call, answer := range map[string]any{
		"POST " + vm + "/status/shutdown":           task,
		"POST " + vm + "/vncproxy":                  map[string]any{"port": "5900", "ticket": "PVEVNC:6BCD1234::c2VjcmV0", "user": "root@pam!harness", "upid": task},
		"POST /nodes/pve1/termproxy":                map[string]any{"port": "5900", "ticket": "PVEVNC:6BCD1234::c2VjcmV0", "user": "root@pam!harness", "upid": task},
		"POST " + vm + "/config":                    task,
		"PUT " + vm + "/config":                     nil,
		"POST " + vm + "/migrate":                   task,
		"GET /nodes/pve2/lxc/200/status/current":    map[string]any{"status": "stopped", "vmid": 200},
		"GET /cluster/nextid":                       "101",
		"GET /nodes/pve1/network":                   []any{map[string]any{"iface": "eno1", "type": "eth"}, map[string]any{"iface": "vmbr0", "type": "bridge"}},
		"POST /nodes/pve1/qemu":                     task,
		"POST /nodes/pve1/lxc":                      task,
		"POST " + vm + "/clone":                     task,
		"DELETE /nodes/pve2/lxc/200":                task,
		"POST " + vm + "/snapshot":                  task,
		"POST /nodes/pve1/vzdump":                   task,
		"GET /nodes/pve1/storage/local/content":     []any{map[string]any{"volid": "local:backup/vzdump-qemu-100-2025_12_17-20_13_20.vma.zst", "vmid": 100, "ctime": 1766002400, "size": 3 << 30, "format": "vma.zst", "notes": "weekly", "protected": 1}},
		"POST " + vm + "/snapshot/before/rollback":  task,
		"DELETE " + vm + "/snapshot/before":         task,
		"GET " + vm + "/snapshot":                   []any{map[string]any{"name": "before", "description": "before the update\n", "snaptime": 1766000000, "vmstate": 1}, map[string]any{"name": "current", "parent": "before"}},
		"GET /nodes/pve1/tasks":                     []any{map[string]any{"upid": task, "type": "qmstart", "id": "100", "user": "root@pam", "node": "pve1", "starttime": 1766000000, "endtime": 1766000005, "status": "OK"}},
		"GET /nodes/pve1/tasks/" + task + "/status": map[string]any{"upid": task, "type": "qmstart", "id": "100", "user": "root@pam", "node": "pve1", "starttime": 1766000000, "status": "stopped", "exitstatus": "OK"},
		"GET /nodes/pve1/tasks/" + task + "/log":    []any{map[string]any{"n": 1, "t": "TASK OK"}},
		"GET /cluster/tasks":                        []any{map[string]any{"upid": task, "type": "qmstart", "id": "100", "user": "root@pam", "node": "pve1", "starttime": 1766000000}},
		"GET /cluster/backup":                       []any{nightly},
		"GET /cluster/backup/nightly":               nightly,
		"PUT /cluster/backup/nightly":               nil,
		"DELETE /cluster/backup/nightly":            nil,
		"POST /cluster/backup":                      nil,
		"GET /cluster/firewall/options":             map[string]any{"enable": 1, "digest": "opt"},
		"PUT /cluster/firewall/options":             nil,
		"GET /cluster/firewall/rules":               rules,
		"POST /cluster/firewall/rules":              nil,
		"PUT /cluster/firewall/rules/0":             nil,
		"PUT /cluster/firewall/rules/1":             nil,
		"DELETE /cluster/firewall/rules/1":          nil,
		"GET /cluster/firewall/groups":              []any{map[string]any{"group": "webservers"}},
		"GET " + vm + "/firewall/options":           map[string]any{"digest": "opt"},
		"PUT " + vm + "/firewall/options":           nil,
		"GET " + vm + "/firewall/rules":             []any{},
		"GET /nodes/pve1/apt/update":                []any{map[string]any{"Package": "pve-manager", "Title": "Proxmox VE", "OldVersion": "9.1.2", "Version": "9.1.4"}},
		"POST /nodes/pve1/apt/update":               task,
		"GET /nodes/pve1/disks/list":                []any{map[string]any{"devpath": "/dev/nvme0n1", "model": "Fast 1", "size": 1 << 40, "health": "PASSED", "wearout": 97, "type": "nvme", "used": "ZFS"}},
		"GET /nodes/pve1/time":                      map[string]any{"timezone": "Europe/Vienna", "localtime": 1766005200, "time": 1766001600},
		"GET /nodes/pve1/syslog":                    []any{map[string]any{"n": 1, "t": "first line"}, map[string]any{"n": 2, "t": "second line"}},
		"POST /nodes/pve1/status":                   nil,
		"GET /nodes/pve1/ceph/status": map[string]any{
			"health": map[string]any{"status": "HEALTH_WARN", "checks": map[string]any{"OSD_DOWN": map[string]any{"severity": "HEALTH_WARN", "summary": map[string]any{"message": "1 osds down"}}}},
			"pgmap":  map[string]any{"bytes_total": 3 << 40, "bytes_used": 1 << 40, "bytes_avail": 2 << 40, "data_bytes": 1 << 38, "num_pgs": 33},
			"osdmap": map[string]any{"num_osds": 2, "num_up_osds": 1, "num_in_osds": 2}, "quorum_names": []any{"pve1"}, "monmap": map[string]any{"num_mons": 1},
		},
		"GET /nodes/pve1/ceph/osd": map[string]any{"root": map[string]any{"children": []any{map[string]any{"id": -1, "type": "root", "name": "default", "children": []any{
			map[string]any{"id": -2, "type": "host", "name": "pve1", "children": []any{
				map[string]any{"id": 0, "type": "osd", "name": "osd.0", "host": "pve1", "status": "up", "in": 1, "device_class": "nvme"},
				map[string]any{"id": 1, "type": "osd", "name": "osd.1", "host": "pve1", "status": "down", "in": 1, "device_class": "nvme"},
			}},
		}}}}},
		"GET /nodes/pve1/ceph/pool": []any{map[string]any{"pool": 1, "pool_name": "vms", "size": 3, "min_size": 2, "pg_num": 32}},
		"GET /cluster/sdn/zones": []any{
			map[string]any{"zone": "office", "type": "vlan", "bridge": "vmbr0"},
			map[string]any{"zone": "lab", "type": "simple", "state": "new", "pending": map[string]any{"type": "simple", "dhcp": "dnsmasq", "ipam": "pve"}},
		},
		"GET /cluster/sdn/vnets": []any{
			map[string]any{"vnet": "staff", "zone": "office", "alias": "Old name", "tag": 20, "state": "changed", "pending": map[string]any{"alias": "Staff", "vlanaware": "deleted"}, "vlanaware": 1},
		},
		"GET /cluster/sdn/vnets/staff/subnets":                        []any{map[string]any{"subnet": "office-10.20.0.0-24", "cidr": "10.20.0.0/24", "gateway": "10.20.0.1", "snat": 1, "dhcp-range": []any{map[string]any{"start-address": "10.20.0.100", "end-address": "10.20.0.200"}}}},
		"GET /cluster/sdn/zones/office":                               map[string]any{"zone": "office", "type": "vlan", "bridge": "vmbr0"},
		"GET /cluster/sdn/vnets/staff":                                map[string]any{"vnet": "staff", "zone": "office", "tag": 20},
		"GET /cluster/sdn/vnets/staff/subnets/office-10.20.0.0-24":    map[string]any{"cidr": "10.20.0.0/24"},
		"POST /cluster/sdn/zones":                                     nil,
		"PUT /cluster/sdn/zones/office":                               nil,
		"DELETE /cluster/sdn/zones/office":                            nil,
		"POST /cluster/sdn/vnets":                                     nil,
		"PUT /cluster/sdn/vnets/staff":                                nil,
		"DELETE /cluster/sdn/vnets/staff":                             nil,
		"POST /cluster/sdn/vnets/staff/subnets":                       nil,
		"PUT /cluster/sdn/vnets/staff/subnets/office-10.20.0.0-24":    nil,
		"DELETE /cluster/sdn/vnets/staff/subnets/office-10.20.0.0-24": nil,
		"PUT /cluster/sdn":                                            task,
		"GET /cluster/ceph/flags":                                     []any{map[string]any{"name": "noout", "value": 0}, map[string]any{"name": "nobackfill", "value": 1}},
		"PUT /cluster/ceph/flags/noout":                               nil,
		"GET /nodes/pve1/ceph/cmd-safety":                             map[string]any{"safe": false, "status": "3 PGs are at risk"},
		"POST /nodes/pve1/ceph/osd/0/scrub":                           task,
		"POST /nodes/pve1/ceph/start":                                 task,
		"GET /storage":                                                []any{map[string]any{"storage": "local", "type": "dir", "content": "iso,vztmpl,backup,images,rootdir"}},
	} {
		c.Answer(call, answer)
	}
	return c
}
