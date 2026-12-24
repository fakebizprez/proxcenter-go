package harness

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	csCeph = csConn + "/ceph"
	csNode = csConn + "/nodes/pve1/ceph"
	csGiB  = 1 << 30

	csNoMon = "binary not installed: /usr/bin/ceph-mon\n"
)

func csOSD(id int, up, in bool, more obj) obj {
	o := obj{"id": id, "name": "osd." + strconv.Itoa(id), "type": "osd", "type_id": 0, "status": "up", "in": 1, "reweight": 1, "crush_weight": 0.5}
	if !up {
		o["status"] = "down"
	}
	if !in {
		o["in"], o["reweight"] = 0, 0
	}
	for k, v := range more {
		o[k] = v
	}
	return o
}

// csTree is the tree of the OSDs: 0 and 1 on pve1, where 1 is out and down, and
// 2 on pve2.
var csTree = obj{"flags": "sortbitwise,NOOUT , purged_snapdirs", "root": obj{"leaf": 0, "children": list{obj{
	"id": -1, "name": "default", "type": "root", "type_id": 11, "children": list{
		obj{"id": -3, "name": "pve1", "type": "host", "type_id": 1, "status": "up", "children": list{
			csOSD(1, false, false, obj{"host": "pve1", "device_class": "hdd", "osdtype": "bluestore"}),
			csOSD(0, true, true, obj{"host": "pve1", "device_class": "ssd", "osdtype": "bluestore", "blfsdev": "/dev/sdb", "dbdev": "", "waldev": " ", "kb_used": 1048576, "kb_avail": 2097152, "percent_used": 33.3, "commit_latency_ms": 2, "apply_latency_ms": 3, "pgs": 12, "ceph_version_short": "20.2.0"}),
		}},
		obj{"id": -5, "name": "PVE2.lab.test", "type": "host", "type_id": 1, "children": list{
			csOSD(2, true, true, obj{"bytes_used": 5 * csGiB, "total_space": 20 * csGiB, "num_pgs": 7, "version": "20.2.0", "class": "nvme", "crush_location": obj{"host": "pve2"}}),
		}},
	}}}}}

var csStatus = obj{
	"fsid": "0f1e2d3c", "public_network": "10.0.0.0/24",
	"health": obj{"status": "HEALTH_WARN", "checks": obj{
		"OSD_FLAGS": obj{"severity": "HEALTH_WARN", "summary": obj{"message": "flags set", "count": 3}, "detail": list{
			obj{"message": "host pve1 has flags noout,NoIn"}, obj{"message": "host pve2.lab.test has flags noout"}, obj{"message": "osd.2 has flags noup"}, obj{"message": "device class 'ssd' has flags noout"}, obj{"message": "something else"}, "host pve7 has flags noout"}},
		"MUTED": obj{"severity": "HEALTH_WARN", "muted": true, "summary": obj{"message": "quiet"}},
		"BARE":  obj{"muted": false},
	}},
	"quorum_names": list{"pve1", "pve2"},
	"monmap":       obj{"num_mons": 3, "fsid": "0f1e2d3c", "mons": list{obj{"name": "pve1", "addr": "10.0.0.11:6789/0"}, obj{"name": "pve2", "public_addr": "10.0.0.12:6789/0"}, obj{"name": "x"}}},
	"mgrmap":       obj{"active_name": "pve1", "active_addr": "10.0.0.11:6800", "standbys": list{obj{"name": "pve2.lab.test"}, "plain"}},
	"osdmap":       obj{"num_osds": 3, "num_up_osds": 2, "num_in_osds": 2},
	"pgmap": obj{"num_pgs": 65, "bytes_total": 300 * csGiB, "bytes_used": 90 * csGiB, "bytes_avail": 210 * csGiB, "data_bytes": 30 * csGiB, "read_bytes_sec": 1536, "write_bytes_sec": 5000000, "read_op_per_sec": 12, "write_op_per_sec": 30,
		"recovering_bytes_per_sec": 100, "recovering_objects_per_sec": 2, "degraded_objects": 5, "misplaced_objects": 6,
		"pgs_by_state": list{obj{"state_name": "active+clean", "count": 60}, obj{"state_name": "active+clean+scrubbing", "count": 3}, obj{"state_name": "active+undersized", "count": 2}}},
	"fsmap": obj{"filesystems": list{obj{"mdsmap": obj{"info": obj{"gid_1": obj{"name": "pve1", "state": "up:active", "addr": "10.0.0.11", "rank": 0}}}}, obj{}}, "standbys": list{obj{"name": "pve2", "addr": "10.0.0.12", "gid": 44}, obj{"name": "pve1"}}},
}

const csCrushMap = `# begin crush map
tunable choose_total_tries 50

device 0 osd.0 class ssd
device 1 osd.1

type 0 osd
type 1 host
type 11 root

host pve1 {
	id -3		# do not change
	id -4 class ssd
	alg straw2
	item osd.0 weight 0.5
	item osd.1 weight 0.5
	item osd.9 weight 0.5
}
root default {
	id -1
	item pve1 weight 1.0
}

rule replicated_rule {
	id 0
	type replicated
	step set_chooseleaf_tries 5
	step take default class ssd
	step chooseleaf firstn 0 type host
	step emit
}
rule ec {
	id 1
	type erasure
	step take default
	step choose indep -1 type osd
	step
	step emit
}
`

var csCephAnswers = map[string]any{
	"GET /nodes":                  list{pveNode("pve2"), pveNode("pve1"), pveNode("pve3"), obj{"node": "pve10", "status": "offline"}},
	"GET /cluster/status":         csClusterStatus("127.0.0.1"),
	"GET /cluster/ceph/metadata":  obj{"node": obj{"pve1": obj{"version": obj{"str": "20.2.0"}}, "pve2": obj{}, "pve10": obj{}}, "mon": obj{}},
	"GET /cluster/ceph/status":    csStatus,
	"GET /cluster/ceph/flags":     list{obj{"name": "noout", "value": true}, obj{"name": "noin", "value": 1}, obj{"name": "nodown", "value": false}, obj{"name": "pause", "value": "1"}},
	"GET /nodes/pve1/ceph/status": csStatus, "GET /nodes/pve2/ceph/status": csStatus,
	"GET /nodes/pve1/ceph/osd": csTree, "GET /nodes/pve2/ceph/osd": csTree,
	"GET /nodes/pve1/ceph/mon": list{obj{"name": "pve1", "host": "pve1", "addr": "10.0.0.11:6789/0", "rank": 0, "quorum": 1, "ceph_version_short": "20.2.0", "state": "running"},
		obj{"name": "pve2", "host": "pve2.lab.test", "addr": "10.0.0.12:6789/0", "rank": 1, "store_stats": obj{"bytes": 5}}, obj{"name": "pve10", "state": "stopped"}},
	"GET /nodes/pve1/ceph/mgr": list{obj{"name": "pve1", "host": "pve1", "ceph_version_short": "20.2.0", "addr": "10.0.0.11"}, obj{"name": "pve2", "version": "20.1.0"}, obj{"name": "pve3", "state": "stopped", "host": "pve3"}, obj{"name": "PVE10.lab.test"}},
	"GET /nodes/pve1/ceph/mds": list{obj{"name": "pve1", "host": "pve1", "addr": "10.0.0.11:6801/1", "state": "up:active", "rank": 0, "ceph_version_short": "20.2.0"}, obj{"name": "pve3", "addr": "10.0.0.13:6801/1"}},
	"GET /nodes/pve1/ceph/pool": list{
		obj{"pool": 1, "pool_name": ".mgr", "size": 3, "min_size": 2, "pg_num": 1, "crush_rule": 0, "crush_rule_name": "replicated_rule", "bytes_used": 1048576, "percent_used": 0.001, "type": "replicated", "pg_autoscale_mode": "on"},
		obj{"pool": 2, "pool_name": "vms", "size": 2, "min_size": 1, "pg_num": 32, "autoscale_status": obj{"pg_num_target": 64, "pg_num_ideal": 128, "pg_num_final": 128, "crush_root_id": -1}, "statistics": obj{"bytes_used": 7 * csGiB, "max_avail": 1234567890, "objects": 900}, "application_metadata": obj{"rbd": obj{}}},
		obj{"pool": 3, "name": "files_data"}, obj{"pool": 4}},
	"GET /nodes/pve1/ceph/rules":          list{obj{"rule_id": 0, "rule_name": "replicated_rule", "steps": list{obj{"op": "take", "item": -1, "item_name": "default"}, obj{"op": "chooseleaf_firstn", "num": 0, "type": "host"}, obj{}}}, obj{"name": "bare"}},
	"GET /nodes/pve1/ceph/fs":             list{obj{"name": "files", "data_pool": "files_data", "metadata_pool": "files_metadata"}},
	"GET /nodes/pve1/ceph/crush":          csCrushMap,
	"GET /nodes/pve1/ceph/cfg/raw":        "[global]\n\tfsid = 0f1e2d3c\n",
	"GET /nodes/pve1/ceph/cfg/db":         list{obj{"section": "mon", "name": "auth_allow_insecure_global_id_reclaim", "value": "false"}},
	"GET /nodes/pve1/ceph/releases":       list{obj{"release": "squid", "available": true}, obj{"release": "tentacle", "available": 1, "unsupported": true}, obj{"release": "reef", "available": true}},
	"GET /nodes/pve1/status":              obj{"rootfs": obj{"total": 100 * csGiB, "avail": 33 * csGiB}},
	"GET /nodes/pve2/status":              obj{"rootfs": obj{"total": 0}},
	"GET /nodes/pve1/syslog":              list{obj{"n": 1, "t": "Dec 14 pve1 ceph-osd[1]: started"}, obj{"n": 2, "t": "Dec 14 pve1 sshd[2]: closed"}, obj{"n": 3, "m": "about mon.pve1"}, obj{"n": 4}},
	"GET /nodes/pve3/version":             nil,
	"GET /nodes/pve2/version":             obj{"version": "9.0.1"},
	"GET /nodes/pve2/subscription":        obj{"status": "notfound"},
	"GET /nodes/pve3/ceph/status":         PVERefusal{500, csNoMon},
	"GET /nodes/pve3/ceph/osd":            PVERefusal{500, csNoMon},
	"GET /nodes/pve1/ceph/cmd-safety":     obj{"safe": true},
	"POST /nodes/pve1/ceph/pool":          ndTask("pve1", "cephcreatepool"),
	"PUT /nodes/pve1/ceph/pool/vms":       ndTask("pve1", "cephsetpool"),
	"DELETE /nodes/pve1/ceph/pool/vms":    ndTask("pve1", "cephdestroypool"),
	"POST /nodes/pve1/ceph/init":          nil,
	"POST /nodes/pve1/ceph/mon/pve1":      ndTask("pve1", "cephcreatemon"),
	"POST /nodes/pve1/ceph/mgr/pve1":      ndTask("pve1", "cephcreatemgr"),
	"POST /nodes/pve1/ceph/start":         ndTask("pve1", "srvstart"),
	"POST /nodes/pve1/ceph/stop":          ndTask("pve1", "srvstop"),
	"POST /nodes/pve1/ceph/restart":       ndTask("pve1", "srvrestart"),
	"POST /nodes/pve1/ceph/osd/0/in":      nil,
	"POST /nodes/pve1/ceph/osd/0/out":     nil,
	"POST /nodes/pve1/ceph/osd/0/scrub":   ndTask("pve1", "cephscrub"),
	"PUT /cluster/ceph/flags/noout":       nil,
	"GET /storage":                        list{obj{"storage": "vms", "type": "rbd"}, obj{"storage": "ct", "type": "rbd", "pool": "vms"}, obj{"storage": "other", "type": "rbd", "pool": "else"}, obj{"storage": "local", "type": "dir"}},
	"GET /nodes/pve1/storage/vms/content": list{},
	"GET /nodes/pve1/storage/ct/content":  list{obj{"volid": "ct:iso", "content": "iso"}},
	"GET /nodes/pve1/disks/list": list{
		obj{"devpath": "/dev/sdb", "size": 1000, "model": "Disk", "serial": "S1", "type": "ssd", "wearout": 98, "osdid": -1}, obj{"devpath": "/dev/sdc", "size": "2000", "used": "LVM", "osdid": -1, "wearout": "N/A"},
		obj{"devpath": "/dev/sdd", "osdid": 3}, obj{"devpath": "/dev/../x"}, obj{"devpath": "/dev/disk/by-id.x"}, obj{"devpath": "/dev/nvme0n1", "model": nil}, nil},
}

// csClusterStatus lists the nodes with one address for all.
func csClusterStatus(address string) list {
	node := func(name string, online any) obj {
		return obj{"type": "node", "name": name, "online": online, "ip": address, "id": "node/" + name}
	}
	return list{obj{"type": "cluster", "name": "lab", "quorate": 1}, node("pve2", 1), node("pve1", 1), node("pve3", true), node("pve10", 0)}
}

// csCephReady is the state the Ceph scenarios start in. The SSH stand-in is
// pve1, and its account may run every command.
func csCephReady(t testing.TB, s *Side) {
	csAnswers(csCephAnswers)(t, s)
	tnSQL(ndAddresses)(t, s)
	s.SSH.ReplyWith(csShell)
}

func csShell(command string) SSHReply {
	switch {
	case command == "hostname -s":
		return SSHReply{Output: "pve1\n"}
	case strings.Contains(command, "sudo -n -l"):
		return SSHReply{Output: "PXC_OK\n"}
	case strings.Contains(command, "pgrep"):
		return SSHReply{Output: "PXC_IDLE\n"}
	case strings.Contains(command, "nohup"):
		return SSHReply{Output: "PXC_STARTED\n"}
	case strings.Contains(command, "tail -n 200"):
		return SSHReply{Output: "PXC_NO_LOG\n"}
	case strings.Contains(command, "ok-to-stop"):
		return SSHReply{Output: `{"ok_to_stop":true,"osds":[0,1],"num_ok_pgs":12,"num_not_ok_pgs":0}`}
	}
	return SSHReply{Output: "done\n"}
}

// csShellBut answers the commands that hold a text in another way.
func csShellBut(pairs ...any) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		s.SSH.ReplyWith(func(command string) SSHReply {
			for i := 0; i < len(pairs); i += 2 {
				if strings.Contains(command, pairs[i].(string)) {
					return pairs[i+1].(SSHReply)
				}
			}
			return csShell(command)
		})
	}
}

// csTasks makes a node list one more task of a command, from the given read on.
func csTasks(from int, kind, id string) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		var mu sync.Mutex
		reads := 0
		task := func(start string) obj {
			return obj{"upid": "UPID:pve1:0001A2B3:0C4D5E6F:" + start + ":" + kind + ":" + id + ":root@pam:", "type": kind, "id": id, "node": "pve1"}
		}
		s.PVE.Answer("GET /nodes/pve1/tasks", PVEReply(func(url.Values) any {
			mu.Lock()
			defer mu.Unlock()
			reads++
			out := list{obj{"upid": "UPID:pve1:0:0:0:" + kind + ":other:root@pam:", "type": kind, "id": "other"}, task("6BCD1111")}
			if reads >= from {
				out = append(out, task("6BCD2222"))
			}
			return out
		}))
	}
}

// csOwnAddress is an address of this machine that is not a loopback, because
// ProxCenter asks no exporter on one.
func csOwnAddress(t testing.TB) string {
	all, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			return n.IP.String()
		}
	}
	t.Fatal("this machine has only a loopback address, and the exporter needs another")
	return ""
}

const csMetrics = `# HELP ceph_osd_op_r Client read operations
ceph_osd_op_r{ceph_daemon="osd.0"} 100
ceph_osd_op_w{ceph_daemon="osd.0"} 2.5e3
ceph_osd_op_r_out_bytes{ceph_daemon="osd.0"} 4096
ceph_osd_op_w_in_bytes{cluster="x",ceph_daemon="osd.0"} 8192 1765670400
ceph_osd_op_r{ceph_daemon="osd.1"} 1
ceph_osd_op_w{ceph_daemon="osd.2"} NaN
ceph_osd_op_latency{ceph_daemon="osd.0"} 5
`

// csExporter gives every node an exporter that answers as told.
func csExporter(answer http.HandlerFunc) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		address := csOwnAddress(t)
		l, err := net.Listen("tcp", net.JoinHostPort(address, "0"))
		if err != nil {
			t.Fatal(err)
		}
		server := &http.Server{Handler: answer}
		go func() { _ = server.Serve(l) }()
		t.Cleanup(func() { _ = server.Close() })
		_, port, _ := net.SplitHostPort(l.Addr().String())
		s.PVE.Answer("GET /cluster/status", csClusterStatus(address))
		tnSQL(`UPDATE "Connection" SET "cephExporterPort" = `+port+` WHERE id = '{{conn}}'`)(t, s)
	}
}

// csClosedPort points the exporters to a port where nothing listens.
func csClosedPort(t testing.TB, s *Side) {
	l, err := net.Listen("tcp", net.JoinHostPort(csOwnAddress(t), "0"))
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	_ = l.Close()
	tnSQL(`UPDATE "Connection" SET "cephExporterPort" = `+port+` WHERE id = '{{conn}}'`)(t, s)
}

// csWithout copies an object with other values. A nil value takes the key out.
func csWithout(o obj, pairs ...any) obj {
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
