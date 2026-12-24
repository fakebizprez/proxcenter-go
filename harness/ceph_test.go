package harness

import (
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"
)

func init() {
	scenarios["ceph-overview"] = csOverview()
	scenarios["ceph-status"] = csStatusReads()
	scenarios["ceph-exporter"] = csExporterReads()
	scenarios["ceph-pools"] = csPools()
	scenarios["ceph-init"] = csInit()
	scenarios["ceph-flags"] = csFlags()
	scenarios["ceph-node"] = csNodeReads()
	scenarios["ceph-services"] = csServices()
	scenarios["ceph-osds"] = csOSDs()
	scenarios["ceph-osd-create"] = csOSDCreate()
	scenarios["ceph-osd-destroy"] = csOSDDestroy()
	scenarios["ceph-install"] = csInstall()
	scenarios["ceph-node-grants"] = csNodeGrants()
	scenarios["ceph-owners"] = csOwners()
	scenarios["ceph-access"], scenarios["ceph-access-writes"] = csCephAccess()
}

func csOverview() []Step {
	read := func(name string, status int, befores ...func(testing.TB, *Side)) Step {
		return tnGet(name, "admin", csCeph, status).tnBefore(ndDo(append([]func(testing.TB, *Side){csCephReady}, befores...)...))
	}
	with := func(name string, call string, data any, status int) Step {
		return read(name, status, tnAnswer(call, data))
	}
	const n = "GET /nodes/pve1/ceph/"
	return append(ndStage(),
		read("overview", 200),
		with("no node", "GET /nodes", list{}, 404),
		with("nodes in an odd form", "GET /nodes", obj{"a": 1}, 404),
		with("nodes that are refused", "GET /nodes", PVERefusal{403, "Permission check failed"}, 500),
		with("nodes that name a missing program", "GET /nodes", PVERefusal{500, "x not installed"}, 404),
		with("one node that is off", "GET /nodes", list{obj{"node": "pve1", "status": "offline"}}, 200),
		read("no versions", 200, tnSilent("GET /cluster/ceph/metadata")),
		with("the first node is only a client", "GET /cluster/ceph/metadata", obj{"node": obj{"pve3": obj{}, "pve1": obj{}}}, 200),
		read("a node that lost its monitor", 200, tnAnswer("GET /nodes/pve1/ceph/status", PVERefusal{500, csNoMon})),
		read("no node has a monitor", 404, tnAnswer("GET /nodes/pve1/ceph/status", PVERefusal{500, csNoMon}), tnAnswer("GET /nodes/pve2/ceph/status", PVERefusal{500, "pveceph configuration not initialized - missing '/etc/pve/ceph.conf'"})),
		with("no status", n+"status", PVERefusal{500, "timeout"}, 404),
		with("an empty status", n+"status", nil, 404),
		with("a bare status", n+"status", obj{"health": obj{}, "x": 1}, 200),
		read("only the status", 200, tnSilent(n+"osd", n+"mon", n+"mgr", n+"mds", n+"pool", n+"rules", n+"fs")),
		with("a status in the old form", n+"status", obj{"osdmap": obj{"osdmap": obj{"num_osds": 4, "num_up_osds": 4, "num_in_osds": 3}}, "health": obj{"status": "HEALTH_OK", "checks": obj{"A": obj{"severity": "HEALTH_ERR"}}}, "pgmap": obj{"bytes_total": 500, "bytes_used": 100, "bytes_avail": 400}, "quorum_names": list{"pve2"}}, 200),
		with("a full cluster", n+"status", obj{"health": obj{"status": "HEALTH_ERR"}, "pgmap": obj{"bytes_total": 500, "bytes_used": 500, "data_bytes": 0, "read_bytes_sec": 1, "write_bytes_sec": 1099511627776}}, 200),
		with("OSDs as a list", n+"osd", list{obj{"id": 5, "status": "UP", "in": true, "crush_location": obj{"host": "pve2"}}, obj{"id": 4, "up": "1", "reweight": 0.8, "name": "four"}, obj{"name": "no id"}}, 200),
		with("OSDs as a list of trees", n+"osd", list{obj{"id": -1, "name": "default", "children": list{obj{"id": 6, "status": "destroyed"}, obj{"id": -2, "name": "h", "status": "up", "children": list{obj{"id": 3, "type": "osd"}}}}}}, 200),
		with("OSDs below a root in a list", n+"osd", list{obj{"root": obj{"children": list{obj{"id": 7, "type": "osd", "bytes_used": "5", "total_space": 10}}}}}, 200),
		with("OSDs in an odd form", n+"osd", "no", 200),
		with("managers that all stopped", n+"mgr", list{obj{"name": "pve1", "state": "STOPPED"}, obj{"name": "pve2", "state": "stopped", "host": " "}}, 200),
		with("two managers with one short name", n+"mgr", list{obj{"name": "pve2.a", "version": "1"}, obj{"name": "pve2.b", "version": "2"}, obj{"name": "pve1.x", "version": "3"}, obj{}}, 200),
		read("a monitor on a node that is off", 200, tnAnswer(n+"mon", list{obj{"name": "a", "host": "pve10"}, obj{"name": "b", "host": "elsewhere", "addr": "10.1.1.1:3300"}, obj{"name": "PVE1.lab.test"}, obj{"rank": 4}})),
		read("Proxmox is down", 500, breakPVE(Down)).tnBut("proxmox", tnRepeated),
		read("Proxmox refuses the token", 500, breakPVE(Unauthorized)).tnBefore(breakPVE(Unauthorized)),
		tnGet("unknown connection", "admin", "/api/v1/connections/nope/ceph", 500).tnBefore(breakPVE(Healthy)),
		tnLost("without a database", "admin", csCeph).tnBut("body.error", tnHidden),
	)
}

func csStatusReads() []Step {
	read := func(name, path string, status int, befores ...func(testing.TB, *Side)) Step {
		return tnGet(name, "admin", csCeph+path, status).tnBefore(ndDo(append([]func(testing.TB, *Side){csCephReady}, befores...)...))
	}
	silent := PVERefusal{500, csNoMon}
	const (
		status = "GET /nodes/pve1/ceph/status"
		live   = "GET /cluster/ceph/status"
		crush  = "GET /nodes/pve1/ceph/crush"
		log    = "GET /nodes/pve1/ceph/log"
	)
	odd := tnAnswer("GET /nodes", list{})
	return append(ndStage(),
		read("status", "/status", 200),
		read("status without nodes", "/status", 404, odd),
		read("status of a cluster without Ceph", "/status", 200, tnAnswer(status, silent), tnAnswer("GET /nodes/pve2/ceph/status", silent)),
		read("status that is refused", "/status", 500, tnAnswer(status, PVERefusal{403, "Permission check failed"})),
		read("status that does not exist", "/status", 200, tnAnswer(status, PVERefusal{404, "not found here"})),
		read("status without the other lists", "/status", 200, tnSilent("GET /nodes/pve1/ceph/osd", "GET /nodes/pve1/ceph/mds")),
		read("status with metadata servers by rank", "/status", 200, tnAnswer(status, obj{"version": "20", "fsmap": obj{"by_rank": list{obj{"name": "a"}, obj{"name": "b", "status": "up:standby"}}}, "health": obj{"checks": obj{"X": obj{"message": "short", "detail": "no"}}}})),
		read("status with a version of its own", "/status", 200, tnAnswer(status, obj{"versions": obj{"overall": obj{"version": "20.2"}}, "osdmap": obj{"osdmap": obj{"num_osds": 1}}, "fsmap": obj{}})),
		read("status that is empty", "/status", 200, tnAnswer(status, nil)),
		read("live", "/live", 200),
		read("live with odd values", "/live", 200, tnAnswer(live, obj{"health": "x", "pgmap": obj{"num_pgs": "5", "pgs_by_state": list{"a", obj{"count": 2}}}, "osdmap": obj{"osdmap": obj{"num_osds": 9}}})),
		read("live and empty", "/live", 200, tnAnswer(live, nil)),
		read("live without Ceph", "/live", 404, tnAnswer(live, silent)),
		read("live on an older Proxmox", "/live", 404, tnAnswer(live, PVERefusal{501, "Method not implemented"})),
		read("live that fails", "/live", 500, tnAnswer(live, PVERefusal{500, "got timeout"})),
		read("live while Proxmox is down", "/live", 500, breakPVE(Down)).tnBut("proxmox", tnRepeated),
		read("CRUSH map", "/crush", 200, breakPVE(Healthy)),
		read("CRUSH map on the second node", "/crush", 200, tnAnswer(crush, silent), tnAnswer("GET /nodes/pve2/ceph/crush", "device 0 osd.0\nrule x {\n")),
		read("CRUSH map without Ceph", "/crush", 404, tnAnswer(crush, silent), tnAnswer("GET /nodes/pve2/ceph/crush", silent)),
		read("CRUSH map in an odd form", "/crush", 200, tnAnswer(crush, obj{"a": 1})),
		read("CRUSH map without a node", "/crush", 404, tnAnswer("GET /cluster/status", list{obj{"type": "node", "name": "pve1", "online": 0}})),
		read("CRUSH map without the status", "/crush", 500, tnAnswer("GET /cluster/status", PVERefusal{500, "no"})),
		read("log", "/log", 200, tnAnswer(log, csLines)),
		read("log of a node", "/log?node=pve1", 200, tnAnswer(log, csLines)),
		read("log of a node without a monitor", "/log?node=pve3", 500, tnAnswer("GET /nodes/pve3/ceph/log", silent)),
		read("log of a wrong node", "/log?node=..", 400),
		read("log of no name", "/log?node=", 400),
		read("log on the second node", "/log", 200, tnAnswer(log, silent), tnAnswer("GET /nodes/pve2/ceph/log", csLines)),
		read("log without monitors", "/log", 200, tnAnswer("GET /nodes/pve1/ceph/mon", PVERefusal{500, "no"}), tnAnswer(log, csLines)),
		read("log while every node is off", "/log", 200, tnAnswer("GET /nodes", list{obj{"node": "pve1", "status": "offline"}}), tnAnswer(log, csLines)),
		read("log without nodes", "/log", 503, odd),
		read("log that is empty", "/log", 200, tnAnswer(log, nil)),
		tnLost("status without a database", "admin", csCeph+"/status").tnBut("body.error", tnHidden),
		tnLost("live without a database", "admin", csCeph+"/live").tnBut("body.error", tnHidden),
		tnLost("CRUSH map without a database", "admin", csCeph+"/crush").tnBut("body.error", tnHidden),
		tnLost("log without a database", "admin", csCeph+"/log").tnBut("body.error", tnHidden),
		tnGet("live on an unknown connection", "admin", "/api/v1/connections/nope/ceph/live", 404),
		tnGet("CRUSH map on an unknown connection", "admin", "/api/v1/connections/nope/ceph/crush", 404),
		tnGet("status on an unknown connection", "admin", "/api/v1/connections/nope/ceph/status", 500),
		tnGet("log on an unknown connection", "admin", "/api/v1/connections/nope/ceph/log", 500),
	)
}

// csLines is the log of Ceph, of which Proxmox says that it has 1200 lines.
var csLines = PVEPage{1200, list{
	obj{"n": 1, "t": "2026-12-14T00:00:01.123456+0000 mgr.pve1 (mgr.1) 42 : cluster [DBG] pgmap v1: 65 pgs"},
	obj{"n": 2, "t": "2026-12-14T00:00:02.123456+0000 mon.pve1 (mon.0) 43 : cluster [WRN] Health check failed"},
	obj{"n": 3, "t": "a line of its own"},
}}

func csExporterReads() []Step {
	const all, one = csCeph + "/exporter", csNode + "/exporter"
	text := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) }
	}
	works := csExporter(text(csMetrics))
	get := func(name, path string, status int) Step { return tnGet(name, "admin", path, status) }
	return append(ndStage(),
		get("one OSD", one+"?osd=0", 200).tnBefore(ndDo(csCephReady, works)),
		get("an OSD that is not exported", one+"?osd=7", 404),
		get("an OSD with part of the counters", one+"?osd=1", 404),
		get("a wrong OSD", one+"?osd=x", 400),
		get("no OSD", one, 400),
		get("another node", csConn+"/nodes/nope/ceph/exporter?osd=0", 404),
		get("a wrong node", csConn+"/nodes/a%20b/ceph/exporter?osd=0", 400),
		get("two nodes", all+"?nodes=pve1,%20pve2,,pve1", 200),
		get("no node", all, 400),
		get("too many nodes", all+"?nodes=a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u", 400),
		get("a wrong name", all+"?nodes=pve1,-x", 400),
		get("an unknown node", all+"?nodes=pve1,nope", 404),
		get("an exporter that fails", all+"?nodes=pve1", 200).tnBefore(csExporter(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", 500) })),
		get("an exporter that sends elsewhere", one+"?osd=0", 503).tnBefore(csExporter(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/other", http.StatusFound) })),
		get("an exporter that says too much", one+"?osd=0", 503).tnBefore(csExporter(func(w http.ResponseWriter, _ *http.Request) {
			for range 6 << 10 {
				if _, err := w.Write(make([]byte, 1<<10)); err != nil {
					return
				}
			}
		})),
		get("an exporter that hangs", one+"?osd=0", 503).tnBefore(csExporter(func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(6 * time.Second):
			}
		})),
		get("an exporter that is empty", all+"?nodes=pve2", 200).tnBefore(csExporter(text(""))),
		get("no exporter", all+"?nodes=pve1,pve2", 200).tnBefore(csClosedPort),
		get("no exporter for one OSD", one+"?osd=0", 503),
		get("an unknown connection", "/api/v1/connections/nope/ceph/exporter?nodes=pve1", 404),
		get("an unknown connection of a node", "/api/v1/connections/nope/nodes/pve1/ceph/exporter?osd=0", 404),
		get("addresses nobody may ask", "/api/v1/connections/c-local/ceph/exporter?nodes=pve1", 404).tnBefore(tnBoth(tnAnswer("GET /cluster/status", csClusterStatus("127.0.0.1")), tnSQL(`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt")
			SELECT 'c-local', 'local', type, "baseUrl", "insecureTLS", "apiTokenEnc", now() FROM "Connection" WHERE id = '{{conn}}' RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`))),
		tnLost("without a database", "admin", all+"?nodes=pve1").tnBut("body.error", tnHidden),
	)
}

func csPools() []Step {
	const pools, vms = csCeph + "/pools", csCeph + "/pools/vms"
	good := obj{"name": "vms", "size": 3, "minSize": 2}
	post := func(name string, body any, status int) Step {
		return tnSend(name, "admin", "POST", pools, body, status)
	}
	put := func(name string, body any, status int) Step { return tnSend(name, "admin", "PUT", vms, body, status) }
	del := func(name, query string, status int) Step {
		return tnSend(name, "admin", "DELETE", vms+query, nil, status)
	}
	ready := func(befores ...func(testing.TB, *Side)) func(testing.TB, *Side) {
		return ndDo(append([]func(testing.TB, *Side){csCephReady}, befores...)...)
	}
	full := PVERefusal{500, "pool 'vms' already exists\n"}
	content := func(storage string, data any) func(testing.TB, *Side) {
		return tnAnswer("GET /nodes/pve1/storage/"+storage+"/content", data)
	}
	return append(ndStage(),
		post("create", good, 200).tnBefore(ready()),
		post("create with everything", csWithout(good, "size", "2", "minSize", 1, "allowSingleCopy", true, "crushRule", "replicated_rule", "autoscale", "warn", "targetRatio", "0.50", "application", "cephfs", "addStorage", false), 200),
		post("create with a target size", csWithout(good, "targetSizeGiB", 100, "autoscale", "off", "application", "rgw"), 200),
		post("a wrong name", csWithout(good, "name", "-x"), 400),
		post("no name", obj{}, 400),
		post("a wrong application", csWithout(good, "application", "x"), 400),
		post("a wrong size", csWithout(good, "size", 8), 400),
		post("a size that is not whole", csWithout(good, "size", 2.5), 400),
		post("a least size above the size", csWithout(good, "minSize", 4), 400),
		post("a single copy", csWithout(good, "minSize", 1), 400),
		post("a wrong mode", csWithout(good, "autoscale", "x"), 400),
		post("a wrong rule", csWithout(good, "crushRule", "a b"), 400),
		post("two targets", csWithout(good, "targetRatio", 0.5, "targetSizeGiB", 1), 400),
		post("a wrong ratio", csWithout(good, "targetRatio", 1.5), 400),
		post("a wrong target size", csWithout(good, "targetSizeGiB", 1.5), 400),
		tnRaw("broken JSON", "admin", "POST", pools, "{", 400),
		tnRaw("a null body", "admin", "POST", pools, "null", 400),
		post("Proxmox refuses", good, 500).tnBefore(ready(tnAnswer("POST /nodes/pve1/ceph/pool", full))),
		post("the first node has no monitor", good, 200).tnBefore(ready(tnAnswer("POST /nodes/pve1/ceph/pool", PVERefusal{500, csNoMon}), tnAnswer("POST /nodes/pve2/ceph/pool", "UPID:two"))),
		post("no node has a monitor", good, 500).tnBefore(ready(tnAnswer("POST /nodes/pve1/ceph/pool", PVERefusal{500, csNoMon}), tnAnswer("POST /nodes/pve2/ceph/pool", PVERefusal{500, csNoMon}))),
		post("every node is off", good, 503).tnBefore(ready(tnAnswer("GET /cluster/status", list{}))),
		post("Proxmox is down", good, 503).tnBefore(ready(breakPVE(Down))).tnBut("proxmox", tnRepeated),
		tnSend("an unknown connection", "admin", "POST", "/api/v1/connections/nope/ceph/pools", good, 404).tnBefore(ready(breakPVE(Healthy))),

		put("change", obj{"size": 2, "minSize": 2, "targetRatio": 0}, 200),
		put("change to a wrong size", obj{"size": 0, "minSize": 2}, 400),
		put("change without a body", nil, 400),
		tnSend("change a wrong pool", "admin", "PUT", pools+"/a%2Fb", obj{"size": 2, "minSize": 2}, 400),
		put("a change that is refused", obj{"size": 2, "minSize": 2}, 500).tnBefore(tnAnswer("PUT /nodes/pve1/ceph/pool/vms", PVERefusal{400, "Parameter verification failed."})),
		put("change while every node is off", obj{"size": 2, "minSize": 2}, 503).tnBefore(ready(tnAnswer("GET /cluster/status", nil))),

		del("delete", "", 200).tnBefore(ready()),
		del("delete with its storages", "?removeStorages=1", 200),
		del("delete with another value", "?removeStorages=true&force=1", 200),
		del("disks of guests", "", 409).tnBefore(ready(content("vms", list{obj{"volid": "vms:vm-100-disk-0", "content": "images"}, obj{"volid": "vms:iso", "content": "iso"}, nil}), content("ct", list{obj{"volid": "ct:subvol-101-disk-0", "content": "rootdir"}}))),
		del("a storage nobody can read", "", 409).tnBefore(ready(content("vms", PVERefusal{500, "rbd error"}))),
		del("disks and a storage nobody can read", "", 409).tnBefore(ready(content("vms", PVERefusal{500, "rbd error"}), content("ct", list{obj{"volid": "ct:base-1-disk-0", "content": "images"}}))),
		del("the storages cannot be read", "", 500).tnBefore(ready(tnAnswer("GET /storage", PVERefusal{403, "Permission check failed"}))),
		del("the content is not a list", "", 200).tnBefore(ready(content("vms", obj{}))),
		tnSend("a pool without storages", "admin", "DELETE", pools+"/else", nil, 200).tnBefore(ready(tnAnswer("GET /nodes/pve1/storage/other/content", list{}), tnAnswer("DELETE /nodes/pve1/ceph/pool/else", ndTask("pve1", "cephdestroypool")))),
		del("a deletion that is refused", "", 500).tnBefore(ready(tnAnswer("DELETE /nodes/pve1/ceph/pool/vms", PVERefusal{500, "it is used"}))),
		del("delete on the second node", "", 200).tnBefore(ready(tnAnswer("DELETE /nodes/pve1/ceph/pool/vms", PVERefusal{500, csNoMon}), tnAnswer("DELETE /nodes/pve2/ceph/pool/vms", "UPID:two"))),
		del("delete while every node is off", "", 503).tnBefore(ready(tnAnswer("GET /cluster/status", list{obj{"type": "cluster"}}))),
		tnSend("delete a wrong pool", "admin", "DELETE", pools+"/%2e%2e%2fx", nil, 400),
		tnSend("delete on an unknown connection", "admin", "DELETE", "/api/v1/connections/nope/ceph/pools/vms", nil, 404),
		Step{Name: "delete without a database", As: "admin", Method: "DELETE", Path: vms, NoDatabase: true}.tnBefore(ready()).tnBut("body.error", tnHidden),
	)
}

func csInit() []Step {
	const path = csCeph + "/init"
	good := obj{"node": "pve1", "network": "10.0.0.0/24", "size": 3, "minSize": 2}
	post := func(name string, body any, status int) Step { return tnSend(name, "admin", "POST", path, body, status) }
	ready := func(befores ...func(testing.TB, *Side)) func(testing.TB, *Side) {
		return ndDo(append([]func(testing.TB, *Side){csCephReady, tnSQL(`UPDATE "Connection" SET "hasCeph" = false`)}, befores...)...)
	}
	preflight := func(name string, status int, befores ...func(testing.TB, *Side)) Step {
		return tnGet(name, "admin", csCeph+"/preflight", status).tnBefore(ready(befores...))
	}
	stale := func(times int) func(testing.TB, *Side) {
		return func(_ testing.TB, s *Side) {
			var mu sync.Mutex
			s.PVE.Answer("POST /nodes/pve1/ceph/mon/pve1", PVEReply(func(url.Values) any {
				mu.Lock()
				defer mu.Unlock()
				if times--; times >= 0 {
					return PVERefusal{500, "Could not connect to ceph cluster despite configured monitors\n"}
				}
				return ndTask("pve1", "cephcreatemon")
			}))
		}
	}
	return append(ndStage(),
		post("start Ceph", good, 200).tnBefore(ready()),
		post("start Ceph with a second network", csWithout(good, "clusterNetwork", "fd00::/64", "minSize", 1, "allowSingleCopy", true), 200).tnBefore(ready()),
		post("start Ceph while old monitors are listed", good, 200).tnBefore(ready(stale(1))),
		post("a wrong node", csWithout(good, "node", "pve1.lab"), 400).tnBefore(ready()),
		post("an unknown node", csWithout(good, "node", "nope"), 404),
		post("a wrong network", csWithout(good, "network", "10.0.0.0"), 400),
		post("a wrong second network", csWithout(good, "clusterNetwork", "10.0.0.0/33"), 400),
		post("a wrong size", csWithout(good, "size", "3"), 400),
		post("a wrong least size", csWithout(good, "minSize", 4), 400),
		post("a single copy", csWithout(good, "minSize", 1), 400),
		tnRaw("broken JSON", "admin", "POST", path, "{", 400),
		post("Proxmox refuses", good, 500).tnBefore(ready(tnAnswer("POST /nodes/pve1/ceph/init", PVERefusal{500, "already initialized"}))),
		post("the monitor fails", good, 500).tnBefore(ready(tnAnswer("POST /nodes/pve1/ceph/mon/pve1", PVERefusal{500, "no address in the network"}))),
		post("Proxmox is down", good, 500).tnBefore(ready(breakPVE(Down))).tnBut("proxmox", tnRepeated),
		tnSend("an unknown connection", "admin", "POST", "/api/v1/connections/nope/ceph/init", good, 404).tnBefore(breakPVE(Healthy)),
		Step{Name: "without a database", As: "admin", Method: "POST", Path: path, JSON: good, NoDatabase: true}.tnBut("body.error", tnHidden),

		preflight("look before", 200),
		preflight("look at nodes in every state", 200, tnAnswer("GET /nodes/pve2/ceph/status", PVERefusal{500, "pveceph configuration not initialized - missing '/etc/pve/ceph.conf'"}), tnAnswer("GET /nodes/pve1/ceph/status", PVERefusal{500, "got timeout"}),
			tnAnswer("GET /nodes/pve1/ceph/releases", nil), tnAnswer("GET /nodes/pve2/ceph/releases", list{obj{"release": "reef", "available": 1}}), csShellBut("sudo -n -l", SSHReply{Output: "PXC_NO\n"})),
		preflight("look while SSH fails", 200, csShellBut("sudo -n -l", SSHReply{Error: "no", Code: 1})),
		preflight("look without SSH", 200, tnSQL(`UPDATE "Connection" SET "sshEnabled" = false WHERE id = '{{conn}}'`)),
		preflight("look while every node is off", 200, tnAnswer("GET /cluster/status", list{obj{"type": "node", "name": "pve1", "online": 0}, obj{"type": "node", "name": "pve2", "ip": "10.0.0.12"}, obj{"type": "node"}})),
		preflight("look without a status", 500, tnAnswer("GET /cluster/status", PVERefusal{403, "Permission check failed"})),
		tnGet("look at an unknown connection", "admin", "/api/v1/connections/nope/ceph/preflight", 404),
		tnLost("look without a database", "admin", csCeph+"/preflight").tnBut("body.error", tnHidden),
	)
}

func csFlags() []Step {
	const path, noout = csCeph + "/flags", csNode + "/noout"
	set := func(name, method string, body any, status int) Step {
		return tnSend(name, "admin", method, path, body, status)
	}
	do := func(name, method, query string, body any, status int) Step {
		return tnSend(name, "admin", method, noout+query, body, status)
	}
	ready := func(befores ...func(testing.TB, *Side)) func(testing.TB, *Side) {
		return ndDo(append([]func(testing.TB, *Side){csCephReady}, befores...)...)
	}
	up := obj{"flags": "sortbitwise", "root": obj{"children": list{obj{"type": "host", "name": "pve1.lab.test", "children": list{csOSD(4, true, true, nil), csOSD(3, true, true, nil), obj{"name": "osd.5", "id": "5", "status": ""}}}}}}
	fails := csShellBut("group", SSHReply{Error: "Error EPERM", Code: 1})
	unsafe := csShellBut("ok-to-stop", SSHReply{Output: "x\n" + `{"ok_to_stop":false,"osds":["0",1,"a"],"num_ok_pgs":"3","num_not_ok_pgs":12}`})
	noSSH := tnSQL(`UPDATE "Connection" SET "sshEnabled" = false WHERE id = '{{conn}}'`)
	return append(ndStage(),
		tnGet("flags", "admin", path, 200).tnBefore(ready()),
		tnGet("flags nobody can read", "admin", path, 200).tnBefore(ready(tnSilent("GET /cluster/ceph/flags", "GET /cluster/ceph/status"))),
		tnGet("flags of an unknown connection", "admin", "/api/v1/connections/nope/ceph/flags", 500).tnBefore(ready()),
		tnLost("flags without a database", "admin", path).tnBut("body.error", tnHidden),
		set("set a flag", "PUT", obj{"flag": "noout"}, 200),
		set("take a flag back", "DELETE", obj{"flag": "noout", "host": ""}, 200),
		set("no flag", "PUT", obj{}, 400),
		set("a flag that is a number", "DELETE", obj{"flag": 5}, 400),
		tnRaw("broken JSON", "admin", "PUT", path, "{", 400),
		set("a flag Proxmox refuses", "PUT", obj{"flag": "nope"}, 500).tnBefore(tnAnswer("PUT /cluster/ceph/flags/nope", PVERefusal{400, "Parameter verification failed."})),
		set("set a flag of a host", "PUT", obj{"flag": "noout", "host": "pve1"}, 200),
		set("take a flag of a host back", "DELETE", obj{"flag": "noin", "host": "pve2"}, 200),
		set("a flag of a host that is off", "PUT", obj{"flag": "noout", "host": "pve10"}, 200),
		set("a flag no host has", "PUT", obj{"flag": "pause", "host": "pve1"}, 400),
		set("a wrong host", "PUT", obj{"flag": "noout", "host": "a;b"}, 400),
		set("a flag of a host that fails", "PUT", obj{"flag": "noout", "host": "pve1"}, 500).tnBefore(ready(fails)),
		set("a flag of a host without SSH", "PUT", obj{"flag": "noout", "host": "pve1"}, 500).tnBefore(ready(noSSH)),
		set("a flag on an unknown connection", "PUT", obj{"flag": "noout"}, 500).csWith(func(s *Step) { s.Path = "/api/v1/connections/nope/ceph/flags" }),

		do("noout", "GET", "", nil, 200).tnBefore(ready(tnSQL(`UPDATE "Connection" SET "sshEnabled" = true WHERE id = '{{conn}}'`))),
		do("noout with a check", "GET", "?precheck=1", nil, 200),
		do("noout with a check that fails", "GET", "?precheck=1", nil, 200).tnBefore(ready(csShellBut("ok-to-stop", SSHReply{Output: "none"}))),
		do("noout with a check that is unsafe", "GET", "?precheck=1", nil, 200).tnBefore(ready(csShellBut("ok-to-stop", SSHReply{Output: `{"ok_to_stop":false,"num_not_ok_pgs":1}`}))),
		do("noout without Ceph", "GET", "?precheck=1", nil, 200).tnBefore(ready(tnSilent("GET /nodes/pve1/ceph/osd"))),
		do("noout without a status", "GET", "", nil, 200).tnBefore(ready(tnSilent("GET /cluster/ceph/status", "GET /cluster/status"))),
		tnGet("noout of a node without OSDs", "admin", csConn+"/nodes/pve3/ceph/noout?precheck=1", 200).tnBefore(ready(tnAnswer("GET /nodes/pve3/ceph/osd", csTree))),
		tnGet("noout of a node that is off", "admin", csConn+"/nodes/pve10/ceph/noout", 200),
		tnGet("noout of a wrong node", "admin", csConn+"/nodes/a%20b/ceph/noout", 400),
		tnGet("noout of an unknown connection", "admin", "/api/v1/connections/nope/nodes/pve1/ceph/noout", 404),
		tnLost("noout without a database", "admin", noout).tnBut("body.error", tnHidden),

		do("set noout", "POST", "", nil, 200).tnBefore(ready()),
		do("set noout by force", "POST", "", obj{"force": true}, 200),
		do("set noout when it is unsafe", "POST", "", obj{"force": "yes"}, 409).tnBefore(ready(unsafe)),
		do("set noout without an answer", "POST", "", nil, 409).tnBefore(ready(csShellBut("ok-to-stop", SSHReply{Error: "no", Code: 1}))),
		do("a noout that fails", "POST", "", nil, 500).tnBefore(ready(fails)),
		do("set noout without Ceph", "POST", "", nil, 409).tnBefore(ready(tnSilent("GET /nodes/pve1/ceph/osd"))),
		do("set noout of a host with an odd name", "POST", "", nil, 200).tnBefore(ready(tnAnswer("GET /nodes/pve1/ceph/osd", up))),
		tnSend("set noout of a node without OSDs", "admin", "POST", csConn+"/nodes/pve3/ceph/noout", nil, 409).tnBefore(ready(tnAnswer("GET /nodes/pve3/ceph/osd", obj{"root": list{obj{"type": "host", "name": "pve3"}}}))),
		tnSend("set noout of a wrong node", "admin", "POST", csConn+"/nodes/-a/ceph/noout", nil, 400),
		do("take noout back while an OSD is down", "DELETE", "", nil, 409).tnBefore(ready()),
		do("take noout back by force", "DELETE", "?force=1", nil, 200),
		do("take noout back", "DELETE", "", nil, 200).tnBefore(ready(tnAnswer("GET /nodes/pve1/ceph/osd", csTreeUp))),
		tnSend("take noout back of a node without OSDs", "admin", "DELETE", csConn+"/nodes/pve3/ceph/noout", nil, 200).tnBefore(ready(tnAnswer("GET /nodes/pve3/ceph/osd", obj{"root": list{obj{"type": "host", "name": "pve3"}}}))),
		do("noout without SSH", "DELETE", "?force=1", nil, 500).tnBefore(ready(noSSH)),
		do("noout while Proxmox is down", "DELETE", "?force=1", nil, 409).tnBefore(ready(breakPVE(Down))).tnBut("proxmox", tnRepeated),
		Step{Name: "set noout without a database", As: "admin", Method: "POST", Path: noout, NoDatabase: true}.tnBefore(breakPVE(Healthy)).tnBut("body.error", tnHidden),
	)
}

var csTreeUp = obj{"flags": "noout", "root": obj{"children": list{obj{"type": "host", "name": "pve1", "children": list{csOSD(0, true, true, nil)}}}}}

func (s Step) csWith(change func(*Step)) Step { change(&s); return s }

// csCephAccess asks everything as people who may not.
func csCephAccess() (reads, writes []Step) {
	pool, flag, osd := obj{"name": "vms", "size": 3, "minSize": 2}, obj{"flag": "noout"}, obj{"dev": "/dev/sdb"}
	reads, writes = ndStage("nobody", "elsewhere", "acme"), ndStage("nobody", "elsewhere", "acme")
	first := len(reads)
	reads = append(reads, csAccess(csCeph, []ndRoute{{"GET", "", nil}, {"GET", "/crush", nil}, {"GET", "/exporter?nodes=pve1", nil}, {"GET", "/flags", nil}, {"GET", "/live", nil}, {"GET", "/log", nil}, {"GET", "/preflight", nil}, {"GET", "/status", nil}}, 404)...)
	reads = append(reads, csAccess(csNode, []ndRoute{{"GET", "", nil}, {"GET", "/disks", nil}, {"GET", "/exporter?osd=0", nil}, {"GET", "/install", nil}, {"GET", "/noout", nil}}, 404)...)
	writes = append(writes, csAccess(csCeph, []ndRoute{{"PUT", "/flags", flag}, {"DELETE", "/flags", flag}, {"POST", "/init", obj{"node": "pve1"}}, {"POST", "/pools", pool}, {"PUT", "/pools/vms", pool}, {"DELETE", "/pools/vms", nil}}, 404)...)
	writes = append(writes, csAccess(csNode, []ndRoute{{"POST", "/create", obj{"kind": "mon"}}, {"POST", "/install", obj{"version": "squid", "repository": "manual"}}, {"POST", "/noout", nil}, {"DELETE", "/noout", nil}, {"POST", "/osd", osd},
		{"POST", "/osd/0", obj{"action": "in"}}, {"DELETE", "/osd/1", nil}, {"POST", "/osd/0/ok-to-stop", nil}, {"POST", "/service", obj{"action": "start", "service": "mon.pve1"}}}, 404)...)
	reads[first].Before, writes[first].Before = csCephReady, csCephReady
	return reads, writes
}
