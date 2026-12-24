package harness

import (
	"bufio"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func init() {
	scenarios["inventory-tree"], licensed["inventory-tree"] = ivTree(), true
	scenarios["inventory-stream"] = ivStream()
	scenarios["inventory-events"] = ivChanges()
	scenarios["public-fleet"], licensed["public-fleet"] = ivPublic(), true
}

const (
	ivOneCache = "Node has a copy of the inventory for each tenant and view. Go has one for each cluster, so it is already there."
	ivOnlyMine = "Node reads every cluster of the tenant again, also for someone who may see none of them. Go reads those that are shown."
	ivSummary  = "Node gives the totals of the whole tenant. Go gives those of what the caller sees."
	ivJoins    = "In Node only the other route adds a new node to the virtual datacenters. In Go both routes share the read that does."
	ivSystem   = "Node names whoever asked for the poll as the one who protected the guest. The system did."
	ivGrowth   = "When a node joins a cluster, Node also changes the network zones and backup storages of the virtual datacenters there. In Go, a read changes nothing in Proxmox."
)

// ivTreeStage has a cluster with everything the tree shows, a backup server and
// a host of another kind. acme has a virtual datacenter on the cluster, and mia
// owns the same cluster under another name.
var ivTreeStage = guAll(ivCluster, tnSQL(ivPeople...), tnSQL(
	`DELETE FROM "Connection" WHERE id = 'c-two'`, `UPDATE "Connection" SET "createdAt" = now() + interval '2 days' WHERE id = 'c-mia'`,
	`UPDATE "Connection" SET latitude = 1.5, longitude = 2, "locationLabel" = 'Lab', "sshEnabled" = true WHERE id = '{{conn}}'`,
	`INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c-esx', 'old', 'vmware', 'https://192.0.2.1', '', now())`,
), guAnswers(
	"GET /cluster/ha/resources", list{obj{"sid": "vm:100", "state": "started", "group": "g", "type": "vm"}, obj{"sid": "ct:200", "state": "ignored"}},
	"GET /cluster/ceph/status", obj{"health": obj{"status": "HEALTH_WARN"}},
	"GET /pools", list{obj{"poolid": "web"}, obj{"poolid": "apps", "comment": "Apps"}, obj{"poolid": ""}},
	"GET /nodes/pve1/status", obj{"memory": obj{"used": 5, "total": 10}, "loadavg": list{"0.61", "0.55", "x"}, "wait": 0.01, "swap": obj{"used": 1, "total": 2}, "rootfs": obj{"used": 3, "total": 4}, "cpuinfo": obj{"cpus": 32},
		"pveversion": "pve-manager/9.1.2/abc", "current-kernel": obj{"release": "6.17"}, "uptime": 1},
	"GET /nodes/pve2/status", obj{"memory": obj{"total": 0}, "loadavg": list{}},
	"GET /nodes/pve1/network", list{obj{"iface": "vmbr0", "type": "bridge", "address": "10.0.0.1", "gateway": "10.0.0.254"}, obj{"iface": "vmbr1", "type": "bridge", "address": "10.0.1.1", "address6": "fd00::1"}},
	"GET /nodes/pve2/network", list{obj{"iface": "eno1", "type": "eth", "address": "10.0.0.2"}},
	"GET /nodes/pve3/network", PVERefusal{595, "no route to host"},
	"GET /nodes/pve1/qemu/100/config", obj{"name": "web", "scsi0": "local-lvm:vm-100-disk-0,size=32G", "virtio1": "ceph:vm-100-disk-1,size=8G", "ide2": "local:iso/x.iso,media=cdrom,size=5M", "unused0": "local:x"},
	"GET /nodes/pve2/qemu/101/config", obj{"name": "db", "scsi0": "local-lvm:vm-101-disk-0,size=512M", "efidisk0": "local-lvm:vm-101-disk-1,size=4M"},
	"GET /nodes/pve2/lxc/200/config", obj{"hostname": "dns", "rootfs": "local:200/x.raw,size=4G", "mp0": "/srv,mp=/srv"},
	"GET /nodes/pve1/qemu/900/config", obj{"name": "golden", "scsi0": "none"},
))

// ivBackups adds a backup server, which belongs to a tenant.
func ivBackups(owner string) []Step {
	return []Step{tnSend("add a backup server", "admin", "POST", cnConns, obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}, 201),
		tnGet("name the backup server", "admin", cnConns+"?type=pbs", 200).tnBefore(tnSQL(`UPDATE "Connection" SET id = 'c-pbs', tenant_id = '` + owner + `' WHERE type = 'pbs'`))}
}

func ivTree() []Step {
	const path, again = "/api/v1/inventory", "/api/v1/inventory?refresh=true"
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"), ivBackups("default"),
		tnGet("read", "admin", path, 200).tnBefore(guAll(ivTreeStage, tnTokens("reader: nodes:read vms:read", "narrow: nodes:read vms:read", "nodes: nodes:read", "stranger: storage:read"))).tnBut("proxmox", ivGrowth),
		tnGet("read the copy", "admin", path, 200),
		tnGet("read anew", "admin", again, 200),
		tnGet("read as a visitor", "", path, 401),
		tnGet("read without the permission", "nobody", path, 403),
		tnGet("read with another permission", "viewer", path, 403),
		tnGet("read with a grant on another connection", "elsewhere", path, 200),
		tnGet("read anew with a grant on another connection", "elsewhere", again, 200).tnBut("proxmox", ivOnlyMine, "backup server", ivOnlyMine),
		tnGet("read with a grant on the connection", "scoped", path, 200),
		tnGet("read with a grant on a node", "scoped", path, 200).tnBefore(ivScope("node", "{{conn}}:pve2")),
		tnGet("read with a grant on a guest", "scoped", path, 200).tnBefore(ivScope("vm", "{{conn}}:pve1:qemu:100")),
		tnGet("read with a grant on a backup server", "scoped", path, 200).tnBefore(ivScope("connection", "c-pbs")),
		tnGet("read with a grant on a tag", "scoped", path, 200).tnBefore(ivScope("tag", "infra")),
		tnGet("read with a grant on a pool", "member", path, 200),
		tnGet("read with a token", "", path, 200).tnWith("reader"),
		tnGet("read with a token for one connection", "", path, 200).tnWith("narrow"),
		tnGet("read with a token for nodes", "", path, 403).tnWith("nodes"),
		tnGet("read with a token for something else", "", path, 403).tnWith("stranger"),
		tnGet("read as an IaaS tenant", "acme", again, 200),
		tnGet("read the copy as an IaaS tenant", "acme", path, 200),
		tnGet("read as an MSP tenant", "mia", again, 200),
		tnGet("read a cluster that says little", "mia", again, 200).tnBefore(guAnswers("GET /cluster/ha/resources", PVERefusal{500, "no"}, "GET /cluster/ceph/status", obj{"health": "HEALTH_OK"}, "GET /pools", PVERefusal{500, "no"},
			"GET /nodes/pve1/status", PVERefusal{500, "no"}, "GET /nodes", list{pveNode("pve1"), obj{"node": "pve2", "status": "online"}})),
		tnGet("read a cluster without its nodes", "mia", again, 200).tnBefore(guAnswers("GET /nodes", PVERefusal{500, "no"})),
		tnGet("read a guest that refuses", "mia", again, 200).tnBefore(guAnswers("GET /cluster/resources", list{guGuest("qemu", 102, "pve2", "", "")}, "GET /nodes/pve2/qemu/102/config", PVERefusal{500, "no"})),
		tnGet("read a cluster without its guests", "mia", again, 200).tnBefore(guAnswers("GET /nodes", list{pveNode("pve2")}, "GET /cluster/resources", PVERefusal{500, "no"})),
		tnGet("read a backup server of the tenant", "mia", again, 200).tnBefore(tnSQL(`UPDATE "Connection" SET tenant_id = 'mia' WHERE id = 'c-pbs'`, `DELETE FROM "Connection" WHERE id = 'c-mia'`)),
		tnGet("read a backup server that is down", "mia", again, 200).tnBefore(cnBreakPBS(Down)).tnBut("backup server", tnRepeated),
		tnGet("read nothing", "mia", again, 200).tnBefore(tnSQL(`DELETE FROM "Connection" WHERE id = 'c-pbs'`)),
		tnGet("a node joins", "admin", again, 200).tnBefore(guAll(ivCluster, guAnswers("GET /nodes", list{pveNode("pve1"), pveNode("pve2"), pveNode("pve4")}, "GET /cluster/status", list{}))).tnBut("proxmox", ivGrowth),
		tnGet("the cluster refuses", "admin", again, 200).tnBefore(breakPVE(Unauthorized)),
		tnGet("the cluster is down", "admin", again, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}

func ivStream() []Step {
	const path, again = "/api/v1/inventory/stream", "/api/v1/inventory/stream?refresh=true"
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"),
		tnGet("read", "admin", path, 200).tnBefore(guAll(ivTreeStage, tnSQL(`DELETE FROM "Connection" WHERE id = 'c-mia'`))).tnBut("database", ivJoins),
		tnGet("read the copy", "admin", path, 200),
		tnGet("read anew", "admin", again, 200),
		tnGet("read as a visitor", "", path, 401),
		tnGet("read without the permission", "nobody", path, 403),
		tnGet("read with another permission", "viewer", path, 403),
		tnGet("read with a grant on another connection", "elsewhere", path, 200).tnBut("body.1.data.stats", ivSummary),
		tnGet("read with a grant on the connection", "scoped", path, 200),
		tnGet("read with a grant on a node", "scoped", path, 200).tnBefore(ivScope("node", "{{conn}}:pve2")).tnBut("body.3.data.stats", ivSummary),
		tnGet("read anew with a grant on a node", "scoped", again, 200).tnBut("body.3.data.stats", ivSummary),
		tnGet("read with a grant on a guest", "scoped", path, 200).tnBefore(ivScope("vm", "{{conn}}:pve1:qemu:100")).tnBut("body.2.data.stats", ivSummary),
		tnGet("read with a grant on a storage", "scoped", path, 200).tnBefore(ivScope("storage", "{{conn}}:nfs")).tnBut("body.2.data.stats", ivSummary),
		tnGet("read with a grant on a pool", "member", path, 200).tnBut("body.2.data.stats", ivSummary),
		tnGet("read nothing as an MSP tenant", "mia", path, 200).tnBut("body.0.data.cached", "There is nothing to read, so nothing is missing."),
		tnGet("read a cluster without its nodes", "admin", again, 200).tnBefore(guAnswers("GET /nodes", PVERefusal{500, "no"}, "GET /storage", PVERefusal{500, "no"})),
		ivBackups("default"),
		tnGet("read as an IaaS tenant", "acme", again, 200).tnBefore(guAll(ivCluster, guAnswers("GET /pools", PVEReply(func(url.Values) any {
			time.Sleep(time.Second / 2) // or which of the servers answers first is chance
			return list{obj{"poolid": "web"}, obj{"poolid": "apps", "comment": "Apps"}}
		})), tnSQL(`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('vp1', 'v-acme', 'c-pbs', 'main', 'tenant-a'), ('vp2', 'v-acme', 'c-pbs', 'main', '')`))).tnBut("body.2.data.nodes", ivJoins, "body.3.data.nodes", ivJoins, "body.4.data.stats", ivSummary),
		tnGet("read the copy as an IaaS tenant", "acme", path, 200).tnBut("body.1.data.nodes", ivJoins, "body.3.data.nodes", ivJoins, "body.4.data.stats", ivSummary),
		tnGet("read a backup server", "mia", again, 200).tnBefore(tnSQL(`DELETE FROM vdc_pbs_namespaces`, `UPDATE "Connection" SET tenant_id = 'mia' WHERE id = 'c-pbs'`)),
		tnGet("read a backup server that is down", "mia", again, 200).tnBefore(cnBreakPBS(Down)).tnBut("backup server", tnRepeated),
		tnGet("the cluster is down", "admin", again, 200).tnBefore(guAll(breakPVE(Down), tnSQL(`DELETE FROM "Connection" WHERE id = 'c-pbs'`))).tnBut("proxmox", tnRepeated),
		tnLost("the database is lost", "admin", path).tnBut("body", tnHidden, "headers.Content-Type", tnHidden),
	)
}

// ivWatch opens the live events of some users, which last as long as the
// scenario, and compares what they get.
func ivWatch(users ...string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		var connected sync.WaitGroup
		for _, user := range users {
			client := *s.client(user)
			client.Timeout = 0
			res, err := client.Get(s.URL + "/api/v1/inventory/events")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = res.Body.Close() })
			if kind := res.Header.Get("Content-Type"); res.StatusCode != http.StatusOK || kind != "text/event-stream" {
				t.Fatalf("%s gets no events: %s, %s", user, res.Status, kind)
			}
			var (
				mu   sync.Mutex
				seen []string
			)
			connected.Add(1)
			go func() {
				lines, name := bufio.NewScanner(res.Body), ""
				lines.Buffer(nil, 1<<20)
				for lines.Scan() {
					if after, ok := strings.CutPrefix(lines.Text(), "event: "); ok {
						name = after
					} else if data, ok := strings.CutPrefix(lines.Text(), "data: "); ok && name == "connected" {
						connected.Done()
					} else if ok && name != "heartbeat" {
						mu.Lock()
						seen = append(seen, `{"event": "`+name+`", "data": `+data+`}`)
						mu.Unlock()
					}
				}
			}()
			s.AddStandIn("events of "+user, "events-of-"+user, func() []string {
				mu.Lock()
				defer mu.Unlock()
				out := seen
				seen = nil
				return out
			})
		}
		connected.Wait()
		time.Sleep(time.Second) // for the first look at the clusters, which tells nobody anything
	}
}

func ivChanges() []Step {
	const path, poll = "/api/v1/inventory/events", "/api/v1/inventory/poll"
	post := func(name, as string, status int) Step { return tnSend(name, as, "POST", poll, nil, status) }
	changed := func(more ...any) func(testing.TB, *Side) {
		return guAnswers("GET /cluster/resources", append(list{
			guGuest("qemu", 100, "pve1", "apps", "prod;web", "name", "web", "cpu", 0.5, "lock", "backup"), guGuest("qemu", 101, "pve1", "", "", "name", "db"),
			guGuest("qemu", 900, "pve1", "", "", "name", "golden", "template", 1, "status", "stopped"),
			ivNode("pve2", "offline", "maxmem", 1179648), ivNode("pve1", "online", "cpu", 0.1, "mem", 17179869184, "maxmem", 68719476736, "disk", 10737418240, "maxdisk", 107374182400, "uptime", 3700, "maxcpu", 16), ivNode("pve3", "offline"),
		}, more...))
	}
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"),
		post("ask while nobody watches", "admin", 200).tnBefore(guAll(ivTreeStage, tnSQL(`DELETE FROM "Connection" WHERE id = 'c-mia'`,
			`INSERT INTO settings (key, tenant_id, value) VALUES ('auto_ha:{{conn}}', 'default', '{"enabled": true, "state": "started", "group": "g", "max_restart": 2, "comment": "auto"}')`))),
		tnGet("watch as a visitor", "", path, 401),
		tnGet("watch without the permission", "nobody", path, 403),
		tnGet("watch with another permission", "viewer", path, 403),
		post("ask as a visitor", "", 401),
		post("ask without the permission", "nobody", 403),
		post("ask as a viewer", "viewer", 200),
		post("guests change", "admin", 200).tnBefore(guAll(ivScope("node", "{{conn}}:pve1"), ivWatch("admin", "elsewhere", "scoped", "member", "acme", "mia"), guAnswers("POST /cluster/ha/resources", nil), changed(
			guGuest("qemu", 102, "pve1", "apps", "", "name", "new"), guGuest("qemu", 103, "pve1", "", "", "name", "image", "template", 1), guGuest("qemu", 104, "pve2", "", "x; proxcenter-replica", "name", "copy")))).tnBut("database.audit_logs", ivSystem),
		post("nothing changes", "viewer", 200),
		post("high availability refuses", "admin", 200).tnBefore(guAll(guAnswers("POST /cluster/ha/resources", PVERefusal{500, "no"}), changed(guGuest("lxc", 105, "pve1", "", "", "name", "late")))).tnBut("database.audit_logs", ivSystem),
		post("the cluster is down", "admin", 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
	)
}

const (
	ivWarm       = "Node reads again for each tenant what Go already has for the cluster or server."
	ivTheirDisks = "Node shows the tenant every storage of the provider's cluster. Go shows those of its virtual datacenter."
	ivNotes      = "Node also reads the notes of each group of backups, which the metrics do not use."
)

func ivPublic() []Step {
	const health, metrics = "/api/v1/public/health", "/api/v1/public/metrics"
	snapshot := func(kind, id string, when int64) obj {
		return obj{"backup-type": kind, "backup-id": id, "backup-time": when, "size": 5, "owner": "root@pam", "files": list{}, "protected": false}
	}
	const never = 4102444800 // in the year 2100, so that its age is always 0
	// The first request finds nothing read yet. It must not wait, so the next
	// one gets the answer.
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"), ivBackups("default"),
		tnGet("health before anything is known", "", health, 200).tnBefore(guAll(ivTreeStage, tnTokens("reader: nodes:read vms:read backups:read storage:read", "narrow: nodes:read vms:read backups:read", "nodes: nodes:read", "guests: vms:read", "stranger: rbac:read"),
			tnSQL(`UPDATE "Connection" SET name = 'a "quoted" \ name' WHERE id = 'c-mia'`,
				`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('vp1', 'v-acme', 'c-pbs', 'main', 'tenant-a')`),
			cnPBS("GET /admin/datastore/main/namespace", list{obj{"ns": ""}, obj{"ns": "tenant-a"}},
				"GET /admin/datastore/main/snapshots", list{snapshot("vm", "100", never), snapshot("vm", "101", never), snapshot("ct", "200", never), snapshot("host", "x", never)},
				"GET /admin/datastore/main/snapshots?ns=tenant-a", list{snapshot("vm", "100", never)}))).tnWith("reader").tnBut("proxmox", ivGrowth),
		tnGet("health", "", health, 200).tnWith("reader"),
		tnGet("health of one connection", "", health, 200).tnWith("narrow"),
		tnGet("health with any token", "", health, 200).tnWith("stranger"),
		tnGet("health as a user", "admin", health, 200),
		tnGet("health as a visitor", "", health, 401),
		tnGet("health without the permission", "nobody", health, 403),
		tnGet("health with another permission", "viewer", health, 403),
		tnGet("health with a grant on another connection", "elsewhere", health, 200).tnBut("body.data", ivNarrow),
		tnGet("health with a grant on the connection", "scoped", health, 200).tnBut("body.data", ivNarrow),
		tnGet("metrics before the backups are known", "", metrics, 200).tnWith("reader").tnBut("backup server", ivNotes),
		tnGet("metrics", "", metrics, 200).tnWith("reader"),
		tnGet("metrics of one connection", "", metrics, 200).tnWith("narrow"),
		tnGet("metrics of nodes", "", metrics, 200).tnWith("nodes"),
		tnGet("metrics of guests", "", metrics, 200).tnWith("guests"),
		tnGet("metrics with a token for something else", "", metrics, 403).tnWith("stranger"),
		tnGet("metrics as a user", "admin", metrics, 200),
		tnGet("metrics as a visitor", "", metrics, 401),
		tnGet("metrics without the permission", "nobody", metrics, 403),
		tnGet("metrics with a grant on another connection", "elsewhere", metrics, 200).tnBut("body", ivNarrow),
		tnGet("metrics with a grant on a node", "scoped", metrics, 200).tnBefore(ivScope("node", "{{conn}}:pve2")).tnBut("body", ivNarrow),
		tnGet("metrics with a grant on a pool", "member", metrics, 200).tnBut("body", ivNarrow),
		tnGet("read the inventory as an IaaS tenant", "acme", "/api/v1/inventory?refresh=true", 200),
		tnGet("health as an IaaS tenant", "acme", health, 200),
		tnGet("metrics as an IaaS tenant", "acme", metrics, 200).tnBut("body", ivWarm, "backup server", ivWarm),
		tnGet("metrics as an IaaS tenant again", "acme", metrics, 200).tnBut("body", ivTheirDisks),
		tnGet("read the inventory as an MSP tenant", "mia", "/api/v1/inventory?refresh=true", 200),
		tnGet("metrics as an MSP tenant", "mia", metrics, 200),
		tnLost("health without a database", "admin", health).tnBut("body", tnHidden, "headers.Content-Type", tnHidden),
		tnLost("metrics without a database", "admin", metrics).tnBut("body", tnHidden, "headers.Content-Type", tnHidden),
	)
}
