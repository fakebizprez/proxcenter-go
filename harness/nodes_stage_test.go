package harness

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	ndConn = "/api/v1/connections/{{conn}}/nodes"
	ndNode = ndConn + "/pve1"
	ndBad  = "/api/v1/connections/c-bad/nodes"

	ndChecksNode = "Node checks the permission on the connection. Go checks it on the node, see docs/security-fixes.md."
	ndCrash      = "Node answers with an empty page when a connection cannot be loaded here. Go says what is wrong in JSON."
	ndAsksGuests = "Go asks the cluster which guests are of the tenant."
	ndForeign    = "Node shows a tenant the disks of other guests on a shared storage. Go shows those of its own."
	ndLive       = "Node knows the guests only from its inventory cache, which may be empty or old. Go asks the cluster."
	ndKeyFirst   = "The first of these steps to use SSH stores the key of the host. For Go, that is the one with the sensors."
	ndOneCopy    = "Node keeps a copy of the list for each view. Go keeps one, because it checks each time who may see it."
	ndNoScope    = "Node takes a lost database for a connection the caller may not see. Go says that the server failed."
	ndTicket     = "Node gives the ticket of a root shell to anyone who may manage the node. Go asks for node.console and keeps the ticket."
)

// ndStage is tnStage with SSH, and with Proxmox answers for the node routes.
func ndStage(users ...string) []Step {
	steps := tnStage(users...)
	for i := range steps {
		if steps[i].Name == "add a connection" {
			steps[i].JSON = obj{"name": "lab", "type": "pve", "baseUrl": "{{pve}}", "insecureTLS": true, "apiToken": PVEToken,
				"sshEnabled": true, "sshUser": "root", "sshAuthMethod": "password", "sshPassword": SSHPassword}
			steps[i].Before = ndAnswers
		}
	}
	return steps
}

// ndAddresses points SSH to the stand-in for every node. Without them, Node
// waits for an address that only exists in the answers of Proxmox.
const ndAddresses = `INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "sshAddress", "sshPort", "createdAt", "updatedAt")
	SELECT 'mh-' || v.node, '{{conn}}', v.node, '10.0.0.1', '127.0.0.1', {{ssh port}}, now(), now() FROM (VALUES ('pve1'), ('pve2'), ('pve3')) v (node)
	ON CONFLICT ("connectionId", node) DO UPDATE SET "sshAddress" = excluded."sshAddress", "sshPort" = excluded."sshPort"`

// ndMSP gives the connection c-msp to globex and makes it a tenant that owns
// whole clusters.
var ndMSP = []string{
	`UPDATE tenants SET operating_model = 'msp' WHERE id = 'globex'`,
	`INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt")
		SELECT 'c-msp', 'globex', 'theirs', type, "baseUrl", "insecureTLS", "apiTokenEnc", now() FROM "Connection" WHERE id = '{{conn}}'`,
}

// ndScope gives the user elsewhere every permission on one object instead of
// another connection.
func ndScope(kind, target string) func(testing.TB, *Side) {
	return tnSQL(`UPDATE rbac_user_roles SET scope_type = '` + kind + `', scope_target = '` + target + `' WHERE id = 'g2'`)
}

func ndTask(node, kind string) string {
	return "UPID:" + node + ":0001A2B3:0C4D5E6F:6BCD1234:" + kind + "::root@pam!harness:"
}

func ndAnswers(_ testing.TB, s *Side) {
	const n = "/nodes/pve1"
	for call, data := range map[string]any{
		"GET " + n + "/network": list{
			obj{"iface": "lo", "type": "loopback", "address": "127.0.0.1"},
			obj{"iface": "nic0", "type": "eth", "active": 1, "exists": 1, "method": "manual", "families": list{"inet"}},
			obj{"iface": "vmbr1", "type": "OVSBridge", "method": "manual"},
			obj{"iface": "vmbr0", "type": "bridge", "active": 1, "autostart": 1, "method": "static", "method6": "manual", "address": "10.0.0.11", "netmask": "24", "gateway": "10.0.0.1", "cidr": "10.0.0.11/24", "bridge_ports": "nic0", "bridge_stp": "off", "bridge_fd": "0", "bridge_vlan_aware": 1, "comments": "uplink\n"},
			obj{"iface": "vlan5", "type": "vlan", "vlan-id": 5, "vlan-raw-device": "vmbr0", "mtu": "1400"},
			obj{"iface": "bond0", "type": "bond", "bond_mode": "802.3ad", "bond_primary": "nic0", "bond_xmit_hash_policy": "layer2+3", "slaves": "nic0 nic1"},
		},
		"GET /nodes/pve2/network":     list{obj{"iface": "stor0", "type": "eth", "address": "10.9.0.12"}},
		"GET " + n + "/network/vmbr0": obj{"type": "bridge", "method": "static", "address": "10.0.0.11", "priority": 4},
		"POST " + n + "/network":      nil, "PUT " + n + "/network": ndTask("pve1", "srvreload"), "DELETE " + n + "/network": nil,
		"PUT " + n + "/network/vmbr0": nil, "DELETE " + n + "/network/vmbr0": nil,
		"GET " + n + "/status":   obj{"pveversion": "pve-manager/9.1.2/0123456789abcdef", "uptime": 864000, "memory": obj{"total": 68719476736, "used": 12884901888, "free": 55834574848}, "cpuinfo": obj{"cpus": 16, "cores": 8, "sockets": 1, "model": "Example CPU"}, "loadavg": list{"0.10", "0.20", "0.30"}},
		"GET /nodes/pve2/status": obj{"pveversion": "9.1", "memory": obj{"total": 0}},
		"POST " + n + "/status":  nil,
		"GET " + n + "/apt/update": list{obj{"Package": "pve-manager", "Title": "Manager", "Description": "The manager", "OldVersion": "9.1.1", "Version": "9.1.2", "Origin": "Proxmox", "Priority": "optional", "Section": "admin"},
			obj{"package": "zlib", "version": "1.3"}, obj{"Title": ""}},
		"POST " + n + "/apt/update":                                      ndTask("pve1", "aptupdate"),
		"GET " + n + "/tasks/" + ndTask("pve1", "aptupdate") + "/status": obj{"status": "stopped", "exitstatus": "OK"},
		"GET " + n + "/apt/repositories":                                 obj{"digest": "0123", "standard-repos": list{obj{"handle": "enterprise", "name": "Enterprise", "status": 1}, obj{"handle": "no-subscription"}}, "errors": list{obj{"path": "/etc/apt/x.BAK", "error": "invalid extension"}}},
		"POST " + n + "/termproxy":                                       obj{"port": 5900, "ticket": "PVEVNC:6BCD1234::c2VjcmV0", "user": "root@pam!harness", "upid": ndTask("pve1", "vncshell")},
		"GET " + n + "/version":                                          obj{"version": "9.1.2", "release": "9.1", "repoid": "0123456789abcdef"},
		"GET " + n + "/report":                                           "==== general system info ====\n# hostname\npve1\n",
		"GET " + n + "/config":                                           obj{"description": "# Notes", "digest": "0123456789abcdef0123456789abcdef01234567", "startall-onboot-delay": 5, "wakeonlan": "BC:24:11:00:00:01", "acme": "account=default"},
		"PUT " + n + "/config":                                           nil,
		"GET " + n + "/syslog":                                           list{obj{"n": 1, "t": "Dec 14 00:00:00 pve1 systemd[1]: Started."}, "plain", obj{"n": 2, "t": ""}, obj{"n": 3}},
		"GET " + n + "/subscription":                                     obj{"status": "active", "productname": "Proxmox VE Community Subscription", "key": "pve1c-0123456789", "serverid": "ABC", "sockets": 1, "checktime": 1765670400, "nextduedate": "2026-12-14", "level": "c", "url": "https://example.test", "regdate": "2025-12-14 00:00:00"},
		"POST " + n + "/subscription":                                    nil, "PUT " + n + "/subscription": nil, "DELETE " + n + "/subscription": nil,
		"GET " + n + "/dns": obj{"search": "lab.test", "dns1": "10.0.0.1", "dns2": "1.1.1.1"}, "PUT " + n + "/dns": nil,
		"GET " + n + "/hosts": obj{"data": "127.0.0.1 localhost\n", "digest": "89ab"}, "POST " + n + "/hosts": nil, "PUT " + n + "/hosts": nil,
		"GET " + n + "/time": obj{"timezone": "Europe/Paris", "localtime": 1765674000, "time": 1765670400}, "PUT " + n + "/time": nil,
		"GET " + n + "/time/timezones":             list{"Europe/Paris", "UTC"},
		"GET " + n + "/certificates/info":          list{obj{"filename": "pve-ssl.pem", "fingerprint": "AA:BB", "issuer": "/CN=PVE", "subject": "/CN=pve1", "notbefore": 1765670400, "notafter": 1828742400, "san": list{"127.0.0.1", "pve1"}, "pem": "-----BEGIN", "public-key-bits": 2048, "public-key-type": "rsaEncryption"}},
		"GET " + n + "/disks/list":                 list{obj{"devpath": "/dev/sda", "serial": "S1", "size": 480103981056, "model": "SSD", "vendor": "ATA", "wwn": "0x5", "health": "PASSED", "type": "ssd", "rpm": 0, "wearout": 98, "gpt": 1, "used": "LVM", "osdid": -1, "osdid-list": nil}, obj{"devpath": "/dev/sdb", "wearout": "N/A", "mounted": 1, "filesystem": "ext4"}},
		"GET " + n + "/disks/lvm":                  list{obj{"name": "pve", "size": 10, "free": 1, "lvcount": 0, "lv_count": 3, "children": list{obj{"name": "/dev/sda3"}}}, obj{"vg": "data", "pvs": list{"x"}}},
		"GET " + n + "/disks/lvmthin":              list{obj{"lv": "data", "vg": "pve", "lv_size": 100, "used": 5, "metadata_size": 1, "metadata_used": 0}},
		"GET " + n + "/disks/directory":            list{obj{"path": "/mnt/pve/x", "device": "/dev/sdb", "options": "defaults", "type": "ext4", "unitfile": "/etc/systemd/x.mount"}},
		"GET " + n + "/disks/zfs":                  list{obj{"name": "rpool", "size": 100, "alloc": 5, "free": 95, "frag": 1, "dedup": 1, "health": "ONLINE"}, obj{"name": "tank", "health": "DEGRADED"}},
		"GET " + n + "/disks/zfs/rpool":            obj{"name": "rpool", "state": "ONLINE", "scan": "scrub repaired 0B", "errors": "No known data errors", "leaf": 0, "children": list{obj{"name": "mirror-0"}}},
		"GET " + n + "/disks/smart":                obj{"health": "PASSED", "type": "ata", "attributes": list{}},
		"GET " + n + "/hardware/pci":               list{obj{"id": "0000:00:02.0", "class": "0x030000", "vendor": "0x1234", "iommugroup": -1}},
		"GET " + n + "/hardware/usb":               obj{"odd": 1},
		"GET " + n + "/capabilities/qemu/cpu":      list{obj{"name": "host", "vendor": "default", "custom": 0}, obj{"name": "x86-64-v3", "vendor": "default", "custom": 0}, obj{"name": "fast", "custom": 1}, obj{"name": "custom-slow", "custom": 1}, obj{"name": " "}},
		"GET " + n + "/capabilities/qemu/machines": list{obj{"id": "pc-q35-10.1", "type": "q35", "version": "10.1"}, obj{"id": "pc-i440fx-11.0+pve2", "type": "i440fx", "version": "", "changes": "new"}, obj{"id": "virt", "type": "virt"}, obj{"type": "q35"}, nil},
		"GET " + n + "/rrddata":                    list{obj{"time": 1765670400, "cpu": 0.1234, "maxcpu": 16, "memused": 17179869184, "memtotal": 68719476736, "arcsize": 1073741824}, obj{"time": 1765674061, "cpu": 1.5, "mem": 5, "maxmem": 0}, obj{"cpu": 1}, nil, obj{"time": 1765680000}},
		"GET " + n + "/storage": list{
			obj{"storage": "local", "type": "dir", "content": "iso,vztmpl,backup", "active": 1, "enabled": 1, "shared": 0, "total": 100, "used": 10, "avail": 90, "used_fraction": 0.1},
			obj{"storage": "local-lvm", "type": "lvmthin", "content": "images,rootdir", "active": 1, "enabled": 1, "shared": 0, "total": 100, "used": 10, "avail": 90},
			obj{"storage": "ceph", "type": "rbd", "content": "images, rootdir", "active": 1, "enabled": 1, "total": 100, "used": 10, "avail": 90},
			obj{"storage": "nfs-iso", "type": "nfs", "content": "iso,import", "active": 1, "shared": 1}, obj{"storage": "thick", "type": "lvm", "content": "images", "active": 0, "shared": 1},
			obj{"storage": "pbs-acme", "type": "pbs", "content": "backup", "active": 1, "shared": 1}, obj{"storage": "odd", "type": "dir"}},
		"GET /storage":           list{obj{"storage": "local", "type": "dir", "format": "qcow2"}, obj{"storage": "thick", "type": "lvm", "snapshot-as-volume-chain": 1}, obj{"storage": "local-lvm", "type": "lvmthin"}},
		"GET /storage/local-lvm": obj{"storage": "local-lvm", "type": "lvmthin", "content": "images,rootdir"},
		"GET /storage/ceph":      obj{"storage": "ceph", "type": "rbd"},
		"GET /storage/san":       obj{"storage": "san", "type": "iscsi", "portal": "10.0.0.9", "target": "iqn.2025-12.test:t1"},
		"GET " + n + "/aplinfo":  list{obj{"template": "debian-13-standard_13.1-2_amd64.tar.zst", "os": "debian-13", "section": "system"}},
		"POST " + n + "/aplinfo": ndTask("pve1", "download"),
		"POST " + n + "/vzdump":  ndTask("pve1", "vzdump"),
	} {
		s.PVE.Answer(call, data)
	}
}

// ndServer stands in for a Proxmox server that answers what the usual one
// cannot: a chosen status, and the uploads of files. What it does depends on
// the name of the node in the path: s403 refuses with that status, and s400e
// also names the wrong fields.
type ndServer struct {
	mu    sync.Mutex
	calls []string
}

var ndStatus = regexp.MustCompile(`^/api2/json/nodes/s(\d{3})(e?)(t?)/`)

func (n *ndServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	call := obj{"method": r.Method, "path": r.URL.EscapedPath(), "query": r.URL.Query(), "authorization": r.Header.Get("Authorization")}
	kind, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if kind == "multipart/form-data" {
		form, err := ndForm(r.Body, params["boundary"])
		call["form"], call["length"] = form, r.ContentLength-3*int64(len(params["boundary"]))
		if err != nil {
			call["cut off"] = true
		}
	} else if body, _ := io.ReadAll(r.Body); len(body) > 0 {
		call["body"], call["type"] = string(body), kind
	}
	n.mu.Lock()
	n.calls = append(n.calls, encode(call))
	n.mu.Unlock()

	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	answer := obj{"data": nil}
	if strings.HasSuffix(r.URL.Path, "/upload") {
		answer["data"] = ndTask("good", "imgcopy")
	}
	if m := ndStatus.FindStringSubmatch(r.URL.Path); m != nil {
		status, _ := strconv.Atoi(m[1])
		answer = obj{"data": nil, "message": "refused by pve1 at /usr/share/perl5/PVE/X.pm line 5.\n"}
		if m[2] != "" {
			answer["errors"] = obj{"content": "wrong value"}
		}
		w.WriteHeader(status)
		if m[3] != "" {
			_, _ = io.WriteString(w, "no package list, run apt update")
			return
		}
	}
	_ = json.NewEncoder(w).Encode(answer)
}

// ndForm reads a form as it arrives, and gives a file as its length and hash.
func ndForm(body io.Reader, boundary string) (list, error) {
	out, reader := list{}, multipart.NewReader(body, boundary)
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		h := sha256.New()
		size, err := io.Copy(h, part)
		field := obj{"disposition": part.Header.Get("Content-Disposition"), "type": part.Header.Get("Content-Type"), "size": size}
		if err == nil {
			field["hash"] = "sha256:" + hex.EncodeToString(h.Sum(nil))
		}
		if out = append(out, field); err != nil {
			return out, err
		}
	}
}

func (n *ndServer) take() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	calls := n.calls
	n.calls = nil
	slices.Sort(calls)
	return calls
}

// ndRefuser adds the connection c-bad, which leads to such a server.
func ndRefuser(t testing.TB, s *Side) {
	n := &ndServer{}
	server := httptest.NewTLSServer(n)
	t.Cleanup(func() {
		server.CloseClientConnections() // an upload may still be open
		server.Close()
	})
	s.AddStandIn("bad", server.URL, n.take)
	tnSQL(`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "sshEnabled", "sshPort", "updatedAt")
		SELECT 'c-bad', 'bad', type, '{{bad}}', "insecureTLS", "apiTokenEnc", false, 22, now() FROM "Connection" WHERE id = '{{conn}}' RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`)(t, s)
}

func ndDo(befores ...func(testing.TB, *Side)) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		for _, f := range befores {
			f(t, s)
		}
	}
}

func (s Step) ndHeader(pairs ...string) Step {
	h := map[string]string{}
	for k, v := range s.Header {
		h[k] = v
	}
	for i := 0; i < len(pairs); i += 2 {
		h[pairs[i]] = pairs[i+1]
	}
	s.Header = h
	return s
}

// ndRoute is a route for the steps that check who may call it.
type ndRoute struct {
	method, path string
	body         any
}

func (r ndRoute) step(who, as string, status int) Step {
	return Step{Name: fmt.Sprintf("%s %s %s", who, r.method, r.path), As: as, Method: r.method, Path: ndConn + r.path, JSON: r.body, Status: status}
}
