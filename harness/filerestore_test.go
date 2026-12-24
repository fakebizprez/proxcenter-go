package harness

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/pem"
	"maps"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func init() {
	scenarios["file-restore-agent"] = gfAgent()
	scenarios["file-restore-agent-errors"] = gfAgentErrors()
	scenarios["file-restore-ssh"] = gfSSH()
	scenarios["file-restore-refused"] = gfRefused()
	scenarios["file-restore-forms"] = gfForms()
	scenarios["file-restore-jobs"] = gfJobs()
	scenarios["file-restore-probe"] = gfProbe()
	scenarios["file-restore-tokens"], licensed["file-restore-tokens"] = gfTokens(), true
}

const (
	gfPath  = "/api/v1/guest-file-restore"
	gfInCT  = "/root.pxar.didx/"
	gfDisk  = "/drive-scsi0.img.fidx/part/1/"
	gfOwn   = "Node takes any guest of the cluster from a signed-in user of a tenant. Go looks up whether it is one of their virtual datacenters."
	gfClose = "Node closes and deletes old jobs while it answers a GET. Go shows them as closed, and a task in the background changes them."
)

func gfStep(name string, body obj, status int) Step {
	return tnSend(name, "admin", "POST", gfPath+"/jobs", body, status)
}

// gfBody is the body of a new job: the folder etc of a container backup, into
// the machine 100, through the agent. The changes replace whole fields.
func gfBody(changes ...any) obj {
	body := obj{
		"source": obj{"kind": "pve", "connId": "c-gf", "storage": "pbs-a", "volume": gfVolume},
		"items":  list{gfItem("etc", true)},
		"target": obj{"connId": "c-gf", "node": "pve1", "type": "qemu", "vmid": 100},
		"method": "agent", "destination": obj{"mode": "original"},
	}
	for i := 0; i < len(changes); i += 2 {
		body[changes[i].(string)] = changes[i+1]
	}
	return body
}

// gfChecked marks what follows from the check of the guest. gone lists what a
// refusal leaves out.
func (s Step) gfChecked(gone ...string) Step {
	for _, at := range append(gone, "gf checks") {
		s = s.cnAlso(at, gfOwn)
	}
	return s
}

func gfItem(name string, folder bool) obj { return obj{"path": gfInCT + name, "directory": folder} }

func gfFile(name string, size int) list {
	return list{obj{"path": gfInCT + name, "directory": false, "size": size}}
}

func gfBackup(changes ...any) obj {
	source := obj{"kind": "pbs", "pbsId": "c-gfb", "datastore": "main", "namespace": "tenant-a", "backupType": "ct", "backupId": "200", "backupTime": 1765756800, "archive": "root.pxar.didx"}
	for i := 0; i < len(changes); i += 2 {
		source[changes[i].(string)] = changes[i+1]
	}
	return source
}

func gfTo(folder string) obj { return obj{"mode": "custom", "path": folder} }

// gfHave puts files into the guest first.
func gfHave(l *gfLab, files map[string]gfNode) {
	for name, n := range files {
		l.guest.mkdirs(name[:strings.LastIndex(name, "/")])
		l.guest.put(name, n)
	}
}

func gfAgent() []Step {
	var lab *gfLab
	steps := bkStage()
	last := len(steps) - 1
	steps[last].Before = tnBoth(steps[last].Before, gfStart(&gfPort{}, func(l *gfLab) { lab = l }))
	windows := func(_ testing.TB, _ *Side) { lab.windows, lab.guest = true, newGfFiles() }
	return cnJoin(steps,
		gfStep("a folder", gfBody(), 202),
		gfStep("the folder again", gfBody(), 202),
		gfStep("the folder again without what is there", gfBody("conflict", "skip"), 202),
		gfStep("the folder again over what is there", gfBody("conflict", "overwrite"), 202),
		gfStep("two files into the usual folder", gfBody("items", append(gfFile("etc/a.conf", 6), gfFile("etc/big.bin", len(gfBig))...), "destination", obj{"mode": "custom"}), 202),
		gfStep("a file of unknown size into a folder at home", gfBody("items", list{gfItem("etc/a.conf", false)}, "destination", gfTo(" ~/back ")), 202),
		gfStep("a link into another folder", gfBody("items", list{gfItem("etc/link", false)}, "destination", gfTo("/srv/x/")), 202),
		gfStep("a file of a disk", gfBody("items", list{obj{"path": gfDisk + "etc/a.conf", "directory": false, "size": 6}}, "destination", gfTo("/srv/disk")), 202),
		gfStep("a folder from a backup server", gfBody("source", gfBackup(), "items", list{obj{"path": "/etc", "directory": true}}, "destination", gfTo("/srv/pbs")), 202),
		gfStep("a file from a backup server", gfBody("source", gfBackup(), "items", list{obj{"path": "/etc/a.conf", "directory": false, "size": 6}}, "destination", gfTo("/srv/pbs2")), 202),
		gfStep("a folder on Windows", gfBody("destination", obj{"mode": "original", "windowsDrive": "d"}), 202).tnBefore(windows),
		gfStep("a file into the usual folder on Windows", gfBody("items", gfFile("etc/a.conf", 6), "destination", obj{"mode": "custom", "path": ""}), 202),
		gfStep("a file at home on Windows", gfBody("items", gfFile("etc/a.conf", 6), "destination", gfTo("~/x")), 202),
		tnGet("the jobs", "admin", gfPath+"/jobs?limit=3", 200),
	)
}

func gfAgentErrors() []Step {
	var lab *gfLab
	steps := bkStage()
	last := len(steps) - 1
	steps[last].Before = tnBoth(steps[last].Before, gfStart(&gfPort{}, func(l *gfLab) {
		lab = l
		gfHave(l, map[string]gfNode{"/home/eve/etc": {kind: 'l', uid: 1000, link: "/etc"}, "/srv/etc/a.conf": {kind: 'd'}, "/srv/file": {}})
	}))
	set := func(sql string) func(testing.TB, *Side) {
		return tnSQL(`UPDATE settings SET value = value || '` + sql + `' WHERE key = 'guest_file_restore'`)
	}
	ok := gfItem("etc/a.conf", false)
	return cnJoin(steps,
		gfStep("files that cannot be read", gfBody("items", list{gfItem("etc/refused", false), gfItem("etc/plain", false), gfItem("etc/damaged", false), gfItem("etc/gone", false), ok}), 202),
		gfStep("a folder behind the link of a user", gfBody("destination", gfTo("/home/eve"), "items", list{gfItem("etc", true), ok}), 202),
		gfStep("a file where a folder is", gfBody("destination", gfTo("/srv"), "items", list{gfItem("etc", true)}, "conflict", "overwrite"), 202),
		gfStep("a folder where a file is", gfBody("destination", gfTo("/srv/file"), "items", list{ok}), 202),
		gfStep("a folder that cannot be listed", gfBody("items", list{gfItem("etc/locked", true), ok}, "destination", gfTo("/srv/l")), 202),
		gfStep("a folder that is not there", gfBody("items", list{gfItem("nothing", true)}, "destination", gfTo("/srv/n")), 202),
		gfStep("more than the agent may move", gfBody("items", gfFile("etc/big.bin", 2<<20)), 202).tnBefore(set(`{"agentMaxBytes": 1048576}`)),
		gfStep("while the agent does not run", gfBody(), 202).tnBefore(func(testing.TB, *Side) { lab.noAgent = true }),
		gfStep("while the agent may not run programs", gfBody(), 202).tnBefore(func(testing.TB, *Side) { lab.noAgent, lab.blocked = false, true }),
	)
}

func gfAccess(port *gfPort, user string, changes ...any) obj {
	out := obj{"host": "127.0.0.1", "port": port, "username": user, "password": gfPass, "hostKeyFingerprint": "{{print}}"}
	for i := 0; i < len(changes); i += 2 {
		out[changes[i].(string)] = changes[i+1]
		if changes[i+1] == nil {
			delete(out, changes[i].(string))
		}
	}
	return out
}

func gfKey(passphrase string) string {
	seed := sha256.Sum256([]byte("guest user key"))
	block, err := ssh.MarshalPrivateKey(ed25519.NewKeyFromSeed(seed[:]), "")
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(ed25519.NewKeyFromSeed(seed[:]), "", []byte(passphrase))
	}
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(block))
}

func gfSSH() []Step {
	port := &gfPort{}
	steps := bkStage()
	last := len(steps) - 1
	var lab *gfLab
	steps[last].Before = tnBoth(steps[last].Before, gfStart(port, func(l *gfLab) {
		lab = l
		l.guest.put("/bin", gfNode{kind: 'l', link: "usr/bin"})
		gfHave(l, map[string]gfNode{"/usr/bin/x": {}, "/home/eve/etc": {kind: 'l', uid: 7, link: "/etc"}, "/srv/etc/a.conf": {kind: 'd'}, "/srv/file": {}, "/srv/l/a.conf": {kind: 'l', link: "/etc/passwd"}})
	}))
	do := func(name, user string, status int, changes ...any) Step {
		return gfStep(name, gfBody(append([]any{"method", "ssh", "ssh", gfAccess(port, user)}, changes...)...), status)
	}
	with := func(name string, access obj) Step {
		return gfStep(name, gfBody("method", "ssh", "ssh", access, "items", gfFile("etc/a.conf", 6), "destination", gfTo("/srv/k")), 202)
	}
	ct := obj{"connId": "c-gf", "node": "pve1", "type": "lxc", "vmid": 200}
	return cnJoin(steps,
		do("a folder", "root", 202),
		do("the folder again", "root", 202),
		do("the folder again without what is there", "root", 202, "conflict", "skip"),
		do("the folder again over what is there", "root", 202, "conflict", "overwrite"),
		do("a folder as another user into a container", "alice", 202, "target", ct, "destination", obj{"mode": "custom"}),
		do("a folder at home", "alice", 202, "destination", gfTo("~")),
		do("a folder through a link of root", "root", 202, "destination", gfTo("/bin/etc-of")),
		do("a folder behind the link of a user", "root", 202, "destination", gfTo("/home/eve")),
		do("a file where a folder is", "root", 202, "destination", gfTo("/srv/etc"), "items", gfFile("etc/a.conf", 6), "conflict", "overwrite"),
		do("a folder where a file is", "root", 202, "destination", gfTo("/srv/file")),
		do("a file over a link", "root", 202, "destination", gfTo("/srv/l"), "items", gfFile("etc/a.conf", 6), "conflict", "overwrite"),
		do("a file from a backup server", "root", 202, "source", gfBackup(), "items", list{obj{"path": "/etc/big.bin", "directory": false, "size": len(gfBig)}, obj{"path": "/etc/a.conf", "directory": false, "size": 99}}, "destination", gfTo("/srv/pbs")),
		do("a folder from a backup server", "root", 202, "source", gfBackup(), "items", list{obj{"path": "/etc/sub", "directory": true}}, "destination", gfTo("/srv/pbs")),
		do("files that cannot be read", "root", 202, "items", list{gfItem("etc/refused", false), gfItem("etc/plain", false), gfItem("etc/damaged", false), gfItem("etc/gone", false)}),
		do("a folder on Windows", "win", 202).tnBefore(func(testing.TB, *Side) { lab.guest = newGfFiles(); lab.guest.put("/C:", gfNode{kind: 'd'}) }),
		do("a folder at home on Windows", "win", 202, "destination", gfTo("~/x")),
		do("into another system", "bsd", 202),
		do("into a guest without SFTP", "nosftp", 202),
		with("with the wrong password", gfAccess(port, "root", "password", "no")),
		with("with a typed password", gfAccess(port, "typing")),
		with("with a key", gfAccess(port, "keys", "password", nil, "privateKey", gfKey(""))),
		with("with a locked key", gfAccess(port, "keys", "password", nil, "privateKey", gfKey("open"), "passphrase", "open")),
		with("with a locked key and the wrong passphrase", gfAccess(port, "keys", "password", nil, "privateKey", gfKey("open"), "passphrase", "shut")),
		with("with something that is no key", gfAccess(port, "keys", "password", nil, "privateKey", "none")),
		with("with another host key", gfAccess(port, "root", "hostKeyFingerprint", "SHA256:"+strings.Repeat("A", 43))),
		with("where nothing listens", gfAccess(port, "root", "port", 1)),
	)
}

func gfRefused() []Step {
	port := &gfPort{}
	steps := bkStage("nobody", "elsewhere", "acme", "other")
	last := len(steps) - 1
	var lab *gfLab
	steps[last].Before = tnBoth(steps[last].Before, gfStart(port, func(l *gfLab) { lab = l }))
	as := func(who, name string, status int, changes ...any) Step {
		return tnSend(name, who, "POST", gfPath+"/jobs", gfBody(changes...), status)
	}
	to := func(connection, kind string, vmid int) obj {
		return obj{"connId": connection, "node": "pve1", "type": kind, "vmid": vmid}
	}
	from := func(connection, storage, volume string) obj {
		return obj{"kind": "pve", "connId": connection, "storage": storage, "volume": volume}
	}
	one := gfFile("etc/a.conf", 6)
	shell := []any{"method", "ssh", "ssh"}
	access := func(host string) obj { return gfAccess(port, "root", "host", host) }
	set := func(value string) func(testing.TB, *Side) {
		return tnSQL(`UPDATE settings SET value = '` + value + `' WHERE key = 'guest_file_restore'`)
	}
	return cnJoin(steps,
		as("", "as a visitor", 401),
		as("nobody", "without the permission", 403),
		as("elsewhere", "with a grant on another connection", 403),
		as("acme", "as a tenant", 202, "items", one).gfChecked(),
		as("other", "as another tenant", 403),
		as("acme", "a tenant into a guest of another", 202, "items", one, "target", to("c-gf", "qemu", 101)).gfChecked("status", "body", "gf", "database"),
		as("acme", "a tenant into a connection without a vDC", 404, "target", to("c-gfb", "qemu", 100)),
		as("acme", "a tenant from a storage of nobody", 403, "source", from("c-gf", "loose", "backup/vm/100/2025-12-15T00:00:00Z")),
		as("acme", "a tenant from another storage", 403, "source", from("c-gf", "far", "backup/vm/100/2025-12-15T00:00:00Z")),
		as("acme", "a tenant from a volume of another storage", 403, "source", from("c-gf", "pbs-a", "far:backup/vm/100/2025-12-15T00:00:00Z")),
		as("acme", "a tenant from a file on the storage", 403, "source", from("c-gf", "pbs-a", "backup/vzdump-qemu-100.vma")),
		as("acme", "a tenant from its namespace", 202, "items", list{obj{"path": "/etc/a.conf", "directory": false}}, "source", gfBackup()).gfChecked(),
		as("acme", "a tenant from the namespace of another", 403, "items", list{obj{"path": "/etc/a.conf", "directory": false}}, "source", gfBackup("namespace", "tenant-b")),
		as("acme", "a tenant from the root namespace", 403, "items", list{obj{"path": "/etc/a.conf", "directory": false}}, "source", gfBackup("namespace", "")),
		as("admin", "from an unknown backup server", 500, "items", list{obj{"path": "/etc/a.conf", "directory": false}}, "source", gfBackup("pbsId", "nope")),
		as("admin", "from an unknown connection", 500, "source", from("nope", "pbs-a", gfVolume)),
		as("admin", "into an unknown connection", 404, "target", to("nope", "qemu", 100)),
		as("admin", "through the agent of a container", 400, "target", to("c-gf", "lxc", 200)),
		as("admin", "from a storage no node has", 202, "items", one, "source", from("c-gf", "nowhere", "backup/ct/200/2025-12-15T00:00:00Z")),
		as("admin", "with SSH and nothing else", 400, "method", "ssh"),
		as("acme", "a tenant over SSH to a host that is not the guest", 400, append(shell, access("10.0.0.5"))...).gfChecked(),
		as("acme", "a tenant over SSH to a name", 400, append(shell, access("web.example.test"))...).gfChecked(),
		as("acme", "a tenant over SSH to the server itself", 400, append(shell, access("127.0.0.1"))...).gfChecked(),
		as("acme", "a tenant over SSH to a host of the provider", 400, append(shell, access("::ffff:10.9.8.7"))...).gfChecked().tnBefore(func(t testing.TB, s *Side) {
			lab.hostsAre = append(lab.hostsAre, "10.9.8.7")
			tnSQL(`INSERT INTO "ManagedHost" (id, "connectionId", node, ip, enabled, "updatedAt") VALUES ('mh-gf', '{{conn}}', 'secret', '10.9.8.7', true, now())`)(t, s)
		}),
		as("acme", "a tenant over SSH into a container to another host", 400, append(shell, access("10.0.0.5"), "target", to("c-gf", "lxc", 200))...).gfChecked(),
		as("acme", "a tenant over SSH while the addresses are not known", 400, append(shell, access("10.0.0.5"), "target", to("c-gf", "qemu", 100), "items", one)...).gfChecked().tnBefore(func(testing.TB, *Side) { lab.noAgent = true }),
		as("admin", "with the agent switched off", 403).tnBefore(set(`{"agentEnabled": false}`)),
		as("admin", "with SSH switched off", 403, append(shell, access("127.0.0.1"))...).tnBefore(set(`{"sshEnabled": false}`)),
		as("admin", "with damaged settings", 202, "items", one).tnBefore(tnBoth(set(`{"agentEnabled": 5}`), func(testing.TB, *Side) { lab.noAgent = false })),
		as("admin", "a file of the node of the storage", 202, "items", one, "destination", gfTo("/srv/direct")).tnBefore(
			tnSQL(`INSERT INTO "ManagedHost" (id, "connectionId", node, ip, enabled, "updatedAt") VALUES ('mh-gf2', 'c-gf', 'pve1', '127.0.0.1', true, now())`)),
		tnGet("the audit log", "admin", "/api/v1/audit?resourceType=guest_file_restore_job&limit=4", 200),
	)
}

func gfForms() []Step {
	steps := bkStage()
	last := len(steps) - 1
	port := &gfPort{n: 22}
	steps[last].Before = tnBoth(steps[last].Before, gfStart(&gfPort{}, nil))
	for _, try := range []struct {
		name string
		body any
	}{
		{"nothing", obj{}}, {"a list", list{}}, {"null", nil},
		{"wrong types", obj{"source": "x", "items": "x", "target": 5, "method": 5, "destination": nil, "conflict": "x", "ssh": "x"}},
		{"empty parts", obj{"source": obj{}, "items": list{}, "target": obj{}, "method": "x", "destination": obj{}, "ssh": obj{}}},
		{"an unknown source", gfBody("source", obj{"kind": "nfs"})},
		{"an empty source", gfBody("source", obj{"kind": "pve", "connId": " ", "storage": strings.Repeat("s", 129)})},
		{"an empty backup server", gfBody("source", obj{"kind": "pbs", "backupType": "x", "backupTime": -1, "namespace": strings.Repeat("n", 257), "archive": "drive.img.fidx"})},
		{"odd numbers", gfBody("source", gfBackup("backupTime", 1.5, "archive", "a/b.pxar.didx", "backupId", ""), "target", obj{"connId": "c-gf", "node": "", "type": "x", "vmid": 0})},
		{"odd items", gfBody("items", list{obj{"path": "etc", "directory": 1}, obj{"path": "", "directory": true}, obj{"path": "/root.pxar.didx/../x", "directory": true, "size": -1}, obj{"path": "/a\\..\\b", "directory": true}, 5})},
		{"whole archives", gfBody("items", list{obj{"path": "/root.pxar.didx", "directory": true}, obj{"path": "/drive-scsi0.img.fidx/part/1", "directory": true}, obj{"path": "/drive-scsi0.img.fidx/lvm/vg/root", "directory": true}, obj{"path": "/other/x", "directory": true}, gfItem("etc", true)})},
		{"the root of a backup server", gfBody("source", gfBackup(), "items", list{obj{"path": "/", "directory": true}, obj{"path": "/./", "directory": true}})},
		{"odd folders", gfBody("destination", obj{"mode": "x", "path": "relative", "windowsDrive": "CC"})},
		{"a folder that climbs", gfBody("destination", gfTo("/srv/../etc"))},
		{"odd access", gfBody("method", "ssh", "ssh", obj{"host": "", "port": 70000, "username": " ", "hostKeyFingerprint": "x"})},
		{"access without a secret", gfBody("method", "ssh", "ssh", gfAccess(port, "root", "password", ""))},
		{"access without the host key", gfBody("method", "ssh", "ssh", gfAccess(port, "root", "hostKeyFingerprint", nil))},
		{"too many items", gfBody("items", func() (all list) {
			for range 201 {
				all = append(all, gfItem("etc", true))
			}
			return all
		}())},
	} {
		steps = append(steps, tnSend("a job of "+try.name, "admin", "POST", gfPath+"/jobs", try.body, 400))
	}
	const jobs = gfPath + "/jobs"
	return cnJoin(steps,
		tnRaw("a job that is not JSON", "admin", "POST", jobs, "{", 400),
		tnRaw("a probe that is not JSON", "admin", "POST", gfPath+"/probe", "{", 400),
		tnSend("a probe of nothing", "admin", "POST", gfPath+"/probe", obj{}, 400),
		tnSend("a probe with odd access", "admin", "POST", gfPath+"/probe", obj{"target": obj{"connId": "c-gf", "node": "pve1", "type": "qemu", "vmid": 1e9}, "method": "ssh", "ssh": obj{"host": 5, "username": "x"}}, 400),
		tnSend("a probe without a secret", "admin", "POST", gfPath+"/probe", obj{"target": obj{"connId": "c-gf", "node": "pve1", "type": "qemu", "vmid": 1}, "method": "ssh", "ssh": obj{"host": "x", "username": "x"}}, 400),
		tnGet("a list with odd numbers", "admin", jobs+"?vmid=x&limit=0", 400),
		tnGet("a list with more odd numbers", "admin", jobs+"?vmid=0&limit=201&connId=%20", 400),
		tnGet("a list with parts of numbers", "admin", jobs+"?vmid=1.5&limit=1e1", 400),
		tnGet("a list with empty numbers", "admin", jobs+"?vmid=&limit=", 400),
	)
}

// gfOld are jobs of another time, as rows.
const gfOld = `INSERT INTO guest_file_restore_jobs (id, tenant_id, connection_id, node, vmid, guest_type, guest_name, source, items, method, destination, conflict, status, guest_os, bytes_done, bytes_read, bytes_total, files_done, current_path, error, log, created_by_email, created_at, started_at, completed_at, updated_at)
	SELECT v.id, v.tenant, v.conn, 'gone', v.vmid, 'qemu', NULL, '{"kind":"pve"}', '[{"path":"/x"}]', 'ssh', '{"mode":"original"}', 'keep', v.status, 'linux', 5000000000, 6, NULL, 1, '/etc/x', NULL, '[{"at":"2025-01-01T00:00:00.000Z","level":"info","msg":"old"}]', 'x@example.test',
		(now() AT TIME ZONE 'utc') - v.age::interval, (now() AT TIME ZONE 'utc') - v.age::interval, CASE WHEN v.status = 'completed' THEN (now() AT TIME ZONE 'utc') END, (now() AT TIME ZONE 'utc') - v.age::interval
	FROM (VALUES ('j-done', 'default', 'c-gf', 100, 'completed', '1 day'), ('j-stale', 'default', 'c-gf', 100, 'running', '3 minutes'), ('j-stale2', 'default', 'c-gf', 101, 'queued', '4 minutes'), ('j-stale3', 'default', 'c-gf', 101, 'queued', '5 minutes'), ('j-else', 'default', 'not-used', 100, 'completed', '2 days'),
		('j-expired', 'default', 'c-gf', 100, 'completed', '40 days'), ('j-expired-stale', 'default', 'c-gf', 100, 'running', '41 days'), ('j-acme', 'acme', 'c-gf', 100, 'completed', '1 hour'), ('j-fresh', 'default', 'c-gf', 100, 'running', '1 second')) v (id, tenant, conn, vmid, status, age)`

func gfJobs() []Step {
	const jobs = gfPath + "/jobs"
	var lab *gfLab
	gate := func(open bool) func(testing.TB, *Side) {
		return func(testing.TB, *Side) {
			lab.mu.Lock()
			defer lab.mu.Unlock()
			if open {
				close(lab.open)
			} else {
				lab.open = make(chan struct{})
			}
		}
	}
	steps := bkStage("nobody", "elsewhere", "acme", "other")
	last := len(steps) - 1
	steps[last].Before = tnBoth(steps[last].Before, gfStart(&gfPort{}, func(l *gfLab) { lab = l }))
	closes := func(s Step) Step { return s.cnAlso("database.guest_file_restore_jobs", gfClose) }
	cancel := func(name, as, id string, status int) Step {
		return tnSend(name, as, "POST", jobs+"/"+id+"/cancel", nil, status)
	}
	slow := gfBody("items", append(gfFile("etc/slow", 6), gfFile("etc/a.conf", 6)...))
	first := gfStep("a job that waits for its download", slow, 202).tnBefore(gate(false))
	first.Save = map[string]string{"first": "data.id"}
	second := gfStep("a job that waits for the first", gfBody(), 202)
	second.Save = map[string]string{"second": "data.id"}
	return cnJoin(steps,
		closes(tnGet("list", "admin", jobs, 200).tnBefore(tnSQL(gfOld))).cnAlso("body.data.6", "The last job is older than jobs are kept. Node shows it once more and then deletes it."),
		closes(tnGet("list again", "admin", jobs, 200)),
		tnGet("list one", "admin", jobs+"?limit=1", 200),
		tnGet("list of a guest", "admin", jobs+"?connId=c-gf&vmid=101", 200),
		tnGet("list as a visitor", "", jobs, 401),
		tnGet("list without the permission", "nobody", jobs, 403),
		tnGet("list with a grant on another connection", "elsewhere", jobs, 200).tnBut("body.data", "Node lists the jobs of every connection of the tenant. Go lists those where the caller may see backups, see docs/security-fixes.md."),
		tnGet("list of a connection with a grant on another", "elsewhere", jobs+"?connId=c-gf", 403),
		tnGet("list as a tenant", "acme", jobs, 200),
		tnGet("list as another tenant", "other", jobs, 200),
		tnGet("read a job", "admin", jobs+"/j-done", 200),
		closes(tnGet("read a job of a server that stopped", "admin", jobs+"/j-old", 200).tnBefore(tnSQL(`UPDATE guest_file_restore_jobs SET id = 'j-old', status = 'running', error = NULL, completed_at = NULL, updated_at = now() AT TIME ZONE 'utc' - interval '5 minutes', log = '{}' WHERE id = 'j-stale3'`))),
		tnGet("read a job as a visitor", "", jobs+"/j-done", 401),
		tnGet("read a job without the permission", "nobody", jobs+"/j-done", 403),
		tnGet("read a job with a grant on another connection", "elsewhere", jobs+"/j-done", 403),
		tnGet("read a job as another tenant", "other", jobs+"/j-acme", 404),
		tnGet("read an unknown job", "admin", jobs+"/nope", 404),
		cancel("cancel a job that ended", "admin", "j-done", 400),
		cancel("cancel a job of another server", "admin", "j-fresh", 200).tnBefore(tnSQL(`UPDATE guest_file_restore_jobs SET updated_at = now() AT TIME ZONE 'utc' WHERE id = 'j-fresh'`)),
		cancel("cancel as a visitor", "", "j-fresh", 401),
		cancel("cancel without the permission", "nobody", "j-fresh", 403),
		cancel("cancel with a grant on another connection", "elsewhere", "j-fresh", 403),
		cancel("cancel a job of another tenant", "acme", "j-fresh", 404),
		cancel("cancel an unknown job", "admin", "nope", 404),
		first, second,
		tnGet("list while they wait", "admin", jobs+"?limit=2", 200),
		cancel("cancel the job that waits for its turn", "admin", "{{second}}", 200),
		cancel("cancel the job that works", "admin", "{{first}}", 200),
		tnGet("read the job", "admin", jobs+"/{{first}}", 200),
		cancel("cancel it again", "admin", "{{first}}", 400),
		gfStep("a job after them", gfBody("items", gfFile("etc/a.conf", 6), "destination", gfTo("/srv/after")), 202),
		tnLost("list while the database is lost", "admin", jobs).tnBut("body", "Node sends an empty answer.", "headers.Content-Type", "Node sends an empty answer."),
		tnLost("read while the database is lost", "admin", jobs+"/j-done").tnBut("body.error", tnHidden),
	)
}

func gfProbe() []Step {
	port := &gfPort{}
	var lab *gfLab
	steps := bkStage("nobody", "elsewhere", "acme", "other")
	last := len(steps) - 1
	steps[last].Before = tnBoth(steps[last].Before, gfStart(port, func(l *gfLab) { lab = l }))
	target := obj{"connId": "c-gf", "node": "pve1", "type": "qemu", "vmid": 100}
	probe := func(name, as string, status int, changes ...any) Step {
		body := obj{"target": target, "method": "agent"}
		for i := 0; i < len(changes); i += 2 {
			body[changes[i].(string)] = changes[i+1]
		}
		return tnSend(name, as, "POST", gfPath+"/probe", body, status)
	}
	over := func(name, user string, changes ...any) Step {
		return probe(name, "admin", 200, "method", "ssh", "ssh", gfAccess(port, user, append([]any{"hostKeyFingerprint", nil}, changes...)...))
	}
	other := maps.Clone(target)
	other["vmid"] = 101
	return cnJoin(steps,
		probe("the agent", "admin", 200),
		probe("as a visitor", "", 401),
		probe("without the permission", "nobody", 403),
		probe("with a grant on another connection", "elsewhere", 403),
		probe("as a tenant", "acme", 200).gfChecked(),
		probe("as another tenant", "other", 404),
		probe("a guest of another tenant", "acme", 200, "target", other).gfChecked("status", "body", "gf"),
		probe("an unknown connection", "admin", 404, "target", obj{"connId": "nope", "node": "pve1", "type": "qemu", "vmid": 1}),
		probe("the agent of a container", "admin", 400, "target", obj{"connId": "c-gf", "node": "pve1", "type": "lxc", "vmid": 200}),
		probe("SSH without access", "admin", 400, "method", "ssh"),
		over("SSH", "root"), over("SSH to Windows", "win"), over("SSH to another system", "bsd"), over("SSH without SFTP", "nosftp"),
		over("SSH with the wrong password", "root", "password", "no"),
		over("SSH where nothing listens", "root", "port", 1),
		over("SSH to a name that does not exist", "root", "host", "nothing.invalid"),
		over("SSH with something that is no key", "keys", "password", nil, "privateKey", "none"),
		over("SSH with a key", "keys", "password", nil, "privateKey", gfKey("")),
		probe("SSH to another host as a tenant", "acme", 400, "method", "ssh", "ssh", gfAccess(port, "root")).gfChecked(),
		probe("an agent on Windows", "admin", 200).tnBefore(func(testing.TB, *Side) { lab.windows = true }),
		probe("an agent that may not run programs", "admin", 200).tnBefore(func(testing.TB, *Side) { lab.blocked = true }),
		probe("an agent that does not run", "admin", 200).tnBefore(func(testing.TB, *Side) { lab.noAgent = true }),
		probe("with the agent switched off", "admin", 403).tnBefore(tnSQL(`UPDATE settings SET value = '{"agentEnabled": false, "sshEnabled": false}' WHERE key = 'guest_file_restore'`)),
		probe("with SSH switched off", "admin", 403, "method", "ssh"),
	)
}

func gfTokens() []Step {
	port := &gfPort{}
	steps := bkStage()
	last := len(steps) - 1
	steps[last].Before = cnAll(steps[last].Before, gfStart(port, nil), tnSQL(gfOld), tnTokens("reader: backups:read", "restorer: backups:restore", "narrow: backups:restore backups:read"))
	one := gfFile("etc/a.conf", 6)
	probe := obj{"target": gfBody()["target"], "method": "agent"}
	send := func(name, token, path string, body any, status int) Step {
		return tnSend(name, "", "POST", gfPath+path, body, status).tnWith(token)
	}
	return cnJoin(steps,
		send("a job", "restorer", "/jobs", gfBody("items", one), 202),
		send("a job without the scope", "reader", "/jobs", gfBody(), 403),
		send("a job outside the token", "narrow", "/jobs", gfBody(), 403),
		send("a job from outside the token", "narrow", "/jobs", gfBody("target", obj{"connId": "{{conn}}", "node": "pve1", "type": "qemu", "vmid": 100}), 403),
		send("a job over SSH", "restorer", "/jobs", gfBody("method", "ssh", "ssh", gfAccess(port, "root")), 400),
		send("a probe", "restorer", "/probe", probe, 200),
		send("a probe without the scope", "reader", "/probe", probe, 403),
		send("a probe outside the token", "narrow", "/probe", probe, 403),
		tnGet("the jobs", "", gfPath+"/jobs?connId=c-gf&vmid=101", 200).tnWith("reader").cnAlso("database.guest_file_restore_jobs", gfClose),
		tnGet("the jobs without the scope", "", gfPath+"/jobs", 403).tnWith("restorer"),
		tnGet("the jobs of a connection outside the token", "", gfPath+"/jobs?connId=c-gf", 403).tnWith("narrow"),
		tnGet("the jobs with a token for one connection", "", gfPath+"/jobs", 403).tnWith("narrow"),
		tnGet("a job, which tokens may not", "", gfPath+"/jobs/j-done", 401).tnWith("reader"),
		send("cancel", "restorer", "/jobs/j-fresh/cancel", nil, 200),
		send("cancel without the scope", "reader", "/jobs/j-fresh/cancel", nil, 403),
		send("cancel outside the token", "narrow", "/jobs/j-fresh/cancel", nil, 403),
	)
}
