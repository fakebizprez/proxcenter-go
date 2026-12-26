package harness

import (
	"errors"
	"net"
	"regexp"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"crypto/ed25519"
	"crypto/sha256"

	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

func init() {
	for name, steps := range map[string][]Step{"connections-check": connectionsCheck(), "connections-ssh": connectionsSSH(), "connections-diagnostics": connectionsDiagnostics()} {
		scenarios[name], licensed[name] = steps, true
	}
}

// cnMeasured hides the numbers under these keys, which depend on the moment.
func cnMeasured(keys ...string) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		s.mask.measured = map[string]bool{}
		for _, k := range keys {
			s.mask.measured[k] = true
		}
	}
}

// cnSSHOn turns on SSH with the password of root for {{conn}}.
func cnSSHOn() Step {
	return tnSend("turn on SSH", "admin", "PATCH", cnConn, obj{"sshEnabled": true, "sshUser": "root", "sshAuthMethod": "password", "sshPassword": SSHPassword}, 200)
}

const cnSSHPort = `UPDATE "Connection" SET "sshPort" = {{ssh port}} WHERE id = '{{conn}}'`

// cnClock sets the clocks of both nodes, in seconds from now.
func cnClock(one, two int) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		s.PVE.Answer("GET /nodes/pve1/time", obj{"time": time.Now().Unix() + int64(one), "timezone": "UTC"})
		s.PVE.Answer("GET /nodes/pve2/time", obj{"time": time.Now().Unix() + int64(two)})
	}
}

func cnRights(path string, names ...string) obj {
	rights := obj{}
	for _, n := range names {
		rights[n] = 1
	}
	return obj{path: rights}
}

func connectionsCheck() []Step {
	const path = cnConn + "/check"
	run := func(name string) Step { return tnSend(name, "admin", "POST", path, nil, 200) }
	every := cnRights("/", "Sys.Audit", "VM.Audit", "Datastore.Audit", "VM.Console", "Sys.Console", "VM.PowerMgmt", "VM.Config.Disk", "VM.Config.CPU", "VM.Config.Memory", "VM.Config.Network", "VM.Config.Options", "VM.Config.HWType", "VM.Config.CDROM", "VM.Config.Cloudinit",
		"VM.Allocate", "VM.Clone", "VM.Snapshot", "VM.Snapshot.Rollback", "VM.Migrate", "VM.Backup", "Datastore.AllocateSpace", "Datastore.Allocate", "Datastore.AllocateTemplate", "Sys.Modify", "Sys.Incoming", "Sys.PowerMgmt", "SDN.Audit", "SDN.Allocate", "Pool.Audit", "Pool.Allocate", "Mapping.Audit", "Mapping.Modify", "SDN.Use", "VM.GuestAgent.Unrestricted")
	some := cnRights("/", "Sys.Audit", "VM.Audit", "VM.Allocate")
	some["/storage"] = obj{"Datastore.Audit": 0}
	some["/vms"] = obj{"VM.Audit": 1, "VM.Console": 0}
	const token = "GET /access/users/root@pam/token/harness"
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "acme", "mia"),
		cnRefused("check", "POST", path, nil),
		tnSend("check as a viewer", "viewer", "POST", path, nil, 403),
		tnSend("check as a tenant with a vDC", "acme", "POST", path, nil, 404).tnBefore(cnAll(tnSQL(tnAcmeVDC...), cnMeasured("latencyMs", "days", "skewSeconds"))),
		tnSend("check as another tenant", "mia", "POST", path, nil, 404),
		tnSend("check an unknown one", "admin", "POST", cnConns+"/nope/check", nil, 404),
		tnSend("check a backup server", "admin", "POST", cnConns+"/c-pbs/check", nil, 400).tnBefore(tnSQL(cnBackups)),
		run("check a cluster that shows little"),
		tnSend("check with every right", "scoped", "POST", path, nil, 200).tnBefore(cnAll(cnClock(0, 60), cnPVE("GET /access/permissions", every,
			"GET /nodes/pve1/version", obj{"version": "9.1.2"}, "GET /nodes/pve2/version", obj{"version": "8.2.4"}))).tnBut("body.items.4.params.count", cnMoreRights),
		cnTwoMore(run("check with some rights")).tnBefore(cnAll(cnClock(-3600, 0), cnPVE("GET /access/permissions", some, token, obj{"privsep": 1}, "GET /nodes/pve2/version", obj{"version": "pve-manager/6.4/abc"},
			"GET /nodes", list{pveNode("pve1"), pveNode("pve2"), obj{"node": "pve3", "status": "offline"}}))),
		run("check without rights").tnBefore(cnPVE("GET /access/permissions", obj{}, token, obj{"privsep": 0}, "GET /nodes/pve2/version", obj{"version": "odd"}, "GET /nodes/pve2/time", obj{}, "GET /cluster/status", list{obj{"type": "node", "name": "pve1", "online": 1}})),
		run("check after quorum is lost").tnBefore(cnPVE(token, obj{"expire": 0}, "GET /cluster/status", list{obj{"type": "cluster", "name": "lab", "quorate": 0}, obj{"type": "node", "name": "pve1", "online": 1}, obj{"type": "node", "name": "pve2", "online": 0}})),
		run("check with a node offline").tnBefore(cnPVE("GET /cluster/status", list{obj{"type": "cluster", "name": "lab", "quorate": 1}, obj{"type": "node", "name": "pve1", "online": 1}, obj{"type": "node", "name": "pve2", "online": 0}})),
		run("check the other addresses").tnBefore(tnSQL(`DELETE FROM "ManagedHost"`, `INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "ipVerified", enabled, "updatedAt") VALUES
			('m1', '{{conn}}', 'pve1', 'localhost', true, true, now()), ('m2', '{{conn}}', 'pve2', 'nowhere.invalid', true, true, now()), ('m4', '{{conn}}', 'pve4', 'elsewhere.invalid', false, true, now()), ('m5', '{{conn}}', 'pve5', 'off.invalid', true, false, now())`)),
		tnSend("check behind a proxy, with an old fingerprint", "admin", "POST", cnConns+"/c-proxy/check", nil, 200).tnBefore(tnSQL(cnCopy)),
		tnSend("check a certificate nobody trusts", "admin", "POST", cnConns+"/c-strict/check", nil, 200).tnBut("body.items.4.params.error", cnAdvice, "body.items.5.params.error", cnAdvice, "body.items.6.params.error", cnAdvice, "body.items.7.params.error", cnAdvice),
		tnSend("check a host that is off", "admin", "POST", cnConns+"/c-off/check", nil, 200),
		cnSSHOn(),
		run("check SSH").tnBefore(cnAll(cnAnswerSSH, tnSQL(cnSSHPort, `DELETE FROM "ManagedHost"`, `INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "ipVerified", enabled, "sshAddress", "updatedAt") VALUES ('m1', '{{conn}}', 'pve1', '127.0.0.1', true, true, NULL, now()), ('m2', '{{conn}}', 'pve2', '10.0.0.9', true, false, ' 127.0.0.1 ', now())`))),
		run("check SSH with an unknown host key").tnBefore(tnSQL(`DELETE FROM ssh_host_keys`)),
		run("check SSH without a password").tnBefore(tnSQL(`UPDATE "Connection" SET "sshPassEnc" = NULL WHERE id = '{{conn}}'`)),
		run("check while Proxmox is down").tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		run("check while the token is refused").tnBefore(breakPVE(Unauthorized)),
		cnLost(run("the database is lost")),
	)
}

const cnMoreRights = "Go also looks for SDN.Use, which Proxmox asks for at each card, and for the right to run programs through a guest agent. See docs/install.md."

// cnTwoMore leaves these two out where they are missing, and compares the rest.
func cnTwoMore(s Step) Step {
	s.Rewrites = []*Rewrite{{Place: "body.items", Match: regexp.MustCompile(`"id":"privileges\.(sdn-use|guest-agent)"`), Drop: true, Why: cnMoreRights}}
	return s
}

// cnLost cuts off the database during a step. Node answers as for a tenant that
// may not know of the route.
func cnLost(s Step) Step {
	s.NoDatabase, s.Status = true, 404
	return s.tnBut("status", cnUnchecked, "body", "Follows from the status.", "headers.Content-Type", "Follows from the status.")
}

const cnAdvice = "Node.js adds advice about its own options."

// cnCopy adds the cluster again in other states. Node remembers a connection for
// a minute, so {{conn}} itself cannot be changed.
const cnCopy = `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "behindProxy", fingerprint, "apiTokenEnc", "updatedAt")
	SELECT v.id, v.id, 'pve', coalesce(v.url, c."baseUrl"), v.insecure, v.proxy, v.print, c."apiTokenEnc", now() FROM "Connection" c CROSS JOIN
	(VALUES ('c-proxy', NULL, true, true, 'AA:BB'), ('c-strict', NULL, false, false, '46:81:74:FD:18:AE:99:0A:0A:1E:10:56:8E:30:F9:81:9A:8A:CD:23:22:4C:31:9F:4E:C3:EB:4F:6F:29:80:D9'), ('c-off', 'https://127.0.0.1:1', true, false, NULL)) v (id, url, insecure, proxy, print) WHERE c.id = '{{conn}}' RETURNING id) INSERT INTO provider_connections (connection_id) SELECT id FROM c`

// cnBackups adds the backup server c-pbs.
const cnBackups = `INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") SELECT 'c-pbs', 'backups', 'pbs', '{{pbs}}', true, "apiTokenEnc", now() FROM "Connection" WHERE id = '{{conn}}'`

func cnAnswerSSH(_ testing.TB, s *Side) { s.SSH.Answer("hostname", "pve1\n") }

// cnOps adds an SSH server at {{ops port}} that lets in ops, an account that
// needs sudo.
func cnOps(t testing.TB, s *Side) {
	seed := sha256.Sum256([]byte("harness host key"))
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if c.User() == "ops" && string(password) == SSHPassword {
			return nil, nil
		}
		return nil, errors.New("wrong user or password")
	}}
	config.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go s.SSH.serve(conn, config)
		}
	}()
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	s.variables["ops port"], s.mask.numbers[port] = port, "<ops port>"
	s.mask.hide("127.0.0.1:"+port, "<ops host>")
	if _, err := s.DB.Exec(t.Context(), `INSERT INTO ssh_host_keys (id, host, key_type, key_data, confirmed_at, last_used_at) VALUES ('ops', $1, $2, $3, now(), now())`, "127.0.0.1:"+port, signer.PublicKey().Type(), signer.PublicKey().Marshal()); err != nil {
		t.Error(err)
	}
	for _, kind := range []string{"pve", "pbs"} {
		var asked []nodessh.SudoRule
		rules, _ := nodessh.SudoRules("")
		for _, r := range rules {
			for _, profile := range nodessh.SudoProfiles(kind) {
				if r.Profile == profile {
					asked = append(asked, r)
				}
			}
		}
		answer := "PXC_SUDO_VERSION:Sudo version 1.9.16p2\nPXC_RULE:pxc-migrations:no\n"
		if len(asked) > 1 {
			answer += "PXC_RULE:" + asked[0].ID + ":yes\nPXC_RULE:" + asked[1].ID + ":no\nPXC_OPEN:" + asked[0].ID + "\n"
		}
		s.SSH.Answer(nodessh.SudoCheckCommand(asked), answer)
	}
}

func connectionsSSH() []Step {
	const path = cnConn + "/test-ssh"
	try := func(name string, body any, status int) Step { return tnSend(name, "admin", "POST", path, body, status) }
	ops := obj{"sshEnabled": true, "sshUser": " ops ", "sshPort": "{{ops port}}", "sshUseSudo": true, "sshAuthMethod": "password", "sshPassword": SSHPassword}
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "acme", "mia"),
		cnRefused("test", "POST", path, nil),
		tnSend("test as a viewer", "viewer", "POST", path, nil, 403),
		tnSend("test as a tenant with a vDC", "acme", "POST", path, nil, 404).tnBefore(tnSQL(tnAcmeVDC...)),
		tnSend("test as another tenant", "mia", "POST", path, nil, 404),
		tnSend("test an unknown one", "admin", "POST", cnConns+"/nope/test-ssh", nil, 404),
		try("test while SSH is off", nil, 400),
		try("test without a password", obj{"sshEnabled": true, "sshAuthMethod": "password"}, 400),
		try("test without a key", obj{"sshEnabled": true, "sshAuthMethod": "key", "sshKey": " "}, 400),
		cnSSHOn(),
		tnSend("test what is stored", "scoped", "POST", path, nil, 200).tnBefore(cnAll(cnAnswerSSH, tnSQL(cnSSHPort, `INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "sshAddress", "updatedAt") VALUES ('m2', '{{conn}}', 'pve2', '10.0.0.9', '127.0.0.1', now()) ON CONFLICT ("connectionId", node) DO UPDATE SET "sshAddress" = excluded."sshAddress"`))),
		tnRaw("test with broken JSON", "admin", "POST", path, `{`, 200),
		try("test a wrong password", obj{"sshPassword": "wrong"}, 200),
		try("test another way in than the stored one", obj{"sshAuthMethod": "key"}, 400),
		try("test a broken key", obj{"sshAuthMethod": "key", "sshKey": "KEY", "sshPassphrase": "x"}, 200),
		try("test with sudo as root", obj{"sshUseSudo": true}, 200),
		try("turn SSH off in the form", obj{"sshEnabled": false}, 400),
		try("test an account that needs sudo", ops, 200).tnBefore(cnOps),
		try("test an account that needs sudo and may not enter", obj{"sshUser": "ops", "sshUseSudo": true}, 200),
		try("test an unknown host key", nil, 200).tnBefore(tnSQL(`DELETE FROM ssh_host_keys WHERE id = 'harness'`)),
		tnSend("test a backup server", "admin", "POST", cnConns+"/c-pbs/test-ssh", ops, 200).tnBefore(tnSQL(cnBackups)),
		tnSend("test a hypervisor", "admin", "POST", cnConns+"/c-esx/test-ssh", ops, 200).tnBefore(tnSQL(`INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c-esx', 'old', 'vmware', 'https://127.0.0.1:1/sdk', 'x', now())`)),
		tnSend("test a hypervisor with a wrong password", "admin", "POST", cnConns+"/c-esx/test-ssh", obj{"sshEnabled": true, "sshPort": "{{ops port}}", "sshAuthMethod": "password", "sshPassword": "wrong"}, 200),
		try("test while Proxmox is down", nil, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
	)
}

func connectionsDiagnostics() []Step {
	const path = cnConn + "/diagnostics"
	show := func(name string) Step { return tnGet(name, "admin", path, 200) }
	store := func(name, status string, used int) obj {
		return obj{"type": "storage", "storage": name, "node": "pve1", "status": status, "disk": used, "maxdisk": 1000}
	}
	const pbs = cnConns + "/c-pbs/diagnostics"
	const main = "GET /admin/datastore/main/status"
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "acme", "mia"),
		cnRefused("diagnose", "GET", path, nil),
		tnGet("diagnose as a tenant with a vDC", "acme", path, 403).tnBefore(cnAll(tnSQL(tnAcmeVDC...), cnMeasured("durationMs"))),
		tnGet("diagnose as another tenant", "mia", path, 403),
		tnGet("diagnose an unknown one", "admin", cnConns+"/nope/diagnostics", 404),
		tnGet("diagnose an unknown one without the permission", "nobody", cnConns+"/nope/diagnostics", 403),
		show("diagnose a cluster that shows little"),
		cnSSHOn(),
		tnGet("diagnose as a viewer", "viewer", path, 200).tnBefore(cnAll(cnAnswerSSH, tnSQL(cnSSHPort, `UPDATE "Connection" SET "hasCeph" = true WHERE id = '{{conn}}'`), cnPVE("GET /access/permissions", obj{}, "GET /cluster/ceph/status", obj{"health": obj{"status": "HEALTH_OK"}}))),
		tnGet("diagnose with a grant on it", "scoped", path, 200),
		show("diagnose an old cluster that fills up").tnBefore(cnPVE("GET /version", obj{"version": "6.4"}, "GET /cluster/ceph/status", obj{"health": obj{"status": "HEALTH_WARN", "checks": obj{"OSD_DOWN": obj{"summary": obj{"message": "1 osds down"}}, "MON_CLOCK": obj{"message": "skew"}, "ODD": obj{}}}},
			"GET /cluster/status", list{obj{"type": "cluster", "name": "lab", "quorate": 1}, obj{"type": "node", "online": 1}, obj{"type": "node", "online": 0}}, "GET /cluster/resources", list{store("a", "available", 900), store("b", "unknown", 1), store("c", "active", 1)})),
		show("diagnose a cluster in trouble").tnBefore(cnPVE("GET /cluster/ceph/status", obj{"health": obj{"status": "HEALTH_ERR"}}, "GET /cluster/status", list{obj{"type": "cluster", "name": "lab", "quorate": 0}, obj{"type": "node", "online": 1}}, "GET /cluster/resources", list{store("a", "available", 960)})),
		show("diagnose a single node").tnBefore(cnPVE("GET /cluster/ceph/status", nil, "GET /cluster/status", list{obj{"type": "node", "online": 1}})),
		show("diagnose with an unknown host key").tnBefore(tnSQL(`DELETE FROM ssh_host_keys`)),
		show("diagnose while Proxmox is down").tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnSend("add a backup server", "admin", "POST", cnConns, obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}, 201),
		tnGet("diagnose a backup server", "admin", pbs, 200).tnBefore(tnSQL(`UPDATE "Connection" SET id = 'c-pbs' WHERE type = 'pbs'`)),
		tnGet("diagnose a backup server as a viewer of connections", "viewer", pbs, 403),
		tnGet("diagnose a backup server that fills up", "admin", pbs, 200).tnBefore(cnPBS(main, obj{"total": 1000, "used": 900}, "GET /admin/datastore", list{obj{"store": "main"}, obj{"store": "gone"}})),
		tnGet("diagnose a backup server that is full", "admin", pbs, 200).tnBefore(cnPBS(main, obj{"total": 1000, "used": 999})),
		tnGet("diagnose a backup server that is down", "admin", pbs, 200).tnBefore(cnBreakPBS(Down)).tnBut("backup server", tnRepeated),
		tnGet("diagnose a hypervisor", "admin", cnConns+"/c-esx/diagnostics", 200).tnBefore(tnSQL(`INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c-esx', 'old', 'vmware', 'https://127.0.0.1:1', 'x', now()), ('c-xcp', 'xen', 'xcpng', 'nonsense', 'x', now())`)),
		tnGet("diagnose a hypervisor without an address", "admin", cnConns+"/c-xcp/diagnostics", 200),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}
