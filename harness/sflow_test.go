package harness

import (
	"strings"
	"testing"
)

func init() {
	scenarios["sflow-agents"] = sfAgents()
	scenarios["sflow-setup"] = sfSetup()
}

const (
	sfPath = "/api/v1/orchestrator/sflow/agents"
)

// sfNodes gives the connection four hosts: one that answers, one that refuses
// the connection, one that is switched off and one without an address.
var sfNodes = []string{
	cnSSHPort, `UPDATE "Connection" SET "sshEnabled" = true WHERE id = '{{conn}}'`, `DELETE FROM "ManagedHost"`,
	`INSERT INTO "ManagedHost" (id, "connectionId", node, ip, enabled, "sshAddress", "sshPort", "updatedAt") VALUES
		('m1', '{{conn}}', 'pve1', '127.0.0.1', true, NULL, NULL, now()), ('m2', '{{conn}}', 'pve2', '10.0.0.9', true, '127.0.0.1', 1, now()), ('m3', '{{conn}}', 'pve3', '10.0.0.10', false, NULL, NULL, now()), ('m4', '{{conn}}', 'pve4', NULL, true, NULL, NULL, now())`,
	// One without a way in, and one of a tenant that is reached at another address than its own.
	`WITH c AS (INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "apiTokenEnc", "sshEnabled", "sshPort", "updatedAt") VALUES ('c-closed', 'default', 'closed', 'pve', 'https://x', 'x', true, 1, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
	`INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "updatedAt") VALUES ('m5', 'c-closed', 'n1', '127.0.0.1', now())`,
	`INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "apiTokenEnc", "sshEnabled", "sshPort", "sshUser", "sshAuthMethod", "sshPassEnc", "updatedAt")
		SELECT 'c-mia', 'mia', 'theirs', 'pve', 'https://x', 'x', true, "sshPort", "sshUser", "sshAuthMethod", "sshPassEnc", now() FROM "Connection" WHERE id = '{{conn}}'`,
	`INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "sshAddress", "updatedAt") VALUES ('m6', 'c-mia', 'their', '10.0.0.11', '127.0.0.1', now())`,
}

// sfNode is what Open vSwitch on a node says.
type sfNode struct{ bridges, which, version, flow, links, guests, setup string }

func (n sfNode) reply(command string) SSHReply {
	said := n.bridges
	for part, output := range map[string]string{"which ovs-vsctl": n.which, "--version": n.version, "list sflow": n.flow, "ip -o link": n.links, "grep -H": n.guests, "create sflow": n.setup} {
		if strings.Contains(command, part) {
			said = output
		}
	}
	if message, failed := strings.CutPrefix(said, "FAIL "); failed {
		return SSHReply{Error: message, Code: 1}
	}
	return SSHReply{Output: said}
}

func sfSays(n sfNode) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		s.SSH.AnyOrder()
		s.SSH.ReplyWith(n.reply)
	}
}

// sfStage is a connection with SSH access, and a user who may manage it but not
// all connections.
func sfStage(users ...string) []Step {
	steps := cpStage(users...)
	return append(steps, tnGet("prepare", "admin", "/api/v1/favorites", 200).tnBefore(tnSQL(sfNodes...)))
}

func sfAgents() []Step {
	good := sfNode{bridges: "vmbr0\nvmbr1\n", version: "ovs-vsctl (Open vSwitch) 3.5.0\n", links: "1: lo: x\n2: tap100i0: x\n",
		flow:   "agent               : \"10.0.0.1\"\npolling             : 30\nsampling            : 512\ntargets             : [\"10.0.0.5:6343\"]\n",
		guests: "/etc/pve/nodes/pve1/qemu-server/100.conf:net0: virtio=BC:24:11:B6:00:5D,bridge=vmbr0\n"}
	list := func(name, as string) Step { return tnGet(name, as, sfPath, 200) }
	// A node that was set up is read again, because its answers are not kept.
	again := func(name string, n sfNode) []Step {
		return []Step{
			tnSend("forget before "+name, "admin", "POST", sfPath, obj{"nodes": sfOne("nope", "x"), "collectorTarget": "10.0.0.5:6343"}, 502),
			list(name, "admin").tnBefore(sfSays(n)),
		}
	}
	return cnJoin(sfStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"),
		list("list", "admin").tnBefore(sfSays(good)), list("once more", "admin"),
		list("with the permission to view", "viewer"), list("with a grant on the connection", "scoped"), list("with a grant on another connection", "elsewhere"), list("with a grant on a pool", "member"),
		list("as an MSP tenant", "mia"), list("as an IaaS tenant", "acme"),
		tnGet("as a visitor", "", sfPath, 401), tnGet("without the permission", "nobody", sfPath, 403),
		again("a node without Open vSwitch", sfNode{}),
		again("a program that is hard to find", sfNode{which: "/usr/bin/ovs-vsctl\nvmbr7\n", links: "1: lo"}),
		again("a program without bridges", sfNode{which: "/usr/bin/ovs-vsctl\n"}),
		again("a node without samples", sfNode{bridges: "vmbr0", version: "odd", flow: "nothing"}),
		again("a node that says something else", sfNode{bridges: "vmbr0", version: "v12.3.45.6", flow: "targets : [a.b:1, c.d:2]\nsampling : x", guests: "junk\n/x/100.conf:net0: nothing\n"}),
		again("a node that fails", sfNode{bridges: "FAIL no", version: "FAIL no", flow: "FAIL no", links: "FAIL no", guests: "FAIL no"}),
		tnLost("the database is lost", "admin", sfPath).tnBut("body.error", tnHidden),
	)
}

func sfOne(connection, node string) list {
	return list{obj{"connectionId": connection, "node": node, "ip": "1.2.3.4"}}
}

func sfSetup() []Step {
	const target = "10.0.0.5:6343"
	done := sfNode{setup: "SFLOW_OK:vmbr0\nSFLOW_OK:vmbr1\nSFLOW_ROUTE:10.0.0.1\n"}
	lab := sfOne("{{conn}}", "pve1")
	set := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", sfPath, body, status)
	}
	says := func(name, output string, status int) Step {
		return set(name, "admin", obj{"nodes": lab, "collectorTarget": "collector.test:6343"}, status).tnBefore(sfSays(sfNode{setup: output}))
	}
	with := func(name string, more obj, status int) Step {
		body := obj{"nodes": lab, "collectorTarget": target}
		for k, v := range more {
			body[k] = v
		}
		return set(name, "admin", body, status)
	}
	return cnJoin(sfStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"),
		set("set up", "admin", obj{"nodes": lab, "collectorTarget": target}, 200).tnBefore(sfSays(done)),
		with("set up with rates", obj{"samplingRate": 64, "pollingInterval": "60"}, 200),
		set("set up some", "admin", obj{"nodes": append(append(list{}, lab...), obj{"connectionId": "{{conn}}", "node": "pve2"}, obj{"connectionId": "{{conn}}", "node": "pve3", "ip": 5}, obj{"connectionId": "{{conn}}", "node": "pve4"}, obj{"connectionId": "{{conn}}", "node": "nope"},
			obj{"connectionId": "nope", "node": "pve1"}, obj{"connectionId": "c-mia", "node": "their"}, obj{"connectionId": "c-closed", "node": "n1"}, obj{}), "collectorTarget": "[fd00::5]:6343"}, 200),
		set("with a grant on the connection", "scoped", obj{"nodes": append(append(list{}, lab...), obj{"connectionId": "c-closed", "node": "n1"}), "collectorTarget": "10.0.0.6:6343"}, 200),
		set("with a grant on another connection", "elsewhere", obj{"nodes": lab, "collectorTarget": target}, 502), set("with a grant on a pool", "member", obj{"nodes": lab, "collectorTarget": target}, 502),
		set("as an MSP tenant", "mia", obj{"nodes": sfOne("c-mia", "their"), "collectorTarget": target}, 200), set("a node of the provider as an MSP tenant", "mia", obj{"nodes": lab, "collectorTarget": target}, 502),
		set("as an IaaS tenant", "acme", obj{"nodes": lab, "collectorTarget": target}, 502),
		set("as a visitor", "", obj{"nodes": lab, "collectorTarget": target}, 401), set("without the permission", "nobody", obj{"nodes": lab, "collectorTarget": target}, 403), set("with the permission to view", "viewer", obj{"nodes": lab, "collectorTarget": target}, 403),
		says("no bridges", "SFLOW_ROUTE:10.0.0.1\n", 502), says("a bridge that fails", "SFLOW_OK:vmbr0\nSFLOW_FAILED:vmbr1\nSFLOW_FAILED:vmbr2\nSFLOW_ROUTE:10.0.0.1\n", 502),
		says("a collector without an address", "SFLOW_OK:vmbr0\nSFLOW_UNRESOLVED\n", 502), says("a collector without a route", "SFLOW_OK:vmbr0\nSFLOW_ROUTE:\n", 502), says("a node that says little", "SFLOW_OK:vmbr0\n", 200), says("a command that fails", "FAIL ovs is off", 502),
		with("without nodes", obj{"nodes": list{}}, 400), with("nodes of another type", obj{"nodes": "pve1"}, 400), with("without a collector", obj{"collectorTarget": ""}, 400), with("a collector of another type", obj{"collectorTarget": 5}, 400),
		with("a collector with a command in it", obj{"collectorTarget": "x:1;reboot"}, 400), with("a collector that is a name", obj{"collectorTarget": "a"}, 502).tnBefore(sfSays(done)), with("a collector of odd marks", obj{"collectorTarget": "::"}, 502),
		with("too many samples", obj{"samplingRate": 63}, 400), with("half a sample", obj{"samplingRate": 100.5}, 400), with("no samples", obj{"samplingRate": nil}, 400), with("polling never", obj{"pollingInterval": 0}, 400), with("polling rarely", obj{"pollingInterval": 86401}, 400),
		tnRaw("broken JSON", "admin", "POST", sfPath, `{`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden), tnRaw("null", "admin", "POST", sfPath, `null`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden), with("a node that is null", obj{"nodes": list{nil}}, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		Step{Name: "the database is lost", As: "admin", Method: "POST", Path: sfPath, JSON: obj{"nodes": lab, "collectorTarget": target}, NoDatabase: true}.tnBut("body.error", tnHidden),
	)
}
