package harness

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
)

func init() {
	for name, steps := range map[string][]Step{"ai-proposals": aiProposals(), "ai-plans": aiPlans(), "ai-execute": aiExecute(), "ai-execute-refused": aiExecuteRefused()} {
		scenarios[name], licensed[name] = steps, true
	}
	// Maintenance goes over SSH, which Node with a license leaves to the orchestrator.
	// Record with Node 26, as the other scenarios with cpRelay.
	delete(licensed, "ai-execute")
	prepared["ai-execute"] = cpRelay
}

var aiAllKinds = []string{"start", "shutdown", "reboot", "snapshot", "migrate", "drs_apply", "backup_add", "maintenance"}

// aiMovable lets web and dns move to the other node of the cluster.
var aiMovable = guAnswers(
	"GET /nodes/pve1/qemu/100/migrate", obj{"running": 1, "allowed_nodes": list{"pve2"}, "local_disks": list{}, "local_resources": list{}},
	"GET /nodes/pve2/qemu/101/migrate", obj{"running": 1, "allowed_nodes": list{"pve1"}, "local_disks": list{}, "local_resources": list{}},
	"POST /nodes/pve1/qemu/100/migrate", guUPID+"qmigrate:100:root@pam!harness:",
	"GET /cluster/replication", list{}, "GET /nodes/pve1/qemu/100/snapshot", list{obj{"name": "current"}}, "GET /nodes/pve1/qemu/100/status/current", obj{"status": "running"},
	"PUT /cluster/backup/b1", nil, "GET /cluster/backup/b1", obj{"id": "b1", "enabled": 1, "vmid": "100,900", "storage": "local"},
	"POST /nodes/pve1/qemu/100/snapshot", guUPID+"qmsnapshot:100:root@pam!harness:",
	"POST /nodes/pve1/qemu/100/status/reboot", guUPID+"qmreboot:100:root@pam!harness:", "POST /nodes/pve1/qemu/100/status/shutdown", guUPID+"qmshutdown:100:root@pam!harness:",
	"POST /nodes/pve2/lxc/200/status/start", "UPID:pve2:0001A2B3:0C4D5E6F:6BCD1234:vzstart:200:root@pam!harness:",
)

// aiWants asks for something in a conversation where actions are possible.
func aiWants(name, as, words string, calls ...aiCall) Step {
	s := aiCalls(name, as, words, calls...)
	s.JSON.(obj)["conversationId"] = "c-1"
	return s
}

func aiPropose(pairs ...any) aiCall {
	o := obj{}
	for i := 0; i < len(pairs); i += 2 {
		o[pairs[i].(string)] = pairs[i+1]
	}
	if o["finding"] != nil {
		return aiCall{"propose_remediation_plan", o}
	}
	return aiCall{"propose_action", o}
}

func aiProposals() []Step {
	p := aiPropose
	off := aiActions("default", 10)
	return cnJoin(cnStage("elsewhere", "viewer", "scoped", "member", "mia"),
		aiWants("nothing is on", "admin", "Restart web", p("action", "reboot", "guest", "web")).aiAlso(guAll(aiReady, aiAlone, aiMovable)).tnBut(onlyReads, ivGrowth),
		aiWants("nothing is allowed", "admin", "Restart web", p("action", "reboot", "guest", "web")).aiAlso(off),
		aiWants("restart and shut down", "admin", "Restart web and shut it down", p("action", "reboot", "guest", "web"), p("action", "shutdown", "guest", "100"), p("action", "start", "guest", "web"), p("action", "reboot", "guest", "web")).aiAlso(aiActions("default", 10, aiAllKinds...)),
		aiCalls("without a conversation", "admin", "Restart web", p("action", "reboot", "guest", "web")),
		aiWants("a guest nobody named", "admin", "Restart it", p("action", "reboot", "guest", "web"), p("action", "start", "guest", "dns"), p("action", "snapshot", "guest", "db", "snapshot_name", "before")),
		aiWants("a number nobody wrote", "admin", "Start the one that is off", p("action", "start", "guest", "200"), p("action", "start", "guest", "999")),
		aiWants("a number", "admin", "Start 200", p("action", "start", "guest", "200")),
		aiWants("a part of a name", "admin", "Restart web-old and dns_2", p("action", "reboot", "guest", "web"), p("action", "start", "guest", "dns")),
		aiWants("things that cannot be", "admin", "Start golden, restart dns and delete web", p("action", "start", "guest", "golden"), p("action", "reboot", "guest", "dns"), p("action", "delete", "guest", "web"), p("guest", "web")),
		aiWants("snapshots", "admin", "Take a snapshot of web and dns", p("action", "snapshot", "guest", "web", "snapshot_name", "before-update"), p("action", "snapshot", "guest", "dns", "snapshot_name", "a"), p("action", "snapshot", "guest", "dns", "snapshot_name", "9 lives")),
		aiWants("moves", "admin", "Move web to pve2, and db", p("action", "migrate", "guest", "web", "target_host", "pve2"), p("action", "migrate", "guest", "db"), p("action", "migrate", "guest", "web", "target_host", "pve9")),
		aiWants("a move to a host only the model names", "admin", "Move web", p("action", "migrate", "guest", "web", "target_host", "pve3"), p("action", "migrate", "guest", "web", "target_host", "pve1")),
		aiWants("moves that cannot be", "admin", "Move dns to pve1, and web to pve1 and pve3", p("action", "migrate", "guest", "dns", "target_host", "pve1"), p("action", "migrate", "guest", "web", "target_host", "pve1"), p("action", "migrate", "guest", "web", "target_host", "pve3")),
		aiWants("a move that Proxmox refuses", "admin", "Move web to pve2", p("action", "migrate", "guest", "web", "target_host", "pve2")).aiAlso(guAnswers("GET /nodes/pve1/qemu/100/migrate",
			obj{"allowed_nodes": list{}, "not_allowed_nodes": obj{"pve2": obj{"unavailable_storages": list{"fast", "slow"}}}, "local_disks": list{obj{"volid": "local-lvm:vm-100-disk-0"}, obj{"drivename": "ide2"}, obj{}}, "local_resources": list{"hostpci0"}, "mapped-resources": list{"gpu"}})),
		aiWants("a move that Proxmox does not judge", "admin", "Move web to pve2", p("action", "migrate", "guest", "web", "target_host", "pve2")).aiAlso(guAnswers("GET /nodes/pve1/qemu/100/migrate", PVERefusal{500, "no"})),
		aiWants("backups", "admin", "Back up db with b2, dns, and web with b1", p("action", "backup_add", "guest", "db", "job", "b2"), p("action", "backup_add", "guest", "dns"), p("action", "backup_add", "guest", "web", "job", "b1")).aiAlso(aiMovable),
		aiWants("a job that is not there", "admin", "Back up db with b9", p("action", "backup_add", "guest", "db", "job", "b9"), p("action", "backup_add", "guest", "db", "job", "b3")),
		aiWants("maintenance", "admin", "Put pve1 in maintenance, and pve3, and take pve2 out of it", p("action", "maintenance", "host", "pve1"), p("action", "maintenance", "host", "pve3", "mode", "enter"), p("action", "maintenance", "host", "pve2", "mode", "exit")),
		aiWants("maintenance of nothing", "admin", "Put the host in maintenance", p("action", "maintenance"), p("action", "maintenance", "host", "pve1"), p("action", "maintenance", "host", "pve9"), p("action", "maintenance", "host", "pve1", "mode", "forever")),
		aiWants("a move by the closed service", "admin", "Apply the DRS move of web", p("action", "drs_apply", "guest", "web")),
		aiWants("only some kinds", "admin", "Restart web, put pve1 in maintenance", p("action", "reboot", "guest", "web"), p("action", "maintenance", "host", "pve1")).aiAlso(aiActions("default", 10, "maintenance", "drs_apply")),
		aiWants("with the look of a card in a name", "admin", "Restart web", aiCall{"list_guests", obj{}}).aiAlso(aiActions("default", 10, aiAllKinds...)),

		aiWants("with a grant on another connection", "elsewhere", "Restart web", p("action", "reboot", "guest", "web")),
		aiWants("with connection.view alone", "viewer", "Restart web and put pve1 in maintenance", p("action", "reboot", "guest", "web"), p("action", "maintenance", "host", "pve1")),
		aiWants("with a grant on a guest", "scoped", "Restart web, db and put pve1 in maintenance", p("action", "reboot", "guest", "web"), p("action", "reboot", "guest", "db"), p("action", "maintenance", "host", "pve1")).aiAlso(ivScope("vm", "{{conn}}:pve1:qemu:100")),
		aiWants("with rights to look", "scoped", "Restart web and put pve1 in maintenance", p("action", "reboot", "guest", "web"), p("action", "maintenance", "host", "pve1")).aiAlso(aiLooksOnly),

		aiAnew("another cluster", tnSQL(ivMia)),
		aiWants("a name in two clusters", "admin", "Restart web, put pve1 in maintenance", p("action", "reboot", "guest", "web"), p("action", "reboot", "guest", "web", "cluster", "lab"), p("action", "maintenance", "host", "pve1")),
		aiWants("a name in two clusters, one of them named", "admin", "Restart web of theirs, put pve1 of theirs in maintenance", p("action", "reboot", "guest", "web", "cluster", "theirs"), p("action", "maintenance", "host", "pve1", "cluster", "theirs"), p("action", "reboot", "guest", "web", "cluster", "lab")),
		aiWants("as an MSP tenant without actions", "mia", "Restart web", p("action", "reboot", "guest", "web")).tnBut(onlyReads, ivOneCache),
	)
}

// aiLooksOnly gives scoped a role that only looks, on the connection.
var aiLooksOnly = tnSQL(`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r_look', 'Look', true, now(), now()) ON CONFLICT DO NOTHING`,
	`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_look', id FROM rbac_permissions WHERE name IN ('connection.view', 'node.view', 'vm.view') ON CONFLICT DO NOTHING`,
	`UPDATE rbac_user_roles SET role_id = 'r_look', scope_type = 'connection', scope_target = '{{conn}}' WHERE id = 'h2'`)

// aiBusy fills the memory of pve1 with four guests.
var aiBusy = guAnswers("GET /cluster/resources", list{
	guGuest("qemu", 100, "pve1", "apps", "prod;web", "name", "web", "mem", 12*ivGiB, "maxmem", 16*ivGiB), guGuest("qemu", 110, "pve1", "", "", "name", "tied", "mem", 20*ivGiB, "maxmem", 20*ivGiB),
	guGuest("lxc", 111, "pve1", "", "", "name", "small", "mem", 4*ivGiB, "maxmem", 5*ivGiB), guGuest("qemu", 112, "pve1", "", "", "name", "disk", "mem", 14*ivGiB, "maxmem", 14*ivGiB), guGuest("qemu", 101, "pve2", "", "", "name", "db"), guGuest("lxc", 200, "pve2", "apps", "infra", "name", "dns", "status", "stopped"),
	ivNode("pve2", "online", "cpu", 0.1, "mem", 4*ivGiB, "maxmem", 64*ivGiB, "maxcpu", 8), ivNode("pve1", "online", "cpu", 0.1, "mem", 60*ivGiB, "maxmem", 64*ivGiB, "maxcpu", 16), ivNode("pve3", "offline"),
}, "GET /nodes", list{obj{"node": "pve1", "status": "online", "mem": 60 * ivGiB, "maxmem": 64 * ivGiB, "maxcpu": 16}, obj{"node": "pve2", "status": "online", "mem": 4 * ivGiB, "maxmem": 64 * ivGiB, "maxcpu": 8}, obj{"node": "pve3", "status": "offline"}},
	"GET /nodes/pve1/status", obj{}, "GET /nodes/pve2/status", obj{},
	"GET /nodes/pve1/qemu/110/migrate", obj{"allowed_nodes": list{"pve2"}, "local_resources": list{"hostpci0"}}, "GET /nodes/pve1/qemu/112/migrate", obj{"allowed_nodes": list{"pve2"}, "local_disks": list{obj{"volid": "local:x"}}},
	"GET /nodes/pve1/lxc/111/migrate", obj{"allowed-nodes": list{"pve2"}}, "GET /nodes/pve1/lxc/111/config", obj{"rootfs": "nfs:111/x.raw,size=4G", "mp0": "nfs:111/y.raw,mp=/x", "net0": "name=eth0"},
	"GET /storage", list{obj{"storage": "nfs", "type": "nfs", "shared": 1}, obj{"storage": "local", "type": "dir"}})

func aiPlans() []Step {
	p := aiPropose
	// Node runs the calls of one turn at once, and which of them comes first is
	// chance. So these come in turns.
	inTurns := func(name, as, words string, calls ...aiCall) Step {
		var turns []aiTurn
		for _, call := range calls {
			turns = append(turns, aiTurn{Calls: []aiCall{call}})
		}
		return aiWants(name, as, words).tnBefore(aiSays(turns...))
	}
	return cnJoin(cnStage("scoped"),
		aiWants("guests without a backup", "admin", "Protect every guest of lab", p("finding", "unprotected_guests"), p("finding", "unprotected_guests", "cluster", "lab")).aiAlso(guAll(aiReady, aiAlone, aiMovable, aiActions("default", 10, aiAllKinds...))).tnBut(onlyReads, ivGrowth),
		aiWants("guests without a backup, and few actions", "admin", "Protect every guest", p("finding", "unprotected_guests")).aiAlso(aiActions("default", 1, "backup_add")),
		aiWants("updates", "admin", "Update pve1", p("finding", "pending_updates", "host", "pve1")).aiAlso(aiActions("default", 10, aiAllKinds...)),
		aiWants("updates, and few actions", "admin", "Update pve1", p("finding", "pending_updates", "host", "pve1")).aiAlso(aiActions("default", 1, "maintenance")),
		aiWants("updates that cannot be counted", "admin", "Update pve2", p("finding", "pending_updates", "host", "pve2")).aiAlso(aiActions("default", 10, aiAllKinds...)),
		inTurns("a host nobody named", "admin", "Update them", p("finding", "pending_updates", "host", "pve1"), p("finding", "pending_updates"), p("finding", "pending_updates", "host", "pve9"), p("finding", "ghosts")),
		aiWants("a host with enough memory", "admin", "Relieve pve2", p("finding", "host_memory", "host", "pve2")),
		inTurns("a plan and more", "admin", "Update pve1 and restart web", p("action", "reboot", "guest", "web"), p("action", "shutdown", "guest", "web"), p("finding", "pending_updates", "host", "pve1"), p("action", "snapshot", "guest", "web", "snapshot_name", "x1")),
		inTurns("with rights to look", "scoped", "Update pve1 and protect all", p("finding", "pending_updates", "host", "pve1"), p("finding", "unprotected_guests")).aiAlso(aiLooksOnly),
		aiAnew("a full host", aiBusy),
		aiWants("a host short of memory", "admin", "Relieve pve1", p("finding", "host_memory", "host", "pve1")),
		aiWants("a host short of memory, and few actions", "admin", "Relieve pve1", p("finding", "host_memory", "host", "pve1")).aiAlso(guAll(aiActions("default", 1, "migrate"), guAnswers("GET /nodes/pve1/qemu/110/migrate", obj{"allowed_nodes": list{"pve2"}}))),
		aiWants("nothing that can move", "admin", "Relieve pve1", p("finding", "host_memory", "host", "pve1")).aiAlso(guAll(aiActions("default", 10, aiAllKinds...), guAnswers("GET /nodes/pve1/qemu/110/migrate", PVERefusal{500, "no"}, "GET /nodes/pve1/qemu/100/migrate", PVERefusal{500, "no"},
			"GET /nodes/pve1/lxc/111/config", obj{"rootfs": "local:111/x.raw,size=4G", "mp0": "/srv,mp=/x", "unused0": "gone:x"}))),
	)
}

// aiCard signs a card as the server does, for a user in a conversation, and
// keeps it as {{name}}.
func aiCard(name, user, tenant, conversation string, card obj) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		var filled obj
		if err := json.Unmarshal([]byte(s.fill(encode(card))), &filled); err != nil {
			t.Fatal(err)
		}
		key, err := hkdf.Key(sha256.New, []byte(appSecret), nil, "proxcenter-ai-actions/card", 32)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		e := json.NewEncoder(&b) // which sorts the fields
		e.SetEscapeHTML(false)
		if err := e.Encode(obj{"bind": obj{"conversationId": conversation, "tenantId": tenant, "userId": s.fill(user)}, "card": filled}); err != nil {
			t.Fatal(err)
		}
		m := hmac.New(sha256.New, key)
		m.Write(bytes.TrimSpace(b.Bytes()))
		filled["token"], filled["preflight"] = base64.RawURLEncoding.EncodeToString(m.Sum(nil)), obj{"ok": true, "checks": list{}}
		s.variables[name] = encode(filled)
	}
}

const aiLater = 4102444800000 // in the year 2100

// aiDone is the card of an action, by its number.
func aiDone(n int, kind string, target obj, params obj, more ...any) obj {
	card := obj{"actionId": fmt.Sprintf("00000000-0000-4000-8000-%012d", n), "kind": kind, "tier": "safe", "target": target, "params": params, "expiresAt": aiLater}
	if kind == "shutdown" || kind == "reboot" || kind == "maintenance" {
		card["tier"] = "disruptive"
	}
	for i := 0; i < len(more); i += 2 {
		card[more[i].(string)] = more[i+1]
	}
	return card
}

var (
	aiWeb  = obj{"connId": "{{conn}}", "cluster": "lab", "node": "pve1", "vmid": 100, "guestKind": "qemu", "name": "web"}
	aiDB   = obj{"connId": "{{conn}}", "cluster": "lab", "node": "pve2", "vmid": 101, "guestKind": "qemu", "name": "db"}
	aiDNS  = obj{"connId": "{{conn}}", "cluster": "lab", "node": "pve2", "vmid": 200, "guestKind": "lxc", "name": "dns"}
	aiHost = obj{"connId": "{{conn}}", "cluster": "lab", "node": "pve1", "name": "pve1"}
)

func aiChanged(target obj, name string, value any) obj {
	out := maps.Clone(target)
	out[name] = value
	return out
}

// aiConfirm confirms a card of a user in the conversation c-1.
func aiConfirm(name, as string, card obj, status int) Step {
	user, tenant := as, "default"
	switch as {
	case "admin":
		user = "{{admin id}}"
	case "mia", "acme":
		tenant = as
	}
	return aiSend(name, as, `{"card": {{the card}}, "conversationId": "c-1", "confirmed": true}`, status).tnBefore(aiCard("the card", user, tenant, "c-1", card))
}

func aiSend(name, as, body string, status int) Step {
	return tnRaw(name, as, "POST", aiPath+"/actions/execute", body, status)
}

// aiExecuteStage is cnStage with SSH access to the nodes.
func aiExecuteStage(users ...string) []Step {
	steps := cnStage(users...)
	for i := range steps {
		if steps[i].Name == "add a connection" {
			steps[i].JSON = obj{"name": "lab", "type": "pve", "baseUrl": "{{pve}}", "insecureTLS": true, "apiToken": PVEToken,
				"sshEnabled": true, "sshUser": "root", "sshAuthMethod": "password", "sshPassword": SSHPassword}
		}
	}
	return steps
}

var aiRun = guAll(aiReady, aiAlone, aiMovable, aiActions("default", 100, aiAllKinds...), func(t testing.TB, s *Side) {
	sql(`UPDATE "Connection" SET "sshPort" = $1`, s.SSH.Port)(t, s)
	tnSQL(ndAddresses)(t, s)
})

func aiExecute() []Step {
	do := func(name string, card obj, status int) Step { return aiConfirm(name, "admin", card, status) }
	step := func(n, step int, kind string, params obj, more ...any) obj {
		return aiDone(n, kind, aiWeb, params, append([]any{"planId", "00000000-0000-4000-9000-000000000001", "step", step}, more...)...)
	}
	return cnJoin(aiExecuteStage(),
		do("start", aiDone(1, "start", aiDNS, obj{}), 200).aiAlso(aiRun).tnBut(onlyReads, ivGrowth),
		do("start again with the same card", aiDone(1, "start", aiDNS, obj{}), 409),
		do("restart", aiDone(2, "reboot", aiWeb, obj{}), 200),
		do("shut down", aiDone(3, "shutdown", aiWeb, obj{}), 200),
		do("take a snapshot", aiDone(4, "snapshot", aiWeb, obj{"name": "before-update"}), 200),
		do("move", aiDone(5, "migrate", aiWeb, obj{"target": "pve2", "online": true}), 200).tnBut(onlyReads, aiNow),
		do("back up", aiDone(6, "backup_add", aiDB, obj{"jobId": "b1"}), 200).tnBut(onlyReads, aiNow),
		do("start maintenance", aiDone(7, "maintenance", aiHost, obj{"mode": "enter"}), 200).tnBut(onlyReads, aiNow, "database.ssh_host_keys", cpKeySeen),
		do("end maintenance that never began", aiDone(8, "maintenance", aiHost, obj{"mode": "exit"}), 409),
		do("apply a move of the closed service", aiDone(9, "drs_apply", aiWeb, obj{"recommendationId": "r1"}), 409).tnBut(onlyReads, aiNow),
		do("the second step of a plan first", step(11, 2, "reboot", obj{}, "after", 1), 409),
		do("the first step of a plan", step(10, 1, "snapshot", obj{"name": "step-1"}), 200).tnBut(onlyReads, aiNow),
		do("the second step of a plan", step(11, 2, "reboot", obj{}, "after", 1), 200).tnBut(onlyReads, aiNow),
		do("a step without its plan", aiDone(12, "reboot", aiWeb, obj{}, "after", 1), 409),
		do("Proxmox refuses", aiDone(13, "reboot", aiWeb, obj{}), 500).aiAlso(guAnswers("POST /nodes/pve1/qemu/100/status/reboot", PVERefusal{500, "VM is locked (backup)"})),
		do("again after Proxmox refused", aiDone(13, "reboot", aiWeb, obj{}), 500).tnBut("status", aiOnce, "body", aiOnce, "database.audit_logs", aiOnce, "proxmox", aiOnce),
		do("the route refuses", aiDone(14, "backup_add", aiDB, obj{"jobId": "b1"}), 404).aiAlso(guAnswers("GET /cluster/backup/b1", PVERefusal{404, "no such job 'b1'"})).tnBut(onlyReads, aiNow),
		do("again after the route refused", aiDone(14, "backup_add", aiDB, obj{"jobId": "b1"}), 200).aiAlso(guAnswers("GET /cluster/backup/b1", obj{"id": "b1", "vmid": "100"})).tnBut(onlyReads, aiNow),
		do("too many in one conversation", aiDone(15, "start", aiDNS, obj{}), 429).aiAlso(aiActions("default", 3, "start")),
		aiSend("in another conversation", "admin", `{"card": {{the card}}, "conversationId": "c-2"}`, 200).tnBefore(aiCard("the card", "{{admin id}}", "default", "c-2", aiDone(16, "start", aiDNS, obj{}))).tnBut(onlyReads, aiNow),
		aiWants("a real proposal", "admin", "Restart web", aiPropose("action", "reboot", "guest", "web")).aiAlso(guAll(aiActions("default", 100, aiAllKinds...), guAnswers("POST /nodes/pve1/qemu/100/status/reboot", guUPID+"qmreboot:100:root@pam!harness:"))).tnSave("the card", "actions.cards.0").tnBut(onlyReads, "After a guest was changed Node reads the whole inventory again. Go looks only at the list of guests."),
		aiSend("the user does not confirm twice", "admin", `{"card": {{the card}}, "conversationId": "c-1"}`, 400),
		aiSend("the user confirms", "admin", `{"card": {{the card}}, "conversationId": "c-1", "confirmed": true}`, 200).tnBut(onlyReads, aiNow),
		aiSend("the user confirms again", "admin", `{"card": {{the card}}, "conversationId": "c-1", "confirmed": true}`, 409),
		do("Proxmox is down", aiDone(17, "start", aiDNS, obj{}), 404).aiAlso(guAll(aiActions("default", 100, aiAllKinds...), breakPVE(Down))).tnBut(onlyReads, aiNow),
		do("the database is lost", aiDone(18, "start", aiDNS, obj{}), 0).aiAlso(breakPVE(Healthy)).tnBut("status", cnUnchecked, "body", cnUnchecked).aiNoDatabase(),
	)
}

const aiNow = "Node checks an action against its copy of the inventory, which may be old. Go asks Proxmox right before the action runs."

const aiOnce = "Node runs a card again after any error. Go does not after an error of the server, because the action may have happened."

func aiExecuteRefused() []Step {
	reboot := aiDone(1, "reboot", aiWeb, obj{})
	const body = `{"card": {{the card}}, "conversationId": "c-1", "confirmed": true}`
	mine := aiCard("the card", "{{admin id}}", "default", "c-1", reboot)
	return cnJoin(aiExecuteStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"),
		aiSend("as a visitor", "", body, 401).tnBefore(guAll(aiRun, tnTokens("power: vms:power vms:read"), mine)),
		aiSend("with a token", "", body, 401).tnWith("power"),
		aiSend("without the permission", "nobody", body, 403),
		aiConfirm("as an IaaS tenant", "acme", reboot, 404),
		aiSend("nothing", "admin", `{}`, 400),
		aiSend("broken JSON", "admin", `{`, 400),
		aiSend("a list", "admin", `[]`, 400),
		aiSend("a card that is none", "admin", `{"card": [], "conversationId": "c-1"}`, 400),
		aiSend("no conversation", "admin", `{"card": {{the card}}}`, 400),
		aiSend("a conversation with a long name", "admin", `{"card": {{the card}}, "conversationId": "`+strings.Repeat("c", 201)+`"}`, 400),
		aiSend("a card without a signature", "admin", `{"card": {"kind": "reboot"}, "conversationId": "c-1", "confirmed": true}`, 400),
		aiSend("the card of another conversation", "admin", `{"card": {{the card}}, "conversationId": "c-2", "confirmed": true}`, 400).tnBefore(mine),
		aiSend("the card of another user", "scoped", body, 400),
		aiSend("the card of another tenant", "mia", body, 400).tnBefore(aiCard("the card", "mia", "default", "c-1", reboot)),
		aiSend("an altered card", "admin", body, 400).tnBefore(guAll(mine, func(_ testing.TB, s *Side) {
			s.variables["the card"] = strings.Replace(s.variables["the card"], `"vmid":100`, `"vmid":101`, 1)
		})),
		aiSend("a card with something added", "admin", body, 400).tnBefore(guAll(mine, func(_ testing.TB, s *Side) {
			s.variables["the card"] = strings.Replace(s.variables["the card"], `{`, `{"after":0,`, 1)
		})),
		aiSend("a card whose checks were altered", "admin", `{"card": {{the card}}, "conversationId": "c-1", "confirmed": "yes"}`, 400).tnBefore(guAll(mine, func(_ testing.TB, s *Side) {
			s.variables["the card"] = strings.Replace(s.variables["the card"], `"ok":true`, `"ok":false`, 1)
		})),
		aiConfirm("an expired card", "admin", aiDone(2, "reboot", aiWeb, obj{}, "expiresAt", 1700000000000), 400),
		aiConfirm("a tier that lies", "admin", aiDone(3, "reboot", aiWeb, obj{}, "tier", "safe"), 400).with(func(s *Step) { s.Raw = strings.Replace(s.Raw, "true", "false", 1) }),
		aiConfirm("a kind that is off", "admin", reboot, 403).aiAlso(aiActions("default", 100, "start")),
		aiConfirm("nothing is on", "admin", reboot, 403).aiAlso(tnSQL(`UPDATE settings SET value = '{"enabled": false, "actions": {"reboot": true}}' WHERE key = 'ai_actions'`)),
		aiAnew("the inventory").tnBut(onlyReads, ivGrowth),
		aiConfirm("with a grant on another connection", "elsewhere", aiDone(4, "reboot", aiWeb, obj{}), 404).aiAlso(aiActions("default", 100, aiAllKinds...)),
		aiConfirm("with connection.view alone", "viewer", aiDone(5, "reboot", aiWeb, obj{}), 404).tnBut(onlyReads, aiNow),
		aiConfirm("with a grant on another guest", "scoped", aiDone(6, "reboot", aiWeb, obj{}), 404).aiAlso(ivScope("vm", "{{conn}}:pve2:qemu:101")).tnBut(onlyReads, aiNow),
		aiConfirm("with a grant on the guest", "scoped", aiDone(7, "reboot", aiWeb, obj{}), 200).aiAlso(ivScope("vm", "{{conn}}:pve1:qemu:100")).tnBut(onlyReads, aiNow),
		aiConfirm("with a grant on a pool", "member", aiDone(8, "reboot", aiWeb, obj{}), 200).tnBut(onlyReads, aiNow),
		aiConfirm("with rights to look", "scoped", aiDone(9, "reboot", aiWeb, obj{}), 403).aiAlso(aiLooksOnly),
		aiConfirm("a snapshot with rights to look", "scoped", aiDone(10, "snapshot", aiWeb, obj{"name": "x1"}), 403).tnBut(onlyReads, aiNow),
		aiConfirm("a move with rights to look", "scoped", aiDone(11, "migrate", aiWeb, obj{"target": "pve2", "online": true}), 403).tnBut(onlyReads, aiNow),
		aiConfirm("a backup with rights to look", "scoped", aiDone(12, "backup_add", aiDB, obj{"jobId": "b1"}), 403).tnBut(onlyReads, aiNow),
		aiConfirm("maintenance with rights to look", "scoped", aiDone(13, "maintenance", aiHost, obj{"mode": "enter"}), 409).tnBut(onlyReads, aiNow),
		aiConfirm("as an MSP tenant with another's connection", "mia", aiDone(14, "reboot", aiWeb, obj{}), 404),
		aiConfirm("as an MSP tenant with another's connection, and actions", "mia", aiDone(14, "reboot", aiWeb, obj{}), 404).aiAlso(aiActions("mia", 5, "reboot")),

		aiConfirm("a guest that is not there", "admin", aiDone(20, "reboot", aiChanged(aiWeb, "vmid", 999), obj{}), 404).tnBut(onlyReads, aiNow),
		aiConfirm("a guest that moved", "admin", aiDone(21, "reboot", aiChanged(aiWeb, "node", "pve2"), obj{}), 409).tnBut(onlyReads, aiNow),
		aiConfirm("a guest with another name", "admin", aiDone(22, "reboot", aiChanged(aiWeb, "name", "old"), obj{}), 409).tnBut(onlyReads, aiNow),
		aiConfirm("a guest of another kind", "admin", aiDone(23, "reboot", aiChanged(aiWeb, "guestKind", "lxc"), obj{}), 409).tnBut(onlyReads, aiNow),
		aiConfirm("a host that is not there", "admin", aiDone(24, "maintenance", aiChanged(aiHost, "node", "pve9"), obj{"mode": "enter"}), 404).tnBut(onlyReads, aiNow),
		aiConfirm("start what runs", "admin", aiDone(25, "start", aiWeb, obj{}), 409).tnBut(onlyReads, aiNow),
		aiConfirm("a wrong name for a snapshot", "admin", aiDone(26, "snapshot", aiWeb, obj{"name": "../x"}), 409).tnBut(onlyReads, aiNow),
		aiConfirm("a move with disks of the host", "admin", aiDone(27, "migrate", aiWeb, obj{"target": "pve2", "online": true}), 409).aiAlso(guAnswers("GET /nodes/pve1/qemu/100/migrate", obj{"allowed_nodes": list{"pve2"}, "local_disks": list{obj{"volid": "local-lvm:x"}}})).tnBut(onlyReads, aiNow),
		aiConfirm("a job that has the guest", "admin", aiDone(28, "backup_add", aiWeb, obj{"jobId": "b1"}), 409).tnBut(onlyReads, aiNow),
		aiConfirm("a mode that is none", "admin", aiDone(29, "maintenance", aiHost, obj{"mode": "x"}), 409).tnBut(onlyReads, aiNow),
		tnSend("read", "admin", "GET", aiPath+"/actions/execute", nil, 405),
	)
}
