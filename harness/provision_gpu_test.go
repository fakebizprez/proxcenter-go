package harness

import (
	"strconv"
	"testing"
)

func init() {
	for name, steps := range map[string][]Step{"gpu-report": pvCards(), "gpu-billing": pvBilling(), "gpu-attach": pvAttach(), "gpu-release": pvRelease(), "vdc-gpu-attach": pvOwnCards()} {
		scenarios[name], licensed[name] = steps, true
	}
}

const (
	pvOnce = "Node keeps what it read about the cards of a cluster for a minute. Go reads it each time."
	pvAway = "Node says that there is no such page when it cannot look up the tenant."
	pvUUID = "9f3c1d2e-0000-4000-8000-0000000000aB"
)

// pvGPUs is tnGPUs with more to say about each guest.
func pvGPUs(t testing.TB, s *Side) {
	tnGPUs(t, s)
	vm := func(id int, pool, status string, more ...any) obj {
		o := guGuest("qemu", id, "pve1", pool, "", append([]any{"status", status}, more...)...)
		return o
	}
	nameless := vm(105, "", "running", "uptime", 0)
	delete(nameless, "name")
	s.PVE.Answer("GET /cluster/resources", list{nameless, vm(100, "apps", "stopped", "name", "web", "tags", "prod;db"), vm(101, "apps", "running", "name", "render"), vm(102, "apps", "stopped", "template", 1, "name", "base"),
		vm(103, "apps", "running", "name", "desk", "tags", "prod,x"), vm(104, "other", "stopped", "name", "stock"), vm(106, "apps", "running", "node", "pve2"), guGuest("lxc", 200, "pve2", "", "")})
	guAnswers("GET /nodes/pve1/qemu/100/pending", list{obj{"key": "hostpci1", "value": "mapping=rtx"}, obj{"key": "hostpci0", "value": "0000:01:00.0,pcie=1"}, obj{"key": "smbios1", "value": "uuid=" + pvUUID + ",serial=x"}, obj{"key": "digest", "value": "d100"}},
		"GET /nodes/pve1/qemu/105/pending", list{obj{"key": "hostpci0", "value": "mapping=rtx"}},
		"GET /nodes/pve1/hardware/pci/a100/mdev", list{obj{"type": "nvidia-471", "name": "NVIDIA A100-4C", "available": 2, "description": "x"}, obj{"type": "nvidia-472", "available": "0"}, obj{"type": "i915-GVTg"}, obj{"name": "none"}},
		"GET /nodes/pve1/qemu/100/status/current", obj{"status": "stopped"}, "GET /nodes/pve1/qemu/103/status/current", obj{"status": "running"},
		"GET /nodes/pve2/qemu/106/pending", list{}, "GET /nodes/pve1/qemu/104/pending", list{}, "POST /cluster/mapping/pci", nil,
		"GET /nodes/pve2/hardware/pci", list{obj{"id": "0000:01:00.0", "class": "0x030000", "vendor": "0x10de", "device": "0x2204", "vendor_name": "", "device_name": "RTX", "iommugroup": 7}, obj{"id": "0000:09:00.0", "class": "0x038000", "vendor": "0x1234", "device": "0x1111"},
			obj{"id": "0000:0a:00.0", "class": "0x030000", "vendor": "0x5555", "device": "0x1"}, obj{"id": "0000:0b:00.0", "class": "0x030200", "vendor": "0x10de", "device": "0x2230", "mdev": 1, "subsystem_vendor_name": "NVIDIA", "subsystem_device_name": "A6000", "iommugroup": 8}},
	)(t, s)
	for _, vmid := range []string{"100", "103", "104"} {
		s.PVE.Answer("PUT /nodes/pve1/qemu/"+vmid+"/config", nil)
		s.PVE.Answer("POST /nodes/pve1/qemu/"+vmid+"/config", nil)
	}
}

// pvProviderGrant narrows the grant of elsewhere to one object.
func pvProviderGrant(kind, target string) func(testing.TB, *Side) {
	return tnSQL(`UPDATE rbac_user_roles SET scope_type = '` + kind + `', scope_target = '` + target + `' WHERE id = 'g2'`)
}

func pvCards() []Step {
	const fresh = "/api/v1/gpu?refresh=1"
	return append(tnStage("nobody", "elsewhere", "acme", "other"),
		tnGet("the cards of every cluster", "admin", fresh, 200).tnBefore(guAll(tnSQL(append(tnAcmeVDC, tnSecondConnection,
			`UPDATE tenants SET operating_model = 'msp' WHERE id = 'globex'`,
			`WITH mine AS (DELETE FROM provider_connections WHERE connection_id = 'c-two') UPDATE "Connection" SET tenant_id = 'globex' WHERE id = 'c-two'`)...), pvGPUs)),
		tnGet("the cards of one cluster", "admin", fresh+"&connId=c-two", 200),
		tnGet("the cards of one node", "admin", fresh+"&connId={{conn}}&node=pve2", 200),
		tnGet("the cards of an unknown cluster", "admin", fresh+"&connId=nope", 200),
		tnGet("the cards as a visitor", "", fresh, 401),
		tnGet("the cards without the permission", "nobody", fresh, 403),
		tnGet("the cards with a grant on another connection", "elsewhere", fresh, 200),
		tnGet("the cards with a grant on a node", "elsewhere", fresh, 200).tnBefore(pvProviderGrant("node", "{{conn}}:pve2")),
		tnGet("the cards with a grant on a guest", "elsewhere", fresh, 200).tnBefore(pvProviderGrant("vm", "{{conn}}:pve1:qemu:100")),
		tnGet("the cards with a grant on a tag", "elsewhere", fresh, 200).tnBefore(pvProviderGrant("tag", "prod")),
		tnGet("the cards with a grant on a pool", "elsewhere", fresh, 200).tnBefore(pvProviderGrant("pool", "other")),
		tnGet("the cards as a tenant with a vDC", "acme", fresh, 404),
		tnGet("the cards as a tenant with clusters", "other", fresh, 200),
		tnGet("the cards of someone else's cluster", "other", fresh+"&connId={{conn}}", 200),
		tnGet("the cards when guests and mappings cannot be read", "admin", fresh+"&connId=c-two", 200).tnBefore(guAnswers("GET /cluster/resources", PVERefusal{500, "no"}, "GET /cluster/mapping/pci", PVERefusal{403, "no"})),
		tnGet("the cards when a node does not answer", "admin", fresh+"&connId=c-two", 200).tnBefore(guAll(pvGPUs, guAnswers("GET /nodes/pve2/hardware/pci", PVERefusal{500, "no"}))),
		tnGet("the cards when a node is offline", "admin", fresh+"&connId=c-two", 200).tnBefore(guAll(pvGPUs, guAnswers("GET /nodes", list{obj{"node": "pve2", "status": "offline"}, obj{"node": "pve1", "status": "online"}, obj{}}))),
		tnGet("the cards when guests cannot be read", "admin", fresh+"&connId=c-two", 200).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/pending", PVERefusal{500, "no"}, "GET /nodes/pve1/qemu/100/config", PVERefusal{500, "no"})),
		tnGet("the cards of a cluster without any", "admin", fresh+"&connId=c-two", 200).tnBefore(guAnswers("GET /nodes/pve1/hardware/pci", list{})),
		tnGet("the cards while Proxmox is down", "admin", fresh+"&connId=c-two", 200).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		tnLost("the cards without a database", "admin", fresh).tnBut("body.error", tnHidden),
	)
}

func pvBilling() []Step {
	const bill, export, settings = "/api/v1/gpu/billing", "/api/v1/gpu/billing/export", "/api/v1/gpu/billing/settings"
	const month = "?month=2026-02"
	put := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PUT", settings, body, status)
	}
	price := func(model string, running, reserved any) obj {
		return obj{"modelKey": model, "label": "x", "runningHourly": running, "reservedHourly": reserved}
	}
	return append(tnStage("nobody", "elsewhere", "acme"),
		tnGet("the settings nobody saved", "admin", settings, 200).tnBefore(guAll(pvGPUs, tnSQL(
			`INSERT INTO settings (key, tenant_id, value) VALUES ('vdc.usageHistory', 'default', '{"enabled": false}') ON CONFLICT DO NOTHING`, tnHoldSampler, pvHoldCards,
			`INSERT INTO gpu_usage_hours (id, hour, connection_id, connection_name, node, vmid, vm_name, device_key, model_key, model_name, mdev, pool, vdc_id, vdc_name, tenant_id, tenant_name, running_seconds, reserved_seconds) VALUES
			('h1', '2026-02-01', 'c', 'lab', 'pve1', 100, 'old', 'c:pve1:0000:01:00', '0x10de:0x2204', 'GA102', NULL, 'apps', 'v-1', 'Lab, one', 'acme', 'Acme', 3600, 1234),
			('h2', '2026-02-28 23:00', 'c', 'lab', 'pve2', 100, 'web', 'c:pve1:0000:01:00', '0x10de:0x2204', 'GA102', NULL, 'apps', 'v-1', 'Lab, one', 'acme', 'Acme', 100, 3600),
			('h3', '2026-02-02', 'c', 'lab', 'pve2', 101, '=db', 'c:pve2:0000:81:00', '0x10de:0x20b5', 'A "100"', 'nvidia-471', 'apps', 'v-1', 'Lab, one', 'acme', 'Acme', 3700, 3700),
			('h4', '2026-02-03', 'c', 'lab', 'pve1', 7, 'mine', 'c:pve1:0000:02:00', '0x10de:0x2204', 'GA102', NULL, NULL, NULL, NULL, 'default', 'Provider', 99999, 1),
			('h5', '2026-02-03', 'c', 'lab', 'pve1', 8, 'more', 'c:pve1:0000:03:00', '0x10de:0x2204', 'GA102', NULL, NULL, NULL, NULL, NULL, NULL, 99999, 1),
			('h6', '2026-02-03', 'd', 'msp', 'n', 9, 'theirs', 'd:n:0000:03:00', 'name:Odd', 'Odd', NULL, NULL, NULL, NULL, 'globex', 'Globex', 12345, 0),
			('h7', '2026-03-01', 'c', 'lab', 'pve1', 100, 'late', 'c:pve1:0000:01:00', '0x10de:0x2204', 'GA102', NULL, NULL, NULL, NULL, NULL, NULL, 1, 1)`))),
		tnGet("a bill without prices", "admin", bill+month, 200),
		put("prices", "admin", obj{"enabled": false, "currency": "CHF", "intervalMinutes": 7, "extra": 1, "prices": list{price("0x10de:0x2204", 1, 1), price("0x10de:0x20b5", 2.505, 0), price("0x10de:0x2204", 1.115, 0.3)}}, 200),
		tnGet("the settings", "admin", settings, 200).tnBut(onlyReads, pvOnce),
		tnGet("a bill", "admin", bill+month, 200),
		tnGet("a bill as a table", "admin", export+month, 200),
		tnGet("a bill of an empty month", "admin", bill+"?month=2020-12", 200),
		tnGet("a table of an empty month", "admin", export+"?month=2020-12", 200),
		tnGet("a bill of a wrong month", "admin", bill+"?month=2026-13", 400),
		tnGet("a table of a wrong month", "admin", export+"?month=", 400),
		tnGet("a bill as a visitor", "", bill+month, 401),
		tnGet("a table as a visitor", "", export+month, 401),
		tnGet("the settings as a visitor", "", settings, 401),
		tnGet("a bill without the permission", "nobody", bill+month, 403),
		tnGet("a table without the permission", "nobody", export+month, 403),
		tnGet("the settings without the permission", "nobody", settings, 403),
		tnGet("a bill with a grant on another connection", "elsewhere", bill+month, 200).pvRule1(),
		tnGet("a table with a grant on another connection", "elsewhere", export+month, 200).pvRule1("headers"),
		tnGet("the settings with a grant on another connection", "elsewhere", settings, 403),
		tnGet("a bill as a tenant", "acme", bill+month, 404),
		tnGet("a table as a tenant", "acme", export+month, 404),
		tnGet("the settings as a tenant", "acme", settings, 404),
		put("nothing at all", "admin", obj{}, 200),
		put("a wrong interval", "admin", obj{"intervalMinutes": 61}, 400),
		put("half a day", "admin", obj{"retentionDays": 1.5}, 400),
		put("a wrong currency", "admin", obj{"currency": "eur"}, 400),
		put("a price without a model", "admin", obj{"prices": list{obj{"runningHourly": 1}}}, 400),
		put("a price below zero", "admin", obj{"prices": list{price("a", -1, 0)}}, 400),
		put("a price that is a text", "admin", obj{"prices": list{price("a", "1", 0)}}, 400),
		put("no object", "admin", list{}, 400),
		tnRaw("unreadable JSON", "admin", "PUT", settings, "{", 400),
		put("prices as a visitor", "", obj{}, 401),
		put("prices without the permission", "nobody", obj{}, 403),
		put("prices as a tenant", "acme", obj{}, 404),
		put("prices with a grant on another connection", "elsewhere", obj{"currency": "USD"}, 403),
		tnGet("the settings while Proxmox is down", "admin", settings, 200).tnBefore(tnBoth(breakPVE(Down), tnSQL(`UPDATE settings SET value = '{"currency": 5}' WHERE key = 'gpu.billing'`))).tnBut(onlyReads, tnRepeated, "body.data.models", pvOnce),
		tnLost("a bill without a database", "admin", bill+month).tnBut("status", pvAway, "body", pvAway),
	)
}

// pvHoldCards keeps the GPU sampler from running during a scenario.
const pvHoldCards = `INSERT INTO scheduler_leases (name, holder, expires_at) VALUES ('gpu-usage-sampler', 'harness', '2100-01-01')
	ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at`

// pvRole gives nobody a role with some permissions.
func pvRole(permissions string) func(testing.TB, *Side) {
	return tnSQL(`DELETE FROM rbac_role_permissions WHERE role_id = 'r_little'`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_little', id FROM rbac_permissions WHERE name = ANY(string_to_array('`+permissions+`', ' '))`)
}

func pvLines(lines string) func(testing.TB, *Side) {
	return tnSQL(`DELETE FROM vdc_gpu_quotas`, `INSERT INTO vdc_gpu_quotas (id, vdc_id, kind, model_key, model_name, profile_name, count, updated_at) VALUES `+lines)
}

const (
	pvRTX  = `('q1', 'v-acme', 'whole', '0x10de:0x2204', 'RTX', '', 3, now())`
	pvAMD  = `('q2', 'v-acme', 'whole', '0x1002:0x744c', 'Navi', '', 1, now())`
	pvA100 = `('q3', 'v-acme', 'vgpu', '0x10de:0x20b5', 'A100', 'A100-20C', 2, now())`
)

// pvFull is a guest that has no place left for a card.
func pvFull() (rows list) {
	for i := range 16 {
		rows = append(rows, obj{"key": "hostpci" + strconv.Itoa(i), "value": "mapping=none"})
	}
	return rows
}

func pvAttach() []Step {
	const actions, candidates, profiles = "/api/v1/gpu/actions", "/api/v1/gpu/actions/candidates?deviceKey=", "/api/v1/gpu/actions/profiles?deviceKey="
	const card, one, split, console = "{{conn}}:pve1:0000:06:00", "{{conn}}:pve1:0000:01:00", "{{conn}}:pve1:0000:81:00", "{{conn}}:pve1:0000:03:00"
	attach := func(name, as, key string, vmid any, status int, more ...any) Step {
		body := obj{"action": "attach", "deviceKey": key, "vmid": vmid}
		for i := 0; i < len(more); i += 2 {
			body[more[i].(string)] = more[i+1]
		}
		return guPost(name, as, actions, body, status)
	}
	stock := guAnswers("GET /nodes/pve1/qemu/104/pending", list{obj{"key": "machine", "value": "pc-q35-9.0"}, obj{"key": "digest", "value": "d104"}, obj{"key": "hostpci0", "value": "mapping=other"}},
		"GET /nodes/pve1/qemu/104/status/current", obj{"status": "running"}, "GET /nodes/pve1/qemu/102/pending", list{obj{"key": "template", "value": 1}})
	return append(tnStage("nobody", "elsewhere", "acme"),
		tnGet("guests for a card", "admin", candidates+card, 200).tnBefore(guAll(tnSQL(append(tnAcmeVDC, pvHoldCards)...), pvGPUs)),
		tnGet("guests for no card", "admin", candidates+"odd", 400),
		tnGet("guests for a card of an unknown cluster", "admin", candidates+"nope:pve1:0000:06:00", 400),
		tnGet("guests for a card as a visitor", "", candidates+card, 401),
		tnGet("guests for a card without the permission", "nobody", candidates+card, 200),
		tnGet("guests for a card with a grant on another connection", "elsewhere", candidates+card, 200),
		tnGet("guests for a card with a grant on a tag", "elsewhere", candidates+card, 200).tnBefore(pvProviderGrant("tag", "prod")),
		tnGet("guests for a card as a tenant", "acme", candidates+card, 404),
		tnGet("profiles of a card", "admin", profiles+split, 200),
		tnGet("profiles of a card that does not split", "admin", profiles+one, 409).tnBut(onlyReads, pvOnce),
		tnGet("profiles of a card that is not there", "admin", profiles+"{{conn}}:pve1:0000:99:00", 404).tnBut(onlyReads, pvOnce),
		tnGet("profiles of no card", "admin", profiles, 400),
		tnGet("profiles as a visitor", "", profiles+split, 401),
		tnGet("profiles without the permission", "nobody", profiles+split, 404).tnBut(onlyReads, pvOnce),
		tnGet("profiles with a grant on a tag", "elsewhere", profiles+split, 404).tnBut(onlyReads, pvOnce),
		tnGet("profiles as a tenant", "acme", profiles+split, 404),
		attach("attach a card", "admin", card, 104, 200).tnBefore(stock),
		attach("attach a card that has a name", "admin", "{{conn}}:pve1:0000:02:00", "104", 200),
		attach("attach a card to its guest", "admin", one, 100, 409),
		attach("attach the console", "admin", console, 104, 404),
		attach("attach a card of an unknown cluster", "admin", "nope:pve1:0000:06:00", 104, 404),
		attach("attach a card that splits", "admin", split, 104, 400),
		attach("attach a part of a card", "admin", split, 104, 200, "profile", "nvidia-471"),
		attach("attach a part nobody has left", "admin", split, 104, 409, "profile", "nvidia-472"),
		attach("attach a part of a card that does not split", "admin", card, 104, 409, "profile", "nvidia-471"),
		attach("attach a wrong profile", "admin", split, 104, 400, "profile", "intel"),
		attach("attach to a template", "admin", card, 102, 409),
		attach("attach to a guest elsewhere", "admin", card, 9999, 409),
		attach("attach to no guest", "admin", card, "10x", 400),
		tnRaw("attach unreadable JSON", "admin", "POST", actions, "{", 400),
		guPost("no action", "admin", actions, obj{"action": "dance", "vmid": 1}, 400),
		attach("attach past the quota", "admin", card, 100, 409).tnBefore(guAll(pvLines(pvRTX), guAnswers("GET /nodes/pve1/qemu/102/pending", list{}))),
		attach("attach past the quota of a line", "admin", "{{conn}}:pve1:0000:02:00", 100, 409),
		attach("attach a part that no line counts", "admin", split, 100, 503, "profile", "nvidia-471").tnBefore(pvLines(pvA100)),
		attach("attach within the quota", "admin", card, 100, 200).tnBefore(pvLines(pvAMD)),
		attach("attach as a visitor", "", card, 104, 401),
		attach("attach without the permission", "nobody", card, 104, 404),
		attach("attach with a grant on another connection", "elsewhere", card, 104, 404).tnBefore(pvProviderGrant("connection", "not-used")),
		attach("attach as a tenant", "acme", card, 104, 404),
		attach("attach a card without a name and without the node", "nobody", card, 104, 403).tnBefore(pvRole("node.view vm.view vm.config.hardware")),
		attach("attach without the hardware", "nobody", card, 104, 403).tnBefore(pvRole("node.view vm.view")),
		attach("attach with a grant on the node", "elsewhere", card, 104, 200).tnBefore(pvProviderGrant("node", "{{conn}}:pve1")),
		attach("attach when Proxmox refuses the name", "admin", card, 104, 502).tnBefore(guAnswers("POST /cluster/mapping/pci", PVERefusal{500, "no"})),
		attach("attach when Proxmox refuses the guest", "admin", "{{conn}}:pve1:0000:02:00", 104, 502).tnBefore(guAnswers("PUT /nodes/pve1/qemu/104/config", PVERefusal{500, "no"}, "POST /nodes/pve1/qemu/104/config", PVERefusal{500, "no"})),
		attach("attach a part when profiles cannot be read", "admin", split, 104, 502, "profile", "nvidia-471").tnBefore(guAnswers("GET /nodes/pve1/hardware/pci/a100/mdev", PVERefusal{500, "no"})),
		tnGet("profiles when they cannot be read", "admin", profiles+split, 502).tnBut(onlyReads, pvOnce),
		attach("attach to a full guest", "admin", card, 104, 409).tnBefore(guAnswers("GET /nodes/pve1/qemu/104/pending", pvFull())),
		attach("attach while Proxmox is down", "admin", card, 104, 404).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		tnGet("guests while Proxmox is down", "admin", candidates+card, 502),
		attach("attach without a database", "admin", card, 104, 0).pvLost().tnBut("status", pvAway, "body", pvAway),
	)
}

func (s Step) pvLost() Step { s.NoDatabase = true; return s }

func pvRelease() []Step {
	const actions = "/api/v1/gpu/actions"
	release := func(name, as, node string, vmid any, slot string, status int) Step {
		return guPost(name, as, actions, obj{"action": "release", "connId": "{{conn}}", "node": node, "vmid": vmid, "hostpci": slot}, status)
	}
	return append(tnStage("nobody", "elsewhere", "acme"),
		release("release a card", "admin", "pve1", 100, "hostpci1", 200).tnBefore(guAll(tnSQL(append(tnAcmeVDC, pvHoldCards)...), pvGPUs)),
		release("release a card of a running guest", "admin", "pve1", "103", "hostpci0", 200),
		release("release a card given by its address", "admin", "pve1", 100, "hostpci0", 409),
		release("release a card that already goes", "admin", "pve1", 101, "hostpci0", 200).tnBut(onlyReads, pvOnce),
		release("release nothing", "admin", "pve1", 100, "hostpci9", 404).tnBut(onlyReads, pvOnce),
		release("release on another node", "admin", "pve2", 100, "hostpci0", 404).tnBut(onlyReads, pvOnce),
		release("release a wrong place", "admin", "pve1", 100, "hostpci16", 400),
		release("release on a wrong node", "admin", "pve1/x", 100, "hostpci0", 400),
		release("release as a visitor", "", "pve1", 100, "hostpci1", 401),
		release("release without the permission", "nobody", "pve1", 100, "hostpci1", 403),
		release("release with a grant on another connection", "elsewhere", "pve1", 100, "hostpci1", 403),
		release("release as a tenant", "acme", "pve1", 100, "hostpci1", 404),
		release("release with a grant on the guest", "elsewhere", "pve1", 100, "hostpci1", 200).tnBefore(pvProviderGrant("vm", "{{conn}}:pve1:qemu:100")).tnBut(onlyReads, pvOnce),
		release("release when Proxmox refuses", "admin", "pve1", 100, "hostpci1", 502).tnBefore(guAnswers("PUT /nodes/pve1/qemu/100/config", PVERefusal{500, "no"}, "POST /nodes/pve1/qemu/100/config", PVERefusal{500, "no"})),
		release("release when the guest changed", "admin", "pve1", 100, "hostpci1", 404).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/pending", list{obj{"key": "digest", "value": "d100"}})).tnBut(onlyReads, pvOnce),
	)
}

func pvOwnCards() []Step {
	const own = "/api/v1/vdcs/v-acme/gpu"
	attach := func(name, as string, vmid any, line string, status int) Step {
		return guPost(name, as, own, obj{"action": "attach", "vmid": vmid, "entryId": line}, status)
	}
	release := func(name, as string, vmid any, slot string, status int) Step {
		return guPost(name, as, own, obj{"action": "release", "vmid": vmid, "hostpci": slot}, status)
	}
	member := func(id int, name, node string, more ...any) obj {
		return guGuest("qemu", id, node, "", "", append([]any{"name", name}, more...)...)
	}
	pool := guAnswers("GET /pools/apps", obj{"members": list{member(100, "web", "pve1", "status", "stopped"), member(101, "render", "pve1"), member(102, "base", "pve1", "template", 1), member(103, "desk", "pve1"), member(106, "far", "pve2"), obj{"type": "storage"}}})
	raw := obj{"key": "hostpci0", "value": "0000:01:00.0,pcie=1"}
	less := guAnswers("GET /nodes/pve1/qemu/100/pending", list{raw, obj{"key": "digest", "value": "d100"}})
	both := guAnswers("GET /nodes/pve1/qemu/100/pending", list{raw, obj{"key": "hostpci1", "value": "mapping=rtx"}, obj{"key": "digest", "value": "d100"}})
	free := guAnswers("GET /nodes/pve1/qemu/105/pending", list{}, "GET /nodes/pve1/qemu/102/pending", list{}, "GET /nodes/pve1/qemu/103/pending", list{obj{"key": "digest", "value": "d103"}})
	return append(tnStage("nobody", "acme", "acme-else", "other"),
		tnGet("the cards of a vDC without any", "acme", own, 404).tnBefore(guAll(tnSQL(append(tnAcmeVDC, pvHoldCards)...), pvGPUs, pool)),
		tnGet("the cards of a vDC", "acme", own, 200).tnBefore(pvLines(pvRTX+","+pvAMD+","+pvA100)),
		tnGet("the cards of a vDC as the provider", "admin", own, 200).tnBut(onlyReads, pvOnce),
		tnGet("the cards of a vDC as a visitor", "", own, 401),
		tnGet("the cards of a vDC without the permission", "nobody", own, 200).tnBut(onlyReads, pvOnce),
		tnGet("the cards of a vDC with a grant on another connection", "acme-else", own, 200).tnBut(onlyReads, pvOnce),
		tnGet("the cards of a vDC with a grant on a tag", "acme-else", own, 200).tnBefore(guGrant("tag", "prod")).tnBut(onlyReads, pvOnce),
		tnGet("the cards of a vDC as another tenant", "other", own, 404),
		tnGet("the cards of an unknown vDC", "acme", "/api/v1/vdcs/nope/gpu", 404),
		attach("take a card past the quota", "acme", 100, "q1", 409),
		attach("take a card nobody has left", "acme", 100, "q1", 409).tnBefore(tnSQL(`UPDATE vdc_gpu_quotas SET count = 9 WHERE id = 'q1'`)),
		attach("take a part of a card that is not known", "acme", 100, "q3", 503),
		attach("take a card", "acme", 100, "q1", 200).tnBefore(guAll(free, less)),
		attach("take a card for a running guest", "acme", "103", "q2", 200).tnBefore(guAnswers("GET /nodes/pve1/qemu/103/config", obj{})),
		attach("take a part of a card", "acme", 100, "q3", 409),
		attach("take a card on another node", "acme", 106, "q2", 409),
		attach("take a card of no line", "acme", 100, "q9", 404),
		attach("take a card for a guest of others", "acme", 104, "q1", 404),
		attach("take a card for a template", "acme", 102, "q1", 404),
		attach("take a card for a wrong guest", "acme", "x", "q1", 400),
		attach("take a card of a wrong line", "acme", 100, "q 1", 400),
		guPost("a wrong action", "acme", own, obj{"action": "dance", "vmid": 100}, 400),
		guPost("a list", "acme", own, list{}, 400),
		tnRaw("unreadable JSON", "acme", "POST", own, "{", 400),
		attach("take a card as a visitor", "", 100, "q1", 401),
		attach("take a card as the provider", "admin", 100, "q1", 404),
		attach("take a card as another tenant", "other", 100, "q1", 404),
		attach("take a card with a grant on another connection", "acme-else", 100, "q1", 403).tnBefore(guGrant("connection", "not-used")),
		attach("take a card with a grant on the guest", "acme-else", 100, "q1", 200).tnBefore(guGrant("vm", "{{conn}}:pve1:qemu:100")),
		release("give a card back", "acme", 100, "hostpci1", 200).tnBefore(both),
		release("give a card back that goes already", "acme", 101, "hostpci0", 200),
		release("give a card back given by its address", "acme", 100, "hostpci0", 409),
		release("give nothing back", "acme", 100, "hostpci7", 404),
		release("give a card back from a wrong place", "acme", 100, "hostpci99", 400),
		release("give a card back with a grant on another guest", "acme-else", 101, "hostpci0", 403),
		attach("take a card when Proxmox refuses the name", "acme", 100, "q2", 502).tnBefore(guAnswers("POST /cluster/mapping/pci", PVERefusal{500, "no"})),
		attach("take a card when Proxmox refuses the guest", "acme", 100, "q1", 502).tnBefore(guAll(less, guAnswers("PUT /nodes/pve1/qemu/100/config", PVERefusal{500, "no"}, "POST /nodes/pve1/qemu/100/config", PVERefusal{500, "no"}))),
		release("give a card back when Proxmox refuses", "acme", 100, "hostpci1", 502).tnBefore(both),
		attach("take a card when a node cannot be read", "acme", 100, "q1", 409).tnBefore(guAnswers("GET /nodes/pve2/hardware/pci", PVERefusal{500, "no"})),
		release("give a card back when mappings cannot be read", "acme", 100, "hostpci1", 502).tnBefore(guAnswers("GET /cluster/mapping/pci", PVERefusal{500, "no"})),
		attach("take a card when the pool cannot be read", "acme", 100, "q1", 502).tnBefore(guAnswers("GET /pools/apps", PVERefusal{500, "no"})),
		tnGet("the cards of a disabled vDC", "acme", own, 404).tnBefore(tnSQL(`UPDATE vdcs SET enabled = false`)),
		attach("take a card of a disabled vDC", "acme", 100, "q1", 404),
	)
}
