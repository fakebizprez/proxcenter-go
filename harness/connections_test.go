package harness

import "strings"

func init() {
	for name, steps := range map[string][]Step{
		"connections-list": connectionsList(), "connections-create": connectionsCreate(), "connections-create-others": connectionsCreateOthers(),
		"connections-change": connectionsChange(), "connections-tls": connectionsTLS(), "connections-delete": connectionsDelete(), "connections-owner": connectionsOwner(),
	} {
		scenarios[name], licensed[name] = steps, true
	}
}

func connectionsList() []Step {
	steps := cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia", "other")
	add := func(name string, body obj, as string) Step {
		return tnSend(name, "admin", "POST", cnConns, body, 201).tnSave(as, "data.id")
	}
	external := func(kind string, more obj) obj {
		out := obj{"name": kind, "type": kind, "baseUrl": "{{pve}}", "insecureTLS": true, "vmwareUser": "boss@example.test", "vmwarePassword": "se:cret"}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	return append(steps,
		add("add a backup server", obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}, "pbs conn"),
		add("add an ESXi host", external("vmware", obj{"vmwareDatacenter": "dc1", "sshEnabled": true, "sshAuthMethod": "password", "sshPassword": "pw"}), "esxi"),
		add("add a Hyper-V host", external("hyperv", nil), "hyperv"),
		add("add a cluster of a tenant", obj{"name": "theirs", "baseUrl": "{{pve}}", "insecureTLS": true, "apiToken": PVEToken, "ownerTenantId": "mia", "sshEnabled": true, "sshAuthMethod": "key", "sshKey": "KEY"}, "theirs"),
		tnGet("list", "admin", cnConns, 200).tnBefore(tnSQL(append(append([]string{}, tnAcmeVDC...), `INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('b1', 'v-acme', '{{pbs conn}}', 'main', 'tenant-a')`)...)),
		tnGet("list as a visitor", "", cnConns, 401),
		tnGet("list without the permission", "nobody", cnConns, 403),
		tnGet("list with a grant on another connection", "elsewhere", cnConns, 200),
		tnGet("list as a viewer", "viewer", cnConns, 200),
		tnGet("list with a grant on one connection", "scoped", cnConns, 200),
		tnGet("list with a grant on a pool", "member", cnConns, 200),
		tnGet("list with a grant on a pool for a new guest", "member", cnConns+"?includeGuestScoped=1", 200).tnBut("body.data", cnCache, "proxmox", cnCache),
		tnGet("list one type", "admin", cnConns+"?type=pbs", 200),
		tnGet("list an unknown type", "admin", cnConns+"?type=nope", 200),
		tnGet("list those with Ceph", "admin", cnConns+"?hasCeph=true", 200),
		tnGet("list with a secret that cannot be read", "admin", cnConns+"?type=vmware&hasCeph=no", 200).tnBefore(tnSQL(`UPDATE "Connection" SET "apiTokenEnc" = 'v2:0a1b2c3d:broken' WHERE type = 'vmware'`, `UPDATE "Connection" SET "hasCeph" = true WHERE id = '{{conn}}'`)),
		tnGet("list one with Ceph", "admin", cnConns+"?hasCeph=true&type=pve", 200),
		tnGet("list as a tenant with clusters", "mia", cnConns, 200),
		tnGet("list as a tenant without a vDC", "other", cnConns, 200),
		tnGet("list as a tenant with a vDC", "acme", cnConns, 200),
		tnGet("list clusters as a tenant with a vDC", "acme", cnConns+"?type=pve", 200),
		tnGet("list Ceph as a tenant with a vDC", "acme", cnConns+"?hasCeph=true", 200),
		tnGet("read", "admin", cnConn, 200),
		tnGet("read one with secrets", "admin", cnConns+"/{{theirs}}", 200),
		tnGet("read as a visitor", "", cnConn, 401),
		tnGet("read without the permission", "nobody", cnConn, 403),
		tnGet("read with a grant on another connection", "elsewhere", cnConn, 403),
		tnGet("read with a grant on it", "scoped", cnConn, 200),
		tnGet("read as its tenant", "mia", cnConns+"/{{theirs}}", 200),
		tnGet("read as another tenant", "mia", cnConn, 404),
		tnGet("read as a tenant with a vDC", "acme", cnConn, 200),
		tnGet("read a backup server as a tenant with a vDC", "acme", cnConns+"/{{pbs conn}}", 200),
		tnGet("read as a tenant without a vDC", "other", cnConn, 404),
		tnGet("read an unknown one", "admin", cnConns+"/nope", 404),
		tnLost("the database is lost", "admin", cnConns).tnBut("body.error", tnHidden),
	)
}

func connectionsCreate() []Step {
	steps := cnStage("nobody", "elsewhere", "scoped", "acme", "mia")
	pve := func(more obj) obj {
		out := obj{"name": " New ", "type": "pve", "baseUrl": " {{pve}}/ ", "insecureTLS": true, "apiToken": " " + PVEToken + " "}
		for k, v := range more {
			if out[k] = v; v == "none" {
				delete(out, k)
			}
		}
		return out
	}
	pbs := func(more obj) obj {
		out := pve(obj{"type": "pbs", "baseUrl": "{{pbs}}", "apiToken": PBSToken})
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	post := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", cnConns, body, status)
	}
	return append(steps,
		post("create as a visitor", "", pve(nil), 401),
		post("create without the permission", "nobody", pve(nil), 403),
		post("create with a grant on another connection", "elsewhere", obj{}, 400).tnBut("status", tnRule1, "body", "Follows from the status.", "database", "Follows from the status."),
		post("create with a grant on one connection", "scoped", obj{}, 400).tnBut("status", tnRule1, "body", "Follows from the status.", "database", "Follows from the status."),
		tnRaw("create with broken JSON", "admin", "POST", cnConns, `{`, 400),
		tnRaw("create with a null body", "admin", "POST", cnConns, `null`, 400),
		tnRaw("create with a zero", "admin", "POST", cnConns, `0`, 400),
		tnRaw("create with a list", "admin", "POST", cnConns, `[]`, 400),
		tnRaw("create with a text", "admin", "POST", cnConns, `"x"`, 400),
		post("create with nothing", "admin", obj{}, 400),
		post("create without a token", "admin", obj{"name": "x", "baseUrl": "x"}, 400),
		post("create with wrong types", "admin", obj{"name": 5, "type": "other", "ownerTenantId": 5, "baseUrl": nil, "behindProxy": "yes", "insecureTLS": 1, "tlsConfirmFingerprint": "zz", "hasCeph": nil, "cephExporterPort": 0, "latitude": 91, "longitude": -181,
			"locationLabel": 5, "country": "FRA", "apiToken": nil, "subType": "nope", "vmwareUser": 5, "sshPort": 65536, "sshAuthMethod": "none", "sshKey": 5, "warmZeroRateLimitMBps": 1.5, "integrityRegionCount": 65, "integrityRegionSizeMiB": 0,
			"migrationMaxParallel": 21, "migrationSyncIntervalSec": 59, "migrationCopyRateLimitPerHostMBps": -1}, 400),
		post("create with more wrong types", "admin", obj{"name": "", "type": 5, "baseUrl": "", "country": "1", "cephExporterPort": "1", "latitude": "1", "sshEnabled": "x", "sshUser": nil, "sshUseSudo": 2, "replicationNetwork": 3, "integrityCheckEnabled": 1, "tlsConfirmFingerprint": 5,
			"vmwarePassword": nil, "vmwareDatacenter": 5, "hypervShareName": 1, "sshPassphrase": false, "sshPassword": list{}, "warmZeroRateLimitMBps": 100001, "migrationMaxPerNode": 0, "migrationMaxPerSourceHost": "x", "migrationSyncIntervalSec": 86401}, 400),
		post("create with SSH and no way in", "admin", pve(obj{"sshEnabled": true}), 400),
		post("create with SSH and no key", "admin", pve(obj{"sshEnabled": true, "sshAuthMethod": "key", "replicationNetwork": "10.0.0.0"}), 400),
		post("create with SSH and no password", "admin", pve(obj{"sshEnabled": true, "sshAuthMethod": "password", "sshPassword": "  "}), 400),
		post("create with empty fields and SSH", "admin", obj{"name": "", "baseUrl": "", "cephExporterPort": 0, "sshEnabled": true}, 400),
		post("create with a wrong type and SSH", "admin", obj{"name": 5, "baseUrl": "x", "sshEnabled": true}, 400),
		post("create for an unknown tenant", "admin", pve(obj{"ownerTenantId": "nope"}), 400),
		post("create for a tenant without clusters", "admin", pve(obj{"ownerTenantId": "acme"}), 400),
		post("create for a disabled tenant", "admin", pve(obj{"ownerTenantId": "shut"}), 400),
		post("create an ESXi host for a tenant", "admin", obj{"name": "x", "type": "vmware", "baseUrl": "{{pve}}", "vmwareUser": "u", "vmwarePassword": "p", "ownerTenantId": "mia"}, 400),
		post("create for another tenant as a tenant", "mia", pve(obj{"ownerTenantId": "default"}), 403),
		post("create at this machine as a tenant", "mia", pve(nil), 400),
		post("create at this machine as a tenant with vDCs", "acme", pve(nil), 400),
		post("create at a metadata service as a tenant", "mia", pve(obj{"baseUrl": "http://169.254.169.254"}), 400),
		post("create", "admin", pve(nil), 201).tnSave("one", "data.id"),
		post("create with everything", "admin", pve(obj{"name": "all", "hasCeph": false, "behindProxy": true, "cephExporterPort": 9000, "latitude": 48.85, "longitude": 2, "locationLabel": "Paris", "country": "fr", "subType": "esxi",
			"sshEnabled": true, "sshPort": 2222, "sshUser": " ops ", "sshAuthMethod": "key", "sshKey": " KEY ", "sshPassphrase": " PHRASE ", "sshPassword": "unused", "sshUseSudo": true, "replicationNetwork": " 10.10.50.0/24 ", "warmZeroRateLimitMBps": 0,
			"integrityCheckEnabled": false, "integrityRegionCount": 0, "integrityRegionSizeMiB": 64, "migrationMaxParallel": 7, "migrationMaxPerNode": nil, "migrationMaxPerSourceHost": 3, "migrationSyncIntervalSec": 60}), 201).
			tnBefore(cnPVE("GET /nodes/pve1/ceph/status", obj{"health": obj{"status": "HEALTH_OK"}})),
		post("create with a password", "admin", pve(obj{"name": "pw", "sshEnabled": true, "sshAuthMethod": "password", "sshPassword": "pw", "sshKey": "unused"}), 201),
		post("create with SSH turned off", "admin", pve(obj{"name": "no ssh", "sshPort": 23, "sshUser": "x", "sshAuthMethod": "key", "sshKey": "KEY", "replicationNetwork": "junk", "sshUseSudo": true}), 201),
		post("Ceph is on another node", "admin", pve(obj{"name": "ceph"}), 201).tnBefore(cnPVE("GET /cluster/ceph/metadata", obj{"node": obj{"pve2": obj{}}}, "GET /nodes/pve2/ceph/status", obj{"health": obj{}})),
		post("no node is online", "admin", pve(obj{"name": "offline"}), 201).tnBefore(cnPVE("GET /nodes", list{obj{"node": "pve2", "status": "offline"}})),
		post("no node is listed", "admin", pve(obj{"name": "empty"}), 201).tnBefore(cnPVE("GET /nodes", list{})),
		post("create for a tenant", "admin", pve(obj{"name": "theirs", "ownerTenantId": "mia"}), 201),
		post("create for the provider by name", "admin", pve(obj{"name": "ours", "ownerTenantId": "default"}), 201),
		post("create with a wrong token", "admin", pve(obj{"apiToken": "root@pam!x=y"}), 400),
		post("create while Proxmox is down", "admin", pve(nil), 400).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		post("create while Proxmox is slow", "admin", pve(nil), 400).tnBefore(breakPVE(Slow)),
		post("create at an address that is not one", "admin", pve(obj{"baseUrl": "junk"}), 400).tnBefore(breakPVE(Healthy)),
		post("create a backup server", "admin", pbs(nil), 201),
		post("create a backup server with fields of others", "admin", pbs(obj{"name": "b2", "ownerTenantId": "mia", "cephExporterPort": 9000, "sshEnabled": true, "sshAuthMethod": "password", "sshPassword": "pw", "replicationNetwork": "10.0.0.0/8", "migrationMaxParallel": 3}), 201),
		post("create a backup server with a wrong token", "admin", pbs(obj{"apiToken": "root@pam!x:y"}), 400),
		post("create a backup server that is down", "admin", pbs(nil), 400).tnBefore(cnBreakPBS(Down)).tnBut("backup server", tnRepeated),
	)
}

const cnMember = "Node sends the password on to the address a member of the pool names. Go does not, because a member could name any, and refuses the connection."

func connectionsCreateOthers() []Step {
	steps := cnStage()
	host := func(kind string, more obj) obj {
		out := obj{"name": kind, "type": kind, "baseUrl": "{{pve}}", "insecureTLS": true, "vmwareUser": " root ", "vmwarePassword": " se:cret "}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	xen := func(more obj) obj {
		out := host("xcpng", obj{"baseUrl": "{{xen}}", "vmwarePassword": cnXenPassword})
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	post := func(name string, body any, status int) Step {
		return tnSend(name, "admin", "POST", cnConns, body, status)
	}
	verified := func(kind string, more obj) obj {
		out := obj{"name": "safe", "type": kind, "baseUrl": "{{" + kind + "}}", "apiToken": map[string]string{"pve": PVEToken, "pbs": PBSToken}[kind]}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	return append(steps,
		post("an ESXi host without a login", obj{"name": "x", "type": "vmware", "baseUrl": "x"}, 400).tnBefore(cnXen),
		post("a Hyper-V host without a login", obj{"name": "x", "type": "hyperv", "baseUrl": "x"}, 400),
		post("an XCP-ng pool without a login", obj{"name": "x", "type": "xcpng", "baseUrl": "x"}, 400),
		post("a Nutanix cluster without a login", obj{"name": "nutanix", "type": "nutanix", "baseUrl": "x"}, 201),
		post("an ESXi host", host("vmware", nil), 201),
		post("a vCenter", host("vmware", obj{"subType": "vcenter", "vmwareDatacenter": " dc ", "sshEnabled": true, "sshAuthMethod": "password", "sshPassword": "pw", "replicationNetwork": "10.0.0.0/8", "migrationMaxPerSourceHost": 4, "migrationSyncIntervalSec": 120, "migrationCopyRateLimitPerHostMBps": 0,
			"warmZeroRateLimitMBps": 5, "integrityRegionCount": 3, "migrationMaxParallel": 3}), 201),
		post("an ESXi host that cannot be reached", host("vmware", obj{"baseUrl": "https://127.0.0.1:1"}), 400),
		post("an ESXi host with a bad certificate", host("vmware", obj{"insecureTLS": false}), 400),
		post("a Hyper-V host", host("hyperv", obj{"sshEnabled": true, "sshAuthMethod": "password", "sshPassword": "pw", "migrationMaxPerSourceHost": 4}), 201),
		post("a Hyper-V host with a share", host("hyperv", obj{"hypervShareName": " Disks "}), 201),
		post("a Xen Orchestra", xen(nil), 201),
		post("a Xen Orchestra with limits", xen(obj{"baseUrl": "{{xen}}/", "subType": "xo", "migrationSyncIntervalSec": 60, "migrationCopyRateLimitPerHostMBps": 100, "migrationMaxPerSourceHost": 1}), 201),
		post("a Xen Orchestra with a wrong password", xen(obj{"vmwarePassword": "nope"}), 400),
		post("a Xen Orchestra with an odd answer", xen(obj{"vmwareUser": "odd"}), 400),
		post("a Xen Orchestra that cannot be reached", xen(obj{"baseUrl": "https://127.0.0.1:1"}), 400),
		post("an XCP-ng pool", xen(obj{"subType": "xapi"}), 201),
		post("an XCP-ng pool by its name", xen(obj{"subType": "xapi", "baseUrl": "127.0.0.1:1"}), 400),
		post("a member of an XCP-ng pool", xen(obj{"subType": "xapi", "baseUrl": "{{xen}}/slave"}), 201).tnBut("status", cnMember, "body", cnMember, "database", cnMember, "xen", cnMember),
		post("an XCP-ng pool with a wrong password", xen(obj{"subType": "xapi", "vmwarePassword": "nope"}), 400),
		post("an XCP-ng pool behind a broken proxy", xen(obj{"subType": "xapi", "baseUrl": "{{xen}}/broken"}), 400),
		post("an XCP-ng pool that shows no hosts", xen(obj{"subType": "xapi", "baseUrl": "{{xen}}/forbidden"}), 400),
		post("a cluster with an unknown certificate", verified("pve", nil), 409).tnSave("print", "tls.confirmFingerprint"),
		post("a cluster with another certificate", verified("pve", obj{"tlsConfirmFingerprint": strings.Repeat("AA:", 31) + "AA"}), 409),
		post("a cluster with a confirmed certificate", verified("pve", obj{"tlsConfirmFingerprint": "{{print}}"}), 201),
		post("a cluster with a wrong token", verified("pve", obj{"tlsConfirmFingerprint": "{{print}}", "apiToken": "root@pam!x=y"}), 400),
		post("a cluster that cannot be reached", verified("pve", obj{"baseUrl": "https://127.0.0.1:1"}), 400),
		post("a cluster without encryption", verified("pve", obj{"baseUrl": "http://127.0.0.1:1"}), 400),
		post("a backup server with an unknown certificate", verified("pbs", nil), 409),
		post("a backup server with a confirmed certificate", verified("pbs", obj{"tlsConfirmFingerprint": "{{print}}"}), 201),
		tnGet("list them", "admin", cnConns, 200).tnBut("body.data", "The refused member of the pool is not in it, so the others move up. connections-list compares the list."),
	)
}

func connectionsChange() []Step {
	steps := cnStage("nobody", "elsewhere", "viewer", "scoped", "acme", "mia")
	patch := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PATCH", cnConn, body, status)
	}
	on := func(id string, s Step) Step { s.Path = cnConns + "/{{" + id + "}}"; return s }
	return append(steps,
		tnSend("add a backup server", "admin", "POST", cnConns, obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}, 201).tnSave("pbs conn", "data.id").tnBefore(cnXen),
		tnSend("add an ESXi host", "admin", "POST", cnConns, obj{"name": "esxi", "type": "vmware", "baseUrl": "{{pve}}", "insecureTLS": true, "vmwareUser": "root", "vmwarePassword": "se:cret"}, 201).tnSave("esxi", "data.id"),
		tnSend("add a Xen Orchestra", "admin", "POST", cnConns, obj{"name": "xo", "type": "xcpng", "baseUrl": "{{xen}}", "insecureTLS": true, "vmwareUser": "root", "vmwarePassword": cnXenPassword}, 201).tnSave("xo", "data.id"),
		tnSend("add a cluster of a tenant", "admin", "POST", cnConns, obj{"name": "theirs", "baseUrl": "{{pve}}", "insecureTLS": true, "apiToken": PVEToken, "ownerTenantId": "mia"}, 201).tnSave("theirs", "data.id"),
		patch("change as a visitor", "", obj{"name": "x"}, 401),
		patch("change without the permission", "nobody", obj{"name": "x"}, 403),
		patch("change as a viewer", "viewer", obj{"name": "x"}, 403),
		patch("change with a grant on another connection", "elsewhere", obj{"name": "x"}, 403),
		patch("change with a grant on it", "scoped", obj{"name": " Lab "}, 200),
		on("theirs", patch("change as its tenant", "mia", obj{"name": "ours", "locationLabel": "Nice"}, 200)),
		on("theirs", patch("move it to this machine as its tenant", "mia", obj{"baseUrl": "{{pve}}"}, 400)),
		on("theirs", patch("change one of a tenant as the provider", "admin", obj{"name": "x"}, 500)).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		patch("change as another tenant", "mia", obj{"name": "x"}, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		patch("change as a tenant with vDCs", "acme", obj{"name": "x"}, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden).tnBefore(tnSQL(tnAcmeVDC...)),
		tnSend("change an unknown one", "admin", "PATCH", cnConns+"/nope", obj{"name": "x"}, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnRaw("change with broken JSON", "admin", "PATCH", cnConn, `{`, 400),
		tnRaw("change with a list", "admin", "PATCH", cnConn, `[]`, 400),
		patch("change with wrong types", "admin", obj{"name": "", "type": "x", "baseUrl": 5, "behindProxy": nil, "country": "x1", "tags": 5, "subType": 5, "vmwareDatacenter": 5, "sshPort": 0, "sshAuthMethod": "", "latitude": "x", "replicationNetwork": 5, "migrationMaxParallel": 0}, 400),
		patch("change to a bad network", "admin", obj{"replicationNetwork": "10.0.0.0/33"}, 400),
		patch("change the type", "admin", obj{"type": "pbs"}, 400),
		patch("change nothing", "admin", obj{"type": "pve"}, 200),
		patch("change the simple fields", "admin", obj{"name": "all", "behindProxy": true, "cephExporterPort": 9000, "latitude": 1.5, "longitude": nil, "locationLabel": "", "country": "be", "tags": "a;b", "subType": "xo", "vmwareDatacenter": " dc ", "hasCeph": true, "replicationNetwork": "10.0.0.0/8",
			"warmZeroRateLimitMBps": 10, "integrityCheckEnabled": true, "integrityRegionCount": 5, "integrityRegionSizeMiB": nil, "migrationMaxParallel": 3, "migrationMaxPerNode": nil, "migrationMaxPerSourceHost": 9}, 200),
		patch("empty the simple fields", "admin", obj{"tags": "", "country": nil, "vmwareDatacenter": nil, "subType": nil, "replicationNetwork": "", "warmZeroRateLimitMBps": nil}, 200),
		patch("turn on SSH with a password", "admin", obj{"sshEnabled": true, "sshPort": 2222, "sshUser": "", "sshAuthMethod": "password", "sshPassword": "pw", "sshUseSudo": true}, 200),
		patch("change to a key", "admin", obj{"sshAuthMethod": "key", "sshKey": " KEY "}, 200),
		patch("change to a key with a phrase", "admin", obj{"sshAuthMethod": "key", "sshKey": "KEY2", "sshPassphrase": "phrase", "sshUser": "ops"}, 200),
		patch("empty the key", "admin", obj{"sshKey": "", "sshPassphrase": ""}, 200),
		patch("turn off SSH", "admin", obj{"sshEnabled": false, "sshAuthMethod": "key", "replicationNetwork": "junk"}, 200),
		patch("change the token", "admin", obj{"apiToken": PVEToken}, 200).tnBefore(cnPVE("GET /nodes/pve1/ceph/status", obj{"health": obj{}})),
		patch("change to an empty token", "admin", obj{"apiToken": " "}, 200),
		patch("move without the token", "admin", obj{"baseUrl": "https://127.0.0.1:1"}, 400),
		patch("move with the token", "admin", obj{"baseUrl": "https://127.0.0.1:1", "apiToken": "root@pam!new=1"}, 200),
		patch("move back with the token", "admin", obj{"baseUrl": "{{pve}}/", "apiToken": PVEToken}, 200),
		patch("turn on the check", "admin", obj{"insecureTLS": false}, 409).tnSave("print", "tls.confirmFingerprint"),
		patch("turn on the check with the fingerprint", "admin", obj{"insecureTLS": false, "tlsConfirmFingerprint": "{{print}}"}, 200),
		patch("change the name of a checked one", "admin", obj{"name": "checked"}, 200),
		patch("move a checked one", "admin", obj{"baseUrl": "https://127.0.0.1:1"}, 400),
		patch("move a checked one to another server", "admin", obj{"baseUrl": "{{pbs}}"}, 409),
		patch("turn off the check without the token", "admin", obj{"insecureTLS": true}, 400),
		patch("turn off the check", "admin", obj{"insecureTLS": true, "apiToken": PVEToken}, 200),
		on("pbs conn", patch("change a backup server", "admin", obj{"cephExporterPort": 9000, "migrationMaxParallel": 3, "warmZeroRateLimitMBps": 3, "insecureTLS": false, "tlsConfirmFingerprint": "{{print}}"}, 200)),
		on("esxi", patch("change the password of an ESXi host", "admin", obj{"vmwarePassword": "new", "migrationMaxPerSourceHost": 2, "migrationCopyRateLimitPerHostMBps": 0, "migrationSyncIntervalSec": 90, "baseUrl": "https://other.example"}, 200)),
		on("esxi", patch("change the user of an ESXi host", "admin", obj{"vmwareUser": "boss", "vmwarePassword": ""}, 200)),
		on("xo", patch("change to a pool master", "admin", obj{"subType": "xapi", "baseUrl": "10.0.0.5"}, 200)).tnBut("status", cnAsk, "body", "Follows from the status.", "database", "Follows from the status."),
		on("xo", patch("change to no mode", "admin", obj{"subType": nil}, 200)).tnBefore(tnSQL(`UPDATE "Connection" SET "baseUrl" = 'https://10.0.0.5', sub_type = 'xapi' WHERE id = '{{xo}}'`)), // where Node has it
		on("xo", patch("change to Xen Orchestra", "admin", obj{"subType": "xo", "migrationMaxPerSourceHost": 2, "migrationSyncIntervalSec": 90}, 200)),
		patch("change the token while Proxmox is down", "admin", obj{"apiToken": PVEToken}, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
	)
}

func connectionsTLS() []Step {
	const path, other = cnConn + "/tls", cnConns + "/{{theirs}}/tls"
	steps := cnStage("nobody", "elsewhere", "viewer", "scoped", "acme", "mia")
	post := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", path, body, status)
	}
	return append(steps,
		tnSend("add a backup server", "admin", "POST", cnConns, obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}, 201).tnSave("pbs conn", "data.id"),
		tnSend("add an ESXi host", "admin", "POST", cnConns, obj{"name": "esxi", "type": "vmware", "baseUrl": "{{pve}}", "insecureTLS": true, "vmwareUser": "root", "vmwarePassword": "x"}, 201).tnSave("esxi", "data.id"),
		tnSend("add a cluster of a tenant", "admin", "POST", cnConns, obj{"name": "theirs", "baseUrl": "{{pve}}", "insecureTLS": true, "apiToken": PVEToken, "ownerTenantId": "mia"}, 201).tnSave("theirs", "data.id"),
		tnGet("read as a visitor", "", path, 401),
		tnGet("read without the permission", "nobody", path, 403),
		tnGet("read as a viewer", "viewer", path, 403),
		tnGet("read with a grant on another connection", "elsewhere", path, 403),
		tnGet("read as a tenant with vDCs", "acme", path, 404),
		tnGet("read as another tenant", "mia", path, 404),
		tnGet("read", "scoped", path, 200).tnSave("print", "data.confirmation.confirmFingerprint"),
		tnGet("read as its tenant", "mia", other, 200),
		tnGet("read one of a tenant as the provider", "admin", other, 200),
		tnGet("read an unknown one", "admin", cnConns+"/nope/tls", 404),
		tnGet("read an ESXi host", "admin", cnConns+"/{{esxi}}/tls", 404),
		tnGet("read a backup server", "admin", cnConns+"/{{pbs conn}}/tls", 200),
		post("confirm as a visitor", "", obj{"fingerprint": "{{print}}"}, 401),
		post("confirm without the permission", "nobody", obj{"fingerprint": "{{print}}"}, 403),
		post("confirm with a grant on another connection", "elsewhere", obj{"fingerprint": "{{print}}"}, 403),
		post("confirm as a tenant with vDCs", "acme", obj{"fingerprint": "{{print}}"}, 404),
		post("confirm as another tenant", "mia", obj{"fingerprint": "{{print}}"}, 404),
		post("confirm nothing", "admin", obj{}, 409),
		post("confirm a number", "admin", obj{"fingerprint": 5}, 409),
		tnRaw("confirm with broken JSON", "admin", "POST", path, `{`, 409),
		post("confirm another certificate", "admin", obj{"fingerprint": strings.Repeat("AA:", 31) + "AA"}, 409),
		tnSend("confirm an unknown one", "admin", "POST", cnConns+"/nope/tls", obj{"fingerprint": "{{print}}"}, 404),
		post("confirm", "admin", obj{"fingerprint": "{{print}}"}, 200),
		tnGet("read a confirmed one", "admin", path, 200),
		post("confirm again", "admin", obj{"fingerprint": "{{print}}"}, 200),
		post("confirm nothing again", "admin", obj{}, 409),
		tnSend("confirm a backup server", "admin", "POST", cnConns+"/{{pbs conn}}/tls", obj{"fingerprint": "{{print}}"}, 200),
		tnSend("confirm as its tenant", "mia", "POST", other, obj{"fingerprint": "{{print}}"}, 200),
		tnGet("read a changed certificate", "admin", path, 200).tnBefore(tnSQL(`UPDATE "Connection" SET tls_trust_pem = $pem$`+cnOldAuthority+`$pem$, tls_trust_fingerprint = '`+cnOldPrint+`' WHERE id = '{{conn}}'`)),
		tnGet("read one the system vouches for", "admin", path, 200).tnBefore(tnSQL(`UPDATE "Connection" SET tls_trust_kind = NULL, tls_trust_pem = NULL, tls_trust_fingerprint = NULL WHERE id = '{{conn}}'`)),
		tnGet("read one that cannot be reached", "admin", path, 502).tnBefore(tnSQL(`UPDATE "Connection" SET "insecureTLS" = true, "baseUrl" = 'https://127.0.0.1:1' WHERE id = '{{conn}}'`)),
		post("confirm one that cannot be reached", "admin", obj{"fingerprint": "{{print}}"}, 502),
		tnLost("the database is lost", "admin", path).tnBut("status", cnUnchecked, "body", "Follows from the status."),
	)
}

func connectionsDelete() []Step {
	const usage = cnConn + "/usage"
	steps := cnStage("nobody", "elsewhere", "viewer", "scoped", "acme", "mia")
	remove := func(name, as, path string, status int) Step { return tnSend(name, as, "DELETE", path, nil, status) }
	return append(steps,
		tnSend("add a backup server", "admin", "POST", cnConns, obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}, 201).tnSave("pbs conn", "data.id"),
		tnSend("add a cluster of a tenant", "admin", "POST", cnConns, obj{"name": "theirs", "baseUrl": "{{pve}}", "insecureTLS": true, "apiToken": PVEToken, "ownerTenantId": "mia"}, 201).tnSave("theirs", "data.id"),
		tnGet("use as a visitor", "", usage, 401),
		tnGet("use without the permission", "nobody", usage, 403),
		tnGet("use as a viewer", "viewer", usage, 403),
		tnGet("use with a grant on another connection", "elsewhere", usage, 403),
		tnGet("use as a tenant with vDCs", "acme", usage, 404),
		tnGet("use as another tenant", "mia", usage, 404),
		tnGet("use of an unknown one", "admin", cnConns+"/nope/usage", 404),
		tnGet("no use", "scoped", usage, 200),
		tnGet("use of one of a tenant", "admin", cnConns+"/{{theirs}}/usage", 200),
		tnGet("use as its tenant", "mia", cnConns+"/{{theirs}}/usage", 200),
		tnGet("use", "admin", usage, 200).tnBefore(tnSQL(append(append([]string{}, tnAcmeVDC...),
			`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-own', 'default', '{{conn}}', 'Own', 'own', 'own')`,
			`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('b1', 'v-acme', '{{pbs conn}}', 'main', 'tenant-a'), ('b2', 'v-acme', '{{pbs conn}}', 'main', 'b')`,
			`INSERT INTO vdc_moves (id, tenant_id, guest_name, vmid, target_vmid, source_connection_id, source_node, source_vdc_id, target_connection_id, target_node, target_vdc_id, storage_map, bridge_map, status, created_at, updated_at, heartbeat_at) VALUES
				('m1', 'acme', NULL, 100, 101, '{{conn}}', 'pve1', 'v-acme', 'c-two', 'pve9', 'v-two', '{}', '{}', 'copying', now(), now(), now() + interval '1 day'), ('m2', 'acme', 'old', 100, 101, 'x', 'pve1', 'v-acme', '{{conn}}', 'pve9', 'v-two', '{}', '{}', 'done', now(), now(), now())`,
			cnJobs, cnProfiles, cnWindows,
			`INSERT INTO api_tokens (id, tenant_id, name, token_prefix, token_hash, scopes, connection_ids, revoked_at, expires_at, created_by_user_id, created_by_email, created_at, updated_at) VALUES
				('t1', 'default', 'narrow', 'p1', 'h1', '["vms:read"]', '["{{conn}}", "x"]', NULL, NULL, '{{admin id}}', 'a', now(), now()), ('t2', 'default', 'revoked', 'p2', 'h2', '[]', '["{{conn}}"]', now(), NULL, '{{admin id}}', 'a', now(), now()),
				('t3', 'default', 'ended', 'p3', 'h3', '[]', '["{{conn}}"]', NULL, now() - interval '1 day', '{{admin id}}', 'a', now(), now()), ('t4', 'default', 'wide', 'p4', 'h4', '[]', NULL, NULL, NULL, '{{admin id}}', 'a', now(), now())`,
			`CREATE TABLE affinity_rule_records (id text, name text, connection_id text)`, `INSERT INTO affinity_rule_records VALUES ('r2', 'Keep apart', '{{conn}}'), ('r1', NULL, '{{conn}}'), ('r3', 'x', 'other')`,
			`CREATE TABLE logfwd_nodes (node text, connection_id text)`, `INSERT INTO logfwd_nodes VALUES ('pve2', '{{conn}}'), ('pve1', '{{conn}}'), ('', '{{conn}}')`,
		)...)),
		tnGet("use of a backup server", "admin", cnConns+"/{{pbs conn}}/usage", 200),
		remove("delete as a visitor", "", cnConn, 401),
		remove("delete without the permission", "nobody", cnConn, 403),
		remove("delete as a viewer", "viewer", cnConn, 403),
		remove("delete with a grant on another connection", "elsewhere", cnConn, 403),
		remove("delete one in use", "admin", cnConn, 409),
		remove("delete a backup server in use", "admin", cnConns+"/{{pbs conn}}", 409),
		remove("delete one of a tenant as the provider", "admin", cnConns+"/{{theirs}}", 409),
		remove("delete as another tenant", "mia", cnConn, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		remove("delete an unknown one", "admin", cnConns+"/nope", 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		remove("delete as its tenant", "mia", cnConns+"/{{theirs}}", 200),
		remove("delete", "scoped", cnConn, 200).tnBefore(tnSQL(`DELETE FROM vdc_moves`, `DELETE FROM vdc_pbs_namespaces`, `DELETE FROM vdcs`, `DELETE FROM migration_jobs`, `DELETE FROM compliance_profiles`, `DELETE FROM sla_maintenance_windows`, `DELETE FROM affinity_rule_records`, `DELETE FROM logfwd_nodes`,
			`INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "sshAddress", "sshPort", "updatedAt") VALUES ('mh1', '{{conn}}', 'far', '10.0.0.1', 'far.example', 2222, now())`,
			`INSERT INTO ssh_host_keys (id, host, key_type, key_data, confirmed_at, last_used_at) SELECT 'k' || h, h, 'ssh-ed25519', 'x', now(), now() FROM unnest(ARRAY['10.0.0.1:22', 'far.example:2222', 'kept.example:22']) h`)),
		remove("delete again", "admin", cnConn, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		remove("delete a backup server", "admin", cnConns+"/{{pbs conn}}", 200),
		tnLost("the database is lost", "admin", usage).tnBut("status", cnUnchecked, "body", "Follows from the status."),
	)
}

func connectionsOwner() []Step {
	const path = cnConn + "/owner"
	steps := cnStage("nobody", "elsewhere", "viewer", "scoped", "acme", "mia")
	put := func(name, as string, body any, status int) Step { return tnSend(name, as, "PUT", path, body, status) }
	mia, pool := obj{"tenantId": "mia"}, obj{"tenantId": "default"}
	server := func(s Step) Step { s.Path = cnConns + "/{{pbs conn}}/owner"; return s }
	return append(steps,
		tnSend("add a backup server", "admin", "POST", cnConns, obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}, 201).tnSave("pbs conn", "data.id"),
		put("give as a visitor", "", mia, 401),
		put("give without the permission", "nobody", mia, 403),
		put("give as a viewer", "viewer", mia, 403),
		put("give with a grant on another connection", "elsewhere", mia, 403),
		put("give as a tenant", "mia", mia, 403),
		put("give as a tenant with vDCs", "acme", mia, 403),
		tnRaw("give with broken JSON", "admin", "PUT", path, `{`, 400),
		tnRaw("give with a null body", "admin", "PUT", path, `null`, 400),
		put("give to nobody", "admin", obj{}, 400),
		put("give to a number", "admin", obj{"tenantId": 5}, 400),
		put("give to an unknown tenant", "admin", obj{"tenantId": "nope"}, 404),
		put("give to a disabled tenant", "admin", obj{"tenantId": "shut"}, 404),
		put("give to a tenant with vDCs", "admin", obj{"tenantId": "acme"}, 400),
		tnSend("give an unknown one", "admin", "PUT", cnConns+"/nope/owner", mia, 404),
		put("take back what is ours", "admin", pool, 200),
		put("give", "scoped", mia, 200),
		put("give twice", "admin", mia, 409),
		put("take back", "admin", pool, 200),
		put("give one with a vDC", "admin", mia, 409).tnBefore(tnSQL(append(append([]string{}, tnAcmeVDC...), `INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('b1', 'v-acme', '{{pbs conn}}', 'main', 'tenant-a')`)...)).
			tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		server(put("give a backup server with a namespace", "admin", mia, 409)),
		server(put("give a backup server", "admin", mia, 200)).tnBefore(tnSQL(`DELETE FROM vdc_pbs_namespaces`)),
		server(put("take back a backup server", "admin", pool, 200)),
	)
}
