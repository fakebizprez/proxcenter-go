package harness

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

func init() {
	for name, steps := range map[string][]Step{"storage-list": storageList(), "storage-add": storageAdd(), "storage-change": storageChange(), "storage-backups": storageBackups(), "storage-slow": storageSlow()} {
		scenarios[name], licensed[name] = steps, true
	}
}

func storageList() []Step {
	const path = cnConn + "/storage"
	// The two users get these grants instead of their usual ones.
	const grants = `UPDATE rbac_user_roles SET role_id = 'r_all', scope_type = v.kind, scope_target = '{{conn}}:' || v.name FROM (VALUES ('viewer', 'storage', 'tank'), ('scoped', 'node', 'pve2')) v (who, kind, name) WHERE user_id = v.who`
	at := func(node, name string, more obj) obj {
		out := obj{"type": "storage", "node": node, "storage": name, "status": "available"}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"),
		cnRefused("list", "GET", path, nil),
		tnGet("list what is not configured", "admin", path, 200).tnBefore(cnAll(tnSQL(append(append([]string{}, tnAcmeVDC...), grants, `INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ('vs2', 'v-acme', 'pbs'), ('vs3', 'v-acme', 'nfs')`)...),
			tnTokens("reader: storage:read", "narrow: storage:config", "stranger: nodes:read"))),
		tnGet("list", "admin", path, 200).tnBefore(cnPVE("GET /cluster/resources", list{
			at("pve1", "local", obj{"disk": 1073741824, "maxdisk": 107374182400}), at("pve2", "local", obj{"disk": 53687091200, "maxdisk": 107374182400, "status": "unknown"}), at("pve1", "local-lvm", obj{"disk": 5, "maxdisk": 1000}), at("pve2", "tank", obj{"disk": 333, "maxdisk": 1000}),
			at("pve1", "nfs", obj{"disk": 0, "maxdisk": 0}), at("pve2", "nfs", obj{"disk": 2048, "maxdisk": 4096}), at("pve1", "ceph", obj{"disk": 1, "maxdisk": 3}), at("pve1", "pbs", obj{"disk": 1649267441664, "maxdisk": 2199023255552}), at("pve2", "pbs", nil), obj{"type": "storage", "node": "pve1", "storage": "lvm", "disk": 1}, obj{"type": "storage", "node": "pve1", "storage": "odd"},
			obj{"type": "qemu", "vmid": 100, "node": "pve1", "pool": "apps"}, obj{"type": "node", "node": "pve1"}},
			"GET /storage", list{obj{"storage": "local", "type": "dir", "content": "iso,vztmpl,backup", "path": "/var/lib/vz", "format": "qcow2"}, obj{"storage": "local-lvm", "type": "lvmthin", "content": "images,rootdir"}, obj{"storage": "tank", "type": "zfspool", "pool": "rpool/data", "content": "images", "disable": 1},
				obj{"storage": "nfs", "type": "nfs", "server": "10.0.0.5", "export": "/srv", "path": "/mnt/pve/nfs", "content": "images", "format": "nope"}, obj{"storage": "ceph", "type": "rbd", "monhost": "10.0.0.1 10.0.0.2", "pool": "vms", "content": "images"}, obj{"storage": "pbs", "type": "pbs", "server": "10.0.0.6", "datastore": "main", "fingerprint": "AA:BB", "content": "backup"},
				obj{"storage": "lvm", "type": "lvm", "shared": 1, "snapshot-as-volume-chain": 1, "content": "images"}, obj{"storage": "cephfs", "type": "cephfs", "fs-name": "fs"}})),
		tnGet("list with a grant on a node", "scoped", path, 200),
		tnGet("list with a grant on a storage", "viewer", path, 200),
		tnGet("list with a grant on a pool", "member", path, 403).tnBut("status", cnCache, "body", cnCache, "proxmox", cnCache),
		tnGet("list as another tenant", "mia", path, 500),
		tnGet("list as a tenant with a vDC", "acme", path, 200),
		tnGet("list of an unknown one", "admin", cnConns+"/nope/storage", 500),
		tnGet("list with a token that may not see connections", "", path, 403).tnWith("reader"),
		tnGet("list with a token for one connection", "", path, 200).tnWith("narrow"),
		tnGet("list with a token for something else", "", path, 403).tnWith("stranger"),
		tnGet("list while Proxmox is down", "admin", path, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}

// cnStorageCluster adds the cluster c-odd, whose id is fixed because the token
// made for a storage is named after it.
func cnStorageCluster(answers map[string]cnAnswer) []Step {
	return []Step{cnAddOdd(answers), tnSend("add a backup server", "admin", "POST", cnConns, obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}, 201).tnBefore(tnSQL(
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") SELECT 'c-odd', 'Odd & Co', type, "baseUrl", true, "apiTokenEnc", now() FROM "Connection" WHERE id = '{{oddly}}' RETURNING id) INSERT INTO provider_connections (connection_id) SELECT id FROM c`))}
}

func cnFine(data string) cnAnswer { return cnAnswer{200, `{"data": ` + data + `}`, ""} }

func storageAdd() []Step {
	const path, odd = cnConn + "/storage", cnConns + "/c-odd/storage"
	nfs := func(more obj) obj {
		out := obj{"type": "nfs", "storage": "share", "fields": obj{"server": "10.0.0.5", "export": "/srv", "options": "vers=4.2"}, "content": list{"images", "iso", "images"}}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	add := func(name string, body obj, status int) Step { return tnSend(name, "admin", "POST", odd, body, status) }
	active := cnFine(`{"active": 1}`)
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "acme", "mia"),
		cnStorageCluster(map[string]cnAnswer{
			"POST /storage": cnFine(`{"storage": "x"}`), "POST /storage#taken": {400, `{"message": "create storage failed", "errors": {"storage": "hunter2 is taken", "server": "no"}}`, ""}, "POST /storage#broken": {500, `{"data": null, "message": "mount error hunter2"}`, ""},
			"GET /nodes":                           cnFine(`[{"node": "pve1", "status": "online"}, {"node": "pve2", "status": "online"}, {"node": "pve3", "status": "offline"}]`),
			"GET /nodes/pve1/storage/share/status": active, "GET /nodes/pve2/storage/share/status": active,
		}),
		cnRefused("add", "POST", path, nfs(nil)),
		tnSend("add as a viewer", "viewer", "POST", path, nfs(nil), 403),
		tnSend("add as another tenant", "mia", "POST", path, nfs(nil), 500),
		tnSend("add as a tenant with a vDC", "acme", "POST", path, nfs(nil), 403).tnBefore(cnAll(tnSQL(tnAcmeVDC...), tnTokens("writer: storage:config", "reader: storage:read"))),
		tnRaw("add with broken JSON", "admin", "POST", path, `{`, 400),
		add("add of an unknown type", obj{"type": "btrfs"}, 400),
		add("add NFS", nfs(nil), 201),
		add("add NFS on some nodes", nfs(obj{"nodes": list{"pve1", "pve1"}, "enabled": false, "shared": true, "bwlimit": obj{"clone": 10, "default": 0.5, "move": 0, "odd": 5}}), 201),
		add("add on an unknown node", nfs(obj{"nodes": list{"pve1", "pve9"}}), 400),
		add("add on a bad node", nfs(obj{"nodes": list{"a b"}}), 400),
		add("add without a server", nfs(obj{"fields": obj{"export": "/srv"}}), 400),
		add("add with a bad name", nfs(obj{"storage": "9"}), 400),
		add("add without content", nfs(obj{"content": list{}}), 400),
		add("add with content it cannot hold", nfs(obj{"content": list{"odd"}}), 400),
		add("add with a long server", nfs(obj{"fields": obj{"server": strings.Repeat("x", 1025), "export": "/srv"}}), 400),
		add("add with a control character", nfs(obj{"fields": obj{"server": "a\nb", "export": "/srv"}}), 400),
		add("add CIFS", obj{"type": "cifs", "storage": "win", "fields": obj{"server": "nas", "share": "vm", "username": "me", "password": "hunter2", "smbversion": "default", "domain": ""}, "content": list{"backup"}, "enabled": false}, 201),
		add("add CIFS of an odd version", obj{"type": "cifs", "storage": "win", "fields": obj{"server": "nas", "share": "vm", "smbversion": "1.0"}, "content": list{"backup"}}, 400),
		add("add one that is there", obj{"type": "cifs", "storage": "taken", "fields": obj{"server": "nas", "share": "vm", "password": "hunter2"}, "content": list{"backup"}}, 400),
		add("add one that fails", obj{"type": "cifs", "storage": "broken", "fields": obj{"server": "nas", "share": "vm", "password": "hunter2"}, "content": list{"backup"}}, 500),
		add("add iSCSI", obj{"type": "iscsi", "storage": "san", "fields": obj{"portal": "10.0.0.7", "target": "iqn.x", "managed-multipath": true}, "content": list{"none"}, "enabled": false}, 201),
		add("add iSCSI with none and images", obj{"type": "iscsi", "storage": "san", "fields": obj{"portal": "10.0.0.7", "target": "iqn.x"}, "content": list{"none", "images"}}, 400),
		add("add LVM", obj{"type": "lvm", "storage": "vg", "fields": obj{"base": "san:0.0.1.scsi-1", "vgname": "vg0", "saferemove": "1"}, "content": list{"images"}, "shared": true, "enabled": false}, 201),
		add("add LVM on a bad volume", obj{"type": "lvm", "storage": "vg", "fields": obj{"base": "nope", "vgname": "vg0"}, "content": list{"images"}}, 400),
		add("add Ceph", obj{"type": "rbd", "storage": "ceph", "fields": obj{"monhost": "10.0.0.1", "pool": "vms", "username": "admin", "keyring": "[client.admin]\n\tkey = AQ==", "krbd": false}, "content": list{"images"}, "enabled": false}, 201),
		add("add CephFS without a key", obj{"type": "cephfs", "storage": "fs", "fields": obj{"monhost": "10.0.0.1", "username": "admin"}, "content": list{"iso"}}, 400),
		add("add ZFS over iSCSI", obj{"type": "zfs", "storage": "zfs", "fields": obj{"portal": "10.0.0.7", "pool": "tank", "target": "iqn.x", "iscsiprovider": "LIO", "lio_tpg": "tpg1", "blocksize": 4096, "sparse": true}, "content": list{"images"}, "enabled": false}, 201),
		add("add ZFS without the group LIO needs", obj{"type": "zfs", "storage": "zfs", "fields": obj{"portal": "10.0.0.7", "pool": "tank", "target": "iqn.x", "iscsiprovider": "LIO"}, "content": list{"images"}}, 400),
		add("add a folder", obj{"type": "dir", "storage": "folder", "fields": obj{"path": "/srv", "is_mountpoint": true}, "content": list{"iso"}, "shared": false, "enabled": false}, 201),
		add("add with a token", nfs(obj{"enabled": false}), 201).tnWith("writer"),
		add("add with a token that only reads", nfs(nil), 403).tnWith("reader"),
		tnSend("add while Proxmox is down", "admin", "POST", path, nfs(nil), 500).tnBefore(breakPVE(Down)),
	)
}

// storageSlow is apart from the others because of what Node does by itself a
// minute after it starts.
func storageSlow() []Step {
	return cnJoin(cnStage(), cnStorageCluster(map[string]cnAnswer{
		"POST /storage": cnFine(`{"storage": "x"}`), "GET /nodes": cnFine(`[{"node": "pve1", "status": "online"}, {"node": "pve2", "status": "online"}]`), "GET /nodes/pve1/storage/lost/status": cnFine(`{"active": 0}`)}),
		tnSend("add one that does not start", "admin", "POST", cnConns+"/c-odd/storage", obj{"type": "dir", "storage": "lost", "fields": obj{"path": "/srv"}, "content": list{"iso"}}, 201),
	)
}

func storageChange() []Step {
	const path, odd = cnConn + "/storage/share", cnConns + "/c-odd/storage/"
	body := func(more obj) obj {
		out := obj{"fields": obj{"server": "ignored", "options": ""}, "content": list{"iso"}}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	change := func(name, storage string, body obj, status int) Step {
		return tnSend(name, "admin", "PUT", odd+storage, body, status)
	}
	remove := func(name, storage string, status int) Step {
		return tnSend(name, "admin", "DELETE", odd+storage, nil, status)
	}
	var refusals []Step
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		var sent any
		if method == "PUT" {
			sent = body(nil)
		}
		refusals = append(refusals, cnRefused(method, method, path, sent)...)
		refusals = append(refusals, tnSend(method+" as a viewer", "viewer", method, path, sent, 403), tnSend(method+" as another tenant", "mia", method, path, sent, 500), tnSend(method+" as a tenant with a vDC", "acme", method, path, sent, 403))
	}
	refusals[0].Before = cnAll(tnSQL(tnAcmeVDC...), tnTokens("writer: storage:write", "reader: storage:read", "stranger: nodes:read"))
	none := cnFine(`[]`)
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "acme", "mia"),
		cnStorageCluster(map[string]cnAnswer{
			"GET /storage/share": cnFine(`{"storage": "share", "type": "nfs", "server": "10.0.0.5", "export": "/srv", "options": "vers=4", "nodes": "pve1", "digest": "abc", "bwlimit": "clone=1"}`), "PUT /storage/share": cnFine(`null`), "DELETE /storage/share": cnFine(`null`),
			"GET /storage/win": cnFine(`{"storage": "win", "type": "cifs", "server": "nas", "share": "vm", "username": "me", "password": "hunter2", "domain": "corp", "keyring": "k"}`), "PUT /storage/win": {400, `{"errors": {"password": "hunter2 is weak"}, "message": "Parameter verification failed.\n"}`, ""},
			"GET /storage/tank": cnFine(`{"storage": "tank", "type": "zfspool", "shared": 1}`), "DELETE /storage/tank": {500, `{"message": "locked"}`, ""},
			"GET /storage/used": cnFine(`{"storage": "used", "type": "dir"}`), "GET /storage/lun": cnFine(`{"storage": "lun", "type": "iscsi"}`), "GET /storage/jobs": cnFine(`{"storage": "jobs", "type": "dir", "nodes": "pve1"}`),
			"GET /storage/half": cnFine(`{"storage": "half", "type": "dir"}`), "DELETE /storage/half": cnFine(`null`), "GET /storage/-bad": cnFine(`{"type": "dir"}`),
			"GET /nodes": cnFine(`[{"node": "pve1", "status": "online"}, {"node": "pve2", "status": "online"}]`), "GET /cluster/backup": cnFine(`[{"id": "nightly", "storage": "jobs"}, {"id": "other", "storage": "x"}]`),
			"GET /storage":                         cnFine(`[{"storage": "lun", "type": "iscsi"}, {"storage": "vg", "type": "lvm", "base": "lun:0.0.1"}]`),
			"GET /nodes/pve1/storage/used/content": cnFine(`[{"volid": "used:101/b.raw", "vmid": 101, "content": "images"}, {"volid": "used:100/a.raw", "vmid": "100", "content": "rootdir"}, {"volid": "used:101/c.raw", "vmid": 101, "content": "images"}, {"volid": "used:backup/x", "vmid": 7, "content": "backup"}]`), "GET /nodes/pve2/storage/used/content": none,
			"GET /nodes/pve1/storage/share/content": none, "GET /nodes/pve2/storage/tank/content": none, "GET /nodes/pve1/storage/lun/content": none, "GET /nodes/pve1/storage/jobs/content": none, "GET /nodes/pve2/storage/half/content": none,
		}),
		refusals,
		tnGet("read", "admin", odd+"share", 200),
		tnGet("read one with secrets", "admin", odd+"win", 200),
		tnGet("read an unknown one", "admin", odd+"gone", 404),
		tnGet("read a bad name", "admin", odd+"9", 400),
		tnGet("read with a token", "", odd+"share", 200).tnWith("writer"),
		tnGet("read with a token that may not manage connections", "", odd+"share", 403).tnWith("reader"),
		tnGet("read with a token for something else", "", odd+"share", 403).tnWith("stranger"),
		change("change", "share", body(nil), 200),
		change("change more", "share", body(obj{"fields": obj{"options": "soft"}, "nodes": list{"pve2"}, "enabled": false, "bwlimit": obj{"move": 1}}), 200),
		change("change to bad content", "share", body(obj{"content": list{"odd"}}), 400),
		change("change nothing", "share", obj{}, 400),
		tnRaw("change with broken JSON", "admin", "PUT", odd+"share", `{`, 400),
		tnRaw("change with a text", "admin", "PUT", odd+"share", `"x"`, 400),
		change("change with a refusal", "win", obj{"fields": obj{"password": "hunter2", "username": "you"}, "content": list{"iso"}}, 400),
		change("change a type that is not edited here", "tank", body(nil), 400),
		change("change an unknown one", "gone", body(nil), 404),
		change("change with a token", "share", body(nil), 200).tnWith("writer"),
		change("change with a token that only reads", "share", body(nil), 403).tnWith("reader"),
		remove("remove", "share", 200),
		remove("remove one with guests on it", "used", 409),
		remove("remove one under another", "lun", 409),
		remove("remove one with backup jobs", "jobs", 409),
		remove("remove one that cannot be read everywhere", "half", 409),
		remove("remove one that cannot be read everywhere anyway", "half?force=1", 200),
		remove("remove one with a bad name", "-bad", 400),
		remove("remove one that fails", "tank", 500),
		remove("remove an unknown one", "gone", 404),
		remove("remove with a token", "share", 200).tnWith("writer"),
		tnSend("remove while Proxmox is down", "admin", "DELETE", path, nil, 500).tnBefore(breakPVE(Down)),
	)
}

// cnTokenName is the name of the token ProxCenter makes for a storage of c-odd.
func cnTokenName(storage string) string {
	sum := sha256.Sum256([]byte("c-odd"))
	return "pxc-odd-co-" + storage + "-" + hex.EncodeToString(sum[:])[:6]
}

func storageBackups() []Step {
	const odd = cnConns + "/c-odd/storage"
	attach := func(name string, more obj, status int) Step {
		body := obj{"storage": "main", "pbsConnectionId": "c-pbs", "datastore": "main"}
		for k, v := range more {
			body[k] = v
		}
		return tnSend(name, "admin", "POST", odd, body, status)
	}
	detach := func(name, storage string, status int) Step {
		return tnSend(name, "admin", "DELETE", odd+"/"+storage, nil, status)
	}
	const users = "/access/users/root@pam/token/"
	minted := func(names ...string) []any {
		pairs := []any{"PUT /access/acl", nil, "POST /admin/datastore/main/namespace", nil}
		for _, n := range names {
			token := cnTokenName(n)
			pairs = append(pairs, "POST "+users+token, obj{"tokenid": "root@pam!" + token, "value": "secret-of-" + n}, "DELETE "+users+token, nil)
		}
		return pairs
	}
	held := func(storage, user, server string) cnAnswer {
		return cnFine(`{"storage": "` + storage + `", "type": "pbs", "server": "` + server + `", "datastore": "main", "username": "` + user + `"}`)
	}
	mine := func(storage string) string { return "root@pam!" + cnTokenName(storage) }
	answers := map[string]cnAnswer{
		"POST /storage": cnFine(`{"storage": "x"}`), "POST /storage#refused": {400, `{"message": "unknown fingerprint"}`, ""}, "POST /storage#late": {500, `{"message": "Cannot find datastore 'main', check permissions and existence!"}`, ""},
		"GET /storage/taken": held("taken", "x", "x"), "GET /storage/missing": {500, `{"message": "storage 'missing' does not exist"}`, ""}, "GET /storage": cnFine(`[{"storage": "shared", "type": "pbs", "username": "` + mine("shared") + `"}]`),
		"GET /storage/manual": held("manual", "backup@pbs", "127.0.0.1"), "DELETE /storage/manual": cnFine(`null`), "GET /storage/shared": held("shared", mine("shared"), "127.0.0.1"), "DELETE /storage/shared": cnFine(`null`),
		"GET /storage/main": held("main", mine("main"), "127.0.0.1"), "DELETE /storage/main": cnFine(`null`), "GET /storage/away": held("away", mine("away"), "elsewhere.example"), "DELETE /storage/away": cnFine(`null`),
		"GET /storage/stuck": held("stuck", mine("stuck"), "127.0.0.1"), "DELETE /storage/stuck": cnFine(`null`), "GET /storage/firm": held("firm", mine("firm"), "127.0.0.1"), "DELETE /storage/firm": {403, `{"message": "no"}`, ""},
	}
	return cnJoin(cnStage("nobody", "scoped", "mia"),
		cnStorageCluster(answers),
		attach("attach before the server has a fingerprint", obj{"storage": "one"}, 500).tnBefore(cnAll(tnSQL(`UPDATE "Connection" SET id = 'c-pbs', fingerprint = NULL WHERE type = 'pbs'`, `UPDATE rbac_user_roles SET scope_target = 'c-odd' WHERE user_id = 'scoped'`), cnPBS(minted("one", "deep", "refused", "late", "shared", "main")...))),
		attach("attach", obj{"storage": " one ", "nodes": list{"pve1"}}, 201).tnBefore(tnSQL(`UPDATE "Connection" SET fingerprint = 'AA:BB' WHERE id = 'c-pbs'`)),
		attach("attach a namespace", obj{"storage": "deep", "namespace": "/tenant-a/daily/", "type": "pbs"}, 201),
		attach("attach on an unknown node", obj{"storage": "one", "nodes": list{"pve9"}}, 400),
		attach("attach without a server", obj{"pbsConnectionId": nil}, 400),
		attach("attach an unknown server", obj{"pbsConnectionId": "nope"}, 404),
		attach("attach what is no backup server", obj{"pbsConnectionId": "{{conn}}"}, 404),
		attach("attach without a name", obj{"storage": ""}, 400),
		attach("attach with a long name", obj{"storage": strings.Repeat("x", 41)}, 400),
		attach("attach with a bad name", obj{"storage": "a b"}, 400),
		attach("attach without a datastore", obj{"storage": "one", "datastore": " "}, 400),
		attach("attach a namespace that is too deep", obj{"storage": "one", "namespace": "a/b/c/d/e/f/g/h/i"}, 400),
		attach("attach a bad namespace", obj{"storage": "one", "namespace": "a//b"}, 400),
		attach("attach under a name that is taken", obj{"storage": "taken"}, 409),
		attach("attach and be refused", obj{"storage": "refused"}, 500),
		attach("attach before the server knows the token", obj{"storage": "late"}, 500),
		attach("attach without a new secret", obj{"storage": "again"}, 502).tnBefore(cnPBS("GET "+users+cnTokenName("again"), obj{"tokenid": "again"}, "DELETE "+users+cnTokenName("again"), nil)),
		attach("attach with a token the server refuses", obj{"storage": "nobody"}, 500),
		tnSend("attach without a right on the server", "scoped", "POST", odd, obj{"storage": "one", "pbsConnectionId": "c-pbs", "datastore": "main"}, 403),
		detach("detach while another cluster cannot be asked", "main", 200),
		detach("detach a token shared with another storage", "shared", 200).tnBefore(cnPVE("GET /storage", list{obj{"storage": "x", "type": "pbs", "username": mine("else")}})),
		detach("detach", "main", 200),
		detach("detach one with a token of its own", "manual", 200),
		detach("detach one on an unknown server", "away", 200),
		detach("detach and fail to revoke", "stuck", 200).tnBefore(cnBreakPBS(Unauthorized)),
		detach("detach an unknown one", "missing", 404),
		detach("detach and be refused", "firm", 403),
		tnSend("detach as another tenant", "mia", "DELETE", odd+"/main", nil, 500),
	)
}
