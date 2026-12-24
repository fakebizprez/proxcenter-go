package harness

import (
	"net/url"
	"testing"
)

const (
	admBinds   = admVDC + "/pbs-bindings"
	admSecret1 = "77777777-8888-9999-aaaa-000000000001"
	admSecret2 = "77777777-8888-9999-aaaa-000000000002"
	admToken   = "/access/users/root@pam/token/vdc-v-acme"
	admStore   = "/storage/pbs-acme-acmelab"

	admWhole   = "Node gives the tenant rights on the whole datastore when the namespace is empty. Go refuses, as it refuses names Proxmox Backup Server does not take."
	admRotates = "Node makes a new secret for a token another binding uses, whose storage then stops working. Go gives the token it has the new rights too."
	admSibling = "Node deletes the token another binding of the vDC still uses. Go takes only the rights on this namespace away."
	admOther   = "Node ignores the vDC in the address. Go refuses a binding of another one. See docs/security-fixes.md."
	admStorage = "Node forgets a storage that Proxmox did not delete. Go stops and keeps the binding."
	admRevoke  = "Node says nothing about a token it could not revoke. Go adds a warning."
	admForeign = "Node binds a storage of any cluster. Go takes only the cluster of the vDC."
	admHalf    = "Node leaves a binding behind when its storage cannot be written down. Go writes both or neither."
	admLeadsTo = "Node takes any storage of this name for the one it wants. Go checks where it leads and gives it the new secret."
	admIsBound = "Node shows the error of its database library. Go says that the binding exists."
)

func init() {
	scenarios["admin-vdc-bindings"] = admBindings()
	scenarios["admin-vdc-bindings-failed"] = admBindingsFailed()
	scenarios["admin-vdc-bindings-manual"] = admBindingsManual()
}

func admMinted(secret string) obj { return obj{"tokenid": "root@pam!vdc-v-acme", "value": secret} }

// admBindStage has a vDC of acme, one of globex, and a Backup Server.
func admBindStage(users ...string) []Step {
	return append(admStage(users...),
		tnSend("add a backup server", "admin", "POST", "/api/v1/connections", obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}, 201).tnSave("backups", "data.id").
			tnBefore(tnBoth(tnSQL(append(append([]string{}, tnAcmeVDC...),
				`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-glob', 'globex', '{{conn}}', 'Globex', 'glob', 'glob')`)...), cnAll(
				cnPVE("GET "+admStore, PVERefusal{500, "storage 'pbs-acme-acmelab' does not exist"}, "POST /storage", nil),
				cnPBS("POST /admin/datastore/main/namespace", nil, "POST "+admToken, admMinted(admSecret1), "PUT /access/acl", nil, "DELETE "+admToken, nil)))),
	)
}

func admBind(name string, status int, pairs ...any) Step {
	return tnSend(name, "admin", "POST", admBinds, admWith(obj{"pbsConnectionId": "{{backups}}", "datastore": "main"}, pairs...), status)
}

const admPin = `UPDATE "Connection" SET fingerprint = 'AA:BB' WHERE id = '{{backups}}'`

func admBindings() []Step {
	may := tnBoth(tnSQL(`DELETE FROM rbac_user_permissions WHERE user_id = 'elsewhere'`), secMay("elsewhere", "default", "admin.settings", "admin.settings.vdcs"))
	forbidden := func(what, method, path string, body any) []Step {
		return []Step{
			tnSend(what+" as a visitor", "", method, path, body, 0),
			tnSend(what+" without the permission", "nobody", method, path, body, 403),
			tnSend(what+" as an administrator who is not a super admin", "elsewhere", method, path, body, 403).tnBefore(may),
		}
	}
	return cnJoin(admBindStage("nobody", "elsewhere", "acme"),
		forbidden("list", "GET", admBinds, nil),
		tnGet("list as a super admin of another tenant", "acme", admBinds, 200).tnBefore(tnSQL(
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('g9', 'acme', 'role_super_admin', 'global', 'acme', now())`)).tnBut("status", admNoTenant, "body", admFollows),
		tnGet("list none", "admin", admBinds, 200),
		tnGet("list of an unknown vDC", "admin", admVDCs+"/nope/pbs-bindings", 200),
		forbidden("bind", "POST", admBinds, obj{"pbsConnectionId": "{{backups}}", "datastore": "main"}),
		tnSend("bind as a super admin of another tenant", "acme", "POST", admBinds, obj{"pbsConnectionId": "{{backups}}", "datastore": "nope"}, 500).tnBut("status", admNoTenant, "body", admFollows, "database", admFollows, "backup server", admFollows),
		admBind("bind without a fingerprint", 500).tnBefore(tnSQL(`UPDATE "Connection" SET fingerprint = NULL WHERE id = '{{backups}}'`)),
		admBind("bind without a datastore", 400, "datastore", ""),
		admBind("bind without a server", 400, "pbsConnectionId", nil),
		tnRaw("bind with broken JSON", "admin", "POST", admBinds, `{`, 400),
		admBind("bind to an unknown server", 500, "pbsConnectionId", "nope"),
		admBind("bind to a cluster", 500, "pbsConnectionId", "{{conn}}"),
		tnSend("bind an unknown vDC", "admin", "POST", admVDCs+"/nope/pbs-bindings", obj{"pbsConnectionId": "{{backups}}", "datastore": "main"}, 500),

		admBind("bind", 200).tnBefore(tnSQL(admPin)).tnSave("one", "data.id"),
		tnGet("list", "admin", admBinds, 200),
		tnGet("the vDC", "admin", admVDC, 200),
		admBind("bind again", 500),
		admBind("bind another namespace", 200, "namespace", "tenant-a").tnBefore(tnBoth(
			cnPVE("GET "+admStore, obj{"storage": "pbs-acme-acmelab", "type": "pbs", "server": "127.0.0.1", "datastore": "main", "namespace": "tenant-acme/vdc-acme-lab", "username": "root@pam!vdc-v-acme"}),
			cnPBS("POST "+admToken, admMinted(admSecret2)))).
			tnSave("two", "data.id").tnBut("body.steps.pveStorages.0.error", admLeadsTo, "database.vdc_pbs_namespaces.added.0.pbs_token_secret", admRotates, "backup server", admRotates),
		forbidden("unbind", "DELETE", admBinds+"/{{two}}", nil),
		tnSend("unbind as a super admin of another tenant", "acme", "DELETE", admBinds+"/nope", nil, 200).tnBut("status", admNoTenant, "body", admFollows, "database", admFollows),
		tnSend("unbind one of two", "admin", "DELETE", admBinds+"/{{two}}", nil, 200).tnBut("backup server", admSibling, "database.vdc_pbs_namespaces.removed.0.pbs_token_secret", admRotates),
		tnSend("unbind an unknown one", "admin", "DELETE", admBinds+"/nope", nil, 200),
		tnSend("unbind", "admin", "DELETE", admBinds+"/{{one}}", nil, 200).tnBefore(cnPVE("DELETE "+admStore, nil)),
		tnGet("list after that", "admin", admBinds, 200),
		tnSend("unbind through another vDC", "admin", "DELETE", admVDCs+"/v-glob/pbs-bindings/b1", nil, 200).tnBefore(tnSQL(
			`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace, mode, created_at) VALUES ('b1', 'v-acme', '{{backups}}', 'main', 'by-hand', 'manual', '2025-01-01')`)).
			tnBut("status", admOther, "body", admFollows, "database", admFollows),
		tnLost("list without a database", "admin", admBinds).tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
	)
}

func admBindingsFailed() []Step {
	const again = admBinds + "/{{one}}/retry-pve-storage"
	retry := func(name string, status int) Step { return tnSend(name, "admin", "POST", again, nil, status) }
	unbind := func(name string, status int) Step {
		return tnSend(name, "admin", "DELETE", admBinds+"/{{one}}", nil, status)
	}
	return cnJoin(admBindStage("nobody", "elsewhere", "acme"),
		admBind("bind an unknown datastore", 500, "datastore", "nope").tnBefore(tnSQL(admPin)),
		admBind("bind where the token is refused", 500).tnBefore(cnPBS("POST "+admToken, obj{"tokenid": "root@pam!vdc-v-acme"})),
		admBind("bind where Proxmox refuses the storage", 200).tnBefore(tnBoth(cnPBS("POST "+admToken, admMinted(admSecret1)), cnPVE("POST /storage", PVERefusal{400, "invalid format - bad server"}))).tnSave("one", "data.id"),
		tnSend("try again as a visitor", "", "POST", again, nil, 0),
		tnSend("try again without the permission", "nobody", "POST", again, nil, 403),
		tnSend("try again with every permission on one connection", "elsewhere", "POST", again, nil, 403),
		tnSend("try again as a super admin of another tenant", "acme", "POST", admBinds+"/nope/retry-pve-storage", nil, 404).tnBefore(tnSQL(
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('g9', 'acme', 'role_super_admin', 'global', 'acme', now())`)).tnBut("status", admNoTenant, "body", admFollows, "database", admFollows),
		retry("try again where Proxmox refuses", 500),
		tnSend("try again for an unknown binding", "admin", "POST", admBinds+"/nope/retry-pve-storage", nil, 404),
		tnSend("try again through another vDC", "admin", "POST", admVDCs+"/v-glob/pbs-bindings/{{one}}/retry-pve-storage", nil, 404),
		tnSend("try again without a token", "admin", "POST", admBinds+"/b1/retry-pve-storage", nil, 400).tnBefore(tnSQL(
			`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace, mode, created_at) VALUES ('b1', 'v-acme', '{{backups}}', 'main', 'by-hand', 'manual', '2025-01-01')`)),
		retry("try again", 200).tnBefore(func(_ testing.TB, s *Side) {
			calls := 0
			s.PVE.Answer("POST /storage", PVEReply(func(url.Values) any {
				if calls++; calls == 1 {
					return PVERefusal{500, "create storage failed: pbs-acme-acmelab: Cannot find datastore 'main'"}
				}
				return nil
			}))
		}),
		retry("try again what is there", 200),
		unbind("unbind where the storage stays", 200).tnBefore(cnPVE("DELETE "+admStore, PVERefusal{500, "got no lock"})).tnBut("status", admStorage, "body", admFollows, "database", admFollows, "backup server", admFollows),
		admBind("bind for a server that goes", 200).tnBefore(tnBoth(cnPVE("DELETE "+admStore, nil), tnSQL(`DELETE FROM vdc_pbs_namespaces`, `DELETE FROM vdc_storages WHERE storage_id LIKE 'pbs-%'`))).tnSave("one", "data.id"),
		unbind("unbind while the server is down", 200).tnBefore(cnBreakPBS(Down)).tnBut("body.warnings", admRevoke, "database.audit_logs.added.0", admRevoke),
		admBind("bind while the server is down", 500),
		admBind("bind without a namespace", 200, "namespace", "").tnBefore(cnBreakPBS(Healthy)).tnBut("status", admWhole, "body", admFollows, "database", admFollows, "proxmox", admFollows, "backup server", admFollows),
		tnSend("delete the vDC with its binding and a guest", "admin", "DELETE", admVDC, nil, 409).tnBefore(tnBoth(tnAnswer("GET /pools/apps", obj{"members": list{obj{"type": "qemu", "vmid": 100}}}), tnSQL(`DELETE FROM vdc_pbs_namespaces`, `DELETE FROM vdc_storages WHERE storage_id LIKE 'pbs-%'`,
			`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace, mode, pbs_token_id, created_at) VALUES ('b1', 'v-acme', '{{backups}}', 'main', 'tenant-acme', 'auto', 'root@pam!vdc-v-acme', '2025-01-01')`,
			`INSERT INTO vdc_pbs_pve_storages (id, vdc_pbs_namespace_id, pve_connection_id, pve_storage_name, managed) VALUES ('s1', 'b1', '{{conn}}', 'pbs-acme-acmelab', true)`))).tnBut("database", admAskFirst, "proxmox", admAskFirst, "backup server", admAskFirst),
		tnSend("delete the vDC with its binding", "admin", "DELETE", admVDC, nil, 200).tnBefore(tnBoth(tnAnswer("GET /pools/apps", obj{"members": list{}}), tnSQL(`DELETE FROM vdc_pbs_namespaces`, `DELETE FROM vdc_storages WHERE storage_id LIKE 'pbs-%'`,
			`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace, mode, pbs_token_id, created_at) VALUES ('b1', 'v-acme', '{{backups}}', 'main', 'tenant-acme', 'auto', 'root@pam!vdc-v-acme', '2025-01-01')`,
			`INSERT INTO vdc_pbs_pve_storages (id, vdc_pbs_namespace_id, pve_connection_id, pve_storage_name, managed) VALUES ('s1', 'b1', '{{conn}}', 'pbs-acme-acmelab', true)`))),
	)
}

func admBindingsManual() []Step {
	manual := func(name string, status int, pairs ...any) Step {
		return admBind(name, status, append([]any{"mode", "manual", "namespace", "hand/made"}, pairs...)...)
	}
	return cnJoin(admBindStage("nobody"),
		tnSend("bind by hand without the permission", "nobody", "POST", admBinds, obj{"mode": "manual", "pbsConnectionId": "{{backups}}", "datastore": "main", "namespace": "a"}, 403),
		manual("bind by hand without a namespace", 400, "namespace", ""),
		manual("bind by hand to an unknown server", 500, "pbsConnectionId", "nope"),
		manual("bind by hand to a cluster", 500, "pbsConnectionId", "{{conn}}"),
		manual("bind by hand", 200, "pveStorageName", "vault").tnSave("one", "data.id"),
		manual("bind by hand without a storage", 200, "namespace", "bare").tnSave("two", "data.id"),
		tnGet("list what was bound by hand", "admin", admBinds, 200),
		manual("bind by hand again", 500).tnBut("body.error", admIsBound, "database.audit_logs.added.0.error_message", admIsBound),
		manual("bind a storage twice", 500, "namespace", "more", "pveStorageName", "vault").tnBut("body.error", admIsBound, "database", admHalf),
		manual("bind a storage of another cluster", 200, "namespace", "far", "pveStorageName", "vault", "pveConnectionId", "c-two").tnBefore(tnSQL(`DELETE FROM vdc_pbs_namespaces WHERE namespace = 'more'`)).tnBut("status", admForeign, "body", admFollows, "database", admFollows),
		manual("bind a storage of the cluster by name", 200, "namespace", "near", "pveStorageName", "shed", "pveConnectionId", "{{conn}}").tnBefore(tnSQL(`DELETE FROM vdc_pbs_namespaces WHERE namespace = 'far'`)),
		tnSend("unbind by hand", "admin", "DELETE", admBinds+"/{{one}}", nil, 200),
		manual("bind to the server of a tenant", 500, "pbsConnectionId", "c-owned").tnBefore(tnSQL(`INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", fingerprint, tenant_id, "updatedAt") SELECT 'c-owned', 'Owned vault', 'pbs', "baseUrl", "apiTokenEnc", 'AA', 'msp', now() FROM "Connection" WHERE id = '{{backups}}'`)),
		admBind("bind an automatic one to the server of a tenant", 500, "pbsConnectionId", "c-owned"),
	)
}
