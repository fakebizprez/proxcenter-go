package harness

import (
	"regexp"
	"testing"
)

func init() {
	kvAdd(map[string][]Step{"k8sviews-velero": kvVelero(), "k8sviews-velero-backups": kvVeleroBackups(), "k8sviews-velero-schedules": kvVeleroSchedules()})
}

const (
	kvVeleroAt = "/apis/velero.io/v1/namespaces/velero/"
	kvHeld     = "Go asks for a right about backups everywhere. Node takes a grant on any one object. See docs/security-fixes.md."
	kvErase    = "Go asks for backup.delete to delete a schedule. See docs/security-fixes.md."
)

var kvStamp = regexp.MustCompile(`^(pxc|pxc-restore)-\d{8}-\d{6}-[a-z0-9]{4}$`)

// kvStamped gives names to those with the time in them.
func kvStamped(_ testing.TB, s *Side) {
	s.mask.describe = func(text string, _ bool) (string, bool) {
		m := kvStamp.FindStringSubmatch(text)
		if m == nil {
			return "", false
		}
		return m[1] + "-<time and 4 characters>", true
	}
}

// kvBackupUsers have roles about backups: keeper sees them but may not delete or
// restore, and partial may do everything on one connection only.
var kvBackupUsers = tnSQL(
	`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('kv_keep', 'Keeps backups', true, now(), now())`,
	`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'kv_keep', id FROM rbac_permissions WHERE name IN ('k8s.view', 'k8s.manage', 'backup.view')`,
	`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES
		('kv1', 'nobody', 'kv_keep', 'global', NULL, 'default', now()), ('kv2', 'elsewhere', 'kv_keep', 'k8s_cluster', '{{cluster}}', 'default', now())`)

const kvTarget = `INSERT INTO backup_targets (id, tenant_id, name, endpoint, bucket, region, folder, insecure, skip_tls_verify, access_key, secret_key_enc, created_at, updated_at)
	SELECT 't1', 'default', 'minio', 's3.example.test:9000', 'backups', '', 'lab', false, true, 'AKIA', "apiTokenEnc", '2026-01-01', '2026-01-02' FROM "Connection" WHERE id = '{{conn}}'`

func kvVeleroObjects(k *Kube) {
	k.Serve("/apis/velero.io/v1")
	k.Put("/api/v1/namespaces/velero", obj{})
	k.Put("/apis/apps/v1/namespaces/velero/deployments/velero", obj{"spec": obj{"template": obj{"spec": obj{"containers": list{obj{"name": "x", "image": "x:1"}, obj{"name": "velero", "image": "registry.example.test:5000/velero/velero:v1.18.1"}}}}}, "status": obj{"readyReplicas": 1}})
	k.Put("/api/v1/namespaces/velero/secrets/pxc-velero-s3", obj{"metadata": obj{"labels": obj{"app.kubernetes.io/managed-by": "proxcenter"}}, "type": "Opaque", "data": obj{"cloud": "eA=="}})
	k.Put(kvVeleroAt+"backupstoragelocations/default", obj{"status": obj{"phase": "Available"}})
	backup := func(name string, more, spec, status obj) {
		k.Put(kvVeleroAt+"backups/"+name, obj{"metadata": more, "spec": spec, "status": status})
	}
	done := func(at, phase string) obj {
		return obj{"phase": phase, "startTimestamp": at, "completionTimestamp": "2026-01-05T00:01:00Z", "expiration": "2026-02-05T00:00:00Z", "errors": 1, "warnings": 2, "progress": obj{"itemsBackedUp": 10, "totalItems": 12}}
	}
	backup("daily-2", obj{"labels": obj{"velero.io/schedule-name": "pxc-daily"}}, obj{"includedNamespaces": list{"shop", 5, "side"}}, done("2026-01-05T00:00:00Z", "Completed"))
	backup("daily-1", nil, obj{"includedNamespaces": list{"shop"}}, done("2026-01-04T00:00:00Z", "PartiallyFailed"))
	backup("everything", nil, obj{}, done("2026-01-05T00:00:00Z", "Completed"))
	backup("new", nil, obj{"includedNamespaces": list{"shop"}}, nil)
	backup("broken", nil, obj{}, obj{"phase": "Failed"})
	k.Put(kvVeleroAt+"schedules/pxc-daily", obj{"spec": obj{"schedule": "0 3 * * *", "template": obj{"includedNamespaces": list{"shop"}, "ttl": "720h0m0s"}}, "status": obj{"phase": "Enabled", "lastBackup": "2026-01-05T00:00:00Z"}})
	k.Put(kvVeleroAt+"schedules/by-hand", obj{"spec": obj{"paused": true, "template": obj{"ttl": "30m"}}})
	k.Put(kvVeleroAt+"restores/r1", obj{"spec": obj{"backupName": "daily-1", "includedNamespaces": list{"shop"}, "namespaceMapping": obj{"shop": "shop2"}}, "status": obj{"phase": "Completed", "startTimestamp": "2026-01-06T00:00:00Z", "errors": 0}})
	k.Put(kvVeleroAt+"restores/r2", obj{"spec": obj{"backupName": "daily-1"}})
}

func kvVelero() []Step {
	const at = kbOne + "/velero"
	steps := append(kbStage(kvUsers...), kvRefused("velero", at, 403)...)
	steps[len(steps)-1].Before = tnBoth(kbOn(kvVeleroObjects), tnSQL(kvTarget))
	return append(steps,
		tnGet("velero: who sees no backups", "viewer", at, 403),
		tnGet("velero", "admin", at, 200),
		tnGet("velero: who may not delete or restore", "nobody", at, 200).tnBefore(kvBackupUsers),
		tnGet("velero: who sees the backups of one connection", "elsewhere", at, 200).tnBut("status", kvHeld, "body", kvHeld, "headers.Cache-Control", kvHeld, "kube reads", kvHeld),
		tnGet("velero with its storage", "admin", at, 200).tnBefore(tnSQL(`INSERT INTO k8s_velero_settings (cluster_id, tenant_id, target_id, status, operation_id, error, updated_by, updated_at) VALUES ('{{cluster}}', 'default', 't1', 'installing', 'op-1', NULL, 'root', '2026-01-03')`)),
		tnGet("the cluster refuses some lists", "admin", at, 200).tnBefore(tnBoth(kbRefuse("GET "+kvVeleroAt+"restores", 403), kbRefuse("GET /api/v1/namespaces", 403))),
		tnGet("the storage is not known", "admin", at, 200).tnBefore(kbOn(func(k *Kube) { k.Drop(kvVeleroAt + "backupstoragelocations/default") })),
		tnGet("the Velero of others", "admin", at, 200).tnBefore(kbOn(func(k *Kube) {
			k.Drop("/api/v1/namespaces/velero/secrets/pxc-velero-s3")
			k.Put("/apis/apps/v1/namespaces/velero/deployments/velero", obj{"spec": obj{"template": obj{"spec": obj{"containers": list{obj{"name": "velero", "image": "velero@sha256:00"}}}}}})
		})),
		tnGet("no Velero while one is installed", "admin", at, 200).tnBefore(kbOn(func(k *Kube) { k.Drop("/apis/apps/v1/namespaces/velero/deployments/velero") })),
		tnGet("someone removed Velero", "admin", at, 200).tnBefore(tnSQL(`UPDATE k8s_velero_settings SET status = 'installed'`)),
		tnGet("a Velero somewhere else", "admin", at, 200).tnBefore(kbOn(func(k *Kube) {
			k.Put("/apis/apps/v1/namespaces/shop/deployments/v", obj{"metadata": obj{"labels": obj{"app.kubernetes.io/name": "velero"}}})
		})),
		tnGet("velero of an unknown cluster", "admin", kbPath+"/none/velero", 404),
		tnGet("the cluster refuses to tell", "admin", at, 502).tnBefore(kbRefuse("GET /apis/apps/v1/deployments", 403)),
		tnGet("the cluster is down", "admin", at, 502).tnBefore(kvDown(true)),
	)
}

// kvNoVelero asks for a change where ProxCenter has no Velero.
func kvNoVelero(change func(name, as string, status int) Step) []Step {
	return []Step{
		change("next to the Velero of others", "admin", 409).tnBefore(kbOn(func(k *Kube) { k.Drop("/api/v1/namespaces/velero/secrets/pxc-velero-s3") })),
		change("without Velero", "admin", 409).tnBefore(kbOn(func(k *Kube) { k.Drop("/apis/apps/v1/namespaces/velero/deployments/velero") })),
		change("the cluster is down", "admin", 502).tnBefore(kvDown(true)),
	}
}

func kvVeleroBackups() []Step {
	const backups, restores = kbOne + "/velero/backups", kbOne + "/velero/restores"
	take := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", backups, body, status)
	}
	bring := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", restores, body, status)
	}
	drop := func(name, as, backup string, status int) Step {
		return tnSend(name, as, "DELETE", backups+"?name="+backup, nil, status)
	}
	shop := obj{"namespaces": list{"shop", "side", "shop"}, "retentionDays": 30}
	from := func(backup string, more obj) obj {
		return kvMerge(obj{"backup": backup, "confirm": backup, "namespaces": list{"shop"}}, more)
	}
	steps := append(kbStage(kvUsers...),
		take("back up: visitor", "", shop, 401).tnBefore(cnAll(kbOn(kvVeleroObjects), kvStamped)),
		take("back up: who only looks", "viewer", shop, 403),
		take("back up: another tenant", "acme", shop, 404),
		take("back up: a grant on another cluster", "far", shop, 403),
		take("back up: a member of a project", "member", shop, 403),
		take("back up", "admin", shop, 201),
		take("back up: who keeps backups", "nobody", shop, 201).tnBefore(kvBackupUsers),
		take("back up: who sees the backups of one connection", "elsewhere", shop, 201).
			tnBut("status", kvHeld, "body", kvHeld, "kube", kvHeld, "kube reads", kvHeld, "database", kvHeld),
		take("back up a namespace that is not there", "admin", obj{"namespaces": list{"none"}, "retentionDays": 30}, 400),
		take("back up nothing", "admin", obj{"namespaces": list{}, "retentionDays": 30}, 400),
		take("back up for too long", "admin", obj{"namespaces": list{"shop"}, "retentionDays": 366}, 400),
		take("back up for half a day", "admin", obj{"namespaces": list{"shop"}, "retentionDays": 0.5}, 400),
		tnRaw("back up with no JSON", "admin", "POST", backups, "{", 400),
		tnSend("back up an unknown cluster", "admin", "POST", kbPath+"/none/velero/backups", shop, 404),

		bring("restore: visitor", "", from("daily-2", nil), 401),
		bring("restore: who only looks", "viewer", from("daily-2", nil), 403),
		bring("restore: who keeps backups", "nobody", from("daily-2", nil), 403),
		bring("restore: another tenant", "acme", from("daily-2", nil), 404),
		bring("restore", "admin", from("daily-2", nil), 201),
		bring("restore under another name", "admin", from("daily-1", obj{"mapping": obj{"shop": "shop-again", "side": ""}}), 201),
		bring("restore one of everything", "admin", from("everything", obj{"namespaces": list{"side"}, "mapping": obj{"side": "side"}}), 201),
		bring("restore without its name", "admin", from("daily-2", obj{"confirm": "x"}), 400),
		bring("restore what is not in the backup", "admin", from("daily-1", obj{"namespaces": list{"side"}}), 400),
		bring("restore nothing", "admin", from("daily-1", obj{"namespaces": list{}}), 400),
		bring("restore two into one", "admin", from("daily-2", obj{"namespaces": list{"shop", "side"}, "mapping": obj{"shop": "side"}}), 400),
		bring("restore into a namespace of the cluster", "admin", from("daily-2", obj{"mapping": obj{"shop": "kube-system"}}), 400),
		bring("restore into Velero's namespace", "admin", from("daily-2", obj{"mapping": obj{"shop": "velero"}}), 400),
		bring("restore under a name that is none", "admin", from("daily-2", obj{"mapping": obj{"shop": "A b"}}), 400),
		bring("restore with a list of names", "admin", from("daily-2", obj{"mapping": list{"x"}}), 400),
		bring("restore a backup that is gone", "admin", from("gone", nil), 404),
		bring("restore a backup that failed", "admin", from("broken", nil), 409),
		bring("the cluster refuses a restore", "admin", from("daily-2", nil), 403).tnBefore(kbRefuse("POST "+kvVeleroAt+"restores", 403)),

		drop("delete: visitor", "", "daily-1", 401),
		drop("delete: who only looks", "viewer", "daily-1", 403),
		drop("delete: who keeps backups", "nobody", "daily-1", 403),
		drop("delete: another tenant", "acme", "daily-1", 404),
		drop("delete", "admin", "daily-1", 202),
		drop("delete a backup that runs", "admin", "new", 409),
		drop("delete a backup that is gone", "admin", "gone", 404),
		drop("delete no backup", "admin", "", 400),
		take("the cluster fails", "admin", shop, 502).tnBefore(kbRefuse("POST "+kvVeleroAt+"backups", 500)),
		take("the name is taken", "admin", shop, 409).tnBefore(kbRefuse("POST "+kvVeleroAt+"backups", 409)),
	)
	return append(steps, kvNoVelero(func(name, as string, status int) Step { return take(name, as, shop, status) })...)
}

func kvVeleroSchedules() []Step {
	const at = kbOne + "/velero/schedules"
	put := func(name, as string, body any, status int) Step { return tnSend(name, as, "PUT", at, body, status) }
	drop := func(name, as, schedule string, status int) Step {
		return tnSend(name, as, "DELETE", at+"?name="+schedule, nil, status)
	}
	plan := func(name string, more obj) obj {
		return kvMerge(obj{"name": name, "cron": " 0 3 *  * 1-5 ", "namespaces": list{"shop"}, "retentionDays": 7}, more)
	}
	steps := append(kbStage(kvUsers...),
		put("save: visitor", "", plan("Shop", nil), 401).tnBefore(cnAll(kbOn(kvVeleroObjects), kvStamped)),
		put("save: who only looks", "viewer", plan("Shop", nil), 403),
		put("save: another tenant", "acme", plan("Shop", nil), 404),
		put("save: a grant on another cluster", "far", plan("Shop", nil), 403),
		put("save: a member of a project", "member", plan("Shop", nil), 403),
		put("save", "admin", plan("Café  du Nord!", obj{"create": true}), 200),
		put("save it as a new one again", "admin", plan("Cafe du nord", obj{"create": true}), 409),
		put("change it", "nobody", plan("pxc-cafe-du-nord", obj{"paused": true}), 200).tnBefore(kvBackupUsers),
		put("change one that ran", "admin", plan("pxc-daily", nil), 200),
		put("save a long name", "admin", plan("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa bbbbbbbbbbbbb", nil), 200),
		put("save without a name", "admin", plan("!!", nil), 400),
		put("save with a time that is none", "admin", plan("Shop", obj{"cron": "0 3 * *"}), 400),
		put("save with a command for a time", "admin", plan("Shop", obj{"cron": "0 3 * * $(x)"}), 400),
		put("save a namespace that is not there", "admin", plan("Shop", obj{"namespaces": list{"velero"}}), 400),
		put("save for no days", "admin", plan("Shop", obj{"retentionDays": 0}), 400),
		tnRaw("save no JSON", "admin", "PUT", at, "{", 400),
		tnSend("save in an unknown cluster", "admin", "PUT", kbPath+"/none/velero/schedules", plan("Shop", nil), 404),
		drop("delete: visitor", "", "by-hand", 401),
		drop("delete: who only looks", "viewer", "by-hand", 403),
		drop("delete: another tenant", "acme", "by-hand", 404),
		drop("delete", "admin", "by-hand", 200),
		drop("delete: who keeps backups", "nobody", "pxc-cafe-du-nord", 200).
			tnBut("status", kvErase, "body", kvErase, "kube", kvErase, "kube reads", kvErase, "database", kvErase),
		drop("delete it again", "admin", "by-hand", 404),
		drop("delete nothing", "admin", "", 400),
		put("someone else changed it", "admin", plan("pxc-daily", nil), 409).tnBefore(kbRefuse("PUT "+kvVeleroAt+"schedules/pxc-daily", 409)),
		put("the cluster refuses a change", "admin", plan("pxc-daily", nil), 502).tnBefore(kbRefuse("PUT "+kvVeleroAt+"schedules/pxc-daily", 403)),
		drop("the cluster refuses to delete", "admin", "pxc-daily", 502).tnBefore(kbRefuse("DELETE "+kvVeleroAt+"schedules/pxc-daily", 403)),
	)
	return append(steps, kvNoVelero(func(name, as string, status int) Step { return put(name, as, plan("Shop", nil), status) })...)
}
