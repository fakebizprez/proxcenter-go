package harness

import (
	"testing"
)

func init() {
	kvAdd(map[string][]Step{"k8sviews-node-vms": kvNodeGuests(), "k8sviews-node-backups": kvNodeBackups(), "k8sviews-infra": kvInfra(), "k8sviews-infra-sync": kvInfraSync()})
}

const (
	// kvAcmeCluster gives a cluster to the tenant acme.
	kvAcmeCluster = `UPDATE kubernetes_clusters SET tenant_id = 'acme' WHERE id = '{{theirs}}'`
	// kvGone is a connection that does not answer.
	kvGone = `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt", "createdAt")
		SELECT 'c-down', 'down', type, 'https://127.0.0.1:1', "insecureTLS", "apiTokenEnc", now(), '2026-01-01' FROM "Connection" WHERE id = '{{conn}}' RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`
	kvRecorded = `INSERT INTO kubernetes_cluster_nodes (id, cluster_id, node_name, connection_id, vmid, "createdAt") VALUES
		('n1', '{{cluster}}', 'renamed', '{{conn}}', 103, '2026-01-01'), ('n2', '{{cluster}}', 'moved', '{{conn}}', 999, '2026-01-01'),
		('n3', '{{cluster}}', 'far-away', 'c-down', 1, '2026-01-01'), ('n4', '{{cluster}}', 'elsewhere', 'c-none', 1, '2026-01-01'), ('n5', '{{cluster}}', 'not-a-node', '{{conn}}', 100, '2026-01-01')`
	kvAsksOnce = "Node asks the cluster for its guests again for each guest of a tenant with a virtual datacenter. Go has the list."
	kvWaits    = "Node answers without the backups while it reads the Backup Server for the first time. Go waits for them."
	kvOwnOnly  = "Node shows a tenant with a virtual datacenter the newest backup of the whole Backup Server. Go shows that of their namespaces."
	kvSays     = "Node throws when the cluster refuses the labels. Go says why."
	// kvSees lets viewer see one guest.
	kvSees = `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('kv-one', 'viewer', 'r_all', 'vm', '{{conn}}:pve1:qemu:100', 'default', now())`
)

func kvGuest(vmid int, kind, name, node string, more obj) obj {
	return kvMerge(obj{"type": kind, "vmid": vmid, "name": name, "node": node, "status": "running", "template": 0}, more)
}

// kvMachines gives the cluster nodes that run on guests in many ways.
func kvMachines(t testing.TB, s *Side) {
	s.PVE.Answer("GET /cluster/resources", list{
		kvGuest(100, "qemu", "worker-1", "pve1", obj{"pool": "apps", "tags": "prod;web"}), kvGuest(101, "qemu", "Control-1.lab.test", "pve2", nil),
		kvGuest(103, "qemu", "old-name", "pve2", obj{"tags": "No-Backup"}), kvGuest(104, "qemu", "twin", "pve1", nil), kvGuest(105, "qemu", "twin", "pve2", nil),
		kvGuest(106, "qemu", "golden", "pve2", obj{"template": 1}), kvGuest(200, "lxc", "box", "pve2", obj{"status": "stopped"}), kvGuest(300, "lxc", "", "pve2", nil),
	})
	s.PVE.Answer("GET /cluster/backup", list{
		obj{"id": "nightly", "enabled": 1, "vmid": "100,200"}, obj{"id": "off", "enabled": 0, "vmid": "101"}, obj{"id": "rest", "all": 1, "exclude": "101", "node": "pve9"},
	})
	k := kbKube(s)
	for _, n := range []string{"renamed", "moved", "far-away", "elsewhere", "twin", "golden", "box", "stranger"} {
		k.Put("/api/v1/nodes/"+n, kbNode(obj{}, true))
	}
	tnSQL(kvGone, kvRecorded)(t, s)
}

func kvNodeGuests() []Step {
	const at = kbOne + "/node-vms"
	steps := append(kbStage(kvUsers...), kvRefused("node VMs", at, 403)...)
	steps[len(steps)-1].Before = tnBoth(kvMachines, tnTokens("reads: k8s:read", "both: k8s:read vms:read", "narrow: k8s:read vms:read", "else: vms:read"))
	steps = append(steps, kvTokens("node VMs", at)...)
	return append(steps,
		tnGet("node VMs: a token that reads guests", "", at, 200).tnWith("both"),
		tnGet("node VMs: a token for one connection", "", at, 403).tnWith("narrow"),
		tnGet("node VMs", "admin", at, 200),
		tnGet("node VMs of who sees no guest", "viewer", at, 200),
		tnGet("node VMs of who sees one guest", "viewer", at, 200).tnBefore(tnSQL(kvSees)),
		tnGet("node VMs of an unknown cluster", "admin", kbPath+"/none/node-vms", 404),
		kbImport("import one for a tenant", "theirs", "theirs"),
		tnGet("node VMs of a tenant with a virtual datacenter", "acme", kbPath+"/{{theirs}}/node-vms", 200).tnBefore(tnBoth(tnSQL(tnAcmeVDC...), tnSQL(kvAcmeCluster))).tnBut("proxmox", kvAsksOnce),
		tnGet("the cluster refuses its nodes", "admin", at, 403).tnBefore(kbRefuse("GET /api/v1/nodes", 403)),
		tnGet("the cluster is down", "admin", at, 502).tnBefore(kvDown(true)),
	)
}

func kvNodeBackups() []Step {
	const at = kbOne + "/node-backups"
	return cnJoin(kbStage(kvUsers...), []Step{
		tnSend("add a backup server", "admin", "POST", "/api/v1/connections", obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}, 201),
		tnGet("name the backup server", "admin", "/api/v1/connections?type=pbs", 200).tnBefore(tnSQL(`UPDATE "Connection" SET id = 'c-pbs' WHERE type = 'pbs'`)),
		tnGet("backups: visitor", "", at, 401).tnBefore(cnAll(kvMachines, tnSQL(bkBound...), tnSQL(`UPDATE vdc_pbs_namespaces SET datastore = 'main'`), kbOn(func(k *Kube) {
			volume := func(name, driver string) {
				k.Put("/api/v1/persistentvolumes/"+name, obj{"spec": obj{"csi": obj{"driver": driver, "volumeHandle": "lab/pve1/local-lvm/vm-9999-" + name}}})
			}
			volume("pvc-1", "csi.proxmox.sinextra.dev")
			volume("pvc-2", "csi.proxmox.sinextra.dev")
			volume("pvc-3", "other")
		}))),
		tnGet("backups: no rights", "nobody", at, 403),
		tnGet("backups: another tenant", "acme", at, 404),
		tnGet("backups: a grant on another cluster", "far", at, 403),
		tnGet("backups: a member of a project", "member", at, 403),
		tnGet("backups: who sees no backups", "viewer", at, 403),
		tnGet("backups, before Node read the server", "admin", at, 200).tnBut("body.pending", kvWaits, "body.nodes.0.latest", kvWaits, "body.nodes.9.latest", kvWaits),
		tnGet("let Node read the server", "admin", "/api/v1/pbs/c-pbs/backups?pageSize=1", 200),
		tnGet("backups", "admin", at, 200),
		tnGet("backups of who sees one guest", "viewer", at, 200).tnBefore(tnSQL(kvSees)),
		tnGet("backups with another tag for guests that need none", "admin", at, 200).tnBefore(tnSQL(`INSERT INTO settings (key, tenant_id, value) VALUES ('alert_thresholds', 'default', '{"backup_coverage_exclude_tag": "web"}')`)),
		kbImport("import one for a tenant", "theirs", "theirs"),
		tnGet("backups of a tenant, before Node read the server", "acme", kbPath+"/{{theirs}}/node-backups", 200).tnBefore(tnSQL(kvAcmeCluster)).
			tnBut("body.pending", kvWaits, "body.nodes.9.latest", kvWaits, "backup server", "Go read the server for the provider already, and keeps to the namespaces of the tenant.", "proxmox", kvAsksOnce),
		tnGet("backups of a tenant with a virtual datacenter", "acme", kbPath+"/{{theirs}}/node-backups", 200).tnBut("body.nodes.9.latest.verified", kvOwnOnly, "proxmox", kvAsksOnce),
		tnGet("the cluster refuses its volumes", "admin", at, 200).tnBefore(kbRefuse("GET /api/v1/persistentvolumes", 403)),
		tnGet("the cluster refuses its nodes", "admin", at, 403).tnBefore(kbRefuse("GET /api/v1/nodes", 403)),
		tnGet("the cluster is down", "admin", at, 502).tnBefore(kvDown(true)),
	})
}

const kvIdentity = `INSERT INTO k8s_csi_identities (cluster_id, connection_id, pve_user, token_id, token_enc, managed, storages, vmids, updated_at)
	SELECT '{{cluster}}', '{{conn}}', 'pxc-csi-lab@pve', 'pxc-csi-lab@pve!csi', "apiTokenEnc", true, '{local-lvm}', '{100,104}', '2026-01-01' FROM "Connection" WHERE id = '{{conn}}'`

func kvInfraObjects(k *Kube) {
	k.Put("/api/v1/persistentvolumes/pvc-1", obj{"spec": obj{"capacity": obj{"storage": "5Gi"}, "claimRef": obj{"namespace": "shop", "name": "data"}, "csi": obj{"driver": "csi.proxmox.sinextra.dev", "volumeHandle": "lab/pve1/local-lvm/vm-9999-pvc-1"}}})
	k.Put("/api/v1/persistentvolumes/pvc-2", obj{"spec": obj{"csi": obj{"driver": "csi.proxmox.sinextra.dev", "volumeHandle": "lab/pve1;id/local-lvm/x"}}})
	k.Put("/apis/storage.k8s.io/v1/csidrivers/csi.proxmox.sinextra.dev", obj{})
	k.Put("/apis/storage.k8s.io/v1/storageclasses/proxmox-local-lvm", obj{"metadata": obj{"annotations": obj{"storageclass.kubernetes.io/is-default-class": "true"}}, "provisioner": "csi.proxmox.sinextra.dev"})
	k.Put("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/ipaddresspools.metallb.io", obj{"spec": obj{"group": "metallb.io", "versions": list{}}})
}

// kvVersions is why the versions of the add-ons differ.
const kvVersions = "Node took them from the orchestrator, which was not there. In Go they are in the program."

func kvInfra() []Step {
	const at, volumes = kbOne + "/infra", kbOne + "/infra/volumes"
	steps := append(kbStage(kvUsers...), kvRefused("infra", at, 403)...)
	steps[len(steps)-1].Before = tnBoth(kvMachines, kbOn(kvInfraObjects))
	steps = append(steps, kvRefused("volumes", volumes, 403)...)
	return append(steps,
		tnGet("volumes", "viewer", volumes, 200),
		tnGet("volumes of an unknown cluster", "admin", kbPath+"/none/infra/volumes", 404),
		tnGet("infra with nothing installed", "admin", at, 200).tnBut("body.versions", kvVersions),
		tnGet("infra", "admin", at, 200).tnBefore(tnSQL(kvIdentity, `INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, operation_id, version, error, updated_by, updated_at) VALUES
			('b1', 'default', '{{cluster}}', 'csi', 'installed', '{"storages": ["local-lvm"]}', 'op-1', '0.5.0', NULL, 'root', '2026-01-01'),
			('b2', 'default', '{{cluster}}', 'metallb', 'installing', 'null', 'op-2', NULL, 'before', 'root', '2026-01-02'),
			('b3', 'default', '{{cluster}}', 'kyverno', 'uninstalling', '{"replicas": 1}', 'op-3', '3.8.0', 'x', 'root', '2026-01-03')`)).tnBut("body.versions", kvVersions),
		tnGet("infra of who sees no guest", "viewer", at, 200).tnBut("body.versions", kvVersions),
		tnGet("infra when the guests are the same", "admin", at, 200).tnBefore(tnBoth(tnSQL(`UPDATE k8s_csi_identities SET vmids = '{101,100}'`), kbOn(func(k *Kube) {
			for _, n := range []string{"renamed", "moved", "far-away", "elsewhere", "twin", "golden", "box", "stranger"} {
				k.Drop("/api/v1/nodes/" + n)
			}
			control := k.Get("/api/v1/nodes/control-1")
			control["metadata"] = kvMerge(control["metadata"].(obj), obj{"labels": obj{"topology.kubernetes.io/zone": "pve2"}})
			k.Put("/api/v1/nodes/control-1", control)
		}))).tnBut("body.versions", kvVersions),
		tnGet("infra of an unknown cluster", "admin", kbPath+"/none/infra", 404),
		kbImport("import one for a tenant", "theirs", "theirs"),
		tnGet("infra of a tenant with a virtual datacenter", "acme", kbPath+"/{{theirs}}/infra", 200).tnBefore(tnBoth(tnSQL(tnAcmeVDC...), tnSQL(kvAcmeCluster))).tnBut("proxmox", kvAsksOnce, "body.versions", kvVersions),
		tnGet("infra of a cluster that is down", "admin", at, 200).tnBefore(kvDown(true)).tnBut("body.versions", kvVersions),
		tnGet("volumes of a cluster that is down", "admin", volumes, 502),
	)
}

func kvInfraSync() []Step {
	const at = kbOne + "/infra/sync"
	post := func(name, as string, status int) Step { return tnSend(name, as, "POST", at, obj{}, status) }
	const acl = "PUT /access/acl"
	return append(kbStage(kvUsers...),
		post("sync: visitor", "", 401).tnBefore(tnBoth(kvMachines, func(_ testing.TB, s *Side) { s.PVE.Answer(acl, nil) })),
		post("sync: no rights", "nobody", 403),
		post("sync: who only looks", "viewer", 403),
		post("sync: another tenant", "acme", 404),
		post("sync: a grant on another cluster", "far", 403),
		post("sync: a member of a project", "member", 403),
		post("sync without the driver", "admin", 404),
		post("sync with nodes that are not found", "admin", 200).tnBefore(tnSQL(kvIdentity)),
		post("sync again", "admin", 200),
		post("sync an identity made by hand", "admin", 200).tnBefore(tnSQL(`UPDATE k8s_csi_identities SET managed = false`)),
		post("sync an identity that is no word of Proxmox", "admin", 200).tnBefore(tnSQL(`UPDATE k8s_csi_identities SET storages = '{"a;b"}'`)),
		post("sync when every node is known", "admin", 200).tnBefore(tnBoth(tnSQL(`UPDATE k8s_csi_identities SET managed = true, storages = '{local-lvm}', vmids = '{104,105,100}'`,
			`INSERT INTO kubernetes_cluster_nodes (id, cluster_id, node_name, connection_id, vmid, "createdAt") VALUES ('n6', '{{cluster}}', 'control-1', '{{conn}}', 101, '2026-01-01')`),
			kbOn(func(k *Kube) {
				for _, n := range []string{"moved", "far-away", "elsewhere", "twin", "golden", "box", "stranger"} {
					k.Drop("/api/v1/nodes/" + n)
				}
			}))),
		post("Proxmox refuses the rights", "admin", 403).tnBefore(func(t testing.TB, s *Side) {
			tnSQL(`UPDATE k8s_csi_identities SET vmids = '{104,100}'`)(t, s)
			s.PVE.Answer(acl, PVERefusal{Status: 403, Message: "Permission check failed (/vms/101, Permissions.Modify)"})
		}),
		post("Proxmox fails", "admin", 403).tnBefore(func(_ testing.TB, s *Side) { s.PVE.Answer(acl, PVERefusal{Status: 500, Message: "no"}) }),
		tnSend("sync an unknown cluster", "admin", "POST", kbPath+"/none/infra/sync", obj{}, 404),
		post("the cluster refuses the labels", "admin", 500).tnBefore(tnBoth(kbRefuse("PATCH /api/v1/nodes/*", 403), kbOn(func(k *Kube) { k.Put("/api/v1/nodes/worker-1", kbNode(obj{}, true)) }))).
			tnBut("status", kvSays, "body", kvSays, "headers.Content-Type", kvSays, "database.audit_logs.added.0.details.httpStatus", kvSays, "database.audit_logs.added.0.error_message", kvSays),
		post("the cluster is down", "admin", 502).tnBefore(kvDown(true)),
	)
}
