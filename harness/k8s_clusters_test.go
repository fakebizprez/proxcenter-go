package harness

import (
	"strings"
	"sync"
	"testing"
)

func init() {
	for name, steps := range map[string][]Step{"k8s-clusters": kbClusters(), "k8s-cluster-change": kbClusterChange(), "k8s-cluster-delete": kbClusterDelete()} {
		scenarios[name], licensed[name] = steps, true
	}
}

const kbPath = "/api/v1/k8s/clusters"

func kbClusters() []Step {
	const one = kbPath + "/{{cluster}}"
	config := func(as, text, context string, extra ...any) obj {
		o := obj{"name": as, "kubeconfig": text, "context": context}
		for i := 0; i < len(extra); i += 2 {
			o[extra[i].(string)] = extra[i+1]
		}
		return o
	}
	yaml := func(cluster, user string) string {
		return "contexts: [{name: lab, context: {cluster: c, user: u}}, {name: half, context: {cluster: c}}, {name: 5}]\nclusters: [{name: c, cluster: {" + cluster + "}}]\nusers: [{name: u, user: {" + user + "}}]\n"
	}
	good := `server: "https://10.255.255.1:6443"`
	validate := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", kbPath+"/validate", body, status)
	}
	add := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", kbPath, body, status)
	}
	return append(kbStage("nobody", "elsewhere", "acme", "viewer", "far", "member"),
		tnGet("visitor lists", "", kbPath, 401),
		tnGet("no rights", "nobody", kbPath, 403),
		tnGet("rights on a connection only", "elsewhere", kbPath, 403),
		tnGet("another tenant has none", "acme", kbPath, 200),
		tnGet("all", "admin", kbPath, 200),
		tnGet("only the cluster of the grant", "viewer", kbPath, 200),
		tnGet("a grant on another cluster", "far", kbPath, 200),
		tnGet("a member sees the name and the state", "member", kbPath, 200),
		tnGet("a token", "", kbPath, 200).tnBefore(tnTokens("reads: k8s:read", "else: vms:read")).tnWith("reads"),
		tnGet("a token for other things", "", kbPath, 403).tnWith("else"),
		tnLost("the database is lost", "admin", kbPath).tnBut(kbLost...),

		validate("visitor validates", "", config("", yaml(good, "token: t"), "lab"), 401),
		validate("no rights to validate", "viewer", config("", yaml(good, "token: t"), "lab"), 403),
		validate("a grant on one cluster does not validate", "far", config("", yaml(good, "token: t"), "lab"), 403),
		validate("no kubeconfig", "admin", obj{}, 400),
		validate("a list as kubeconfig", "admin", obj{"kubeconfig": list{}}, 400),
		tnRaw("no JSON", "admin", "POST", kbPath+"/validate", "{", 400),
		validate("an empty kubeconfig", "admin", config("", "", "lab"), 400),
		validate("no YAML", "admin", config("", "a: [", "lab"), 400),
		validate("no contexts", "admin", config("", "a: 1", "lab"), 400),
		validate("the contexts", "admin", obj{"kubeconfig": yaml(good, "token: t")}, 200),
		validate("an unknown context", "admin", config("", yaml(good, "token: t"), "none"), 400),
		validate("half a context", "admin", config("", yaml(good, "token: t"), "half"), 400),
		validate("everything wrong", "admin", config("", yaml("server: http://x, proxy-url: http://p, certificate-authority: /etc/ca, insecure-skip-tls-verify: true", "exec: {command: sh}, username: a, tokenFile: /x, other: 1"), "lab"), 400),
		validate("two credentials", "admin", config("", yaml(good, "token: t, client-key-data: eA=="), "lab"), 400),
		validate("a loopback address", "admin", config("", yaml(`server: "https://127.0.0.1:6443"`, "token: t"), "lab"), 200),
		validate("the metadata address", "admin", config("", yaml(`server: "https://169.254.169.254"`, "token: t"), "lab"), 200),
		validate("a cluster that answers", "admin", config("", "{{kubeconfig}}", "lab"), 200),
		validate("a client certificate", "admin", config("", "{{kubeconfig with a certificate}}", "lab"), 200),
		validate("a token the cluster refuses", "admin", config("", yaml(`server: "{{kube}}", insecure-skip-tls-verify: true`, "token: wrong"), "lab", "allowInsecure", true), 200),
		validate("a certificate nobody knows", "admin", config("", yaml(`server: "{{kube}}"`, "token: "+KubeToken), "lab"), 200),
		validate("nodes it may not read", "admin", config("", "{{kubeconfig}}", "lab"), 200).tnBefore(kbRefuse("GET /api/v1/nodes", 403)),

		add("visitor adds", "", config("x", "{{kubeconfig}}", "lab"), 401),
		add("no rights to add", "far", config("x", "{{kubeconfig}}", "lab"), 403),
		add("no name", "admin", config("", "{{kubeconfig}}", "lab"), 400),
		add("no context", "admin", config("x", "{{kubeconfig}}", ""), 400),
		add("a refused kubeconfig", "admin", config("x", yaml(good, "exec: {command: sh}"), "lab"), 400),
		add("nodes that cannot be read", "admin", config("x", "{{kubeconfig}}", "lab"), 422).tnBut(
			"status", kbFree, "body", kbFree, "database.audit_logs", kbFree, "database.kubernetes_clusters", kbFree, "kube reads", kbFree),
		add("a loopback cluster", "admin", config("x", yaml(`server: "https://127.0.0.1:6443"`, "token: t"), "lab"), 503).tnBefore(tnBoth(kbRefuse("GET /api/v1/nodes", 0), tnSQL(`DELETE FROM kubernetes_clusters WHERE name = 'x'`))),
		add("a token the cluster does not take", "admin", config("x", yaml(`server: "{{kube}}", insecure-skip-tls-verify: true`, "token: wrong"), "lab", "allowInsecure", true), 422),
		add("a connection that does not exist", "admin", config("x", "{{kubeconfig}}", "lab", "proxmoxConnectionId", "nope"), 400),
		add("with a certificate, linked", "admin", config("two", "{{kubeconfig with a certificate}}", "lab", "proxmoxConnectionId", "{{conn}}", "distro", "k3s"), 201).tnSave("two", "id"),
		add("without a check of the certificate", "admin", config("three", yaml(`server: "{{kube}}", insecure-skip-tls-verify: true, tls-server-name: kube.example.test`, "token: "+KubeToken), "lab", "allowInsecure", true, "distro", "talos"), 201),
		add("a name that is taken", "admin", config("two", "{{kubeconfig}}", "lab"), 500).tnBut(append(kbLost, "database.audit_logs.added.0.error_message", tnHidden)...),
		add("another tenant adds", "acme", config("two", "{{kubeconfig}}", "lab"), 201),
		add("another tenant links a connection it does not have", "acme", config("four", "{{kubeconfig}}", "lab", "proxmoxConnectionId", "{{conn}}"), 400),
		tnGet("all of them", "admin", kbPath, 200),

		tnGet("counts for a visitor", "", kbPath+"/counts", 401),
		tnGet("counts without rights", "nobody", kbPath+"/counts", 403),
		tnGet("counts of what a member sees", "member", kbPath+"/counts", 200),
		tnGet("the counts", "viewer", kbPath+"/counts", 200),
		tnGet("a cluster that is down is not asked", "far", kbPath+"/counts", 200),
		tnGet("the clusters of a token", "", kbPath+"/counts", 401).tnWith("reads"),
		tnGet("one", "admin", one, 200),
	)
}

func kbClusterChange() []Step {
	const one = kbPath + "/{{cluster}}"
	get := func(name, as string, status int) Step { return tnGet(name, as, one, status) }
	patch := func(name, as string, body any, status int) Step { return tnSend(name, as, "PATCH", one, body, status) }
	export := func(name, as, id string, status int) Step {
		return tnGet(name, as, kbPath+"/"+id+"/kubeconfig", status)
	}
	return append(kbStage("nobody", "acme", "viewer", "far", "member"),
		get("visitor reads", "", 401),
		get("no rights", "nobody", 403),
		get("a grant on another cluster", "far", 403),
		get("another tenant", "acme", 404),
		tnGet("no such cluster", "admin", kbPath+"/nope", 404),
		get("a viewer reads", "viewer", 200),
		get("a member reads", "member", 200),
		get("a token reads", "", 200).tnBefore(tnTokens("reads: k8s:read", "writes: k8s:write", "else: vms:read")).tnWith("reads"),
		get("a token for other things", "", 403).tnWith("else"),
		tnGet("the state, asked now", "viewer", one+"?refresh=1", 200),
		tnGet("a node is not ready", "member", one+"?refresh=1", 200).tnBefore(kbOn(func(k *Kube) { k.Put("/api/v1/nodes/worker-1", kbNode(obj{}, false)) })),
		tnGet("no node is ready", "viewer", one+"?refresh=1", 200).tnBefore(kbOn(func(k *Kube) { k.Put("/api/v1/nodes/control-1", kbNode(obj{}, false)) })),
		tnGet("the nodes are refused", "viewer", one+"?refresh=1", 200).tnBefore(kbRefuse("GET /api/v1/nodes", 403)),
		tnGet("the credential is refused", "viewer", one+"?refresh=1", 200).tnBefore(kbRefuse("GET /version", 401)),
		tnGet("the cluster is down", "viewer", one+"?refresh=1", 200).tnBefore(kbOn(func(k *Kube) { k.Down(true) })),
		tnGet("counts of a cluster that is down", "viewer", kbPath+"/counts", 200),
		tnGet("the cluster is back", "viewer", one+"?refresh=1", 200).tnBefore(kbOn(func(k *Kube) {
			k.Down(false)
			k.Refuse("GET /version", KubeNo{})
			k.Refuse("GET /api/v1/nodes", KubeNo{})
		})),

		patch("visitor changes", "", obj{"name": "new"}, 401),
		patch("a viewer may not change", "viewer", obj{"name": "new"}, 403),
		patch("a member may not change", "member", obj{"name": "new"}, 403),
		patch("a manager of another cluster may not change", "far", obj{"name": "new"}, 403),
		patch("another tenant may not change", "acme", obj{"name": "new"}, 404),
		patch("a token may not change", "", obj{"name": "new"}, 405).tnWith("writes"),
		patch("a name", "admin", obj{"name": "  new  "}, 200),
		patch("an empty name", "admin", obj{"name": " "}, 400),
		patch("a long name", "admin", obj{"name": strings.Repeat("x", 101)}, 400),
		patch("a number as name", "admin", obj{"name": 5}, 400),
		tnRaw("no JSON changes nothing", "admin", "PATCH", one, "{", 200),
		patch("a connection", "admin", obj{"proxmoxConnectionId": "{{conn}}"}, 200),
		patch("a connection that does not exist", "admin", obj{"proxmoxConnectionId": "nope"}, 400),
		patch("no connection", "admin", obj{"proxmoxConnectionId": nil}, 200),
		patch("a refused kubeconfig", "admin", obj{"kubeconfig": "a: 1", "context": "lab"}, 400),
		patch("a new credential", "admin", obj{"kubeconfig": "{{kubeconfig with a certificate}}", "context": "lab", "name": "newer"}, 200),
		patch("a credential that cannot read the nodes", "admin", obj{"kubeconfig": "{{kubeconfig}}", "context": "lab"}, 200).tnBefore(kbRefuse("GET /api/v1/nodes", 403)),
		patch("another cluster that cannot be read", "admin", obj{"kubeconfig": "{{twoconfig}}", "context": "lab"}, 503).tnBefore(func(t testing.TB, s *Side) {
			kbKube(s).Refuse("GET /api/v1/nodes", KubeNo{})
			two := kbStart(t, s, "two")
			kbObjects(two)
			two.Down(true)
			kbTwo.Store(s, two)
		}),
		patch("another cluster", "admin", obj{"kubeconfig": "{{twoconfig}}", "context": "lab"}, 200).tnBefore(func(_ testing.TB, s *Side) {
			two, _ := kbTwo.Load(s)
			two.(*Kube).Down(false)
		}),
		tnGet("it is read there", "admin", one+"?refresh=1", 200),
		patch("a deployed cluster keeps its connection", "admin", obj{"proxmoxConnectionId": "{{conn}}"}, 409).tnBefore(tnSQL(`UPDATE kubernetes_clusters SET source = 'deployed', proxmox_connection_id = 'old' WHERE id = '{{cluster}}'`)),

		export("visitor takes the kubeconfig", "", "{{cluster}}", 401),
		export("a viewer may not take it", "viewer", "{{cluster}}", 403),
		export("a member may not take it", "member", "{{cluster}}", 403),
		export("another tenant may not take it", "acme", "{{cluster}}", 404),
		export("a token may not take it", "", "{{cluster}}", 401).tnWith("writes"),
		export("the kubeconfig", "admin", "{{cluster}}", 200),
		kbImport("one with a certificate", "three", "three").kbChange(func(s *Step) { s.JSON.(obj)["kubeconfig"] = "{{kubeconfig with a certificate}}" }),
		export("the kubeconfig with a certificate", "admin", "{{three}}", 200),
		export("a cluster without a check of the certificate", "admin", "{{three}}", 200).tnBefore(tnSQL(`UPDATE kubernetes_clusters SET insecure_skip_tls_verify = true, tls_server_name = 'kube.example.test', context_name = NULL WHERE id = '{{three}}'`)),
		tnLost("the database is lost", "admin", one).tnBut(kbLost...),
	)
}

func (s Step) kbChange(f func(*Step)) Step { f(&s); return s }

func kbClusterDelete() []Step {
	del := func(name, as, path string, status int) Step {
		return tnSend(name, as, "DELETE", kbPath+"/"+path, nil, status)
	}
	node := func(cluster, name string, vmid string) string {
		return `INSERT INTO kubernetes_cluster_nodes (cluster_id, node_name, vmid, connection_id, id) VALUES ('{{` + cluster + `}}', '` + name + `', ` + vmid + `, '{{conn}}', '` + cluster + name + `')`
	}
	return append(kbStage("nobody", "acme", "viewer", "far", "member"),
		del("visitor deletes", "", "{{cluster}}", 401),
		del("a viewer may not delete", "viewer", "{{cluster}}", 403),
		del("a member may not delete", "member", "{{cluster}}", 403),
		del("a manager of another cluster may not delete", "far", "{{cluster}}", 403),
		del("another tenant may not delete", "acme", "{{cluster}}", 404),
		del("a token that only reads", "", "{{cluster}}", 403).tnBefore(tnTokens("reads: k8s:read", "writes: k8s:write")).tnWith("reads"),
		kbImport("a second cluster", "two", "two"),
		del("a token deletes", "", "{{two}}", 200).tnWith("writes").tnBut("kube reads", kbReads),
		kbImport("a third cluster", "three", "three"),
		del("with everything that belongs to it", "admin", "{{three}}?destroyNodes=true", 200).tnBefore(tnSQL(
			`UPDATE kubernetes_clusters SET relay_enabled = true WHERE id = '{{three}}'`,
			node("three", "n1", "100"),
			`INSERT INTO k8s_projects (id, tenant_id, cluster_id, name, updated_at) VALUES ('p-three', 'default', '{{three}}', 'x', now())`,
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('gone1', 'viewer', 'kb_view', 'k8s_cluster', '{{three}}', 'default', now()), ('gone2', 'viewer', 'kb_view', 'k8s_project', 'p-three', 'default', now())`,
			`INSERT INTO k8s_csi_identities (cluster_id, connection_id, pve_user, token_id, managed, storages, updated_at) VALUES ('{{three}}', '{{conn}}', 'pxc-csi-three@pve', 'pxc-csi-three@pve!csi', true, '{local-lvm}', now())`,
			`INSERT INTO k8s_relay_tokens (id, tenant_id, cluster_id, user_id, user_email, token_hash, prefix, expires_at) VALUES ('rt1', 'default', '{{three}}', 'viewer', 'viewer@example.test', 'h1', 'pxck_1', '2100-01-01')`,
		)).tnBut("kube reads", kbReads),
		kbImport("a fourth cluster", "four", "four"),
		del("the bindings cannot be deleted", "admin", "{{four}}", 200).tnBefore(tnBoth(tnSQL(`UPDATE kubernetes_clusters SET relay_enabled = true WHERE id = '{{four}}'`), kbRefuse("GET /apis/rbac.authorization.k8s.io/v1/clusterrolebindings", 403))).tnBut("kube reads", kbReads),
		del("the nodes are not those of the cluster", "admin", "{{cluster}}?destroyNodes=true", 409).tnBefore(tnBoth(kbRefuse("GET /apis/rbac.authorization.k8s.io/v1/clusterrolebindings", 0), tnSQL(
			`UPDATE kubernetes_clusters SET source = 'deployed', proxmox_connection_id = '{{conn}}' WHERE id = '{{cluster}}'`, node("cluster", "n1", "100"), node("cluster", "n2", "999")))),
		del("without the right to destroy guests", "far", "{{cluster}}?destroyNodes=true", 403).tnBefore(tnSQL(`UPDATE rbac_user_roles SET scope_target = '{{cluster}}' WHERE user_id = 'far'`)),
		del("the nodes and their volumes", "admin", "{{cluster}}?destroyNodes=true&deleteVolumes=true", 200).tnBefore(func(t testing.TB, s *Side) {
			tnSQL(`INSERT INTO k8s_infra_bricks (cluster_id, brick, status, id, updated_by, updated_at) VALUES ('{{cluster}}', 'csi', 'installed', 'b1', 'x', now())`,
				`INSERT INTO k8s_csi_identities (cluster_id, connection_id, pve_user, token_id, managed, storages, updated_at) VALUES ('{{cluster}}', '{{conn}}', 'pxc-csi-lab@pve', 'pxc-csi-lab@pve!csi', true, '{local-lvm}', now())`)(t, s)
			kbNodeVMs(s)
		}).tnBut("kube reads", kbReads),
		del("it is gone", "admin", "{{cluster}}", 404),
	)
}

var kbTwo sync.Map // the second *Kube by *Side

// kbNodeVMs makes the guest 100 the node n1 of the cluster "lab".
func kbNodeVMs(s *Side) {
	s.PVE.Answer("GET /nodes/pve1/qemu/100/config", obj{"name": "n1", "tags": "proxcenter;lab", "cicustom": "user=local:snippets/n1.yaml"})
	s.PVE.Answer("GET /nodes/pve1/qemu/100/status/current", obj{"status": "stopped"})
	s.PVE.Answer("POST /nodes/pve1/qemu/100/status/stop", "UPID:pve1:00000001:00000001:00000001:qmstop:100:root@pam:")
	s.PVE.Answer("DELETE /nodes/pve1/qemu/100", "UPID:pve1:00000002:00000001:00000001:qmdestroy:100:root@pam:")
	s.PVE.Answer("DELETE /nodes/pve1/storage/local/content/local:snippets/n1.yaml", nil)
	s.PVE.Answer("DELETE /nodes/pve1/storage/local-lvm/content/local-lvm:vm-9999-pvc-1", nil)
	for _, call := range []string{"PUT /access/acl", "DELETE /access/users/csi-lab@pve", "DELETE /access/users/pxc-csi-lab@pve", "DELETE /access/roles/PxcCsi"} {
		s.PVE.Answer(call, nil)
	}
	s.PVE.Answer("GET /access/acl", list{})
}
