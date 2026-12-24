package harness

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const cpClusterToken = "a-token-of-the-cluster"

// cpCluster stands in for the API of a Kubernetes cluster. The server refuses
// clusters on its own machine, so this one listens on an address of the network.
type cpCluster struct {
	mu      sync.Mutex
	calls   []string
	answers map[string]any // by path, or by path and query
}

type cpRefusal struct {
	status  int
	message string
}

func (k *cpCluster) take() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	calls := k.calls
	k.calls = nil
	slices.Sort(calls) // the server reads the lists at the same time
	return calls
}

func (k *cpCluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	call := obj{"call": r.Method + " " + r.URL.Path, "query": r.URL.Query()}
	if as := r.Header.Get("Impersonate-User"); as != "" {
		groups := slices.Clone(r.Header.Values("Impersonate-Group"))
		call["as"], call["groups"] = as, strings.Split(strings.ReplaceAll(strings.Join(groups, ","), " ", ""), ",")
	}
	k.calls = append(k.calls, encode(call))
	w.Header().Set("Content-Type", "application/json")
	refuse := func(status int, message string) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(encode(obj{"kind": "Status", "apiVersion": "v1", "status": "Failure", "message": message, "code": status})))
	}
	certified := len(r.TLS.PeerCertificates) > 0
	if r.Header.Get("Authorization") != "Bearer "+cpClusterToken && !certified {
		refuse(401, "Unauthorized")
		return
	}
	answer, known := k.answers[r.Method+" "+r.URL.Path+"?"+r.URL.Query().Get("labelSelector")]
	if !known {
		answer = k.answers[r.Method+" "+r.URL.Path]
	}
	switch a := answer.(type) {
	case cpRefusal:
		if a.status == 0 {
			panic(http.ErrAbortHandler)
		}
		refuse(a.status, a.message)
	case nil:
		_, _ = w.Write([]byte(encode(obj{"kind": "List", "apiVersion": "v1", "metadata": obj{}, "items": list{}})))
	default:
		_, _ = w.Write([]byte(encode(a)))
	}
}

var cpClusters sync.Map // *Side to *cpCluster

// cpNetwork returns an address of this machine that is not the loopback one.
func cpNetwork(t testing.TB) net.IP {
	t.Helper()
	all, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
			return n.IP
		}
	}
	t.Fatal("the stand-in for a Kubernetes cluster needs a private IPv4 address on this machine")
	return nil
}

// cpAddClusters starts the stand-in and registers it: with a token as k-lab,
// with a certificate as k-cert, and in ways that cannot work.
func cpAddClusters(t testing.TB, s *Side) {
	at := cpNetwork(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cluster"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, IPAddresses: []net.IP{at}, DNSNames: []string{"cluster.test"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	pair := cert + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))

	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM([]byte(cert))
	k := &cpCluster{answers: map[string]any{}}
	server := httptest.NewUnstartedServer(k)
	_ = server.Listener.Close()
	if server.Listener, err = net.Listen("tcp", net.JoinHostPort(at.String(), "0")); err != nil {
		t.Fatal(err)
	}
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: trusted}
	server.StartTLS()
	t.Cleanup(server.Close)
	cpClusters.Store(s, k)
	s.AddStandIn("cluster", server.URL, k.take)

	keys, err := s.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(server.URL)
	for i, c := range []struct{ id, tenant, name, address, ca, serverName, secret, kind string }{
		{"k-lab", "default", "Lab <k8s>", server.URL, cert, "", cpClusterToken, "token"},
		{"k-cert", "default", "certified", server.URL, cert, "cluster.test", pair, "client_cert"},
		{"k-untrusted", "default", "untrusted", server.URL, "", "", cpClusterToken, "token"},
		{"k-token", "default", "wrong token", server.URL, cert, "", "wrong", "token"},
		{"k-name", "default", "wrong name", server.URL, cert, "other.test", cpClusterToken, "token"},
		{"k-here", "default", "this machine", "https://127.0.0.1:" + u.Port(), cert, "", cpClusterToken, "token"},
		{"k-plain", "default", "no TLS", "http://" + u.Host, cert, "", cpClusterToken, "token"},
		{"k-mia", "mia", "of a tenant", server.URL, cert, "", cpClusterToken, "token"},
	} {
		sealed, err := keys.Encrypt(c.secret)
		if err != nil {
			t.Fatal(err)
		}
		sql(`INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, ca_data_pem, tls_server_name, credential_enc, credential_type, version, distro, created_at, updated_at)
			VALUES ($1, $2, $3, $4, nullif($5, ''), nullif($6, ''), $7, $8::"K8sCredentialType", CASE WHEN $1 = 'k-lab' THEN 'v1.34.1' END, 'kubeadm', now() - make_interval(mins => $9), now())`,
			c.id, c.tenant, c.name, c.address, c.ca, c.serverName, sealed, c.kind, i)(t, s)
	}
}

// cpSays changes the answers of the cluster, as pairs of a call and an answer.
func cpSays(pairs ...any) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		v, _ := cpClusters.Load(s)
		k := v.(*cpCluster)
		k.mu.Lock()
		defer k.mu.Unlock()
		for i := 0; i < len(pairs); i += 2 {
			k.answers[pairs[i].(string)] = pairs[i+1]
		}
	}
}

func cpItems(items ...any) obj {
	return obj{"kind": "List", "apiVersion": "v1", "metadata": obj{}, "items": append(list{}, items...)}
}

func cpNamed(namespace, name string, more obj) obj {
	o := obj{"metadata": obj{"name": name, "namespace": namespace}}
	if namespace == "" {
		o["metadata"] = obj{"name": name}
	}
	for k, v := range more {
		o[k] = v
	}
	return o
}

func cpPods(spec obj) obj { return obj{"spec": obj{"template": obj{"spec": spec}}} }

const (
	cpApps  = "GET /apis/apps/v1/"
	cpBatch = "GET /apis/batch/v1/"
	cpCore  = "GET /api/v1/"
	cpRBAC  = "GET /apis/rbac.authorization.k8s.io/v1/"
	cpAPIs  = "GET /api/v1/namespaces/kube-system/pods?"
)

// cpWorkloads is a cluster that breaks every rule somewhere and keeps it
// elsewhere.
var cpWorkloads = cpSays(
	cpApps+"deployments", cpItems(
		cpNamed("shop", "good", cpPods(obj{"serviceAccountName": "web", "securityContext": obj{"runAsNonRoot": true, "seccompProfile": obj{"type": "RuntimeDefault"}},
			"containers": list{obj{"name": "app", "image": "registry.test:5000/shop/web:1.2", "readinessProbe": obj{"httpGet": obj{"port": 80}}, "resources": obj{"limits": obj{"cpu": "1", "memory": "1Gi"}},
				"securityContext": obj{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true}}}})),
		cpNamed("default", "bad", cpPods(obj{"hostNetwork": true, "hostPID": true, "volumes": list{obj{"name": "a", "hostPath": obj{"path": "/etc"}}, obj{"name": "b", "emptyDir": obj{}}},
			"initContainers": list{obj{"name": "init", "image": "busybox"}},
			"containers": list{obj{"name": "app", "image": "web:latest", "securityContext": obj{"privileged": true, "runAsUser": 0, "capabilities": obj{"add": list{"CAP_SYS_ADMIN", "net_raw", "CHOWN"}}},
				"env": list{obj{"name": "PASSWORD", "valueFrom": obj{"secretKeyRef": obj{"name": "db", "key": "pw"}}}, obj{"name": "PLAIN", "value": "x"}}, "envFrom": list{obj{"secretRef": obj{"name": "all"}}}, "resources": obj{"limits": obj{"cpu": "1"}}}}})),
		cpNamed("kube-system", "coredns", cpPods(obj{"hostNetwork": true, "containers": list{obj{"name": "dns", "image": "dns"}}}))),
	cpApps+"statefulsets", cpItems(cpNamed("shop", "db", cpPods(obj{"automountServiceAccountToken": false, "containers": list{obj{"name": "db", "image": "db@sha256:" + strings.Repeat("a", 64), "securityContext": obj{"runAsUser": 999, "seccompProfile": obj{"type": "Unconfined"}}}}}))),
	cpBatch+"cronjobs", cpItems(cpNamed("shop", "nightly", obj{"spec": obj{"schedule": "0 0 * * *", "jobTemplate": obj{"spec": obj{"template": obj{"spec": obj{"containers": list{obj{"name": "job", "image": "localhost/job"}}}}}}}})),
	cpBatch+"jobs", cpItems(
		obj{"metadata": obj{"name": "nightly-1", "namespace": "shop", "ownerReferences": list{obj{"apiVersion": "batch/v1", "kind": "CronJob", "name": "nightly", "uid": "u"}}}, "spec": obj{"template": obj{"spec": obj{"containers": list{obj{"name": "job", "image": "x"}}}}}},
		cpNamed("shop", "once", cpPods(obj{"containers": list{obj{"name": "job", "image": "team/job:2"}}}))),
	cpCore+"pods", cpItems(
		obj{"metadata": obj{"name": "good-1", "namespace": "shop", "ownerReferences": list{obj{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "good", "uid": "u"}}}, "spec": obj{"containers": list{obj{"name": "app", "image": "x"}}}},
		cpNamed("lonely", "alone", obj{"spec": obj{"containers": list{obj{"name": "app", "image": "a:1"}}}})),
	cpCore+"namespaces", cpItems(cpNamed("", "default", nil), cpNamed("", "kube-system", nil), cpNamed("", "lonely", nil), obj{"metadata": obj{"name": "shop", "labels": obj{"pod-security.kubernetes.io/enforce": "restricted"}}}, obj{"metadata": obj{"name": "open", "labels": obj{"pod-security.kubernetes.io/enforce": "privileged"}}}),
	"GET /apis/networking.k8s.io/v1/networkpolicies", cpItems(cpNamed("shop", "deny", obj{"spec": obj{"podSelector": obj{}}})),
	cpCore+"serviceaccounts", cpItems(obj{"metadata": obj{"name": "default", "namespace": "lonely"}, "automountServiceAccountToken": false}, cpNamed("shop", "default", nil)),
	cpRBAC+"clusterroles", cpItems(
		cpNamed("", "cluster-admin", obj{"rules": list{obj{"verbs": list{"*"}, "apiGroups": list{"*"}, "resources": list{"*"}}}}), cpNamed("", "system:x", obj{"rules": list{obj{"verbs": list{"*"}, "resources": list{"*"}}}}),
		cpNamed("", "wide", obj{"rules": list{obj{"verbs": list{"*"}, "nonResourceURLs": list{"/metrics"}}, obj{"verbs": list{"get", "list"}, "apiGroups": list{""}, "resources": list{"*"}}, obj{"verbs": list{"get"}, "apiGroups": list{""}, "resources": list{"pods"}}}})),
	cpRBAC+"roles", cpItems(cpNamed("shop", "admin", obj{"rules": list{obj{"verbs": list{"*"}, "apiGroups": list{""}, "resources": list{"pods", "secrets"}}}})),
	cpRBAC+"clusterrolebindings", cpItems(
		cpNamed("", "cluster-admin", obj{"roleRef": obj{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"}, "subjects": list{obj{"kind": "Group", "name": "system:masters"}}}),
		cpNamed("", "ops", obj{"roleRef": obj{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"}, "subjects": list{obj{"kind": "User", "name": "ann"}, obj{"kind": "ServiceAccount", "name": "robot", "namespace": "shop"}}}),
		cpNamed("", "readers", obj{"roleRef": obj{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "view"}})),
	cpRBAC+"rolebindings", cpItems(cpNamed("shop", "boss", obj{"roleRef": obj{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"}, "subjects": list{obj{"kind": "User", "name": "bob"}}})),
)

func cpAPIServer(options ...any) obj {
	return cpItems(cpNamed("kube-system", "kube-apiserver-n1", obj{"spec": obj{"containers": list{obj{"name": "kube-apiserver", "image": "k", "command": append(list{"kube-apiserver"}, options...)}}}}))
}

const (
	cpKube    = cpRoot + "/kubernetes"
	cpK8s     = cpKube + "/k-lab"
	cpAudited = `UPDATE kubernetes_clusters SET credential_version = credential_version + 1` // or the last audit is served
	cpProbe   = `INSERT INTO settings (key, tenant_id, value) VALUES ('k8s.audit.nodeRestrictionProbe', 'default', 'true')`
)

func init() {
	scenarios["compliance-clusters"], licensed["compliance-clusters"] = cpKubernetes(), true
	scenarios["compliance-cluster-node"], licensed["compliance-cluster-node"] = cpKubelets(), true
	scenarios["compliance-cluster-risks"], licensed["compliance-cluster-risks"] = cpClusterRisks(), true
	scenarios["compliance-cluster-reports"], licensed["compliance-cluster-reports"], prepared["compliance-cluster-reports"] = cpClusterReports(), true, cpRenderer
}

func cpKubernetes() []Step {
	const risk = `INSERT INTO k8s_compliance_risk_acceptances (id, tenant_id, cluster_id, check_id, justification, accepted_by, accepted_at) VALUES ('kr1', 'default', 'k-lab', 'k8s_run_as_root', 'Known, and being fixed', 'admin@example.test', '2024-01-01')`
	const rules = `INSERT INTO k8s_policy_settings (cluster_id, tenant_id, rules, updated_at) VALUES ('k-lab', 'default', '{"require-resources": {"enabled": true, "mode": "Enforce"}, "disallow-latest": {"enabled": true, "mode": "Audit"}}', now())`
	const brick = `INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, updated_by, updated_at) VALUES ('b1', 'default', 'k-lab', 'kyverno', 'installed', 'x', now())`
	of := func(name, id string, status int) Step { return tnGet(name, "admin", cpKube+"/"+id, status) }
	frames := cpK8s + "/frameworks"
	return cnJoin(cpStage("nobody", "elsewhere", "scoped", "acme", "mia"),
		tnGet("no clusters", "admin", cpKube, 200),
		tnGet("the clusters", "admin", cpKube, 200).tnBefore(cpAddClusters),
		tnGet("the clusters of another tenant", "mia", cpKube, 200),
		tnGet("the clusters as a visitor", "", cpKube, 401), tnGet("the clusters without the permission", "nobody", cpKube, 403), tnGet("the clusters with a grant on a connection", "scoped", cpKube, 403),
		of("an empty cluster", "k-cert", 200),
		of("a cluster", "k-lab", 200).tnBefore(cpWorkloads), of("once more", "k-lab", 200), of("read again too soon", "k-lab?refresh=1", 200),
		tnGet("its frameworks", "admin", frames, 200),
		of("with an accepted risk", "k-lab", 200).tnBefore(tnSQL(risk)), tnGet("the frameworks with an accepted risk", "admin", frames, 200),
		of("with a rule that is not enforced", "k-lab", 200).tnBefore(tnSQL(rules)), of("with a rule that is enforced", "k-lab", 200).tnBefore(tnSQL(brick)),
		of("a cluster with long lists", "k-lab", 200).tnBefore(guAll(tnSQL(cpAudited), cpSays(cpCore+"pods", obj{"kind": "PodList", "apiVersion": "v1", "metadata": obj{"continue": "more"}, "items": list{}}))),
		tnGet("as a visitor", "", cpK8s, 401), tnGet("without the permission", "nobody", cpK8s, 403), tnGet("with a grant on a connection", "scoped", cpK8s, 403), tnGet("with a grant on another connection", "elsewhere", cpK8s, 403),
		tnGet("of another tenant", "mia", cpK8s, 404), tnGet("the tenant's own", "mia", cpKube+"/k-mia", 200), of("of a tenant, by the provider", "k-mia", 404), of("an unknown cluster", "nope", 404),
		tnGet("frameworks as a visitor", "", frames, 401), tnGet("frameworks without the permission", "nobody", frames, 403), tnGet("frameworks with a grant on a connection", "scoped", frames, 403), tnGet("frameworks of another tenant", "mia", frames, 404), tnGet("frameworks of an unknown cluster", "admin", cpKube+"/nope/frameworks", 404),
		of("a certificate that nobody trusts", "k-untrusted", 502), of("a wrong token", "k-token", 502), of("a wrong server name", "k-name", 502), of("a cluster on this machine", "k-here", 502), of("a cluster without TLS", "k-plain", 502),
		of("a list that may not be read", "k-lab", 403).tnBefore(guAll(tnSQL(cpAudited), cpSays(cpRBAC+"roles", cpRefusal{403, "roles is forbidden"}))),
		tnGet("frameworks of a list that may not be read", "admin", frames, 403),
		of("a list that is not there", "k-lab", 502).tnBefore(cpSays(cpRBAC+"roles", cpRefusal{404, "no"})), of("a list that fails", "k-lab", 502).tnBefore(cpSays(cpRBAC+"roles", cpRefusal{500, "no"})),
		tnGet("frameworks of a list that fails", "admin", frames, 502),
		tnLost("the database is lost", "admin", cpKube).tnBut("body", guCaught, "headers.Content-Type", guCaught), tnLost("a cluster without a database", "admin", cpK8s).tnBut("body", guCaught, "headers.Content-Type", guCaught), tnLost("frameworks without a database", "admin", frames).tnBut("body", guCaught, "headers.Content-Type", guCaught),
	)
}

// cpKubelets asks whether the cluster holds back its nodes.
func cpKubelets() []Step {
	const nodes = cpCore + "nodes"
	of := func(name string, change ...any) Step {
		return tnGet(name, "admin", cpK8s, 200).tnBefore(guAll(tnSQL(cpAudited), cpSays(change...)))
	}
	refused := func(message string) cpRefusal { return cpRefusal{403, message} }
	const plugin = "--enable-admission-plugins"
	return cnJoin(cpStage(),
		tnGet("an API server without options", "admin", cpK8s, 200).tnBefore(guAll(cpAddClusters, cpSays(cpAPIs+"component=kube-apiserver", cpAPIServer()))),
		of("the plugin is on", cpAPIs+"component=kube-apiserver", cpAPIServer(plugin+"=A,NodeRestriction")),
		of("the plugin is on, in two words", cpAPIs+"component=kube-apiserver", cpItems(), cpAPIs+"k8s-app=kube-apiserver", cpAPIServer(plugin, "NodeRestriction")),
		of("the plugin is off", cpAPIs+"k8s-app=kube-apiserver", cpAPIServer(plugin+"=NodeRestriction", "--disable-admission-plugins=NodeRestriction")),
		of("the API server cannot be read", cpAPIs+"component=kube-apiserver", refused("no")),
		of("no API server", cpAPIs+"component=kube-apiserver", cpItems(), cpAPIs+"k8s-app=kube-apiserver", cpItems()),
		of("no node to try").tnBefore(guAll(tnSQL(cpAudited, cpProbe))),
		of("a node may change another", nodes, cpItems(cpNamed("", "n1", nil)), "POST /api/v1/nodes", cpNamed("", "pxc-noderestriction-probe", nil)),
		of("a node may not change another", "POST /api/v1/nodes", refused(`nodes "x" is forbidden: node "n1" is not allowed to modify node "x"`)),
		of("ProxCenter may not try", "POST /api/v1/nodes", refused(`users "system:node:n1" is forbidden: User "x" cannot impersonate resource "users"`)),
		of("nodes have no rights", "POST /api/v1/nodes", refused(`nodes is forbidden: User "system:node:n1" cannot create resource "nodes" in API group ""`)),
		of("another refusal", "POST /api/v1/nodes", refused("no")), of("a failure", "POST /api/v1/nodes", cpRefusal{500, "is not allowed to modify node"}),
	)
}

func cpClusterRisks() []Step {
	const path = cpK8s + "/acceptances"
	add := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", path, body, status) }
	drop := func(name, as, query string, status int) Step {
		return tnSend(name, as, "DELETE", path+query, nil, status)
	}
	risk := obj{"check_id": "k8s_image_tags", "justification": "  We build them ourselves  "}
	return cnJoin(cpStage("nobody", "scoped", "mia"),
		tnGet("none", "admin", path, 200).tnBefore(cpAddClusters),
		add("accept", "admin", risk, 200), add("accept again", "admin", obj{"check_id": "k8s_image_tags", "justification": "Until next year", "expires_at": "2099-01-01"}, 200), add("accept another", "admin", obj{"check_id": "k8s_run_as_root", "justification": "It is only a lab"}, 200),
		tnGet("both", "admin", path, 200),
		add("accept a check of Proxmox", "admin", obj{"check_id": "root_tfa", "justification": "It is only a lab"}, 400), add("accept without a reason", "admin", obj{"check_id": "k8s_image_tags"}, 400), tnRaw("accept with broken JSON", "admin", "POST", path, "{", 400),
		add("accept as a visitor", "", risk, 401), add("accept without the permission", "nobody", risk, 403), add("accept with a grant on a connection", "scoped", risk, 403), add("accept for another tenant", "mia", risk, 404),
		tnGet("read as a visitor", "", path, 401), tnGet("read without the permission", "nobody", path, 403), tnGet("read with a grant on a connection", "scoped", path, 403), tnGet("read of another tenant", "mia", path, 404), tnGet("read of an unknown cluster", "admin", cpKube+"/nope/acceptances", 404),
		drop("withdraw as a visitor", "", "?checkId=k8s_image_tags", 401), drop("withdraw without the permission", "nobody", "?checkId=k8s_image_tags", 403), drop("withdraw with a grant on a connection", "scoped", "?checkId=k8s_image_tags", 403), drop("withdraw for another tenant", "mia", "?checkId=k8s_image_tags", 404),
		drop("withdraw nothing", "admin", "", 400), drop("withdraw one that is not there", "admin", "?checkId=k8s_seccomp_profile", 404), drop("withdraw", "admin", "?checkId=k8s_image_tags", 200),
		tnGet("the other one", "admin", path, 200),
		tnLost("the database is lost", "admin", path).tnBut("body", guCaught, "headers.Content-Type", guCaught),
	)
}

func cpClusterReports() []Step {
	start := func(name, as, framework, id string, status int) Step {
		return tnSend(name, as, "POST", cpJob, obj{"frameworkId": framework, "clusterId": id}, status)
	}
	seen := func(name string, status int) Step { return tnGet(name, "admin", cpOneJob, status).tnBefore(cpSoon) }
	return cnJoin(cpStage("nobody", "scoped", "mia"),
		tnGet("a cluster", "admin", cpK8s, 200).tnBefore(guAll(cpAddClusters, cpWorkloads, cpStartPrinter)),
		start("start", "admin", "cis-kubernetes", "k-lab", 202).tnBefore(guAll(cpHold, tnSQL(`INSERT INTO k8s_compliance_risk_acceptances (id, tenant_id, cluster_id, check_id, justification, accepted_by, accepted_at) VALUES ('kr1', 'default', 'k-lab', 'k8s_run_as_root', 'Known, and being fixed', 'admin@example.test', '2024-01-01')`))).tnSave("job", "data.id"),
		tnGet("look at it", "admin", cpOneJob, 200), tnGet("look at it as another user", "scoped", cpOneJob, 404),
		tnGet("the printer is done", "nobody", cpJob+"/nope", 404).tnBefore(guAll(cpGo, cpSoon)),
		tnGet("look at the finished one", "admin", cpOneJob, 200), tnGet("fetch it", "admin", cpPDF, 200),
		start("start for a cluster that cannot be read", "admin", "cmmc-l2", "k-token", 202).tnSave("job", "data.id"), seen("look at the failed one", 200), tnGet("fetch the failed one", "admin", cpPDF, 409),
		start("start an unknown framework", "admin", "nope", "k-lab", 400), start("start for an unknown cluster", "admin", "cmmc-l2", "nope", 404),
		start("start as a visitor", "", "cmmc-l2", "k-lab", 401), start("start without the permission", "nobody", "cmmc-l2", "k-lab", 403), start("start with a grant on a connection", "scoped", "cmmc-l2", "k-lab", 403), start("start for another tenant", "mia", "cmmc-l2", "k-lab", 404),
	)
}
