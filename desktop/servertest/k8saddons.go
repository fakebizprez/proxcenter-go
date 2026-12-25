package servertest

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// AddOns installs what a well-kept cluster has: Helm releases, Argo CD, Trivy,
// Prometheus, OpenCost, Kyverno's reports, Velero and copies of etcd.
func (k *Kube) AddOns() {
	k.t.Helper()
	k.lacking(0)
	groups := []string{}
	for _, g := range []string{"argoproj.io/v1alpha1", "aquasecurity.github.io/v1alpha1", "metrics.k8s.io/v1beta1", "wgpolicyk8s.io/v1alpha2", "policies.kyverno.io/v1", "velero.io/v1", "k3s.cattle.io/v1"} {
		name, version, _ := strings.Cut(g, "/")
		groups = append(groups, fmt.Sprintf(`{"name":%q,"versions":[{"groupVersion":%q,"version":%q}],"preferredVersion":{"groupVersion":%q,"version":%q}}`, name, g, version, g, version))
	}
	k.Set("/apis", `{"groups":[`+strings.Join(groups, ",")+`]}`)
	for _, name := range []string{"argocd", "monitoring", "opencost", "velero"} {
		k.Set("/api/v1/namespaces/"+name, `{"kind":"Namespace","metadata":{"uid":"uid-ns-`+name+`"},"status":{"phase":"Active"}}`)
	}
	k.release(1, "superseded", "Install complete", "1.4.0", 1)
	k.release(2, "deployed", "Upgrade complete", "1.5.0", 3)
	k.gitOps()
	k.scans()
	k.measured()
	k.priced()
	k.guarded()
	k.kept()
}

func (k *Kube) release(revision int, status, description, version string, replicas int) {
	k.t.Helper()
	raw, _ := json.Marshal(map[string]any{"name": "cache", "namespace": "shop", "version": revision,
		"info":     map[string]any{"status": status, "last_deployed": fmt.Sprintf("2026-06-0%dT08:00:00Z", revision), "description": description, "notes": "Reach the cache on port 6379."},
		"chart":    map[string]any{"metadata": map[string]any{"name": "redis", "version": version, "appVersion": "7.2"}, "values": map[string]any{"replicas": 1, "port": 6379}},
		"config":   map[string]any{"replicas": replicas, "password": Password},
		"manifest": fmt.Sprintf("---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cache-%d\ndata:\n  mode: fast\n", revision)})
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	_, _ = z.Write(raw)
	_ = z.Close()
	once := base64.StdEncoding.EncodeToString(packed.Bytes())
	k.Set(fmt.Sprintf("/api/v1/namespaces/shop/secrets/sh.helm.release.v1.cache.v%d", revision),
		fmt.Sprintf(`{"kind":"Secret","type":"helm.sh/release.v1","metadata":{"labels":{"owner":"helm","name":"cache","status":%q,"version":"%d"}},"data":{"release":%q}}`, status, revision, base64.StdEncoding.EncodeToString([]byte(once))))
}

// Argo is where the application of Argo CD is.
const Argo = "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/web-shop"

func (k *Kube) gitOps() {
	k.Set(Argo, `{"kind":"Application","metadata":{"resourceVersion":"9"},"spec":{"source":{"repoURL":"https://git.example.test/shop.git","path":"deploy","targetRevision":"main"},"destination":{"server":"https://kubernetes.default.svc","namespace":"shop"},"syncPolicy":{"automated":{"prune":true}}},
		"status":{"sync":{"status":"OutOfSync","revision":"0123456789abcdef0123456789abcdef01234567"},"health":{"status":"Degraded"},"operationState":{"phase":"Succeeded","finishedAt":"2026-06-02T08:00:00Z"},
		"resources":[{"kind":"Deployment","name":"web","namespace":"shop","status":"OutOfSync","health":{"status":"Degraded"}}],"history":[{"revision":"0123456789abcdef0123456789abcdef01234567","deployedAt":"2026-06-02T08:00:00Z","initiatedBy":{"username":"grace"}}]}}`)
}

func (k *Kube) scans() {
	k.Set("/apis/aquasecurity.github.io/v1alpha1/namespaces/shop/vulnerabilityreports/replicaset-web", `{"metadata":{"labels":{"trivy-operator.resource.kind":"ReplicaSet","trivy-operator.resource.name":"web-2","trivy-operator.container.name":"web"}},
		"report":{"registry":{"server":"registry.example.test"},"artifact":{"repository":"shop/web","tag":"2","digest":"sha256:web"},"updateTimestamp":"2026-06-03T00:00:00Z","summary":{"criticalCount":1,"highCount":1,"mediumCount":0,"lowCount":0},
		"vulnerabilities":[{"vulnerabilityID":"CVE-2026-1","severity":"HIGH","resource":"openssl","installedVersion":"3.0","fixedVersion":"3.1","title":"A long handshake stops the server","score":7.5},
			{"vulnerabilityID":"CVE-2026-3","severity":"CRITICAL","resource":"curl","installedVersion":"8.1","title":"A redirect leaks the password","score":9.8}]}}`)
}

func (k *Kube) service(ns, name string, ports string) {
	k.Set("/api/v1/namespaces/"+ns+"/services/"+name, fmt.Sprintf(`{"kind":"Service","metadata":{"labels":{"app.kubernetes.io/name":%q}},"spec":{"selector":{"app.kubernetes.io/name":%q},"ports":[%s]}}`, name, name, ports))
}

// measured is a metrics server, and a Prometheus.
func (k *Kube) measured() {
	const at = "/apis/metrics.k8s.io/v1beta1"
	k.Set(at+"/nodes/cp-1", `{"timestamp":"2026-06-02T08:00:00Z","usage":{"cpu":"3500m","memory":"2Gi"}}`,
		at+"/namespaces/shop/pods/web-2-a", `{"containers":[{"name":"web","usage":{"cpu":"250m","memory":"128Mi"}}]}`)
	k.service("monitoring", "prometheus", `{"name":"web","port":9090}`)
	result := func(w http.ResponseWriter, rows ...string) {
		_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"x","result":[%s]}}`, strings.Join(rows, ","))
	}
	answer := func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		query := r.Form.Get("query")
		points := func(labels string, base float64) string {
			var all []string
			var from, to, step float64
			_, _ = fmt.Sscan(r.Form.Get("start"), &from)
			_, _ = fmt.Sscan(r.Form.Get("end"), &to)
			_, _ = fmt.Sscan(strings.TrimSuffix(r.Form.Get("step"), "s"), &step)
			for i, t := 0, from; step > 0 && t <= to; i, t = i+1, t+step {
				all = append(all, fmt.Sprintf(`[%.0f,"%g"]`, t, base*(1+float64(i%7)/10)))
			}
			return `{"metric":{` + labels + `},"values":[` + strings.Join(all, ",") + `]}`
		}
		memory := strings.Contains(query, "memory")
		switch {
		case strings.HasPrefix(query, "count("):
			result(w, `{"metric":{},"value":[1,"12"]}`)
		case strings.HasPrefix(query, "topk(") && memory:
			result(w, `{"metric":{"namespace":"shop","pod":"web-2-a"},"value":[1,"134217728"]}`)
		case strings.HasPrefix(query, "topk("):
			result(w, `{"metric":{"namespace":"shop","pod":"web-2-a"},"value":[1,"0.25"]}`, `{"metric":{"namespace":"shop","pod":"db-0"},"value":[1,"0.1"]}`)
		case strings.Contains(query, "oom"), strings.HasPrefix(query, "last_over_time"):
			result(w)
		case memory:
			result(w, points(`"container":"web"`, 128<<20))
		default:
			result(w, points(`"container":"web"`, 0.2), points(`"container":"proxy"`, 0.05))
		}
	}
	for _, path := range []string{"query", "query_range"} {
		k.Answer("GET /api/v1/namespaces/monitoring/services/prometheus:9090/proxy/api/v1/"+path, answer)
	}
}

func (k *Kube) priced() {
	k.service("opencost", "opencost", `{"name":"ui","port":9090},{"name":"http","port":9003}`)
	k.Answer("GET /api/v1/namespaces/opencost/services/opencost:9003/proxy/allocation/compute", func(w http.ResponseWriter, r *http.Request) {
		row := func(name string, cpu, memory, disk float64) string {
			return fmt.Sprintf(`%q:{"name":%q,"window":{"start":"2026-06-01T00:00:00Z","end":"2026-06-08T00:00:00Z"},"cpuCost":%g,"ramCost":%g,"pvCost":%g,"networkCost":0.1,"totalCost":%g,"cpuCoreHours":100,"ramByteHours":274877906944,"cpuCoreRequestAverage":1,"ramByteRequestAverage":1073741824,"cpuEfficiency":0.5,"ramEfficiency":0.4,"totalEfficiency":0.45}`, name, name, cpu, memory, disk, cpu+memory+disk+0.1)
		}
		_, _ = io.WriteString(w, `{"code":200,"data":[{`+row("shop", 4, 2, 1)+`,`+row("kube-system", 1, 1, 0)+`,`+row("__idle__", 9, 6, 0)+`}]}`)
	})
}

// guarded has what Kyverno found, and a policy of someone else.
func (k *Kube) guarded() {
	const reports = "/apis/wgpolicyk8s.io/v1alpha2"
	k.Set("/apis/policies.kyverno.io/v1/validatingpolicies/signed-images", `{"spec":{"validationActions":["Deny"]},"status":{"conditionStatus":{"ready":true}}}`,
		reports+"/namespaces/shop/policyreports/one", `{"scope":{"apiVersion":"v1","kind":"Pod","name":"web-2-a","namespace":"shop"},"results":[{"policy":"pxc-require-resources","result":"fail","message":"The container “proxy” does not say what it needs.","timestamp":{"seconds":1780387200}}]}`,
		"/apis/networking.k8s.io/v1/namespaces/shop/networkpolicies/by-hand", `{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"creationTimestamp":"2026-06-01T08:00:00Z"},"spec":{"podSelector":{"matchLabels":{"app":"db"}},"policyTypes":["Ingress"]}}`)
}

// VeleroAt is where the objects of Velero are.
const VeleroAt = "/apis/velero.io/v1/namespaces/velero/"

func (k *Kube) kept() {
	k.Set("/apis/apps/v1/namespaces/velero/deployments/velero", `{"spec":{"replicas":1,"template":{"spec":{"containers":[{"name":"velero","image":"velero/velero:v1.18.1"}]}}},"status":{"readyReplicas":1,"replicas":1}}`,
		"/api/v1/namespaces/velero/secrets/pxc-velero-s3", `{"kind":"Secret","type":"Opaque","metadata":{"labels":{"app.kubernetes.io/managed-by":"proxcenter"}},"data":{"cloud":"eA=="}}`,
		VeleroAt+"backupstoragelocations/default", `{"status":{"phase":"Available"}}`,
		VeleroAt+"backups/pxc-nightly-1", `{"metadata":{"labels":{"velero.io/schedule-name":"pxc-nightly"}},"spec":{"includedNamespaces":["shop"]},"status":{"phase":"Completed","startTimestamp":"2026-06-02T01:00:00Z","completionTimestamp":"2026-06-02T01:03:00Z","expiration":"2026-07-02T01:00:00Z","warnings":2,"progress":{"itemsBackedUp":40,"totalItems":40}}}`,
		VeleroAt+"backups/by-hand", `{"spec":{"includedNamespaces":["shop"]},"status":{"phase":"Failed","startTimestamp":"2026-06-01T01:00:00Z","errors":1}}`,
		VeleroAt+"schedules/pxc-nightly", `{"spec":{"schedule":"0 3 * * *","template":{"includedNamespaces":["shop"],"ttl":"720h0m0s"}},"status":{"phase":"Enabled","lastBackup":"2026-06-02T01:00:00Z"}}`,
		VeleroAt+"restores/back-1", `{"spec":{"backupName":"pxc-nightly-1","includedNamespaces":["shop"],"namespaceMapping":{"shop":"shop-copy"}},"status":{"phase":"Completed","startTimestamp":"2026-06-02T09:00:00Z"}}`,
		"/apis/k3s.cattle.io/v1/etcdsnapshotfiles/local-1", `{"spec":{"snapshotName":"etcd-snapshot-cp-1-1780","nodeName":"cp-1"},"status":{"creationTime":"2026-06-02T02:00:00Z","readyToUse":true,"size":"12Mi"}}`)
}

// Made writes what the closed orchestrator writes when it made a cluster with
// k3s and installed Kyverno in it.
func Made(ctx context.Context, db *pgxpool.Pool, cluster string) error {
	_, err := db.Exec(ctx, `INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, version, updated_by, updated_at)
		VALUES ('kyverno', 'default', $1, 'kyverno', 'installed', '{"replicas": 1}', '3.8.0', 'test', now())`, cluster)
	if err == nil {
		_, err = db.Exec(ctx, `UPDATE kubernetes_clusters SET source = 'deployed', distro = 'k3s', provisioning_run_id = 'run-1' WHERE id = $1`, cluster)
	}
	return err
}

// Tokens lets the cluster make tokens for the personal account of a user.
func (k *Kube) Tokens(user string) {
	sum := sha256.Sum256([]byte(user))
	k.Answer("POST /api/v1/namespaces/proxcenter-users/serviceaccounts/pxc-"+hex.EncodeToString(sum[:])[:20]+"/token", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"status":{"token":"`+KubectlToken+`"}}`)
	})
}

// KubectlToken is what Tokens makes.
const KubectlToken = "kubectl-token"

// Code is what an authenticator app shows for a secret, some steps of half a
// minute from now. The server takes each only once, and one step off at most.
func Code(secret string, steps int64) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	mac := hmac.New(sha1.New, key)
	_ = binary.Write(mac, binary.BigEndian, time.Now().Unix()/30+steps)
	sum := mac.Sum(nil)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[sum[len(sum)-1]&0xf:])&0x7fffffff%1000000)
}
