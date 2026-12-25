package servertest

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
)

// Kube stands in for a Kubernetes cluster.
type Kube struct {
	*k8stest.Server
	t *testing.T
}

// NewKube starts a stand-in with two nodes, of which one is down.
func NewKube(t *testing.T) *Kube {
	t.Helper()
	k := &Kube{k8stest.New(t), t}
	node := func(name, address, ready, role string) string {
		return fmt.Sprintf(`{"kind":"Node","metadata":{"uid":"uid-%s","creationTimestamp":"2026-01-02T03:04:05Z","labels":{"node-role.kubernetes.io/%s":""}},"spec":{"podCIDR":"10.42.0.0/24"},"status":{
			"addresses":[{"type":"InternalIP","address":%q},{"type":"Hostname","address":%q}],"capacity":{"cpu":"4","memory":"8388608Ki","pods":"110"},"allocatable":{"cpu":"4","memory":"8388608Ki","pods":"110"},
			"conditions":[{"type":"Ready","status":%q,"reason":"KubeletReady","message":"kubelet is posting ready status"}],"nodeInfo":{"kubeletVersion":"v1.34.2+k3s1","osImage":"Debian 13","containerRuntimeVersion":"containerd://2.1"}}}`,
			name, role, address, name, ready)
	}
	k.Set("/version", `{"gitVersion":"v1.34.2+k3s1"}`,
		"/api/v1/nodes/cp-1", node("cp-1", "10.0.0.10", "True", "control-plane"),
		"/api/v1/nodes/worker-1", node("worker-1", "10.0.0.11", "False", "worker"),
		"/api/v1", `{"resources":[{"name":"pods","kind":"Pod","namespaced":true},{"name":"configmaps","kind":"ConfigMap","namespaced":true},{"name":"secrets","kind":"Secret","namespaced":true},{"name":"namespaces","kind":"Namespace"}]}`,
		"/apis", `{"groups":[{"name":"apps","preferredVersion":{"groupVersion":"apps/v1","version":"v1"}}]}`,
		"/apis/apps/v1", `{"resources":[{"name":"deployments","kind":"Deployment","namespaced":true}]}`)
	k.Answer("POST /apis/authorization.k8s.io/v1/selfsubjectaccessreviews", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"status":{"allowed":true}}`) })
	k.lacking(http.StatusNotFound)
	k.shop()
	return k
}

// lacking answers for the kinds of add-ons. 0 has them there.
func (k *Kube) lacking(status int) {
	for _, path := range []string{"policies.kyverno.io/v1/validatingpolicies", "metrics.k8s.io/v1beta1/nodes", "aquasecurity.github.io/v1alpha1/vulnerabilityreports"} {
		k.Refuse("GET /apis/"+path, status)
	}
}

// Password is the value in the secret of the stand-in.
const Password = "tiger-42"

// shop adds a namespace with a web shop, of which one pod fails.
func (k *Kube) shop() {
	k.t.Helper()
	const ns = "/namespaces/shop"
	template := func(image string) string {
		return `{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[{"name":"web","image":"` + image + `","ports":[{"containerPort":8080}],"resources":{"requests":{"cpu":"250m","memory":"256Mi"},"limits":{"memory":"512Mi"}}}]}}`
	}
	set := func(name, uid, image string, revision, replicas int) string {
		return fmt.Sprintf(`{"kind":"ReplicaSet","metadata":{"uid":%q,"creationTimestamp":"2026-06-0%dT08:00:00Z","labels":{"app":"web"},"annotations":{"deployment.kubernetes.io/revision":"%d"},"ownerReferences":[{"kind":"Deployment","name":"web","uid":"uid-web","controller":true}]},
			"spec":{"replicas":%d,"selector":{"matchLabels":{"app":"web"}},"template":%s},"status":{"replicas":%d,"readyReplicas":%d}}`, uid, revision, revision, replicas, template(image), replicas, replicas)
	}
	pod := func(name, phase, status string, restarts int, more string) string {
		return fmt.Sprintf(`{"kind":"Pod","metadata":{"uid":"uid-%s","creationTimestamp":"2026-06-02T08:00:00Z","labels":{"app":"web","pod-template-hash":"2"},"ownerReferences":[{"kind":"ReplicaSet","name":"web-2","uid":"uid-web-2","controller":true}]},
			"spec":{"nodeName":"cp-1","containers":[{"name":"web","image":"shop/web:2"}%s]},"status":{"phase":%q,"podIP":"10.42.0.7","containerStatuses":[{"name":"web","ready":%t,"restartCount":%d,"imageID":"sha256:web","state":%s}]}}`,
			name, more, phase, phase == "Running", restarts, status)
	}
	for _, name := range []string{"default", "kube-system", "shop"} {
		k.Set("/api/v1/namespaces/"+name, `{"kind":"Namespace","metadata":{"uid":"uid-ns-`+name+`","creationTimestamp":"2026-01-02T03:04:05Z"},"status":{"phase":"Active"}}`)
	}
	k.Set("/apis/apps/v1"+ns+"/deployments/web", `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"uid":"uid-web","resourceVersion":"7","creationTimestamp":"2026-06-01T08:00:00Z","labels":{"app":"web"},"annotations":{"deployment.kubernetes.io/revision":"2"}},
			"spec":{"replicas":2,"selector":{"matchLabels":{"app":"web"}},"template":`+template("shop/web:2")+`},"status":{"replicas":2,"readyReplicas":1,"updatedReplicas":2,"availableReplicas":1,"conditions":[{"type":"Available","status":"False","reason":"MinimumReplicasUnavailable"}]}}`,
		"/apis/apps/v1"+ns+"/replicasets/web-1", set("web-1", "uid-web-1", "shop/web:1", 1, 0),
		"/apis/apps/v1"+ns+"/replicasets/web-2", set("web-2", "uid-web-2", "shop/web:2", 2, 2),
		"/apis/apps/v1"+ns+"/statefulsets/db", `{"kind":"StatefulSet","metadata":{"uid":"uid-db","creationTimestamp":"2026-06-01T08:00:00Z"},"spec":{"replicas":1},"status":{"readyReplicas":1}}`,
		"/api/v1"+ns+"/pods/web-2-a", pod("web-2-a", "Running", `{"running":{"startedAt":"2026-06-02T08:00:01Z"}}`, 0, ""),
		"/api/v1"+ns+"/pods/web-2-b", pod("web-2-b", "Pending", `{"waiting":{"reason":"CrashLoopBackOff","message":"back-off 5m0s restarting failed container"}}`, 7, `,{"name":"proxy","image":"envoy:1"}`),
		"/api/v1"+ns+"/services/web", `{"kind":"Service","metadata":{"creationTimestamp":"2026-06-01T08:00:00Z"},"spec":{"type":"ClusterIP","clusterIP":"10.43.0.20","selector":{"app":"web"},"ports":[{"port":80,"targetPort":8080,"protocol":"TCP"}]}}`,
		"/apis/networking.k8s.io/v1"+ns+"/ingresses/web", `{"kind":"Ingress","metadata":{"creationTimestamp":"2026-06-01T08:00:00Z"},"spec":{"rules":[{"host":"shop.example.test"}]}}`,
		"/api/v1"+ns+"/configmaps/settings", `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"resourceVersion":"3","creationTimestamp":"2026-06-01T08:00:00Z"},"data":{"color":"blue"}}`,
		"/api/v1"+ns+"/secrets/database", fmt.Sprintf(`{"apiVersion":"v1","kind":"Secret","type":"Opaque","metadata":{"resourceVersion":"4","creationTimestamp":"2026-06-01T08:00:00Z"},"data":{"password":%q}}`, base64.StdEncoding.EncodeToString([]byte(Password))),
		"/api/v1"+ns+"/persistentvolumeclaims/data", `{"kind":"PersistentVolumeClaim","metadata":{"creationTimestamp":"2026-06-01T08:00:00Z"},"spec":{"storageClassName":"fast","volumeName":"pv-1"},"status":{"phase":"Bound","capacity":{"storage":"10Gi"}}}`,
		"/api/v1/persistentvolumes/pv-1", `{"kind":"PersistentVolume","metadata":{"creationTimestamp":"2026-06-01T08:00:00Z"},"spec":{"storageClassName":"fast","capacity":{"storage":"10Gi"},"csi":{"driver":"csi.proxmox.sinextra.dev"}},"status":{"phase":"Bound"}}`,
		"/apis/storage.k8s.io/v1/storageclasses/fast", `{"kind":"StorageClass","metadata":{"creationTimestamp":"2026-06-01T08:00:00Z","annotations":{"storageclass.kubernetes.io/is-default-class":"true"}},"provisioner":"csi.proxmox.sinextra.dev","reclaimPolicy":"Delete","volumeBindingMode":"WaitForFirstConsumer"}`,
		"/api/v1"+ns+"/events/one", `{"kind":"Event","type":"Warning","reason":"BackOff","message":"Back-off restarting failed container web","involvedObject":{"kind":"Pod","name":"web-2-b"},"count":12,"firstTimestamp":"2026-06-02T08:00:00Z","lastTimestamp":"2026-06-02T09:00:00Z"}`)
	k.Answer("GET /api/v1"+ns+"/pods/web-2-a/log", func(w http.ResponseWriter, r *http.Request) {
		text := "listening on 8080\nGET /cart 200\n"
		if r.URL.Query().Get("previous") == "true" {
			text = "out of memory\n"
		}
		_, _ = io.WriteString(w, text)
	})
	k.Answer("PATCH /apis/apps/v1"+ns+"/deployments/web/scale", func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(w, r.Body) })
	k.Answer("GET /api/v1"+ns+"/pods/web-2-a/exec", k.exec)
	k.Tries("/apis/apps/v1"+ns+"/deployments/web", "/api/v1"+ns+"/configmaps/settings", "/api/v1"+ns+"/configmaps/extra", "/api/v1"+ns+"/secrets/database")
}

// Tries makes the changes of some objects heed a dry run. The other objects
// change in any case.
func (k *Kube) Tries(paths ...string) {
	for _, path := range paths {
		write := func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			if r.URL.Query().Get("dryRun") != "All" {
				if kind := r.Header.Get("Content-Type"); strings.HasPrefix(kind, "application/strategic") || strings.HasPrefix(kind, "application/json-patch") {
					_, _ = io.WriteString(w, k.Object(path)) // a restart or a way back, which only the call shows
					return
				}
				k.Set(path, string(raw))
			}
			_, _ = w.Write(raw)
		}
		k.Answer("PUT "+path, write)
		k.Answer("PATCH "+path, write)
	}
}

// exec is a pod with bash and without sh. It says what is typed, and the size
// of the window.
func (k *Kube) exec(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"v4.channel.k8s.io"}})
	if err != nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	say := func(channel byte, text string) {
		_ = c.Write(r.Context(), websocket.MessageBinary, append([]byte{channel}, text...))
	}
	command := r.URL.Query()["command"]
	switch script := strings.Join(command, " "); {
	case strings.Contains(script, "stat -c"):
		say(1, map[string]string{"/": "directory/4096/1780000000/drwxr-xr-x/etc\nregular file/12/1780000000/-rw-r--r--/hello.txt\n", "/etc": "regular file/2048/1780000000/-rw-r-----/web.conf\n"}[command[len(command)-1]])
		say(3, `{"status":"Success"}`)
	case strings.Contains(script, "exec cat"):
		say(1, "content of "+command[len(command)-1])
		say(3, `{"status":"Success"}`)
	case command[0] != "bash":
		say(3, `{"status":"Failure","message":"exec failed: \"sh\": executable file not found in $PATH"}`)
	case len(command) > 1:
		say(3, `{"status":"Success"}`)
	default:
		say(1, "$ ")
		for {
			_, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			switch {
			case string(data[1:]) == "exit":
				say(3, `{"status":"Success"}`)
				return
			case data[0] == 0:
				say(1, "typed "+string(data[1:]))
			default:
				say(1, "size "+string(data[1:]))
			}
		}
	}
}

// Set stores objects, as pairs of a path and JSON. An empty text removes one.
func (k *Kube) Set(pairs ...string) { k.t.Helper(); k.Put(k.t, pairs...) }

// Config is the kubeconfig that adds the cluster, with a second context that
// the cluster refuses.
func (k *Kube) Config() string {
	return fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: lab
  cluster: {server: %q, certificate-authority-data: %s, tls-server-name: example.com}
users:
- name: admin
  user: {token: %s}
- name: nobody
  user: {token: wrong}
contexts:
- name: lab
  context: {cluster: lab, user: admin}
- name: old
  context: {cluster: lab, user: nobody}
current-context: lab
`, k.URL, base64.StdEncoding.EncodeToString([]byte(k.CA())), k8stest.Token)
}
