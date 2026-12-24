package servertest

import (
	"encoding/base64"
	"fmt"
	"testing"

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
		"/api/v1/nodes/worker-1", node("worker-1", "10.0.0.11", "False", "worker"))
	return k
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
