package harness

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// KubeToken is the only bearer token the stand-in cluster takes.
const KubeToken = "kube-harness-token"

// kubeTime is when every object was made.
const kubeTime = "2026-01-02T03:04:05Z"

// Kube is a stand-in Kubernetes API server. It keeps objects in memory and
// treats every kind alike. It listens on an address of this machine's network,
// because both sides refuse to call a cluster on a loopback address.
type Kube struct {
	URL string
	CA  string // PEM
	// Cert and Key are a client certificate the cluster takes, as PEM.
	Cert, Key string

	mu      sync.Mutex
	objects map[string]obj    // by path
	refuse  map[string]KubeNo // by "METHOD path", where a * at the end stands for the rest
	logs    map[string]string // by path of the pod, and container
	exec    func(path string, command []string) KubeRun
	streams []string
	calls   []kubeCall
	made    int
	down    bool
	// Apart is for a route that changes several namespaces at the same time. Each
	// object then counts its own versions, and calls are sorted by namespace.
	Apart    bool
	versions map[string]int
	served   map[string]bool // the groups of kubeLate that this cluster has
	answer   func(http.ResponseWriter, *http.Request) bool
	noting   func(call obj)
	server   *httptest.Server
}

// KubeNo is a refusal of the cluster.
type KubeNo struct {
	Status  int
	Reason  string
	Message string
}

// KubeRun is what a command in a container gives.
type KubeRun struct {
	Refused        int // the status of a refusal to start a stream
	Stdout, Stderr string
	Exit           int
	Failure        string // of the container runtime
	Echo           bool   // answers what it is sent until it is told "exit"
}

type kubeCall struct {
	read            bool
	text, namespace string
}

type kubeKind struct {
	plural, kind string
	namespaced   bool
}

// kubeKinds are the kinds of each API group the cluster has.
var kubeKinds = map[string][]kubeKind{
	"/api/v1": {
		{"namespaces", "Namespace", false}, {"nodes", "Node", false}, {"persistentvolumes", "PersistentVolume", false},
		{"pods", "Pod", true}, {"services", "Service", true}, {"configmaps", "ConfigMap", true}, {"secrets", "Secret", true}, {"events", "Event", true},
		{"serviceaccounts", "ServiceAccount", true}, {"persistentvolumeclaims", "PersistentVolumeClaim", true}, {"resourcequotas", "ResourceQuota", true}, {"limitranges", "LimitRange", true},
	},
	"/apis/apps/v1":           {{"deployments", "Deployment", true}, {"statefulsets", "StatefulSet", true}, {"daemonsets", "DaemonSet", true}, {"replicasets", "ReplicaSet", true}},
	"/apis/batch/v1":          {{"jobs", "Job", true}, {"cronjobs", "CronJob", true}},
	"/apis/autoscaling/v2":    {{"horizontalpodautoscalers", "HorizontalPodAutoscaler", true}},
	"/apis/policy/v1":         {{"poddisruptionbudgets", "PodDisruptionBudget", true}},
	"/apis/storage.k8s.io/v1": {{"storageclasses", "StorageClass", false}, {"csidrivers", "CSIDriver", false}},
	"/apis/networking.k8s.io/v1": {
		{"ingresses", "Ingress", true}, {"networkpolicies", "NetworkPolicy", true},
	},
	"/apis/rbac.authorization.k8s.io/v1": {
		{"roles", "Role", true}, {"rolebindings", "RoleBinding", true}, {"clusterroles", "ClusterRole", false}, {"clusterrolebindings", "ClusterRoleBinding", false},
	},
	"/apis/apiextensions.k8s.io/v1": {{"customresourcedefinitions", "CustomResourceDefinition", false}},
	"/apis/shop.example.com/v1":     {{"widgets", "Widget", true}, {"gadgets", "Gadget", false}},
	"/apis/kyverno.io/v1":           {{"clusterpolicies", "ClusterPolicy", false}, {"policies", "Policy", true}},
	kubeQuiet:                       {{"validatingpolicies", "ValidatingPolicy", false}},
}

// kubeQuiet is a group the cluster does not list, so that it changes nothing for
// the scenarios that look at every group.
const kubeQuiet = "/apis/policies.kyverno.io/v1"

// kubeLate are the groups of kubeKinds that a cluster has only after Serve.
var kubeLate = map[string]bool{}

// lanAddress returns an address of this machine that is not a loopback one and
// that the address checks allow.
func lanAddress(t testing.TB) string {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addresses {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p.Addr().IsPrivate() {
			return p.Addr().String()
		}
	}
	t.Fatal("this machine has no private address, which the stand-in cluster needs")
	return ""
}

// lanServer starts a TLS server on the network address of this machine, with a
// certificate of its own authority.
func lanServer(t testing.TB, h http.Handler) (s *httptest.Server, ca, cert, key string) {
	address := lanAddress(t)
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rootKey := newKey()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "harness"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	issue := func(serial int64, name string, usage x509.ExtKeyUsage) (tls.Certificate, string, string) {
		k := newKey()
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: root.NotBefore, NotAfter: root.NotAfter,
			IPAddresses: []net.IP{net.ParseIP(address)}, DNSNames: []string{"kube.harness.test"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}, root, &k.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw}))
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	if root, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	own, _, _ := issue(2, "server", x509.ExtKeyUsageServerAuth)
	_, cert, key = issue(3, "admin", x509.ExtKeyUsageClientAuth)
	l, err := net.Listen("tcp", net.JoinHostPort(address, "0"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	s = httptest.NewUnstartedServer(h)
	_ = s.Listener.Close()
	s.Listener = l
	s.TLS = &tls.Config{Certificates: []tls.Certificate{own}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), cert, key
}

func newKube(t testing.TB) *Kube {
	k := &Kube{objects: map[string]obj{}, refuse: map[string]KubeNo{}, logs: map[string]string{}, versions: map[string]int{}}
	k.server, k.CA, k.Cert, k.Key = lanServer(t, k)
	k.URL = k.server.URL
	return k
}

// Put adds an object, or replaces it.
func (k *Kube) Put(path string, o obj) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.put(path, o)
}

func (k *Kube) put(path string, o obj) {
	k.made++
	meta, _ := o["metadata"].(obj)
	meta = maps.Clone(meta)
	if meta == nil {
		meta = obj{}
	}
	group, ns, kind, name, _ := kubePath(path)
	was, _ := k.objects[path]["metadata"].(obj)
	version, uid := strconv.Itoa(1000+k.made), fmt.Sprintf("uid-%d", k.made)
	if k.Apart {
		k.versions[path]++
		version, uid = strconv.Itoa(k.versions[path]), "uid of "+path
	}
	meta["name"], meta["resourceVersion"] = name, version
	if ns != "" {
		meta["namespace"] = ns
	}
	for key, value := range map[string]any{"uid": uid, "creationTimestamp": kubeTime} {
		if was != nil {
			value = was[key]
		}
		if meta[key] == nil {
			meta[key] = value
		}
	}
	o = maps.Clone(o)
	o["metadata"] = meta
	if plain, ok := o["stringData"].(obj); ok && kind.kind == "Secret" {
		data := obj{}
		if have, ok := o["data"].(obj); ok {
			data = maps.Clone(have)
		}
		for key, value := range plain {
			data[key] = base64.StdEncoding.EncodeToString(fmt.Append(nil, value))
		}
		delete(o, "stringData")
		o["data"] = data
	}
	if o["apiVersion"] == nil {
		o["apiVersion"], o["kind"] = strings.TrimPrefix(strings.TrimPrefix(group, "/apis/"), "/api/"), kind.kind
	}
	k.objects[path] = o
}

// Get returns an object, or nil.
func (k *Kube) Get(path string) obj {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.objects[path]
}

// Drop removes objects.
func (k *Kube) Drop(paths ...string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, p := range paths {
		k.drop(p)
	}
}

func (k *Kube) drop(path string) {
	delete(k.objects, path)
	if name, ok := strings.CutPrefix(path, "/api/v1/namespaces/"); ok && !strings.Contains(name, "/") {
		for p := range k.objects {
			if strings.Contains(p, "/namespaces/"+name+"/") {
				delete(k.objects, p)
			}
		}
	}
}

// Refuse makes calls fail. The key is "METHOD path", and a * at its end stands
// for the rest. A refusal without a status takes an earlier one away.
func (k *Kube) Refuse(call string, no KubeNo) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if no.Status == 0 {
		delete(k.refuse, call)
		return
	}
	k.refuse[call] = no
}

// Serve gives the cluster groups of kubeLate, such as "/apis/velero.io/v1".
func (k *Kube) Serve(groups ...string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.served == nil {
		k.served = map[string]bool{}
	}
	for _, group := range groups {
		k.served[group] = true
	}
}

func (k *Kube) has(group string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return kubeKinds[group] != nil && (!kubeLate[group] || k.served[group])
}

// Answer gives f the calls first that the cluster does not refuse. f returns
// false when it has not answered.
func (k *Kube) Answer(f func(http.ResponseWriter, *http.Request) bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.answer = f
}

// Noting lets f change what is remembered of each call, such as a time.
func (k *Kube) Noting(f func(call obj)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.noting = f
}

// Down makes the cluster drop every call.
func (k *Kube) Down(down bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.down = down
}

// take returns the calls since the last time. Reads made at the same time
// arrive in any order, so they are sorted. Changes keep their order.
func (k *Kube) take() (reads, changes []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.Apart {
		slices.SortStableFunc(k.calls, func(a, b kubeCall) int { return strings.Compare(a.namespace, b.namespace) })
	}
	for _, c := range k.calls {
		if c.read {
			reads = append(reads, c.text)
		} else {
			changes = append(changes, c.text)
		}
	}
	k.calls = nil
	sort.Strings(reads)
	return reads, changes
}

// kubePath reads the parts of a path. The path of a list has no name.
func kubePath(path string) (group, namespace string, kind kubeKind, name, rest string) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	n := 3
	if parts[0] == "api" {
		n = 2
	}
	if len(parts) < n+1 {
		return "", "", kubeKind{}, "", ""
	}
	group = "/" + strings.Join(parts[:n], "/")
	parts = parts[n:]
	if parts[0] == "namespaces" && len(parts) > 2 && !slices.Contains([]string{"status", "finalize"}, parts[2]) {
		namespace, parts = parts[1], parts[2:]
	}
	for _, known := range kubeKinds[group] {
		if known.plural == parts[0] {
			kind = known
		}
	}
	if len(parts) > 1 {
		name = parts[1]
	}
	return group, namespace, kind, name, strings.Join(parts[min(2, len(parts)):], "/")
}

func (k *Kube) refusal(method, path string) (KubeNo, bool) {
	if no, ok := k.refuse[method+" "+path]; ok {
		return no, true
	}
	for call, no := range k.refuse {
		if start, ok := strings.CutSuffix(call, "*"); ok && strings.HasPrefix(method+" "+path, start) {
			return no, true
		}
	}
	return KubeNo{}, false
}

func (k *Kube) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	path := r.URL.Path
	q := r.URL.Query()
	k.mu.Lock()
	down := k.down
	no, refused := k.refusal(r.Method, path)
	answer := k.answer
	k.mu.Unlock()
	if down {
		panic(http.ErrAbortHandler) // a client may try again or not, so this is no call
	}
	k.note(r, raw)
	if len(r.TLS.PeerCertificates) == 0 && r.Header.Get("Authorization") != "Bearer "+KubeToken {
		no, refused = KubeNo{401, "Unauthorized", "Unauthorized"}, true
	}
	if refused {
		kubeStatus(w, no)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	if answer != nil && answer(w, r) {
		return
	}
	switch {
	case path == "/version":
		kubeAnswer(w, 200, obj{"major": "1", "minor": "33", "gitVersion": "v1.33.1+k3s1", "platform": "linux/amd64"})
	case path == "/api":
		kubeAnswer(w, 200, obj{"kind": "APIVersions", "versions": list{"v1"}})
	case path == "/apis":
		groups := list{}
		for _, group := range slices.Sorted(maps.Keys(kubeKinds)) {
			if name, ok := strings.CutPrefix(group, "/apis/"); ok && group != kubeQuiet && k.has(group) {
				g, v, _ := strings.Cut(name, "/")
				version := obj{"groupVersion": name, "version": v}
				groups = append(groups, obj{"name": g, "versions": list{version}, "preferredVersion": version})
			}
		}
		kubeAnswer(w, 200, obj{"kind": "APIGroupList", "apiVersion": "v1", "groups": groups})
	case k.has(path):
		resources := list{}
		for _, kind := range kubeKinds[path] {
			resources = append(resources, obj{"name": kind.plural, "singularName": strings.ToLower(kind.kind), "kind": kind.kind, "namespaced": kind.namespaced, "verbs": list{"get", "list"}})
		}
		kubeAnswer(w, 200, obj{"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": strings.TrimPrefix(strings.TrimPrefix(path, "/apis/"), "/api/"), "resources": resources})
	case strings.HasPrefix(path, "/apis/authorization.k8s.io/v1/self"):
		k.mu.Lock()
		_, denied := k.refusal("GET", "/api/v1/nodes")
		k.mu.Unlock()
		kubeAnswer(w, 201, obj{"kind": "SelfSubjectAccessReview", "apiVersion": "authorization.k8s.io/v1", "status": obj{"allowed": !denied}})
	case strings.HasPrefix(path, "/apis/authentication.k8s.io/v1/self"):
		kubeAnswer(w, 201, obj{"kind": "SelfSubjectReview", "apiVersion": "authentication.k8s.io/v1", "status": obj{"userInfo": obj{"username": "system:serviceaccount:team:reader"}}})
	case strings.HasSuffix(path, "/exec"):
		k.runs(w, r, strings.TrimSuffix(path, "/exec"))
	default:
		if group, _, _, _, _ := kubePath(path); !k.has(group) {
			kubeStatus(w, KubeNo{404, "NotFound", "the server could not find the requested resource"})
			return
		}
		k.serve(w, r, path, q, raw)
	}
}

// note remembers a call. A stream is a change: it runs something.
func (k *Kube) note(r *http.Request, raw []byte) {
	query := r.URL.Query()
	call := obj{"method": r.Method, "path": r.URL.Path}
	if len(query) > 0 {
		q := obj{}
		for name, values := range query {
			q[name] = strings.Join(values, " ")
		}
		call["query"] = q
	}
	if len(raw) > 0 {
		body, err := decode(raw)
		if err != nil {
			body = string(raw)
		}
		call["body"], call["type"] = body, r.Header.Get("Content-Type")
	}
	if user := r.Header.Get("Impersonate-User"); user != "" {
		groups := slices.Clone(r.Header.Values("Impersonate-Group"))
		slices.Sort(groups)
		call["as"] = obj{"user": user, "groups": strings.Join(groups, " ")}
	}
	if strings.Contains(r.Header.Get("Accept"), "as=") {
		call["accept"] = r.Header.Get("Accept")
	}
	review := strings.HasPrefix(r.URL.Path, "/apis/auth") && strings.Contains(r.URL.Path, "/self")
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.noting != nil {
		k.noting(call)
	}
	_, namespace, _ := strings.Cut(r.URL.Path, "/namespaces/")
	namespace, _, _ = strings.Cut(namespace, "/")
	k.calls = append(k.calls, kubeCall{review || r.Method == http.MethodGet && !strings.HasSuffix(r.URL.Path, "/exec"), encode(call), namespace})
}

func kubeAnswer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, encode(body))
}

func kubeStatus(w http.ResponseWriter, no KubeNo) {
	kubeAnswer(w, no.Status, obj{"kind": "Status", "apiVersion": "v1", "metadata": obj{}, "status": "Failure", "message": no.Message, "reason": no.Reason, "code": no.Status})
}

func (k *Kube) serve(w http.ResponseWriter, r *http.Request, path string, q url.Values, raw []byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, ns, kind, name, sub := kubePath(path)
	if kind.plural == "" {
		kubeStatus(w, KubeNo{404, "NotFound", "the server could not find the requested resource"})
		return
	}
	at := strings.TrimSuffix(path, "/"+sub)
	was := k.objects[at]
	missing := func() { kubeStatus(w, KubeNo{404, "NotFound", fmt.Sprintf("%s %q not found", kind.plural, name)}) }
	dry := q.Get("dryRun") == "All"
	if kind.namespaced && r.Method != http.MethodGet && k.objects["/api/v1/namespaces/"+ns] == nil {
		kubeStatus(w, KubeNo{404, "NotFound", fmt.Sprintf("namespaces %q not found", ns)})
		return
	}
	var body obj
	if len(raw) > 0 && r.Header.Get("Content-Type") != "application/json-patch+json" && raw[0] == '{' {
		if err := json.Unmarshal(raw, &body); err != nil {
			kubeStatus(w, KubeNo{400, "BadRequest", err.Error()})
			return
		}
	}
	save := func(path string, o obj, status int) {
		before, had := k.objects[path]
		k.put(path, o)
		saved := k.objects[path]
		if dry {
			delete(k.objects, path)
			if had {
				k.objects[path] = before
			}
		}
		kubeAnswer(w, status, saved)
	}
	switch {
	case r.Method == http.MethodGet && sub == "log":
		_, _ = io.WriteString(w, k.logs[at+" "+q.Get("container")])
	case r.Method == http.MethodGet && name != "":
		if was == nil {
			missing()
			return
		}
		kubeAnswer(w, 200, was)
	case r.Method == http.MethodGet:
		k.list(w, r, path, q, kind)
	case r.Method == http.MethodPost && sub == "token":
		if was == nil {
			missing()
			return
		}
		spec, _ := body["spec"].(obj)
		seconds, _ := spec["expirationSeconds"].(float64)
		k.made++
		kubeAnswer(w, 201, obj{"kind": "TokenRequest", "apiVersion": "authentication.k8s.io/v1", "status": obj{
			"token": fmt.Sprintf("kube-user-token-%d", k.made), "expirationTimestamp": time.Now().Add(time.Duration(seconds) * time.Second).UTC().Format(time.RFC3339)}})
	case r.Method == http.MethodPost && sub == "eviction":
		if was == nil {
			missing()
			return
		}
		if !dry {
			delete(k.objects, at)
		}
		kubeAnswer(w, 201, obj{"kind": "Status", "apiVersion": "v1", "status": "Success"})
	case r.Method == http.MethodPost:
		meta, _ := body["metadata"].(obj)
		name, _ = meta["name"].(string)
		if k.objects[path+"/"+name] != nil {
			kubeStatus(w, KubeNo{409, "AlreadyExists", fmt.Sprintf("%s %q already exists", kind.plural, name)})
			return
		}
		if kind.kind == "Namespace" && body["status"] == nil {
			body["status"] = obj{"phase": "Active"}
		}
		save(path+"/"+name, body, 201)
	case r.Method == http.MethodPut:
		if was == nil {
			missing()
			return
		}
		meta, _ := body["metadata"].(obj)
		if v := meta["resourceVersion"]; v != nil && v != was["metadata"].(obj)["resourceVersion"] {
			kubeStatus(w, KubeNo{409, "Conflict", "the object has been modified; please apply your changes to the latest version and try again"})
			return
		}
		if body["status"] == nil && was["status"] != nil {
			body["status"] = was["status"]
		}
		save(at, body, 200)
	case r.Method == http.MethodPatch:
		if was == nil && (sub != "" || r.Header.Get("Content-Type") != "application/apply-patch+yaml") {
			missing()
			return
		}
		if r.Header.Get("Content-Type") == "application/json-patch+json" {
			was, err := kubePatch(was, raw)
			if err != nil {
				kubeStatus(w, KubeNo{422, "Invalid", err.Error()})
				return
			}
			save(at, was, 200)
			return
		}
		status := 200
		if was == nil {
			status = 201
		}
		save(at, kubeMerge(was, body), status)
	case r.Method == http.MethodDelete:
		if was == nil {
			missing()
			return
		}
		if !dry {
			k.drop(at)
		}
		kubeAnswer(w, 200, obj{"kind": "Status", "apiVersion": "v1", "status": "Success"})
	default:
		kubeStatus(w, KubeNo{405, "MethodNotAllowed", "the server does not allow this method on the requested resource"})
	}
}

// kubePatch does a JSON patch on a copy of an object.
func kubePatch(o obj, raw []byte) (obj, error) {
	var ops []struct {
		Op, Path string
		Value    any
	}
	if err := json.Unmarshal(raw, &ops); err != nil {
		return nil, err
	}
	var whole any
	if err := json.Unmarshal([]byte(encode(o)), &whole); err != nil {
		return nil, err
	}
	// change returns v with the operation done at the rest of its path.
	var change func(v any, op, at string, value any) (any, error)
	change = func(v any, op, at string, value any) (any, error) {
		at, rest, more := strings.Cut(at, "/")
		at = strings.NewReplacer("~1", "/", "~0", "~").Replace(at)
		no := fmt.Errorf("the path is not there: %s", at)
		switch v := v.(type) {
		case obj:
			old, has := v[at]
			switch {
			case more:
				if !has {
					return nil, no
				}
				inner, err := change(old, op, rest, value)
				v[at] = inner
				return v, err
			case op != "add" && !has || op == "test" && encode(old) != encode(value):
				return nil, no
			case op == "remove":
				delete(v, at)
			case op != "test":
				v[at] = value
			}
			return v, nil
		case []any:
			i, err := strconv.Atoi(at)
			if at == "-" && op == "add" && !more {
				return append(v, value), nil
			}
			if err != nil || i < 0 || i >= len(v) {
				return nil, no
			}
			switch {
			case more:
				v[i], err = change(v[i], op, rest, value)
				return v, err
			case op == "test" && encode(v[i]) != encode(value):
				return nil, no
			case op == "remove":
				return slices.Delete(v, i, i+1), nil
			case op == "add":
				return slices.Insert(v, i, value), nil
			case op == "replace":
				v[i] = value
			}
			return v, nil
		}
		return nil, no
	}
	for _, op := range ops {
		var err error
		if whole, err = change(whole, op.Op, strings.TrimPrefix(op.Path, "/"), op.Value); err != nil {
			return nil, err
		}
	}
	return whole.(obj), nil
}

// kubeMerge is a merge patch: a null takes a field away.
func kubeMerge(a, b obj) obj {
	out := maps.Clone(a)
	if out == nil {
		out = obj{}
	}
	for key, value := range b {
		inner, isObject := value.(obj)
		old, _ := out[key].(obj)
		switch {
		case value == nil:
			delete(out, key)
		case isObject:
			out[key] = kubeMerge(old, inner)
		default:
			out[key] = value
		}
	}
	return out
}

func (k *Kube) list(w http.ResponseWriter, r *http.Request, path string, q url.Values, kind kubeKind) {
	group, ns, _, _, _ := kubePath(path)
	var paths []string
	for p := range k.objects {
		g, at, other, _, _ := kubePath(p)
		if g == group && other == kind && (ns == "" || at == ns) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	items := list{}
	names := strings.Contains(r.Header.Get("Accept"), "PartialObjectMetadataList")
	for _, p := range paths {
		o := k.objects[p]
		if !kubeSelects(q.Get("labelSelector"), o, true) || !kubeSelects(q.Get("fieldSelector"), o, false) {
			continue
		}
		item := maps.Clone(o)
		if !strings.Contains(group, "example.com") && !strings.Contains(group, "kyverno") {
			delete(item, "kind") // the items of a built-in list do not say what they are
			delete(item, "apiVersion")
		}
		if names {
			item = obj{"metadata": o["metadata"]}
		}
		items = append(items, item)
	}
	meta := obj{"resourceVersion": "5000"}
	start, _ := strconv.Atoi(q.Get("continue"))
	items = items[min(start, len(items)):]
	if limit, _ := strconv.Atoi(q.Get("limit")); limit > 0 && len(items) > limit {
		meta["continue"], meta["remainingItemCount"] = strconv.Itoa(start+limit), len(items)-limit
		items = items[:limit]
	}
	kubeAnswer(w, 200, obj{"kind": kind.kind + "List", "apiVersion": strings.TrimPrefix(strings.TrimPrefix(group, "/apis/"), "/api/"), "metadata": meta, "items": items})
}

// kubeSelects knows a=b, a!=b, a in (b,c) and a on its own.
func kubeSelects(selector string, o obj, labels bool) bool {
	value := func(key string) (string, bool) {
		var at any = o
		parts := strings.Split(key, ".")
		if labels {
			meta, _ := o["metadata"].(obj)
			at, parts = meta["labels"], []string{key}
		}
		for _, part := range parts {
			m, _ := at.(obj)
			at = m[part]
		}
		text, ok := at.(string)
		return text, ok
	}
	for selector != "" {
		var term string
		if before, after, ok := strings.Cut(selector, " in ("); ok && !strings.Contains(before, ",") {
			values, rest, _ := strings.Cut(after, ")")
			got, ok := value(before)
			if !ok || !slices.Contains(strings.Split(values, ","), got) {
				return false
			}
			selector = strings.TrimPrefix(rest, ",")
			continue
		}
		term, selector, _ = strings.Cut(selector, ",")
		if key, want, ok := strings.Cut(term, "!="); ok {
			if got, _ := value(key); got == want {
				return false
			}
		} else if key, want, ok := strings.Cut(term, "="); ok {
			if got, _ := value(key); got != want {
				return false
			}
		} else if _, ok := value(term); !ok {
			return false
		}
	}
	return true
}

// runs answers a command in a container over a WebSocket, as kubectl exec does.
func (k *Kube) runs(w http.ResponseWriter, r *http.Request, pod string) {
	k.mu.Lock()
	known, exec := k.objects[pod] != nil, k.exec
	k.mu.Unlock()
	run := KubeRun{}
	if exec != nil {
		run = exec(pod, r.URL.Query()["command"])
	}
	if !known {
		run.Refused = 404
	}
	if run.Refused != 0 {
		kubeStatus(w, KubeNo{run.Refused, "Refused", "no"})
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"v4.channel.k8s.io"}, InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	send := func(channel byte, data string) {
		_ = c.Write(r.Context(), websocket.MessageBinary, append([]byte{channel}, data...))
	}
	saw := func(what string) {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.streams = append(k.streams, what)
	}
	if run.Echo {
		send(1, "ready\r\n")
		for {
			_, data, err := c.Read(r.Context())
			if err != nil {
				saw("closed")
				return
			}
			if len(data) == 0 {
				continue
			}
			text := string(bytes.TrimSpace(data[1:]))
			saw(fmt.Sprintf("%d %s", data[0], text))
			if text == "exit" {
				break
			}
			if data[0] == 0 {
				send(1, string(data[1:]))
			}
		}
	}
	for part := range slices.Chunk([]byte(run.Stdout), 1<<20) {
		send(1, string(part))
	}
	if run.Stderr != "" {
		send(2, run.Stderr)
	}
	switch {
	case run.Failure != "":
		send(3, encode(obj{"status": "Failure", "reason": "InternalError", "message": run.Failure, "code": 500}))
	case run.Exit != 0:
		send(3, encode(obj{"status": "Failure", "reason": "NonZeroExitCode", "message": "command terminated", "details": obj{"causes": list{obj{"reason": "ExitCode", "message": strconv.Itoa(run.Exit)}}}}))
	default:
		send(3, encode(obj{"status": "Success", "metadata": obj{}}))
	}
	_ = c.Close(websocket.StatusNormalClosure, "")
}

// Kubeconfig is a kubeconfig for the cluster, with a token or a certificate.
func (k *Kube) Kubeconfig(certificate bool) string {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	user := "token: " + KubeToken
	if certificate {
		user = "client-certificate-data: " + b64(k.Cert) + "\n    client-key-data: " + b64(k.Key)
	}
	return `apiVersion: v1
kind: Config
current-context: lab
contexts:
- name: lab
  context: {cluster: lab, user: admin}
clusters:
- name: lab
  cluster:
    server: ` + k.URL + `
    certificate-authority-data: ` + b64(k.CA) + `
users:
- name: admin
  user:
    ` + user + "\n"
}
