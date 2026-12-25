package k8stest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Pack makes the archive of a chart from its files.
func Pack(t testing.TB, name string, files map[string]string) (archive []byte, digest string) {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for file, text := range files {
		if err := w.WriteHeader(&tar.Header{Name: name + "/" + file, Mode: 0o644, Size: int64(len(text))}); err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, text)
	}
	_, _ = w.Close(), z.Close()
	sum := sha256.Sum256(b.Bytes())
	return b.Bytes(), "sha256:" + hex.EncodeToString(sum[:])
}

// Shop is a chart of a small shop.
func Shop(version string) map[string]string {
	return map[string]string{
		"Chart.yaml":          "apiVersion: v2\nname: shop\nversion: " + version + "\nappVersion: \"7\"\ntype: application\n",
		"values.yaml":         "# How many\nreplicas: 1\nservice: ClusterIP\ndb:\n  password: change-me\n",
		"values.schema.json":  `{"type":"object","properties":{"replicas":{"type":"integer"}}}`,
		"crds/things.yaml":    "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: things.shop.test\nspec:\n  group: shop.test\n  scope: Namespaced\n  names: {plural: things, kind: Thing}\n  versions: [{name: v1, served: true, storage: true}]\n",
		"templates/app.yaml":  "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\nspec:\n  replicas: {{ .Values.replicas }}\n  selector: {matchLabels: {app: shop}}\n  template:\n    metadata: {labels: {app: shop}}\n    spec: {containers: [{name: app, image: shop}]}\n",
		"templates/svc.yaml":  "apiVersion: v1\nkind: Service\nmetadata:\n  name: {{ .Release.Name }}\nspec:\n  type: {{ .Values.service }}\n  ports: [{port: 80}]\n",
		"templates/db.yaml":   "apiVersion: v1\nkind: Secret\nmetadata:\n  name: {{ .Release.Name }}-db\nstringData:\n  password: {{ .Values.db.password | quote }}\n  big: {{ .Values.big | default 1000000 | quote }}\n",
		"templates/hook.yaml": "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: {{ .Release.Name }}-first\n  annotations: {helm.sh/hook: \"pre-install,pre-upgrade\"}\nspec:\n  template:\n    spec: {restartPolicy: Never, containers: [{name: x, image: x}]}\n",
	}
}

// Hub stands in for Artifact Hub, a repository of charts and an OCI registry.
type Hub struct {
	Charts map[string][]byte // by version
	Digest map[string]string // that the catalogue tells
	OCI    bool
	Calls  []string
}

// NewHub has two versions of a chart.
func NewHub(t testing.TB) *Hub {
	t.Helper()
	n := &Hub{Charts: map[string][]byte{}, Digest: map[string]string{}}
	for _, v := range []string{"1.0.0", "2.0.0"} {
		n.Charts[v], n.Digest[v] = Pack(t, "shop", Shop(v))
	}
	return n
}

func (n *Hub) RoundTrip(r *http.Request) (*http.Response, error) {
	n.Calls = append(n.Calls, r.URL.String())
	w := httptest.NewRecorder()
	path := r.URL.Path
	write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	switch {
	case r.URL.Host == "artifacthub.io" && strings.HasSuffix(path, "/packages/search"):
		w.Header().Set("Pagination-Total-Count", "41")
		write(map[string]any{"packages": []any{
			map[string]any{"name": "shop", "version": "1.0.0", "app_version": "7", "stars": 3, "repository": map[string]any{"name": "tests", "url": "https://charts.test", "verified_publisher": true}},
			map[string]any{"name": "../odd", "repository": map[string]any{"name": "tests"}}}})
	case r.URL.Host == "artifacthub.io" && strings.HasPrefix(path, "/api/v1/packages/helm/tests/shop"):
		version := strings.TrimPrefix(strings.TrimPrefix(path, "/api/v1/packages/helm/tests/shop"), "/")
		if version == "" {
			version = "1.0.0"
		}
		if n.Charts[version] == nil {
			w.WriteHeader(404)
			break
		}
		p := map[string]any{"name": "shop", "version": version, "digest": n.Digest[version], "content_url": "https://charts.test/shop-" + version + ".tgz", "readme": "# Shop", "repository": map[string]any{"name": "tests", "url": "https://charts.test"},
			"available_versions": []any{map[string]any{"version": "1.0.0", "ts": 1}, map[string]any{"version": "2.0.0", "ts": 2}}}
		if n.OCI {
			p["content_url"], p["repository"] = "oci://reg.test/a/shop:"+version, map[string]any{"name": "tests", "url": "oci://reg.test/a/shop"}
		}
		write(p)
	case r.URL.Host == "charts.test":
		_, _ = w.Write(n.Charts[strings.TrimSuffix(strings.TrimPrefix(path, "/shop-"), ".tgz")])
	case r.URL.Host == "auth.test":
		write(map[string]any{"token": "t-" + r.URL.Query().Get("scope")})
	case r.URL.Host == "reg.test" && r.Header.Get("Authorization") != "Bearer t-repository:a/shop:pull":
		w.Header().Set("WWW-Authenticate", `Bearer realm="https://auth.test/token",service="reg.test",scope="x"`)
		w.WriteHeader(401)
	case r.URL.Host == "reg.test" && path == "/v2/a/shop/manifests/1.0.0":
		_, digest := n.Charts["1.0.0"], n.Digest["1.0.0"]
		write(map[string]any{"layers": []any{map[string]any{"mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip", "digest": digest}}})
	case r.URL.Host == "reg.test":
		_, _ = w.Write(n.Charts["1.0.0"])
	default:
		w.WriteHeader(404)
	}
	return w.Result(), nil
}
