package k8shelm

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

func TestManifestHidesSecrets(t *testing.T) {
	const secret = "hunter2"
	for name, text := range map[string]string{
		"a Secret":                     "kind: Secret\ndata:\n  a: hunter2\nstringData: {b: \"hunter2\"}\n",
		"a Secret with a list in it":   "kind: Secret\nstringData:\n  a: [hunter2, {b: hunter2}]\n",
		"a block":                      "kind: ConfigMap\ndata:\n  a: |\n    x\n    hunter2\n",
		"a Secret in a list":           "kind: List\nitems:\n- kind: Secret\n  data: {a: hunter2}\n",
		"an alias":                     "x: &x {a: hunter2}\nkind: Secret\ndata: *x\n",
		"a merge":                      "x: &x\n  data: {a: hunter2}\ny:\n  <<: *x\n  kind: Secret\n",
		"the environment":              "kind: Deployment\nspec:\n  containers:\n  - env:\n    - {name: A, value: hunter2}\n",
		"values in a custom object":    "apiVersion: helm.cattle.io/v1\nkind: HelmChart\nspec:\n  valuesContent: |\n    password: hunter2\n",
		"a password in a custom one":   "apiVersion: acid.zalan.do/v1\nkind: postgresql\nspec:\n  auth:\n    password: hunter2\n",
		"an address in a custom one":   "apiVersion: a.example.test/v1\nkind: X\nspec:\n  from: https://a:hunter2@b.example.test\n",
		"a secret known from a values": "kind: Pod\nspec:\n  args: [--x, known-hunter2-known]\n",
	} {
		got, ok := redactManifest(text, map[string]bool{"known-hunter2-known": true})
		if !ok || strings.Contains(got, secret) || !strings.Contains(got, "[redacted:") {
			t.Errorf("%s: %v\n%s", name, ok, got)
		}
	}
	for name, text := range map[string]string{
		"a key twice":     "kind: Secret\ndata: {a: hunter2}\nkind: Pod\n",
		"no YAML":         "kind: Secret\ndata: {a: hunter2",
		"one that is bad": "kind: Pod\n---\na: [\n",
	} {
		if got, ok := redactManifest(text, nil); ok || got != "" {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestManifestKeepsTheRest(t *testing.T) {
	const text = "---\n# Source: a.yaml\nkind: Service\nmetadata:\n  name: \"web\" # its name\nspec:\n  ports: [80, 443]\n  tokenName: x\n---\napiVersion: a.example.test/v1\nkind: X\nspec:\n  size: 3\n  secretName: mine\n  on: true\n  none: null"
	if got, ok := redactManifest(text+"\n---\n# nothing\n---\n", nil); !ok || got != text {
		t.Errorf("%v\n%s", ok, got)
	}
	if got, ok := redactManifest("", nil); !ok || got != "" {
		t.Errorf("an empty one: %q", got)
	}
}

func TestNotes(t *testing.T) {
	notes := `Password: abcd1234, token = "zzzz", api-key: 'yyyy', key: abc secret:known-one, "token": x`
	got := redactNotes(notes, map[string]bool{"known-one": true})
	for _, hidden := range []string{"abcd1234", "zzzz", "yyyy", "known-one"} {
		if strings.Contains(got, hidden) {
			t.Errorf("%s is shown: %s", hidden, got)
		}
	}
	if !strings.Contains(got, `token = "`+k8s.Mask("zzzz")+`"`) || !strings.Contains(got, "secret:"+k8s.Mask("known-one")) || !strings.Contains(got, "key: abc") {
		t.Error(got)
	}
}

func TestDescriptionHidesSecrets(t *testing.T) {
	release := k8s.Object{"config": k8s.Object{"password": "hunter2"}, "info": k8s.Object{"description": `cannot use "hunter2" at https://a:other@b.example.test`}}
	if got := summarize(release, stored{}).Description; strings.Contains(got, "hunter2") || strings.Contains(got, "other") {
		t.Error(got)
	}
}

func TestUnpack(t *testing.T) {
	b64 := func(raw []byte) string {
		return base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(raw)))
	}
	zip := func(raw []byte) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, _ = z.Write(raw)
		_ = z.Close()
		return b.Bytes()
	}
	for name, data := range map[string]string{"plain": b64([]byte(`{"name":"a"}`)), "zipped": b64(zip([]byte(`{"name":"a"}`)))} {
		if o, err := unpack(data); err != nil || k8s.Text(o, "name") != "a" {
			t.Errorf("%s: %v, %v", name, o, err)
		}
	}
	for name, data := range map[string]string{"empty": "", "not base64": "{", "no JSON": b64([]byte("x")), "null": b64([]byte("null")), "cut": b64(zip([]byte(`{"name":"a"}`))[:20]), "a bomb": b64(zip(make([]byte, maxRelease+1)))} {
		if _, err := unpack(data); err == nil {
			t.Errorf("%s is a release", name)
		}
	}
}

func TestMadeBy(t *testing.T) {
	m := madeBy("kind: Service\nmetadata: {name: a}\n---\nbroken: [\n---\nkind: StatefulSet\nmetadata: {name: db, namespace: shop}\nspec: {volumeClaimTemplates: [{metadata: {name: data}}]}\n---\nkind: Job\nmetadata: {name: far, namespace: side}\n", "shop")
	if !m.services["a"] || !m.workloads["db"] || m.objects["far"] {
		t.Errorf("%+v", m)
	}
	for name, want := range map[string]bool{"data-db-0": true, "data-db-12": true, "data-db-": false, "data-db-x": false, "data-dbx-0": false} {
		if got := m.claim(k8s.Object{"metadata": k8s.Object{"name": name}}, "r"); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestInOrder(t *testing.T) {
	defaults := k8s.Object{"m": k8s.Object{"z": "1"}, "b": "1"}
	merged := coalesce(defaults, k8s.Object{"a": "2", "m": k8s.Object{"y": "2"}, "b": nil})
	if got := k8s.YAML(inOrder(merged, defaults), 0); got != "m:\n  z: \"1\"\n  y: \"2\"\na: \"2\"\n" {
		t.Error(got)
	}
}
