package k8s

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func object(t *testing.T, yaml string) Object {
	docs, err := ParseYAML(yaml)
	if err != nil {
		t.Fatal(err)
	}
	return docs[0].(Object)
}

func TestSanitize(t *testing.T) {
	pod := `
    containers:
    - {name: a, env: [{name: P, value: HUSH}, {name: Q, valueFrom: {x: y}}, {name: N, value: 5}]}
    initContainers: [{name: b, env: [{name: P, value: HUSH}]}]
    ephemeralContainers: [{name: c, env: [{name: P, value: HUSH}]}]
    volumes:
    - {name: v, secret: {secretName: HUSH}}
    - {name: w, csi: {driver: d, volumeAttributes: {a: HUSH}}}
    - {name: x, nfs: {server: HUSH, path: HUSH}}
    - {name: y, configMap: null}
`
	for name, text := range map[string]string{
		"a pod":              "kind: Pod\nspec:" + pod,
		"a deployment":       "kind: Deployment\nspec:\n  template:\n    spec:" + strings.ReplaceAll(pod, "\n", "\n    "),
		"an unknown one":     "kind: Rollout\nspec:\n  template:\n    spec:" + strings.ReplaceAll(pod, "\n", "\n    "),
		"a cron job":         "kind: CronJob\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:" + strings.ReplaceAll(pod, "\n", "\n        "),
		"a secret":           "kind: Secret\ndata: {a: HUSH}\nstringData: {b: HUSH}",
		"an odd secret":      "kind: SECRET\ndata: HUSH",
		"a config map":       "kind: ConfigMap\ndata: {a: HUSH}\nbinaryData: {b: HUSH}",
		"a list":             "kind: SecretList\nitems: [{data: {a: HUSH}}, {kind: ConfigMap, data: {a: HUSH}}]",
		"a mixed list":       "kind: List\nitems: [{kind: Secret, data: {a: HUSH}}]",
		"notes":              "kind: X\nmetadata: {annotations: {my-token: HUSH, kubectl.kubernetes.io/last-applied-configuration: HUSH}, managedFields: [HUSH]}",
		"a volume":           "kind: PersistentVolume\nspec: {csi: {driver: d, volumeHandle: HUSH}, nfs: {server: HUSH}}",
		"the type of a list": "kind: PodList\nitems: [{spec: {containers: [{env: [{value: HUSH}]}]}}]",
	} {
		in := object(t, text)
		before := Clone(in)
		out := YAML(Sanitize(in), 80)
		if strings.Contains(out, "HUSH") {
			t.Errorf("%s:\n%s", name, out)
		}
		if !reflect.DeepEqual(in, before) {
			t.Errorf("%s was changed", name)
		}
	}
	got := Sanitize(object(t, "kind: Secret\nmetadata: {name: n, annotations: {a: b}}\ndata: {k: v}\ntype: Opaque"))
	want := Object{"kind": "Secret", "metadata": Object{"name": "n", "annotations": Object{"a": "b"}}, "data": Object{"k": redacted}, "type": "Opaque"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v", got)
	}
}

func TestRedactCustom(t *testing.T) {
	out := RedactCustom(object(t, `
metadata: {name: HUSH-is-shown}
spec:
  password: HUSH
  passwordSecretRef: {name: shown}
  existingSecret: shown
  url: https://u:HUSH@host/x
  args: ["--api-key=HUSH", "--level=shown"]
  env: [{name: shown, value: HUSH, valueFrom: {key: HUSH}}]
  valuesContent: "adminPassword: HUSH\nreplicas: 2\n"
  nested: [{token: 12345}]
`))
	if text := YAML(out["spec"], 0); strings.Contains(text, "HUSH") || strings.Contains(text, "12345") || strings.Count(text, "shown") != 4 || !strings.Contains(text, "replicas: 2") {
		t.Error(text)
	}
	if Mask("a") != Mask("a") || Mask("a") == Mask("b") {
		t.Error("a mask must tell secrets apart")
	}
}

const kubeconfig = `
contexts: [{name: lab, context: {cluster: c, user: u}}, {name: half, context: {cluster: c}}]
clusters: [{name: c, cluster: {server: "https://10.0.0.1:6443", certificate-authority-data: Q0E=%s}}]
users: [{name: u, user: {token: tok%s}}]
`

func TestReadCredential(t *testing.T) {
	config := func(cluster, user string) string { return fmt.Sprintf(kubeconfig, cluster, user) }
	got, err := ReadCredential(config("", ""), "lab", false)
	if want := (Credential{Server: "https://10.0.0.1:6443", CA: "CA", Kind: Token, Secret: "tok", Context: "lab"}); err != nil || got != want {
		t.Fatalf("%#v, %v", got.Secret, err)
	}
	if s := fmt.Sprintf("%v %+v %#v %s", got, got, got, got); strings.Contains(s, "tok") {
		t.Errorf("a log shows the token: %s", s)
	}
	back, err := ReadCredential(got.Kubeconfig(), "lab", false)
	if err != nil || back != got {
		t.Errorf("it does not read back: %v", err)
	}
	for _, c := range []struct{ cluster, user, want string }{
		{", insecure-skip-tls-verify: true", "", "insecure-skip-tls-verify requires explicit opt-in"},
		{", proxy-url: http://p", "", "proxy-url not allowed"},
		{", certificate-authority: /etc/x", "", "CA file reference not allowed (use certificate-authority-data)"},
		{"", ", exec: {command: sh}", "unsupported auth field: exec"},
		{"", ", tokenFile: /etc/x, other: 1", "unsupported auth field: tokenFile, unknown auth field: other"},
		{"", ", client-key-data: eA==", "ambiguous credential (provide exactly one of token or client cert)"},
	} {
		_, err := ReadCredential(config(c.cluster, c.user), "lab", false)
		var r Rejected
		if !errors.As(err, &r) || r.Error() != c.want {
			t.Errorf("%s%s: %v", c.cluster, c.user, err)
		}
	}
	for context, want := range map[string]string{"half": "incomplete context", "none": "unknown context"} {
		if _, err := ReadCredential(config("", ""), context, false); err == nil || err.Error() != want {
			t.Errorf("%s: %v", context, err)
		}
	}
	for text, want := range map[string]string{"": "empty", "a: [": "invalid yaml", "a: 1\n---\nb: 2": "invalid yaml", strings.Repeat("#", maxKubeconfig+1): "too large"} {
		if _, err := Contexts(text); err == nil || err.Error() != want {
			t.Errorf("%.10s: %v", text, err)
		}
	}
}
