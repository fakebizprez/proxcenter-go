package k8stargets

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
)

// The example of AWS for listing a bucket with version 4 of its signatures. Its
// host names the bucket, and it signs the same headers.
func TestSign(t *testing.T) {
	q := httptest.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", nil)
	target := &Target{AccessKey: "AKIAIOSFODNN7EXAMPLE", Secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
	target.sign(q, time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
	if got := q.Header.Get("Authorization"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got := escape("a b/ü!'()*~"); got != "a%20b%2F%C3%BC%21%27%28%29%2A~" {
		t.Error(got)
	}
}

func TestParse(t *testing.T) {
	good := k8s.Object{"name": "n", "endpoint": "s3.test:9000", "bucket": "abc", "folder": "/a/b/", "accessKey": " k ", "secretKey": "s"}
	if got, err := parse(good, false); err != nil || got.Folder != "a/b" || got.AccessKey != "k" || got.region() != "us-east-1" {
		t.Errorf("%+v, %v", got, err)
	}
	for _, c := range []struct {
		field string
		value any
	}{
		{"name", "a/b"}, {"name", 5}, {"endpoint", "s3.test/x"}, {"endpoint", "user@s3.test"}, {"endpoint", "[::1]"}, {"endpoint", "s3.test?x"}, {"bucket", "ab/cd"}, {"bucket", "a"}, {"folder", "a?b"},
		{"region", "A"}, {"accessKey", "a\nb"}, {"accessKey", strings.Repeat("k", 257)}, {"secretKey", "a\naws_role=x"}, {"secretKey", strings.Repeat("s", 257)},
	} {
		body := k8s.Clone(good)
		body[c.field] = c.value
		_, err := parse(body, true)
		var r *api.Refusal
		if !errors.As(err, &r) || r.Body.(map[string]any)["field"] != c.field {
			t.Errorf("%s %v: %v", c.field, c.value, err)
		}
	}
	delete(good, "secretKey")
	if _, err := parse(good, true); err != nil {
		t.Error("the secret may stay out:", err)
	}
	if _, err := parse(good, false); err == nil {
		t.Error("a new target needs a secret")
	}
}

func TestIsService(t *testing.T) {
	for endpoint, want := range map[string]bool{"postgres:5432": true, "minio": true, "s3.test": false, "10.0.0.1:9000": false, "10.0.0.1": false} {
		if isService(endpoint) != want {
			t.Error(endpoint)
		}
	}
}

func put(t *testing.T, k *api.Kit, id, sets string) {
	t.Helper()
	sealed, err := k.Keys.Encrypt("first")
	if err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, `INSERT INTO backup_targets (id, tenant_id, name, endpoint, bucket, access_key, secret_key_enc, updated_at) VALUES ('`+id+`', 'default', '`+id+`', 's3.test', 'abc', 'k', '`+sealed+`', now())`)
	if sets != "" {
		apitest.Exec(t, k, sets)
	}
}

const sameTarget = `{"name":"t1","endpoint":"s3.test","bucket":"abc","accessKey":"k"}`

// The address and the secret change while an edit without a secret waits.
func TestSecretStaysWithItsServer(t *testing.T) {
	k := apitest.New(t)
	put(t, k, "t1", "")
	err := apitest.Behind(t, k, []string{`UPDATE backup_targets SET endpoint = 'other.test' WHERE id = 't1'`}, func() error {
		return update(apitest.Call(t, k, sameTarget, "targetId", "t1"))
	})
	var r *api.Refusal
	if !errors.As(err, &r) || r.Status != http.StatusBadRequest {
		t.Error(err)
	}
}

// The keys go to the Velero of ProxCenter only, and a lost lookup writes nothing.
func TestVelero(t *testing.T) {
	const deployment = "/apis/apps/v1/namespaces/velero/deployments/velero"
	const secret = "/api/v1/namespaces/velero/secrets/pxc-velero-s3"
	ours := `{"metadata":{"labels":{"app.kubernetes.io/managed-by":"proxcenter"}}}`
	for name, c := range map[string]struct {
		objects   map[string]string
		refuse    string
		wrote     bool
		forgotten bool
		updated   int
	}{
		"ours, and its place": {objects: map[string]string{deployment: `{}`, secret: ours, "/apis/velero.io/v1/namespaces/velero/backupstoragelocations/default": `{}`}, wrote: true, updated: 1},
		"ours":                {objects: map[string]string{deployment: `{}`, secret: ours}, wrote: true},
		"of someone else":     {objects: map[string]string{deployment: `{}`, secret: `{}`}},
		"without a secret":    {objects: map[string]string{deployment: `{}`}},
		"elsewhere":           {objects: map[string]string{"/apis/apps/v1/namespaces/x/deployments/v": `{"metadata":{"labels":{"app.kubernetes.io/name":"velero"}}}`}},
		"gone":                {forgotten: true},
		"nobody can say":      {refuse: "GET " + deployment},
		"no list of others":   {refuse: "GET /apis/apps/v1/deployments"},
	} {
		t.Run(name, func(t *testing.T) {
			k, cluster := apitest.New(t), k8stest.New(t)
			cluster.Register(t, k, "c1")
			put(t, k, "t1", `INSERT INTO k8s_velero_settings (cluster_id, tenant_id, target_id, status, updated_at) VALUES ('c1', 'default', 't1', 'installed', now())`)
			for path, o := range c.objects {
				cluster.Put(t, path, o)
			}
			if c.refuse != "" {
				cluster.Refuse(c.refuse, 403)
			}
			call := apitest.Call(t, k, sameTarget, "targetId", "t1")
			if err := update(call); err != nil {
				t.Fatal(err)
			}
			var body struct{ Clusters outcome }
			if err := json.Unmarshal(call.W.(*httptest.ResponseRecorder).Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if len(body.Clusters.Updated) != c.updated || len(body.Clusters.Failed) != map[bool]int{true: 0, false: 1}[c.forgotten || c.updated > 0] {
				t.Errorf("clusters: %+v", body.Clusters)
			}
			if got := len(cluster.Changes()) > 0; got != c.wrote {
				t.Errorf("changes: %v", cluster.Changes())
			}
			var kept bool
			if err := k.DB.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM k8s_velero_settings)`).Scan(&kept); err != nil || kept == c.forgotten {
				t.Errorf("settings kept: %v, %v", kept, err)
			}
		})
	}
}
