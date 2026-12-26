package k8stargets

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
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

// ofAcme adds the tenant acme, and returns a call of its administrator.
func ofAcme(t *testing.T, k *api.Kit) *api.Call {
	t.Helper()
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()) ON CONFLICT DO NOTHING`)
	c := apitest.Call(t, k, "")
	c.Caller.Tenant = "acme"
	return c
}

// Work for a tenant can need a bucket of the provider. The tenant itself never reaches
// it: not by its id, and not by its address.
func TestOfProvider(t *testing.T) {
	k, bucket := apitest.New(t), k8stest.NewBucket(t)
	bucket.Register(t, k, "t1")
	bucket.Put("a/one", "text")
	c := ofAcme(t, k)
	if _, err := Find(c, k.DB, "t1"); err != errGone {
		t.Errorf("the tenant finds it: %v", err)
	}
	target, err := OfProvider(c, k.DB, "t1")
	if err != nil || target.Secret != k8stest.BucketKey {
		t.Fatalf("for the work: %v", err)
	}
	if files, code, err := target.Objects(c, "a/"); err != nil || code != "" || len(files) != 1 {
		t.Errorf("a list: %v, %s, %v", files, code, err)
	}
	if begins, size, code, err := target.Try(t.Context(), c, "a/one", 2); err != nil || code != "" || size != 4 || string(begins) != "te" {
		t.Errorf("a file: %s, %d, %s, %v", begins, size, code, err)
	}

	// The same address, typed in by the tenant.
	apitest.Exec(t, k, `INSERT INTO backup_targets (id, tenant_id, name, endpoint, bucket, skip_tls_verify, access_key, secret_key_enc, updated_at) SELECT 't2', 'acme', name, endpoint, bucket, true, access_key, secret_key_enc, now() FROM backup_targets`)
	own, err := Find(c, k.DB, "t2")
	if err != nil {
		t.Fatal(err)
	}
	if _, code, err := own.Objects(c, "a/"); err != nil || code != blocked {
		t.Errorf("a list of its own: %s, %v", code, err)
	}
	if _, _, code, err := own.Try(t.Context(), c, "a/one", 2); err != nil || code != blocked {
		t.Errorf("a file of its own: %s, %v", code, err)
	}
	if _, err := OfProvider(c, k.DB, "t2"); err != errGone {
		t.Errorf("a target of the tenant counts as one of the provider: %v", err)
	}

	// Some addresses nobody may call.
	apitest.Exec(t, k, `UPDATE backup_targets SET endpoint = '127.0.0.1:9000' WHERE id = 't1'`)
	if target, err = OfProvider(c, k.DB, "t1"); err != nil {
		t.Fatal(err)
	}
	if _, code, err := target.Objects(c, "a/"); err != nil || code != blocked {
		t.Errorf("a loopback address: %s, %v", code, err)
	}
}

func TestClearFolder(t *testing.T) {
	k, bucket := apitest.New(t), k8stest.NewBucket(t)
	bucket.Register(t, k, "t1")
	apitest.Exec(t, k, `UPDATE backup_targets SET folder = 'pxc'`)
	c := ofAcme(t, k)
	target, err := OfProvider(c, k.DB, "t1")
	if err != nil {
		t.Fatal(err)
	}
	const own = "db-0123456789"
	stay := []string{"db-0123456789/x", "pxc/db-0123456789x/x", "pxc/db-012345678/x", "pxc/db-0123456789", "pxc/other/db-0123456789/x"}
	fill := func(files int) {
		for _, key := range stay {
			bucket.Put(key, "x")
		}
		for i := range files {
			bucket.Put(fmt.Sprintf("pxc/%s/wals/%05d", own, i), "x")
		}
	}
	slices.Sort(stay)
	var trouble func(http.ResponseWriter, *http.Request) bool
	var mu sync.Mutex
	var sent []string
	bucket.Trouble = func(w http.ResponseWriter, r *http.Request) bool {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, r.Method)
		return trouble != nil && trouble(w, r)
	}
	with := func(f func(http.ResponseWriter, *http.Request) bool) {
		mu.Lock()
		defer mu.Unlock()
		trouble = f
	}
	took := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := sent
		sent = nil
		return out
	}

	fill(2300)
	odd := []string{"pxc/" + own + "/", "pxc/" + own + "/a b+c&d/ü'()*~", "pxc/" + own + "/x//y", "pxc/" + own + "/..."}
	for _, key := range odd {
		bucket.Put(key, "x")
	}
	if n, code, err := target.ClearFolder(t.Context(), c, own); err != nil || code != "" || n != 2300+len(odd) {
		t.Errorf("%d files deleted, %s, %v", n, code, err)
	}
	if got := bucket.Keys(); !slices.Equal(got, stay) {
		t.Errorf("%d files are there: %.300q", len(got), got)
	}
	if n, code, err := target.ClearFolder(t.Context(), c, own); err != nil || code != "" || n != 0 {
		t.Errorf("again: %d files deleted, %s, %v", n, code, err)
	}

	// A name that a mistake may leave empty or half. Nobody asks the bucket then.
	took()
	for _, name := range []string{"", "/", ".", "..", "db", "db-", "db-012345", own + "/", "/" + own, own + "/..", "../" + own, own + "/../db-9876543210", own + "//db-9876543210", own + "/x", "..........", "db-0123456789?x"} {
		if n, _, err := target.ClearFolder(t.Context(), c, name); err == nil || n != 0 {
			t.Errorf("%q was cleared", name)
		}
	}
	if got := took(); len(got) != 0 {
		t.Errorf("sent %v", got)
	}

	// Another bucket than one expects: nothing of the answer is believed.
	list := func(keys ...string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != http.MethodGet {
				return false
			}
			_, _ = io.WriteString(w, `<ListBucketResult>`)
			for _, key := range keys {
				_, _ = io.WriteString(w, `<Contents><Key>`+key+`</Key></Contents>`)
			}
			_, _ = io.WriteString(w, `</ListBucketResult>`)
			return true
		}
	}
	says := func(text string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, _ *http.Request) bool { _, _ = io.WriteString(w, text); return true }
	}
	// meanwhile stores a file while others are being deleted.
	meanwhile := func(key string) func(http.ResponseWriter, *http.Request) bool {
		var once sync.Once
		return func(_ http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodDelete {
				once.Do(func() { bucket.Put(key, "x") })
			}
			return false
		}
	}
	inside := "pxc/" + own + "/"
	for name, tt := range map[string]struct {
		trouble func(http.ResponseWriter, *http.Request) bool
		code    string
		deletes int
	}{
		"it ignores the folder":   {list(inside+"a", "pxc/other/x"), badAnswer, 0},
		"a way out of the folder": {list(inside+"a", inside+"../db-9876543210/x"), badAnswer, 0},
		"a dot":                   {list(inside + "./x"), badAnswer, 0},
		"a file that does not go": {list(inside+"a", inside+"b"), notEmpty, 2},
		"no list":                 {func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(403); return true }, noAccess, 0},
		"something else than XML": {says("hello"), badAnswer, 0},
		// All of these come with status 200, and none says that the folder is empty.
		"a page to sign in":    {says(`<html><body>Sign in</body></html>`), badAnswer, 0},
		"an error":             {says(`<?xml version="1.0"?><Error><Code>SlowDown</Code></Error>`), badAnswer, 0},
		"a list of buckets":    {says(`<ListAllMyBucketsResult></ListAllMyBucketsResult>`), badAnswer, 0},
		"a list that goes on":  {says(`<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>`), badAnswer, 0},
		"no order, and no end": {list(inside+"b", inside+"a"), notEmpty, 2},
		"a new file before":    {meanwhile(inside + "a"), notEmpty, 3},
		"a new file behind":    {meanwhile(inside + "x"), "", 4},
		"no right to delete": {func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusForbidden)
			}
			return r.Method == http.MethodDelete
		}, noAccess, -1},
		"no trouble": {nil, "", 3},
	} {
		fill(3)
		took()
		with(tt.trouble)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		n, code, err := target.ClearFolder(ctx, c, own)
		cancel()
		with(nil)
		tried := len(slices.DeleteFunc(took(), func(method string) bool { return method != http.MethodDelete }))
		if err != nil || code != tt.code || tt.deletes >= 0 && (tried != tt.deletes || n != tt.deletes) || tt.deletes < 0 && n != 0 {
			t.Errorf("%s: %d of %d deleted, %q, %v", name, n, tried, code, err)
		}
		for _, key := range stay {
			if !slices.Contains(bucket.Keys(), key) {
				t.Errorf("%s: %s is gone", name, key)
			}
		}
		if _, code, err := target.ClearFolder(t.Context(), c, own); err != nil || code != "" || !slices.Equal(bucket.Keys(), stay) {
			t.Errorf("%s, and again: %q, %v, and %q is there", name, code, err, bucket.Keys())
		}
	}

	// The server stops.
	fill(3)
	ctx, stop := context.WithCancel(t.Context())
	with(func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete {
			stop()
		}
		return false
	})
	if _, _, err := target.ClearFolder(ctx, c, own); err == nil {
		t.Error("cut off, and nobody says so")
	}
}

// While databases write to a bucket, only its keys can change, and no cluster writes
// there with its own backups.
func TestBucketOfDatabases(t *testing.T) {
	k := apitest.New(t)
	b := k8stest.NewPlainBucket(t)
	b.Register(t, k, "b")
	apitest.Exec(t, k, `INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at) VALUES ('c1', 'default', 'pg', 'https://x', 'x', 'token', now())`)
	body := func(more string) string {
		return `{"name": "b", "endpoint": "` + b.Host + `", "bucket": "backups", "insecure": true, "accessKey": "other", "secretKey": "new"` + more + `}`
	}
	moved := strings.Replace(body(""), `"backups"`, `"elsewhere"`, 1)
	if err := NotOfDatabases(apitest.Call(t, k, ""), "b"); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, `INSERT INTO database_platforms (id, cluster_id, name, storage_class, target_id, versions, instances, days, keep_days, created_at, updated_at) VALUES ('p', 'c1', 'Main', 'x', 'b', '{18}', '{1}', 7, 14, now(), now())`)
	refused := func(err error) string {
		var r *api.Refusal
		if !errors.As(err, &r) {
			return "accepted"
		}
		raw, _ := json.Marshal(r.Body)
		return string(raw)
	}
	for name, text := range map[string]string{"another bucket": moved, "a folder": body(`, "folder": "x"`), "another region": body(`, "region": "eu"`)} {
		if got := refused(update(apitest.Call(t, k, text, "targetId", "b"))); got != `{"error":"used_by_databases"}` {
			t.Errorf("%s: %s", name, got)
		}
	}
	if err := update(apitest.Call(t, k, body(""), "targetId", "b")); err != nil {
		t.Errorf("new keys: %v", err)
	}
	if got := refused(remove(apitest.Call(t, k, "", "targetId", "b"))); got != `{"clusters":["pg"],"error":"in_use"}` {
		t.Errorf("deleting it: %s", got)
	}
	if got := refused(NotOfDatabases(apitest.Call(t, k, ""), "b")); got != `{"error":"used_by_databases"}` {
		t.Errorf("for another cluster: %s", got)
	}
}

// New keys go into every namespace with databases, also while one is being made there.
func TestNewKeys(t *testing.T) {
	k, cluster := apitest.New(t), k8stest.New(t)
	b := k8stest.NewPlainBucket(t)
	b.Register(t, k, "b")
	cluster.Register(t, k, "c1")
	apitest.Exec(t, k, `INSERT INTO database_platforms (id, cluster_id, name, storage_class, target_id, versions, instances, days, keep_days, created_at, updated_at) VALUES ('p', 'c1', 'Main', 'x', 'b', '{18}', '{1}', 7, 14, now(), now())`,
		`INSERT INTO database_spaces (platform_id, vdc_id, cluster_id, namespace, uid) VALUES ('p', 'v1', 'c1', 'pxc-db-one', 'u1'), ('p', 'v2', 'c1', 'pxc-db-two', 'u2'), ('p', 'v3', 'c1', 'pxc-db-new', NULL), ('q', 'v4', 'c1', 'pxc-db-other', 'u4')`)
	const all = "/api/v1/namespaces/"
	ours := `{"kind":"Secret","apiVersion":"v1","metadata":{"labels":{"app.kubernetes.io/managed-by":"proxcenter"}},"data":{}}`
	space := `{"kind":"Namespace","apiVersion":"v1","metadata":{"labels":{"app.kubernetes.io/managed-by":"proxcenter"}}}`
	for _, name := range []string{"one", "two", "other"} {
		cluster.Put(t, all+"pxc-db-"+name, space, all+"pxc-db-"+name+"/secrets/store", ours)
	}
	renew := func(secret string) outcome {
		t.Helper()
		call := apitest.Call(t, k, `{"name": "b", "endpoint": "`+b.Host+`", "bucket": "backups", "insecure": true, "accessKey": "other", "secretKey": "`+secret+`"}`, "targetId", "b")
		if err := update(call); err != nil {
			t.Fatal(err)
		}
		var body struct{ Clusters outcome }
		if err := json.Unmarshal(call.W.(*httptest.ResponseRecorder).Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Clusters
	}
	has := func(name, secret string) bool {
		return strings.Contains(cluster.Object(all+"pxc-db-"+name+"/secrets/store"), base64.StdEncoding.EncodeToString([]byte(secret)))
	}
	if got := renew("second-key"); len(got.Failed) != 0 || len(got.Updated) != 1 || !has("one", "second-key") || !has("two", "second-key") || has("other", "second-key") {
		t.Errorf("new keys: %+v", got)
	}
	// Nothing is made where there is no namespace yet: the work that makes it takes the
	// newest keys.
	if cluster.Object(all+"pxc-db-new/secrets/store") != "" {
		t.Error("the keys went where nothing is")
	}
	// A Secret of somebody else stays, and the others get theirs all the same.
	cluster.Put(t, all+"pxc-db-one/secrets/store", `{"kind":"Secret","apiVersion":"v1","data":{"theirs":"eA=="}}`)
	if got := renew("third-key"); len(got.Failed) != 1 || got.Failed[0] != "c1" || !strings.Contains(cluster.Object(all+"pxc-db-one/secrets/store"), "theirs") || !has("two", "third-key") {
		t.Errorf("with a Secret of somebody else: %+v", got)
	}
	cluster.Close()
	if got := renew("fourth-key"); len(got.Failed) != 1 || len(got.Updated) != 0 {
		t.Errorf("a cluster that does not answer: %+v", got)
	}
}
