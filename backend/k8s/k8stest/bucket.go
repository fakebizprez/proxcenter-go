package k8stest

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"html"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/password"
)

// BucketKey is the secret key of a target that Bucket.Register stores.
const BucketKey = "bucket-secret-key"

// Bucket is an S3 server with one bucket, “backups”.
type Bucket struct {
	Host string
	// Trouble answers a request instead of the bucket when it returns true. Set it
	// before the first request.
	Trouble func(http.ResponseWriter, *http.Request) bool

	plain   bool // without TLS
	mu      sync.Mutex
	files   map[string]string
	refuses map[string]int // by method
}

// NewBucket starts one with a certificate that nobody can check.
func NewBucket(t *testing.T) *Bucket { return newBucket(t, false) }

// NewPlainBucket starts one without TLS.
func NewPlainBucket(t *testing.T) *Bucket { return newBucket(t, true) }

func newBucket(t *testing.T, plain bool) *Bucket {
	b := &Bucket{plain: plain, files: map[string]string{}}
	s := httptest.NewUnstartedServer(b)
	l, err := net.Listen("tcp", net.JoinHostPort(address(t), "0"))
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Listener.Close()
	s.Listener = l
	if plain {
		s.Start()
	} else {
		s.StartTLS()
	}
	t.Cleanup(s.Close)
	b.Host = l.Addr().String()
	return b
}

// Refuse makes every request with a method fail with a status. 0 takes that away.
func (b *Bucket) Refuse(method string, status int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.refuses == nil {
		b.refuses = map[string]int{}
	}
	b.refuses[method] = status
}

// Put stores a file.
func (b *Bucket) Put(key, text string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.files[key] = text
}

// Drop deletes a file.
func (b *Bucket) Drop(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.files, key)
}

// Keys returns the names of all files, in order.
func (b *Bucket) Keys() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Sorted(maps.Keys(b.files))
}

// Register stores a target with the bucket for the tenant “default”.
func (b *Bucket) Register(t *testing.T, k *api.Kit, id string) {
	t.Helper()
	sealed, err := k.Keys.Encrypt(BucketKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `INSERT INTO backup_targets (id, tenant_id, name, endpoint, bucket, insecure, skip_tls_verify, access_key, secret_key_enc, updated_at) VALUES ($1, 'default', $1, $2, 'backups', $4, NOT $4, 'key', $3, now())`, id, b.Host, sealed, b.plain); err != nil {
		t.Fatal(err)
	}
}

func (b *Bucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if b.Trouble != nil && b.Trouble(w, r) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if status := b.refuses[r.Method]; status != 0 {
		w.WriteHeader(status)
		return
	}
	if key, ok := strings.CutPrefix(r.URL.Path, "/backups/"); ok && key != "" {
		if r.Method == http.MethodDelete { // also of a file that is not there
			delete(b.files, key)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		text, has := b.files[key]
		if !has {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, text)
		return
	}
	most, err := strconv.Atoi(r.URL.Query().Get("max-keys"))
	if err != nil || most > 1000 {
		most = 1000
	}
	_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	for _, key := range slices.Sorted(maps.Keys(b.files)) {
		if most > 0 && strings.HasPrefix(key, r.URL.Query().Get("prefix")) {
			most--
			_, _ = fmt.Fprintf(w, `<Contents><Key>%s</Key><Size>%d</Size><LastModified>2026-12-24T10:00:00Z</LastModified></Contents>`, html.EscapeString(key), len(b.files[key]))
		}
	}
	_, _ = io.WriteString(w, `</ListBucketResult>`)
}

// Factor gives a user a password and an authenticator, and returns what the user
// types to confirm something.
func Factor(t *testing.T, k *api.Kit, user string) func() map[string]any {
	t.Helper()
	const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	sealed, err := k.Keys.Encrypt(secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `UPDATE users SET password = $2, totp_enabled = true, totp_secret_enc = $3 WHERE id = $1`, user, password.Hash("open sesame"), sealed); err != nil {
		t.Fatal(err)
	}
	return func() map[string]any {
		if _, err := k.DB.Exec(t.Context(), `UPDATE users SET totp_last_used_step = NULL WHERE id = $1`, user); err != nil { // each code works only once
			t.Fatal(err)
		}
		key, _ := base32.StdEncoding.DecodeString(secret)
		mac := hmac.New(sha1.New, key)
		_ = binary.Write(mac, binary.BigEndian, time.Now().Unix()/30)
		sum := mac.Sum(nil)
		code := binary.BigEndian.Uint32(sum[sum[len(sum)-1]&0xf:]) & 0x7fffffff % 1000000
		return map[string]any{"password": "open sesame", "totpCode": fmt.Sprintf("%06d", code)}
	}
}
