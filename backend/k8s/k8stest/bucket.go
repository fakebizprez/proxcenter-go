package k8stest

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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

	mu    sync.Mutex
	files map[string]string
}

// NewBucket starts one.
func NewBucket(t *testing.T) *Bucket {
	b := &Bucket{files: map[string]string{}}
	s := httptest.NewUnstartedServer(b)
	l, err := net.Listen("tcp", net.JoinHostPort(address(t), "0"))
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Listener.Close()
	s.Listener = l
	s.StartTLS()
	t.Cleanup(s.Close)
	b.Host = l.Addr().String()
	return b
}

// Put stores a file.
func (b *Bucket) Put(key, text string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.files[key] = text
}

// Register stores a target with the bucket for the tenant “default”.
func (b *Bucket) Register(t *testing.T, k *api.Kit, id string) {
	t.Helper()
	sealed, err := k.Keys.Encrypt(BucketKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `INSERT INTO backup_targets (id, tenant_id, name, endpoint, bucket, skip_tls_verify, access_key, secret_key_enc, updated_at) VALUES ($1, 'default', $1, $2, 'backups', true, 'key', $3, now())`, id, b.Host, sealed); err != nil {
		t.Fatal(err)
	}
}

func (b *Bucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if key, ok := strings.CutPrefix(r.URL.Path, "/backups/"); ok && key != "" {
		text, has := b.files[key]
		if !has {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, text)
		return
	}
	_, _ = io.WriteString(w, `<ListBucketResult>`)
	for key, text := range b.files {
		if strings.HasPrefix(key, r.URL.Query().Get("prefix")) {
			_, _ = fmt.Fprintf(w, `<Contents><Key>%s</Key><Size>%d</Size><LastModified>2026-12-24T10:00:00Z</LastModified></Contents>`, key, len(text))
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
