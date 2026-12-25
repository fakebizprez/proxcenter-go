package k8stargets

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

const patience = 10 * time.Second

// The codes of Check.
const (
	noAccess    = "auth_failed"
	noBucket    = "not_found"
	wrongRegion = "wrong_region"
	unreachable = "unreachable"
	late        = "timeout"
	badTLS      = "tls"
	blocked     = "blocked"
	badAnswer   = "bad_response"
)

// isService reports whether an endpoint has a name of one word, as the services
// beside ProxCenter have.
func isService(endpoint string) bool {
	host, _, _ := strings.Cut(endpoint, ":")
	_, err := netip.ParseAddr(host)
	return err != nil && !strings.Contains(host, ".")
}

// Check reads one key of the bucket and returns "" when that works, or else why
// not.
func (t *Target) Check(ctx context.Context, guard k8s.Guard) string {
	prefix := t.Folder
	if prefix != "" {
		prefix += "/"
	}
	_, code := t.list(ctx, guard, prefix, 1)
	return code
}

// Object is a file in a bucket.
type Object struct {
	Key      string `xml:"Key"`
	Size     int64  `xml:"Size"`
	Modified string `xml:"LastModified"`
}

// Objects lists the first 1000 files whose key starts with a prefix, or says why
// it cannot, with a code of Check. A tenant may not name a service beside
// ProxCenter.
func (t *Target) Objects(c *api.Call, prefix string) ([]Object, string, error) {
	guard, err := k8s.TenantGuard(c)
	if err != nil {
		return nil, "", err
	}
	if c.Caller.Tenant != "default" && isService(t.Endpoint) {
		return nil, blocked, nil
	}
	body, code := t.list(c.Context(), guard, prefix, 1000)
	if code != "" {
		return nil, code, context.Cause(c.Context())
	}
	var answer struct {
		Contents []Object `xml:"Contents"`
	}
	if xml.Unmarshal(body, &answer) != nil {
		return nil, badAnswer, nil
	}
	return answer.Contents, "", nil
}

const largest = 2 << 20 // bytes of an answer; 1000 keys are about 300 KiB

// list asks for files of the bucket. It follows no redirect.
func (t *Target) list(ctx context.Context, guard k8s.Guard, prefix string, most int) ([]byte, string) {
	query := "list-type=2&max-keys=" + strconv.Itoa(most)
	if prefix != "" {
		query += "&prefix=" + escape(prefix)
	}
	scheme := "https://"
	if t.Insecure {
		scheme = "http://"
	}
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+t.Endpoint+"/"+t.Bucket+"?"+query, nil)
	if err != nil {
		return nil, unreachable
	}
	q.Header.Set("User-Agent", "ProxCenter")
	t.sign(q, time.Now())
	transport := guard.Transport()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: t.SkipVerify, MinVersion: tls.VersionTLS12}
	transport.DisableCompression = true
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: patience, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(q)
	if err != nil {
		return nil, reason(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, largest+1))
	switch s := res.StatusCode; {
	case s == http.StatusUnauthorized, s == http.StatusForbidden:
		return nil, noAccess
	case s == http.StatusNotFound:
		return nil, noBucket
	case s == http.StatusMovedPermanently, s == http.StatusBadRequest:
		return nil, wrongRegion
	case s < 200 || s > 299 || len(body) > largest:
		return nil, badAnswer
	case err != nil:
		return nil, reason(err)
	}
	return body, ""
}

// Try reads a whole file of the bucket and returns how it begins, so that someone
// knows that it can be read before they rely on it. problem is a code of Check, or
// empty.
func (t *Target) Try(ctx context.Context, c *api.Call, key string, start int) (begins []byte, size int64, problem string, err error) {
	guard, err := k8s.TenantGuard(c)
	if err != nil {
		return nil, 0, "", err
	}
	if c.Caller.Tenant != "default" && isService(t.Endpoint) {
		return nil, 0, blocked, nil
	}
	scheme := "https://"
	if t.Insecure {
		scheme = "http://"
	}
	var parts []string
	for part := range strings.SplitSeq(key, "/") {
		parts = append(parts, escape(part))
	}
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+t.Endpoint+"/"+t.Bucket+"/"+strings.Join(parts, "/"), nil)
	if err != nil {
		return nil, 0, unreachable, nil
	}
	q.Header.Set("User-Agent", "ProxCenter")
	t.sign(q, time.Now())
	transport := guard.Transport()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: t.SkipVerify, MinVersion: tls.VersionTLS12}
	transport.DisableCompression = true
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(q)
	if err != nil {
		return nil, 0, reason(err), nil
	}
	defer res.Body.Close()
	switch s := res.StatusCode; {
	case s == http.StatusUnauthorized, s == http.StatusForbidden:
		return nil, 0, noAccess, nil
	case s != http.StatusOK:
		return nil, 0, badAnswer, nil
	}
	begins = make([]byte, start)
	n, err := io.ReadFull(res.Body, begins)
	size = int64(n)
	if err == nil {
		var rest int64
		rest, err = io.Copy(io.Discard, res.Body)
		size += rest
	}
	if errors.Is(err, io.ErrUnexpectedEOF) && res.ContentLength == size || errors.Is(err, io.EOF) { // a short file
		err = nil
	}
	if err != nil || res.ContentLength >= 0 && res.ContentLength != size {
		return nil, 0, badAnswer, nil
	}
	return begins[:n], size, "", nil
}

// reason says why a call failed.
func reason(err error) string {
	var slow net.Error
	var untrusted *tls.CertificateVerificationError
	switch {
	case errors.Is(err, k8s.ErrBlocked):
		return blocked
	case errors.As(err, &untrusted):
		return badTLS
	case errors.As(err, &slow) && slow.Timeout():
		return late
	}
	return unreachable
}

// escape encodes a text the way a signature needs it: everything but letters,
// digits and "-._~".
func escape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

func (t *Target) region() string {
	if t.Region == "" {
		return "us-east-1"
	}
	return t.Region
}

// sign signs a request without a body with version 4 of AWS's signatures. The
// query must be sorted and escaped.
func (t *Target) sign(q *http.Request, at time.Time) {
	digest := func(s string) string { sum := sha256.Sum256([]byte(s)); return hex.EncodeToString(sum[:]) }
	mac := func(key []byte, s string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(s))
		return m.Sum(nil)
	}
	const signed = "host;x-amz-content-sha256;x-amz-date"
	now, nothing := at.UTC().Format("20060102T150405Z"), digest("")
	day := now[:8]
	scope := day + "/" + t.region() + "/s3/aws4_request"
	canonical := strings.Join([]string{q.Method, q.URL.EscapedPath(), q.URL.RawQuery, "host:" + q.Host, "x-amz-content-sha256:" + nothing, "x-amz-date:" + now, "", signed, nothing}, "\n")
	key := []byte("AWS4" + t.Secret)
	for _, part := range []string{day, t.region(), "s3", "aws4_request"} {
		key = mac(key, part)
	}
	signature := hex.EncodeToString(mac(key, strings.Join([]string{"AWS4-HMAC-SHA256", now, scope, digest(canonical)}, "\n")))
	q.Header.Set("X-Amz-Date", now)
	q.Header.Set("X-Amz-Content-Sha256", nothing)
	q.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+t.AccessKey+"/"+scope+", SignedHeaders="+signed+", Signature="+signature)
}
