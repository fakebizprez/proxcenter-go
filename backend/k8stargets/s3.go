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

// guard returns what a call for this target may reach. A target of the provider may
// be anywhere the provider may go, whoever the work is for. allowed is false for the
// name of a service beside ProxCenter, which a tenant may not use.
func (t *Target) guard(c *api.Call) (guard k8s.Guard, allowed bool, err error) {
	if t.provided {
		return k8s.Guard{}, true, nil
	}
	guard, err = k8s.TenantGuard(c)
	return guard, c.Caller.Tenant == "default" || !isService(t.Endpoint), err
}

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
	guard, allowed, err := t.guard(c)
	if err != nil {
		return nil, "", err
	}
	if !allowed {
		return nil, blocked, nil
	}
	files, code := t.files(c.Context(), guard, prefix)
	if code != "" {
		return nil, code, context.Cause(c.Context())
	}
	return files, "", nil
}

// files lists the first 1000 files whose key starts with a prefix. Only a list says
// that there are none: a page to sign in or an error may come with status 200 too.
func (t *Target) files(ctx context.Context, guard k8s.Guard, prefix string) ([]Object, string) {
	body, code := t.list(ctx, guard, prefix, 1000)
	if code != "" {
		return nil, code
	}
	var answer struct {
		XMLName  xml.Name `xml:"ListBucketResult"`
		Contents []Object `xml:"Contents"`
		More     bool     `xml:"IsTruncated"`
	}
	if xml.Unmarshal(body, &answer) != nil || answer.More && len(answer.Contents) == 0 {
		return nil, badAnswer
	}
	return answer.Contents, ""
}

// request makes a signed request for the bucket, or for the file with a key.
func (t *Target) request(ctx context.Context, method, key, query string) (*http.Request, error) {
	address := "https://"
	if t.Insecure {
		address = "http://"
	}
	address += t.Endpoint + "/" + t.Bucket
	if key != "" {
		for part := range strings.SplitSeq(key, "/") {
			address += "/" + escape(part)
		}
	}
	if query != "" {
		address += "?" + query
	}
	q, err := http.NewRequestWithContext(ctx, method, address, nil)
	if err != nil {
		return nil, err
	}
	q.Header.Set("User-Agent", "ProxCenter")
	t.sign(q, time.Now())
	return q, nil
}

// client returns a client that goes only where the guard lets it. It follows no
// redirect. Close its idle connections in the end.
func (t *Target) client(guard k8s.Guard, within time.Duration) *http.Client {
	transport := guard.Transport()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: t.SkipVerify, MinVersion: tls.VersionTLS12}
	transport.DisableCompression = true
	return &http.Client{Transport: transport, Timeout: within, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

const largest = 2 << 20 // bytes of an answer; 1000 keys are about 300 KiB

// list asks for files of the bucket.
func (t *Target) list(ctx context.Context, guard k8s.Guard, prefix string, most int) ([]byte, string) {
	query := "list-type=2&max-keys=" + strconv.Itoa(most)
	if prefix != "" {
		query += "&prefix=" + escape(prefix)
	}
	q, err := t.request(ctx, http.MethodGet, "", query)
	if err != nil {
		return nil, unreachable
	}
	client := t.client(guard, patience)
	defer client.CloseIdleConnections()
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
	guard, allowed, err := t.guard(c)
	if err != nil {
		return nil, 0, "", err
	}
	if !allowed {
		return nil, 0, blocked, nil
	}
	q, err := t.request(ctx, http.MethodGet, key, "")
	if err != nil {
		return nil, 0, unreachable, nil
	}
	client := t.client(guard, 0)
	defer client.CloseIdleConnections()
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
