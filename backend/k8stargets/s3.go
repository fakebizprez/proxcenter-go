package k8stargets

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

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
// not. It follows no redirect.
func (t *Target) Check(ctx context.Context, guard k8s.Guard) string {
	query := "list-type=2&max-keys=1"
	if t.Folder != "" {
		query += "&prefix=" + escape(t.Folder+"/")
	}
	scheme := "https://"
	if t.Insecure {
		scheme = "http://"
	}
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+t.Endpoint+"/"+t.Bucket+"?"+query, nil)
	if err != nil {
		return unreachable
	}
	q.Header.Set("User-Agent", "ProxCenter")
	t.sign(q, time.Now())
	transport := guard.Transport()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: t.SkipVerify, MinVersion: tls.VersionTLS12}
	transport.DisableCompression = true
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: patience, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(q)
	var slow net.Error
	var untrusted *tls.CertificateVerificationError
	switch {
	case errors.Is(err, k8s.ErrBlocked):
		return blocked
	case errors.As(err, &untrusted):
		return badTLS
	case errors.As(err, &slow) && slow.Timeout():
		return late
	case err != nil:
		return unreachable
	}
	_, _ = io.CopyN(io.Discard, res.Body, 64<<10)
	_ = res.Body.Close()
	switch s := res.StatusCode; {
	case s >= 200 && s < 300:
		return ""
	case s == http.StatusUnauthorized, s == http.StatusForbidden:
		return noAccess
	case s == http.StatusNotFound:
		return noBucket
	case s == http.StatusMovedPermanently, s == http.StatusBadRequest:
		return wrongRegion
	}
	return badAnswer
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
