package hypervisors

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEndpointsOf(t *testing.T) {
	endpoints := func(text string) []Endpoint {
		return EndpointsOf((&VSphere{URL: "https://esx.lab:8443/sdk"}).filesIn(text))
	}
	disk := func(url string) string { return "<deviceUrl><url>" + url + "</url><disk>true</disk></deviceUrl>" }
	for text, want := range map[string]string{
		disk("https://*/nfc/a") + disk("https://*/nfc/b"):                                                                       "[esx.lab:8443]",
		disk("https://A.lab/x") + "<deviceUrl><url>https://b/x</url></deviceUrl>":                                               "[a.lab:443]",
		"<deviceUrl><url>http://[fd00::1]/x</url></deviceUrl>":                                                                  "[fd00::1:80]",
		disk("https://a;id/x") + disk("https://$(id)/x") + disk("ftp://a/x") + disk("https://a:99999/x") + disk("https://a'b/"): "[]",
	} {
		if got := fmt.Sprint(endpoints(text)); got != want {
			t.Errorf("%s: %s, want %s", text, got, want)
		}
	}
	many := ""
	for i := range 20 {
		many += disk(fmt.Sprintf("https://h%d/x", i))
	}
	if got := len(endpoints(many)); got != mostEndpoints {
		t.Errorf("%d endpoints", got)
	}
}

// An export that was started must be given up, whatever happens then.
func TestExportIsGivenUp(t *testing.T) {
	leaseWait = time.Millisecond
	defer func() { leaseWait = 2 * time.Second }()
	ctx, cancel := context.WithCancel(t.Context())
	var mu sync.Mutex
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		switch body := string(raw); {
		case strings.Contains(body, "<urn:ExportVm>"):
			calls = append(calls, "export")
			cancel() // the caller leaves while the export starts
			_, _ = io.WriteString(w, `<returnval type="HttpNfcLease">lease-1</returnval>`)
		case strings.Contains(body, "HttpNfcLeaseAbort") && strings.Contains(body, ">lease-1<"):
			calls = append(calls, "abort")
		default:
			calls = append(calls, "other")
		}
	}))
	defer server.Close()
	v := &VSphere{URL: server.URL, remote: newRemote("VMware host", false)}
	if _, err := v.ExportEndpoints(ctx, "vm-1"); err == nil {
		t.Error("the export of a caller who left succeeded")
	}
	if want := []string{"export", "abort"}; !slices.Equal(calls, want) {
		t.Errorf("%v, want %v", calls, want)
	}
}
