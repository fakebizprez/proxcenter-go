package harness

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func callPBS(t *testing.T, p *PBS, method, path, authorization, body string) (int, string) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, p.URL+"/api2/json"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	res, err := pbsClient(t).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(raw)
}

func pbsClient(t *testing.T) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // the certificate is the test server's own
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport}
}

// readPBS returns the data of a read that must succeed.
func readPBS(t *testing.T, p *PBS, path string) any {
	t.Helper()
	status, body := callPBS(t, p, "GET", path, "PBSAPIToken="+PBSToken, "")
	if status != http.StatusOK {
		t.Fatalf("GET %s answered %d: %s", path, status, body)
	}
	v, err := decode([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return v.(obj)["data"]
}

func TestPBSAnswersEveryDefault(t *testing.T) {
	p := newPBS(t)
	for call := range pbsAnswers() {
		_, path, _ := strings.Cut(call, " ")
		path, query, _ := strings.Cut(path, "?")
		target := (&url.URL{Path: path, RawQuery: query}).String()
		if readPBS(t, p, target) == nil {
			t.Errorf("%s has no data", call)
		}
	}
}

func TestPBSChecksToken(t *testing.T) {
	p := newPBS(t)
	for name, header := range map[string]string{
		"none":         "",
		"wrong scheme": "PVEAPIToken=" + PBSToken,
		"wrong secret": "PBSAPIToken=root@pam!harness:wrong",
		"no secret":    "PBSAPIToken=root@pam!harness",
		"unknown id":   "PBSAPIToken=nobody@pbs!x:",
		"equals sign":  "PBSAPIToken=" + strings.Replace(PBSToken, ":", "=", 1),
	} {
		if status, body := callPBS(t, p, "GET", "/version", header, ""); status != 401 || body != "authentication failed" {
			t.Errorf("%s: got %d %q", name, status, body)
		}
	}
}

func TestPBSRefusals(t *testing.T) {
	p := newPBS(t)
	for _, test := range []struct {
		method, path string
		status       int
		body         string
	}{
		{"GET", "/nope", 404, "Path '/api2/json/nope' not found."},
		{"DELETE", "/version", 404, "Path '/api2/json/version' not found."},
		{"GET", "/admin/datastore/main/snapshots?ns=tenant-a&max-depth=0", 400, "parameter verification failed - 'max-depth': schema does not allow additional properties."},
		{"GET", "/admin/datastore/main/groups?backup-type=vm", 400, "parameter verification failed - 'backup-type': schema does not allow additional properties."},
		{"GET", "/admin/datastore/main/snapshots?ns=tenant-b", 404, "Path '/api2/json/admin/datastore/main/snapshots' not found."},
	} {
		if status, body := callPBS(t, p, test.method, test.path, "PBSAPIToken="+PBSToken, ""); status != test.status || body != test.body {
			t.Errorf("%s %s: got %d %q", test.method, test.path, status, body)
		}
	}
}

func TestPBSFilters(t *testing.T) {
	p := newPBS(t)
	for path, want := range map[string]int{
		"/admin/datastore/main/snapshots":                                    4,
		"/admin/datastore/main/snapshots?ns=":                                4,
		"/admin/datastore/main/snapshots?ns=tenant-a":                        1,
		"/admin/datastore/main/snapshots?backup-type=vm&backup-id=100":       2,
		"/admin/datastore/main/snapshots?backup-type=ct&backup-id=100":       0,
		"/admin/datastore/main/groups":                                       3,
		"/admin/datastore/main/groups?ns=tenant-a":                           1,
		"/nodes/localhost/tasks":                                             5,
		"/nodes/localhost/tasks?limit=2&start=4":                             1,
		"/nodes/localhost/tasks?limit=2":                                     2,
		"/nodes/localhost/tasks?limit=0":                                     5,
		"/nodes/localhost/tasks?start=9":                                     0,
		"/nodes/localhost/tasks?running=1":                                   1,
		"/nodes/localhost/tasks?errors=1":                                    1,
		"/nodes/localhost/tasks?userfilter=nobody":                           0,
		"/nodes/localhost/tasks?typefilter=verif":                            1,
		"/nodes/localhost/tasks?typefilter=backup,verify,garbage_collection": 0,
		"/nodes/localhost/tasks?since=1765756801":                            4,
		"/nodes/localhost/tasks?until=1765756800":                            1,
	} {
		if rows := readPBS(t, p, path).(list); len(rows) != want {
			t.Errorf("%s: got %d rows, want %d", path, len(rows), want)
		}
	}
}

func TestPBSStatusHidesCountsUnlessAsked(t *testing.T) {
	p := newPBS(t)
	short, full := readPBS(t, p, "/admin/datastore/main/status").(obj), readPBS(t, p, "/admin/datastore/main/status?verbose=true").(obj)
	for _, k := range []string{"counts", "gc-status"} {
		if short[k] != nil || full[k] == nil {
			t.Errorf("%s: got %v without verbose and %v with it", k, short[k], full[k])
		}
	}
}

// The counts in one answer must agree with the lists in another, or a test
// could fail for the stand-in's own reasons.
func TestPBSDataAgrees(t *testing.T) {
	p := newPBS(t)
	groups, snapshots := map[string]int{}, map[string]int{}
	for _, ns := range []string{"", "tenant-a"} {
		query, count := "?ns="+ns, map[any]int{}
		for _, r := range readPBS(t, p, "/admin/datastore/main/snapshots"+query).(list) {
			row := r.(obj)
			snapshots[row["backup-type"].(string)]++
			count[row["backup-type"].(string)+"/"+row["backup-id"].(string)]++
		}
		for _, r := range readPBS(t, p, "/admin/datastore/main/groups"+query).(list) {
			row := r.(obj)
			groups[row["backup-type"].(string)]++
			if id := row["backup-type"].(string) + "/" + row["backup-id"].(string); encode(row["backup-count"]) != encode(count[id]) {
				t.Errorf("group %s in %q counts %v, but %d are listed", id, ns, row["backup-count"], count[id])
			}
		}
	}
	for kind, c := range readPBS(t, p, "/admin/datastore/main/status?verbose=1").(obj)["counts"].(obj) {
		if want := encode(obj{"groups": groups[kind], "snapshots": snapshots[kind]}); encode(c) != want {
			t.Errorf("%s counts are %s, but the lists hold %s", kind, encode(c), want)
		}
	}
}

func TestPBSSetAnswers(t *testing.T) {
	p := newPBS(t)
	p.Answer("GET /admin/datastore", []map[string]any{{"store": "other"}})
	p.Answer("GET /admin/datastore/main/snapshots", []map[string]any{{"backup-type": "vm", "backup-id": "7"}, {"backup-type": "vm", "backup-id": "8"}})
	p.Answer("GET /admin/datastore/main/download-decoded", []byte("raw \x00 bytes"))
	p.Answer("PUT /access/acl", nil)
	if got := encode(readPBS(t, p, "/admin/datastore")); got != `[{"store":"other"}]` {
		t.Error(got)
	}
	if got := readPBS(t, p, "/admin/datastore/main/snapshots?backup-id=7").(list); len(got) != 1 {
		t.Errorf("a typed list was not filtered: %v", got)
	}
	if status, body := callPBS(t, p, "GET", "/admin/datastore/main/download-decoded?file-name=x", "PBSAPIToken="+PBSToken, ""); status != 200 || body != "raw \x00 bytes" {
		t.Errorf("download: got %d %q", status, body)
	}
	if status, body := callPBS(t, p, "PUT", "/access/acl", "PBSAPIToken="+PBSToken, "{}"); status != 200 || body != "{\"data\":null}\n" {
		t.Errorf("empty answer: got %d %q", status, body)
	}
}

// ProxCenter makes a token, then waits until that token can read.
func TestPBSNewTokenWorksUntilDeleted(t *testing.T) {
	p := newPBS(t)
	const path = "/access/users/root@pam/token/vdc-1"
	p.Answer("POST "+path, obj{"tokenid": "root@pam!vdc-1", "value": "s3cret"})
	p.Answer("DELETE "+path, nil)
	want := func(status int) {
		t.Helper()
		if got, _ := callPBS(t, p, "GET", "/version", "PBSAPIToken=root@pam!vdc-1:s3cret", ""); got != status {
			t.Errorf("the new token got %d, want %d", got, status)
		}
	}
	want(401)
	callPBS(t, p, "POST", path, "PBSAPIToken="+PBSToken, "{}")
	want(200)
	callPBS(t, p, "DELETE", path, "PBSAPIToken="+PBSToken, "")
	want(401)
}

func TestPBSLogsCalls(t *testing.T) {
	p := newPBS(t)
	callPBS(t, p, "POST", "/config/prune", "PBSAPIToken="+PBSToken, `{"id":"p1"}`)
	callPBS(t, p, "GET", "/nodes/localhost/tasks?limit=5", "", "")
	calls := p.take()
	if len(calls) != 2 {
		t.Fatalf("got %d calls, want the refused ones too: %v", len(calls), calls)
	}
	for i, want := range []string{
		`{"authorization":"","method":"GET","path":"/api2/json/nodes/localhost/tasks","query":{"limit":["5"]}}`,
		`{"authorization":"PBSAPIToken=` + PBSToken + `","body":"{\"id\":\"p1\"}","method":"POST","path":"/api2/json/config/prune","query":{},"type":"application/json"}`,
	} {
		if calls[i] != want {
			t.Errorf("got  %s\nwant %s", calls[i], want)
		}
	}
	if left := p.take(); len(left) != 0 {
		t.Errorf("calls were left behind: %v", left)
	}
}

func TestPBSFaults(t *testing.T) {
	p := newPBS(t)
	p.Break(Unauthorized)
	if status, _ := callPBS(t, p, "GET", "/version", "PBSAPIToken="+PBSToken, ""); status != 401 {
		t.Errorf("unauthorized: got %d", status)
	}
	client := pbsClient(t)
	for _, f := range []Fault{Down, Slow} {
		p.Break(f)
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		r, err := http.NewRequestWithContext(ctx, "GET", p.URL+"/api2/json/version", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(r)
		if err == nil {
			_ = res.Body.Close()
			t.Errorf("fault %d: got an answer", f)
		}
		if late := ctx.Err() != nil; late != (f == Slow) {
			t.Errorf("fault %d: timed out is %v: %v", f, late, err)
		}
		cancel()
	}
	p.Break(Healthy)
	readPBS(t, p, "/version")
}
