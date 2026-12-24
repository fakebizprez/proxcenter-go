package nodes

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

func encoded(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestText(t *testing.T) {
	for want, v := range map[string]any{
		"null": nil, "true": true, "1.5": 1.5, "x": "x", "1,,a": []any{1.0, nil, "a"}, "[object Object]": Row{},
	} {
		if got := text(v); got != want {
			t.Errorf("text(%v) = %q, want %q", v, got, want)
		}
	}
	if got := field(nil, "x"); got != "undefined" {
		t.Error(got)
	}
}

func TestPoints(t *testing.T) {
	rrd := make([]Row, 200)
	for i := range rrd {
		rrd[i] = Row{"time": float64(i), "cpu": 2.0, "memused": 1.0, "memtotal": 3.0}
	}
	got := points(append(rrd, Row{"cpu": 1.0}), "hour")
	// The last 140 of the 200, and every second one of those.
	if len(got) != 70 || got[0].TS != 60 || got[1].TS != 62 || got[0].CPU != 100 || got[0].RAM != 33 || got[0].ARC != nil {
		t.Errorf("%d points, first %+v", len(got), got[0])
	}
	if got := points(nil, "x"); encoded(got) != "[]" {
		t.Error(encoded(got))
	}
}

func TestAllowedModels(t *testing.T) {
	models := []any{Row{"name": "host"}, Row{"name": "fast", "custom": 1.0}, Row{"name": "custom-b"}, Row{"name": "custom-b"}, 5.0}
	for name, tt := range map[string]struct {
		vdc  vdc
		mode string
		want []string
	}{
		"all":      {vdc{mode: "unrestricted", models: []string{"host"}}, "unrestricted", nil},
		"unknown":  {vdc{mode: "x"}, "unrestricted", nil},
		"custom":   {vdc{mode: "custom"}, "custom", []string{"custom-b", "custom-fast"}},
		"selected": {vdc{mode: "selected", models: []string{" host ", "host", "a b", "EPYC"}}, "selected", []string{"EPYC", "host"}},
		"none":     {vdc{mode: "selected"}, "selected", []string{}},
	} {
		if mode, got := allowedModels(&tt.vdc, models); mode != tt.mode || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: %s %v", name, mode, got)
		}
	}
}

func TestImageReferences(t *testing.T) {
	for s, want := range map[string][2]bool{ // a repository, an image with its tag
		"nginx":                            {true, false},
		"nginx:1.29":                       {false, true},
		"library/nginx":                    {true, false},
		"registry.example.com:5000/a/b":    {true, false},
		"registry.example.com:5000/a/b:v1": {false, true},
		"Registry/a":                       {true, false},
		"a/B":                              {false, false},
		"-x.com/a":                         {false, false},
		"x.com:/a":                         {false, false},
		"a//b":                             {false, false},
		"nginx:":                           {false, false},
		"nginx:-x":                         {false, false},
		"":                                 {false, false},
		"a;b:c":                            {false, false},
		strings.Repeat("a", 513):           {false, false},
	} {
		if got := [2]bool{repository(s), imageReference(s)}; got != want {
			t.Errorf("%q: %v, want %v", s, got, want)
		}
	}
}

func TestChecksum(t *testing.T) {
	digest := strings.Repeat("Af", 32)
	if form, ok := checksum(digest, "SHA256"); !ok || form.Encode() != "checksum="+strings.ToLower(digest)+"&checksum-algorithm=sha256" {
		t.Error(form, ok)
	}
	if form, ok := checksum(nil, nil); !ok || form != nil {
		t.Error("no checksum is fine")
	}
	for _, bad := range [][2]any{{digest, nil}, {nil, "sha256"}, {digest, "sha512"}, {digest, "md5"}, {strings.Repeat("zz", 32), "sha256"}, {5.0, "sha256"}} {
		if _, ok := checksum(bad[0], bad[1]); ok {
			t.Errorf("%v passes", bad)
		}
	}
}

func TestErrorTexts(t *testing.T) {
	const raw = `PVE 400 /nodes/a/x: {"message":"Parameter verification failed.\n","errors":{"z":"bad\n","a":"worse"}}`
	for _, tt := range [][3]string{ // the raw text, for a deletion, for a scan
		{raw, "z: bad; a: worse", "Parameter verification failed.\n z: bad\n a: worse"},
		{`PVE 500 /x: {"message":"in use at /usr/share/perl5/PVE/A.pm line 5.\n"}`, "in use.", "in use at /usr/share/perl5/PVE/A.pm line 5."},
		{`PVE 500 /x: plain`, "plain", `PVE 500 /x: plain`},
		{`PVE 500 /x: {"data":null}`, `{"data":null}`, `PVE 500 /x: {"data":null}`},
		{"other side closed", "other side closed", "other side closed"},
	} {
		if got := errorText(tt[0]); got != tt[1] {
			t.Errorf("errorText(%q) = %q, want %q", tt[0], got, tt[1])
		}
		if got := scanFailure(tt[0]); got != tt[2] {
			t.Errorf("scanFailure(%q) = %q, want %q", tt[0], got, tt[2])
		}
	}
	if got := withoutSecret("login with pass failed", "pass"); got != "login with *** failed" {
		t.Error(got)
	}
	if got := withoutSecret("ab", "a"); got != "ab" {
		t.Error(got)
	}
}

func TestScanLocks(t *testing.T) {
	l := &scanLocks{until: map[string]time.Time{}}
	if !l.take("a") || l.take("a") || !l.take("b") {
		t.Error("each node has one scan at a time")
	}
	l.free("a")
	l.until["b"] = time.Now().Add(-time.Second)
	if !l.take("a") || !l.take("b") {
		t.Error("a scan that ended or is too old holds nothing")
	}
}

func TestDiskFormats(t *testing.T) {
	for name, tt := range map[string]struct {
		kind     any
		settings Row
		want     string
	}{
		"folder":      {"dir", nil, "raw,qcow2,vmdk raw"},
		"set":         {"nfs", Row{"format": "qcow2"}, "raw,qcow2,vmdk qcow2"},
		"wrong":       {"nfs", Row{"format": "subvol"}, "raw,qcow2,vmdk raw"},
		"volumes":     {"lvm", nil, "raw raw"},
		"with chains": {"lvm", Row{"snapshot-as-volume-chain": 1.0}, "raw,qcow2 qcow2"},
		"other":       {nil, nil, "raw raw"},
	} {
		formats, preferred := diskFormats(tt.kind, tt.settings)
		if got := strings.Join(formats, ",") + " " + preferred; got != tt.want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestSensors(t *testing.T) {
	if got := encoded(sensorsIn("noise\n/sys/class/hwmon/hwmon0/temp1_input:40000")); got != `{"available":false,"reason":"no-sensors"}` {
		t.Error("a chip without a name counts:", got)
	}
	got := sensorsIn("/sys/class/hwmon/hwmon1/name:jc42\r\n/sys/class/hwmon/hwmon1/temp1_input:39950\r\n/sys/class/hwmon/hwmon1/temp2_input:151000\r\n")
	if want := `{"available":true,"byRole":[{"role":"memory","max":40,"count":1}],"hottest":{"id":"hwmon1","chip":"jc42","label":"temp1","celsius":40,"role":"memory"},"readings":[{"id":"hwmon1","chip":"jc42","label":"temp1","celsius":40,"role":"memory"}]}`; encoded(got) != want {
		t.Error(encoded(got))
	}
	if natural("temp10", "temp2") < 0 || natural("a", "a1") > 0 || natural("Core 2", "Core 2") != 0 {
		t.Error("numbers must sort as numbers")
	}
}

// send makes an upload to a server and gives it the parts of a file.
func startUpload(t *testing.T, u *uploads, size int64, h http.Handler) *upload {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	key := uploadKey{progressKey{"ann", "1"}, "c", "n/1", "s"}
	up, err := newUpload(key, `a"b.iso`, "iso", "application/x-iso", size, proxmox.Connection{BaseURL: s.URL + "/", Token: "x@pam!t=s", HideHosts: []string{"pve1"}}, http.DefaultTransport)
	if err != nil {
		t.Fatal(err)
	}
	return up
}

func (u *uploads) give(t *testing.T, up *upload, index int, part string) chan struct{} {
	t.Helper()
	got, written, answer := u.take(up.key, index, int64(len(part)), up)
	if got != up || answer != nil {
		t.Fatalf("part %d is not taken", index)
	}
	if index == 0 {
		go up.send()
	}
	go u.write(up, []byte(part), up.size, written)
	return written
}

func TestUpload(t *testing.T) {
	seen := make(chan string, 1)
	u := newUploads()
	up := startUpload(t, u, 6, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		form, err := multipart.NewReader(r.Body, params["boundary"]).ReadForm(1 << 20)
		if err != nil {
			seen <- err.Error()
			return
		}
		f := form.File["filename"][0]
		file, _ := f.Open()
		content, _ := io.ReadAll(file)
		seen <- strings.Join([]string{r.URL.EscapedPath(), r.Header.Get("Authorization"), form.Value["content"][0], f.Filename, f.Header.Get("Content-Type"), string(content)}, "|")
		_, _ = io.WriteString(w, `{"data":"UPID"}`)
	}))
	<-u.give(t, up, 0, "abc")
	if _, answer := u.expects(up.key, 2); answer == nil {
		t.Error("a part was skipped")
	}
	other := up.key
	other.user = "bob"
	if got, answer := u.expects(other, 1); got != nil || answer == nil {
		t.Error("someone else goes on with the upload")
	}
	<-u.give(t, up, 1, "def")
	_, _ = io.WriteString(up.pipe, up.closing)
	_ = up.pipe.Close()
	<-up.answered
	if got, want := <-seen, "/api2/json/nodes/n%2F1/storage/s/upload|PVEAPIToken=x@pam!t=s|iso|a%22b.iso|application/x-iso|abcdef"; got != want {
		t.Errorf("Proxmox got %s, want %s", got, want)
	}
	if end, err := up.end(); err != nil || end != (progress{Sent: 6, Total: 6, Status: "done"}) {
		t.Error(end, err)
	}
	u.mu.Lock()
	u.cancelled(up)
	u.set(up, progress{Status: "transferring"}, false)
	defer u.mu.Unlock()
	if got := u.progress[up.key.progressKey].Status; got != "cancelled" || len(u.running) != 0 {
		t.Errorf("a late part changes the end to %s", got)
	}
}

func TestUploadRefusedEarly(t *testing.T) {
	u := newUploads()
	up := startUpload(t, u, 100<<20, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"message":"no room on pve1"}`)
	}))
	part, failed := strings.Repeat("x", 1<<20), false
	for i := 0; i < 100 && !failed; i++ {
		<-u.give(t, up, i, part)
		u.mu.Lock()
		failed = up.failed != nil
		u.mu.Unlock()
	}
	if !failed || up.refusal() != "no room on (host)" {
		t.Error("an upload goes on after Proxmox refused it:", up.refusal())
	}
	if _, answer := u.expects(up.key, up.next); answer == nil {
		t.Error("the upload is still there")
	}
}

func TestUploadStopped(t *testing.T) {
	left := make(chan struct{})
	u := newUploads()
	up := startUpload(t, u, 10, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(sha256.New(), r.Body)
		close(left)
	}))
	<-u.give(t, up, 0, "abc")
	u.abandon(up)
	select {
	case <-left:
	case <-time.After(5 * time.Second):
		t.Fatal("the request to Proxmox goes on")
	}
	<-up.answered
	if _, err := up.end(); err == nil || context.Cause(up.request.Context()) == nil {
		t.Error("an upload without its end counts as done")
	}
}
