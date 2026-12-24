package filerestore

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func TestTarget(t *testing.T) {
	original, custom := destination{Mode: "original"}, destination{Mode: "custom", Path: `C:\back\`}
	for _, test := range []struct {
		to                      destination
		system, kind, item, rel string
		want                    string
	}{
		{original, "linux", "pve", "/root.pxar.didx/etc/hosts", "hosts", "/etc/hosts"},
		{original, "linux", "pve", "/drive-scsi0.img.fidx/part/2/etc/apt", "apt/sources", "/etc/apt/sources"},
		{original, "linux", "pve", "/drive-scsi0.img.fidx/lvm/vg0/root/top", "top", "/top"},
		{original, "linux", "pbs", "/a//./b", "b", "/a/b"},
		{original, windows, "pve", "/drive-scsi0.img.fidx/part/2/Users/x", "x/y", `C:\Users\x\y`},
		{original, windows, "pbs", "/x", "x", `C:\x`},
		{destination{Mode: "original", Drive: "d"}, windows, "pbs", "/a/x", "x", `D:\a\x`},
		{custom, windows, "pbs", "/a/x", "x", `C:\back\x`},
		{destination{Mode: "custom", Path: "/"}, "linux", "pbs", "/a/x", "x", "/x"},
	} {
		if got := test.to.target(test.system, test.kind, test.item, test.rel); got != test.want {
			t.Errorf("%s of %s goes to %s, want %s", test.rel, test.item, got, test.want)
		}
	}
	for item, want := range map[string]bool{
		"/root.pxar.didx": false, "/root.pxar.didx/etc": true, "/x.img.fidx/part/1": false, "/x.img.fidx/part/1/a": true, "/x.img.fidx/lvm/vg/root": false, "/x.img.fidx/lvm/vg/root/a": true, "/etc": false, "/": false,
	} {
		if got := restorable("pve", item); got != want {
			t.Errorf("%s can be restored: %v", item, got)
		}
	}
}

func TestCopyName(t *testing.T) {
	for _, test := range []struct {
		system, path string
		n            int
		want         string
	}{
		{"linux", "/a/b.txt", 0, "/a/R-b.txt"}, {"linux", "/a/b.tar.gz", 2, "/a/R-b.tar-2.gz"}, {"linux", "/a/.profile", 1, "/a/R-.profile-1"}, {"linux", "/a.d/b", 3, "/a.d/R-b-3"}, {windows, `C:\b.txt`, 1, `C:\R-b-1.txt`},
	} {
		if got := copyName(test.system, test.path, "R-", test.n); got != test.want {
			t.Errorf("copy %d of %s is %s, want %s", test.n, test.path, got, test.want)
		}
	}
	for path, want := range map[string]string{`C:\a`: `C:\`, `C:\a\b`: `C:\a`} {
		if got := folderOf(windows, path); got != want {
			t.Errorf("%s is in %s", path, got)
		}
	}
	if got := folderOf("linux", "/a"); got != "/" {
		t.Errorf("/a is in %s", got)
	}
}

func pack(t *testing.T, headers ...tar.Header) []byte {
	t.Helper()
	var out bytes.Buffer
	z, err := zstd.NewWriter(&out)
	if err != nil {
		t.Fatal(err)
	}
	w := tar.NewWriter(z)
	for _, h := range headers {
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(bytes.Repeat([]byte("x"), int(h.Size))); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(w.Close(), z.Close()); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestEntries(t *testing.T) {
	read := func(content []byte) (got []string, err error) {
		from := &download{io.NopCloser(bytes.NewReader(content)), true}
		err = entries(from, item{Path: "/root.pxar.didx/etc"}, func(why, name string) { got = append(got, "skip "+name+": "+why) }, func(e entry) error {
			body, err := io.ReadAll(e.body)
			got = append(got, e.kind+" "+e.path+" "+string(body)+e.link)
			return err
		})
		return got, err
	}
	whole := pack(t, tar.Header{Name: "./etc/", Typeflag: tar.TypeDir}, tar.Header{Name: "etc/empty", Typeflag: tar.TypeReg}, tar.Header{Name: "etc/after", Typeflag: tar.TypeReg, Size: 3},
		tar.Header{Name: "loose", Typeflag: tar.TypeSymlink, Linkname: "../x"}, tar.Header{Name: "etc/null", Typeflag: tar.TypeChar}, tar.Header{Name: "/etc/../../x", Typeflag: tar.TypeReg}, tar.Header{Name: `etc\x`, Typeflag: tar.TypeReg})
	got, err := read(whole)
	want := []string{"directory etc ", "file etc/empty ", "file etc/after xxx", "symlink etc/loose ../x", "skip etc/null: device", "skip /etc/../../x: unsafe name", `skip etc\x: unsafe name`}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("the archive holds %q, %v", got, err)
	}
	if _, err := read([]byte("no archive")); err == nil || err.Error() != "Unknown frame descriptor" {
		t.Errorf("no archive: %v", err)
	}
	big := pack(t, tar.Header{Name: "etc/a", Typeflag: tar.TypeReg, Size: 5 << 20})
	if _, err := read(big[:len(big)-20]); err == nil || !strings.Contains(err.Error(), "truncated") && !strings.Contains(err.Error(), "EOF") {
		t.Errorf("a cut archive: %v", err)
	}
}

// A body that breaks off must never look like the end of a short file.
func TestReadChunk(t *testing.T) {
	broken := io.MultiReader(strings.NewReader("abc"), errorReader{io.ErrUnexpectedEOF})
	if n, err := readChunk(broken, make([]byte, 10)); n != 3 || err == nil || err == io.EOF {
		t.Errorf("a broken body gives %d bytes and %v", n, err)
	}
	if n, err := readChunk(strings.NewReader("abc"), make([]byte, 10)); n != 3 || err != io.EOF {
		t.Errorf("a whole body gives %d bytes and %v", n, err)
	}
}

type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) { return 0, r.err }

func TestStall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		silent, _ := io.Pipe()
		ctx, cancel := context.WithCancelCause(t.Context())
		context.AfterFunc(ctx, func() { _ = silent.CloseWithError(ctx.Err()) }) // as a transport does
		w := &watched{ReadCloser: silent, ctx: ctx, cancel: cancel, stall: 2 * time.Minute, count: func(int) {}}
		time.Sleep(time.Hour) // nobody reads
		if ctx.Err() != nil {
			t.Fatal("a slow guest counts as a silent source")
		}
		if _, err := w.Read(make([]byte, 1)); err == nil || err.Error() != "Backup read stalled: no data received for 120 s" {
			t.Errorf("a silent source: %v", err)
		}
	})
}

func TestJobsWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &jobs{stops: map[string]context.CancelFunc{}}
		if err := l.enter(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		order := make(chan string, 2)
		tired, leave := context.WithCancel(t.Context())
		go func() {
			if l.enter(tired, 1) != nil {
				order <- "gone"
			}
		}()
		synctest.Wait()
		go func() {
			if l.enter(t.Context(), 1) == nil {
				order <- "second"
			}
		}()
		synctest.Wait()
		leave()
		if got := <-order; got != "gone" {
			t.Fatalf("%s came first", got)
		}
		l.leave()
		if got := <-order; got != "second" {
			t.Fatal(got)
		}
		l.leave()
		if l.running != 0 || len(l.waiting) != 0 {
			t.Errorf("%d run and %d wait at the end", l.running, len(l.waiting))
		}
	})
}

func TestSpool(t *testing.T) {
	folder := t.TempDir()
	f, n, err := spool(folder, strings.NewReader("abc"), 3, 0)
	if err != nil || n != 3 {
		t.Fatal(n, err)
	}
	defer f.Close()
	if got, _ := io.ReadAll(f); string(got) != "abc" {
		t.Errorf("kept %q", got)
	}
	if left, _ := os.ReadDir(folder); len(left) != 0 {
		t.Errorf("%v can be seen on the disk", left)
	}
	var full noRoom
	if _, _, err := spool(folder, strings.NewReader("abc"), 1, 1<<62); !errors.As(err, &full) {
		t.Errorf("a file that does not fit: %v", err)
	}
	if _, _, err := spool(folder, strings.NewReader("abc"), -1, 1<<62); !errors.As(err, &full) { // of unknown size
		t.Errorf("a file that does not fit: %v", err)
	}
}

// server stands in for a cluster whose guest 100 reports these addresses, and
// adds the connection c.
func server(t *testing.T, k *api.Kit, addresses ...string) proxmox.Connection {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var found []row
		for _, a := range addresses {
			found = append(found, row{"ip-address": a})
		}
		_ = json.NewEncoder(w).Encode(data{row{"result": []row{{"ip-addresses": found}}}})
	}))
	t.Cleanup(s.Close)
	apitest.Exec(t, k, `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c', 'c', 'pve', 'https://cluster.example.test:8006', '', now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "sshAddress", "updatedAt") VALUES ('h', 'c', 'n', '10.0.0.1', '10.0.0.2', now())`)
	return proxmox.Connection{BaseURL: s.URL, Token: "t", InsecureTLS: true}
}

func TestCheckHost(t *testing.T) {
	k := apitest.New(t)
	conn := server(t, k, "10.1.0.5", "fd00::5", "10.0.0.1", "10.0.0.2", "10.9.0.1", "127.0.0.1", "169.254.1.1", "fe80::1")
	c := apitest.Call(t, k, "")
	a := newArea()
	a.lookup = func(_ context.Context, host string) ([]string, error) {
		if host == "cluster.example.test" {
			return []string{"10.9.0.1"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	g := guest{"c", "n", "qemu", 100}
	for host, want := range map[string]string{
		"10.1.0.5": "10.1.0.5", " ::ffff:10.1.0.5 ": "10.1.0.5", "[FD00:0::5]": "fd00::5",
		"10.0.0.1": "", "::ffff:10.0.0.1": "", "10.0.0.2": "", "10.9.0.1": "", "127.0.0.1": "", "169.254.1.1": "", "fe80::1%eth0": "", "10.1.0.6": "", "web": "", "": "",
	} {
		got, err := a.checkHost(c, conn, g, host)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("host %q: %q, %v", host, got, err)
		}
		var refused *api.Refusal
		if want == "" && (!errors.As(err, &refused) || refused.Status != http.StatusBadRequest || refused.Body.(row)["error"] != notTheGuest) {
			t.Errorf("host %q: %v", host, err)
		}
	}
	var refused *api.Refusal
	if _, err := a.checkHost(c, conn, g, "nope"); !errors.As(err, &refused) || !slices.Contains(refused.Body.(row)["addresses"].([]string), "fd00:0:0:0:0:0:0:5") {
		t.Errorf("the addresses of the guest are not told: %v", err)
	}
	// The name could belong to the address, so nobody may pass while it is not known.
	a.lookup = func(context.Context, string) ([]string, error) { return nil, context.DeadlineExceeded }
	if _, err := a.checkHost(c, conn, g, "10.1.0.5"); !errors.As(err, &refused) || refused.Status != http.StatusServiceUnavailable {
		t.Errorf("without names: %v", err)
	}
}

func TestOpen(t *testing.T) {
	k := apitest.New(t)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if name := r.URL.Query().Get("filepath"); name != encoded("/a") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"message":"not yours"}`)
			return
		}
		_, _ = io.WriteString(w, "content")
	}))
	defer s.Close()
	for _, private := range []bool{false, true} {
		var warned []string
		b := &backup{source: source{Kind: "pve", Storage: "s"}, client: k.Proxmox, node: "n", volume: "s:v", direct: "https://127.0.0.1:1", private: private,
			conn: proxmox.Connection{BaseURL: s.URL, Token: "t", InsecureTLS: true}}
		warn, read := func(text string) { warned = append(warned, text) }, 0
		open := func(path string) (*download, error) {
			return b.open(t.Context(), path, false, time.Minute, func(n int) { read += n }, warn)
		}
		for range 2 {
			d, err := open("/a")
			if err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(d); string(got) != "content" || err != nil || !d.packed {
				t.Errorf("read %q, %v", got, err)
			}
			_ = d.Close()
		}
		if len(warned) != 1 || strings.Contains(warned[0], "127.0.0.1") == private || read != 14 {
			t.Errorf("private %v: warned %q and counted %d bytes", private, warned, read)
		}
		if _, err := open("/b"); err == nil || err.Error() != "Download failed (not yours)" {
			t.Errorf("a refusal: %v", err)
		}
		b.conn.BaseURL = "https://127.0.0.1:1"
		if _, err := open("/a"); err == nil || strings.Contains(err.Error(), "127.0.0.1") == private {
			t.Errorf("private %v: without a server: %v", private, err)
		}
		if _, err := b.list(t.Context(), "/a"); err == nil || strings.Contains(err.Error(), "127.0.0.1") && private {
			t.Errorf("private %v: a list without a server: %v", private, err)
		}
	}
}

// What the connection says when it breaks off names both of its ends.
func TestPrivateFailures(t *testing.T) {
	k := apitest.New(t)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "half")
		w.(http.Flusher).Flush()
		time.Sleep(20 * time.Millisecond)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.(*net.TCPConn).SetLinger(0) // a reset, not an end
		_ = conn.Close()
	}))
	s.Start()
	defer s.Close()
	for _, private := range []bool{false, true} {
		b := &backup{source: source{Kind: "pve", Storage: "s"}, client: k.Proxmox, node: "n", volume: "s:v", private: private, conn: proxmox.Connection{BaseURL: s.URL, Token: "t"}}
		d, err := b.open(t.Context(), "/a", false, time.Minute, func(int) {}, func(string) {})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(d); err == nil || strings.Contains(err.Error(), "127.0.0.1") == private {
			t.Errorf("private %v: a download that breaks off: %v", private, err)
		}
		_ = d.Close()
		// The certificate of a server can name it as well.
		wrong := httptest.NewTLSServer(http.NotFoundHandler())
		b.conn.BaseURL = strings.Replace(wrong.URL, "127.0.0.1", "localhost", 1)
		if _, err := b.open(t.Context(), "/a", false, time.Minute, func(int) {}, func(string) {}); err == nil || strings.Contains(err.Error(), "certificate") == private {
			t.Errorf("private %v: a certificate nobody knows: %v", private, err)
		}
		wrong.Close()

		gone := machine{k.Proxmox, proxmox.Connection{BaseURL: "https://127.0.0.1:1", Token: "t", InsecureTLS: true}, guest{"c", "n", "qemu", 1}, private}
		var ends stop
		if _, err := testAgent(t.Context(), gone); !errors.As(err, &ends) || strings.Contains(err.Error(), "127.0.0.1") == private {
			t.Errorf("private %v: an agent behind a cluster that is down: %v", private, err)
		}
	}
}

// tenantStage has a tenant a with the pool "mine" of the connection c, where
// the guest 100 is in that pool and 101 is not.
func tenantStage(t *testing.T) *api.Kit {
	k := apitest.New(t)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(data{[]row{{"type": "qemu", "vmid": 100, "node": "n", "pool": "mine"}, {"type": "qemu", "vmid": 101, "node": "n", "pool": "theirs"}, {"type": "qemu", "vmid": 102, "node": "n"}}})
	}))
	t.Cleanup(s.Close)
	token, err := k.Keys.Encrypt("root@pam!t=secret")
	if err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('c', 'c', 'pve', '`+s.URL+`', true, '`+token+`', now()), ('d', 'd', 'pve', '`+s.URL+`', true, '`+token+`', now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('a', 'a', 'A', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v', 'a', 'c', 'V', 'v', 'mine')`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('vn', 'v', 'n')`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('a', 'root', 'role_super_admin', 'global', 'a', now())`)
	return k
}

func TestTenantGuests(t *testing.T) {
	k := tenantStage(t)
	for _, test := range []struct {
		tenant, connection string
		vmid               int
		status             int // 0 when allowed
	}{{"a", "c", 100, 0}, {"a", "c", 101, 404}, {"a", "c", 102, 404}, {"a", "c", 999, 404}, {"a", "d", 100, 404}, {"default", "c", 101, 0}} {
		c := apitest.Call(t, k, "")
		c.Caller.Tenant = test.tenant
		_, err := openGuest(c, guest{test.connection, "n", "qemu", test.vmid})
		var own *api.Refusal
		var scope *tenant.Refusal
		status := 0
		switch {
		case errors.As(err, &own):
			status = own.Status
		case errors.As(err, &scope):
			status = scope.Status
		case err != nil:
			status = 500
		}
		if status != test.status {
			t.Errorf("%+v: %d, %v", test, status, err)
		}
	}
}

// A grant on one guest must not show the jobs of its neighbors, in the list as
// little as one by one.
func TestJobsOfNeighbors(t *testing.T) {
	k, a := tenantStage(t), newArea()
	apitest.Exec(t, k, `INSERT INTO guest_file_restore_jobs (id, tenant_id, connection_id, node, vmid, guest_type, source, items, method, destination, conflict, status, created_at, updated_at)
			VALUES ('one', 'default', 'c', 'n', 101, 'qemu', '{}', '[]', 'ssh', '{}', 'keep', 'completed', now() AT TIME ZONE 'utc', now() AT TIME ZONE 'utc')`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('u', 'u@example.test', 'user', now(), now())`,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('backup.view', 'backup.view', 'backup') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('viewer', 'Viewer', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'viewer', id FROM rbac_permissions WHERE name = 'backup.view'`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('u', 'u', 'viewer', 'vm', 'c:n:qemu:100', 'default', now())`)
	for _, test := range []struct {
		grant string
		shown bool
	}{{"", false}, {`UPDATE rbac_user_roles SET scope_type = 'connection', scope_target = 'd' WHERE id = 'u'`, false}, {`UPDATE rbac_user_roles SET scope_target = 'c' WHERE id = 'u'`, true}} {
		if test.grant != "" {
			apitest.Exec(t, k, test.grant)
		}
		one, all := apitest.Call(t, k, "", "id", "one"), apitest.Call(t, k, "")
		one.Caller.UserID, all.Caller.UserID = "u", "u"
		if err := a.list(all); err != nil {
			t.Fatal(err)
		}
		listed := strings.Contains(all.W.(*httptest.ResponseRecorder).Body.String(), `"one"`)
		if read := a.read(one) == nil; listed != test.shown || read != test.shown {
			t.Errorf("%q: listed %v, read %v", test.grant, listed, read)
		}
	}
}

// Names in an archive and the output of a guest can hold any bytes.
func TestSaveOddText(t *testing.T) {
	k := tenantStage(t)
	apitest.Exec(t, k, `INSERT INTO guest_file_restore_jobs (id, tenant_id, connection_id, node, vmid, guest_type, source, items, method, destination, conflict, status, created_at, updated_at)
			VALUES ('one', 'default', 'c', 'n', 101, 'qemu', '{}', '[]', 'ssh', '{}', 'keep', 'queued', now(), now())`)
	j := &job{Kit: k, id: "one", progress: progress{status: "running"}, log: []line{}}
	j.at("/caf\xe9")
	j.note("warn", "a\x00b\xff")
	j.save("")
	r, err := find(t.Context(), k, "default", "one")
	if err != nil || r.Status != "running" || r.Current == nil || *r.Current != "/caf\uFFFD" || !strings.Contains(string(r.Log), "ab\uFFFD") {
		t.Errorf("stored %+v, %v", r, err)
	}
}

func TestDots(t *testing.T) {
	k := tenantStage(t)
	for _, src := range []source{{Kind: "pve", Connection: "c", Storage: "..", Volume: "v"}, {Kind: "pbs", Server: "p", Datastore: ".."}} {
		var refused *api.Refusal
		if _, err := openSource(apitest.Call(t, k, ""), src); !errors.As(err, &refused) || refused.Status != http.StatusBadRequest {
			t.Errorf("%+v: %v", src, err)
		}
	}
}

// Node hangs on an empty file, so no recording has one.
func TestAgentWrites(t *testing.T) {
	k := apitest.New(t)
	written := map[string]int{}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := row{"exited": 1, "exitcode": 0, "out-data": stagingRoot + "/job-12345678"}
		var sent struct {
			File    string `json:"file"`
			Content []byte `json:"content"`
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/exec"):
			answer = row{"pid": 1}
		case strings.HasSuffix(r.URL.Path, "/file-write"):
			if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
				t.Error(err)
			}
			written[sent.File] = len(sent.Content)
		}
		_ = json.NewEncoder(w).Encode(data{answer})
	}))
	defer s.Close()
	w := &overAgent{machine: machine{k.Proxmox, proxmox.Connection{BaseURL: s.URL, Token: "t", InsecureTLS: true}, guest{"c", "n", "qemu", 1}, false},
		info: systemInfo{system: "linux"}, most: 100_000, parallel: 1, note: func(string) {}, made: map[string]bool{}}
	done := 0
	write := func(size int) error {
		return w.write(t.Context(), "/x", bytes.NewReader(make([]byte, size)), meta{}, false, func(n int) { done += n })
	}
	for _, size := range []int{0, agentChunk, agentChunk + 1} {
		if err := write(size); err != nil {
			t.Fatal(err)
		}
	}
	staging := stagingRoot + "/job-12345678/"
	if want := map[string]int{staging + "1.file": 0, staging + "2.file": agentChunk, staging + "3.00000000": agentChunk, staging + "3.00000001": 1}; !maps.Equal(written, want) || done != 2*agentChunk+1 {
		t.Errorf("wrote %v, %d bytes", written, done)
	}
	var ends stop
	if err := write(agentChunk); !errors.As(err, &ends) {
		t.Errorf("more than the agent may write: %v", err)
	}
}

func TestTidy(t *testing.T) {
	k, a := apitest.New(t), newArea()
	add := func(id, status, age string) {
		apitest.Exec(t, k, `INSERT INTO guest_file_restore_jobs (id, connection_id, node, vmid, guest_type, source, items, method, destination, conflict, status, created_at, updated_at)
			VALUES ('`+id+`', 'c', 'n', 1, 'qemu', '{}', '[]', 'ssh', '{}', 'keep', '`+status+`', now() AT TIME ZONE 'utc' - interval '`+age+`', now() AT TIME ZONE 'utc' - interval '`+age+`')`)
	}
	add("old", "completed", "31 days")
	add("kept", "completed", "29 days")
	add("cut", "running", "3 minutes")
	add("waits", "queued", "3 minutes")
	add("fresh", "running", "1 minute")
	a.jobs.add("waits", func() {})
	if err := a.tidy(t.Context(), k); err != nil {
		t.Fatal(err)
	}
	rows, err := k.DB.Query(t.Context(), `SELECT id || ' ' || status || ' ' || coalesce(error, '') || ' ' || (completed_at IS NOT NULL) || ' ' || jsonb_array_length(log) FROM guest_file_restore_jobs ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		got = append(got, s)
	}
	want := []string{"cut failed " + interrupted + " true 1", "fresh running  false 0", "kept completed  false 0", "waits queued  false 0"}
	if !slices.Equal(got, want) {
		t.Errorf("left %q", got)
	}
}

// What a tenant learns from a failed connection must not tell which ports are open.
func TestFailures(t *testing.T) {
	for text, want := range map[string]struct {
		class  string
		opaque bool
	}{
		"SSH connection failed: connect ECONNREFUSED 10.0.0.1:22":                         {"unreachable", true},
		"SSH connection failed: Timed out while waiting for handshake":                    {"timeout", true},
		"SSH connection failed: Connection lost before handshake":                         {"unreachable", true},
		"SSH connection failed: something else":                                           {"error", true},
		"SSH connection failed: All configured authentication methods failed":             {"auth_failed", false},
		"SSH host key does not match the fingerprint confirmed in the dialog (presented)": {"host_key", false},
		"Unsupported guest OS over SSH: neither":                                          {"unsupported_os", false},
	} {
		if class, _ := sshFailure(errors.New(text)); class != want.class || tellsOfPorts(class) != want.opaque {
			t.Errorf("%s: %s", text, class)
		}
	}
}
