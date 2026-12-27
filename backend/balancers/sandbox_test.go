package balancers

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/filerestore"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// TestMain also plays socat, for a computer that does not have it.
func TestMain(m *testing.M) {
	if to := os.Getenv("PXC_TEST_SOCAT"); to != "" {
		conn, err := net.Dial("unix", strings.TrimPrefix(to, "UNIX-CONNECT:"))
		if err != nil {
			os.Exit(1)
		}
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		_, _ = io.WriteString(conn, line)
		_, _ = io.Copy(os.Stdout, conn)
		os.Exit(0)
	}
	marked.Every, pause = 2*time.Millisecond, 2*time.Millisecond
	settling, walls.Settling, publicips.Settling, publicips.Taking = time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond
	os.Exit(m.Run())
}

// inside is what a machine has besides the programs of this computer. systemctl knows the
// two services and starts them as systemd does.
var inside = map[string]string{
	"opt/bin/socat": `#!/bin/sh
for a in "$@"; do to="$a"; done
PXC_TEST_SOCAT="$to" exec /self
`,
	"opt/bin/systemctl": `#!/bin/sh
exec 9>&- # a service has nothing of who asked for it
echo "$*" >> /run/systemctl.log
case "$*" in
"reload-or-restart haproxy")
	if [ -e /run/haproxy.pid ] && kill -0 "$(cat /run/haproxy.pid)" 2>/dev/null; then
		haproxy -c -q -f /etc/haproxy/haproxy.cfg || exit 1
		kill -USR2 "$(cat /run/haproxy.pid)"
	else
		haproxy -W -D -f /etc/haproxy/haproxy.cfg -p /run/haproxy.pid >> /run/haproxy.log 2>&1
	fi ;;
"reload-or-restart keepalived") [ ! -e /run/no-keepalived ] || exit 1; touch /run/keepalived ;;
"-q is-active keepalived") [ -e /run/keepalived ] ;;
"-q disable --now keepalived") rm -f /run/keepalived ;;
"-q enable --now keepalived") [ ! -e /run/no-keepalived ] || exit 1; touch /run/keepalived ;;
"is-active keepalived") if [ -e /run/keepalived ]; then echo active; else echo inactive; exit 3; fi ;;
esac
`,
	// The real one asks for programs that belong to root, and root is somebody else in
	// here. TestRealPrograms and TestRealPair ask it.
	"opt/bin/keepalived": `#!/bin/sh
grep -q nonsense "$3" && { echo "Unknown keyword 'nonsense'" >&2; exit 5; }
grep -q "interface pxca" "$3" && { ip link show pxca >/dev/null && ip link show pxcb >/dev/null || exit 5; }
exit 0
`,
	"opt/bin/cloud-init":                             "#!/bin/sh\n[ \"$1\" = status ] && cat /run/cloud-init || echo \"$*\" >> /run/cloud-init.log\n",
	"opt/bin/dpkg":                                   "#!/bin/sh\n! grep -q \"^$2$\" /run/missing\n",
	"opt/bin/dpkg-query":                             "#!/bin/sh\nprintf 'haproxy 2.8.30\\nkeepalived 2.2.8\\n'\n",
	"run/cloud-init":                                 "status: running\n",
	"run/missing":                                    "",
	"etc/os-release":                                 "VERSION_ID=\"24.04\"\n",
	"etc/passwd":                                     "root:x:0:0:root:/root:/bin/sh\nhaproxy:x:0:0::/var/lib/haproxy:/usr/sbin/nologin\nubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n",
	"etc/group":                                      "root:x:0:\nhaproxy:x:0:\n",
	"etc/shadow":                                     "root:$6$abc$def:19000:0:99999:7:::\nhaproxy:!:19000::::::\nubuntu::19000:0:99999:7:::\n",
	"root/.ssh/authorized_keys":                      "ssh-ed25519 AAAA somebody\n",
	"home/ubuntu/.ssh/authorized_keys":               "ssh-ed25519 AAAA somebody\n",
	"etc/ssh/ssh_host_ed25519_key":                   "key\n",
	"etc/ssh/sshd_config":                            "\n",
	"etc/cloud/cloud.cfg.d/readme":                   "\n",
	"etc/apt/apt.conf.d/90cloud-init-aptproxy":       "Acquire::http::Proxy \"http://proxy.example.test:3128\";\n",
	"etc/netplan/50-cloud-init.yaml":                 "\n",
	"var/lib/apt/lists/archive.ubuntu.com_InRelease": "\n",
	"etc/haproxy/haproxy.cfg":                        "global\n    description somebody else\n",
	"etc/keepalived/readme":                          "\n",
	"etc/systemd/system/readme":                      "\n",
	"etc/sysctl.d/readme":                            "\n",
	"run/haproxy/readme":                             "\n",
	"var/lib/haproxy/readme":                         "\n",
	"tmp/readme":                                     "\n",
}

// sandboxed runs the test that calls it once more in a sandbox, and reports whether this is
// the run inside. The sandbox has a network and processes of its own. Of this computer it
// has only /usr, and cannot change it: our scripts work as root and change accounts.
func sandboxed(t *testing.T) bool {
	t.Helper()
	if os.Getenv("PXC_TEST_INSIDE") == t.Name() {
		return true
	}
	for _, name := range []string{"haproxy", "keepalived", "ip"} {
		program(t, name)
	}
	unshare := program(t, "unshare")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for name, text := range inside {
		file := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const enter = `r="$1"; self="$2"; shift 2
no() { echo "no sandbox: $1"; exit 77; }
mount --bind "$r" "$r" && cd "$r" && mkdir -p usr proc sys dev etc/alternatives || no root
mount --rbind /usr usr && mount -o remount,bind,ro usr || no usr
for l in bin sbin lib lib64; do [ ! -L "/$l" ] || ln -s "usr/$l" "$l"; done
ln -s ../run var/run
mount --bind /etc/alternatives etc/alternatives && mount -o remount,bind,ro etc/alternatives || no alternatives
mount -t proc proc proc || no proc
mount -t sysfs sysfs sys 2>/dev/null || mount --rbind /sys sys || no sys
for d in null zero random urandom; do touch "dev/$d" && mount --bind "/dev/$d" "dev/$d" || no dev; done
touch self && mount --bind "$self" self || no self
ip link set lo up || no lo
exec chroot . /usr/bin/env PATH=/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin TMPDIR=/tmp HOME=/root /self "$@"`
	arguments := []string{"--net", "--mount", "--pid", "--fork", "--kill-child"}
	if os.Geteuid() != 0 {
		arguments = append(arguments, "--user", "--map-root-user")
	}
	arguments = append(arguments, "sh", "-c", enter, "sh", root, self, "-test.run=^"+t.Name()+"$", "-test.v="+fmt.Sprint(testing.Verbose()))
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, unshare, arguments...)
	c.Env = append(os.Environ(), "PXC_TEST_INSIDE="+t.Name())
	out, err := c.CombinedOutput()
	if strings.HasPrefix(string(out), "unshare: ") || strings.Contains(string(out), "no sandbox: ") {
		t.Skipf("no sandbox here: %s", out)
	}
	if err != nil {
		log, _ := os.ReadFile(filepath.Join(root, "run/haproxy.log"))
		t.Errorf("%v\n%s\n%s", err, out, log)
	} else if testing.Verbose() {
		t.Logf("%s", out)
	}
	return false
}

// direct does what a guest agent does, on this computer.
type direct struct{}

func (direct) Run(ctx context.Context, command []string, input string, within time.Duration) (filerestore.Ran, error) {
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	c := exec.CommandContext(ctx, command[0], command[1:]...)
	var out, why strings.Builder
	c.Stdin, c.Stdout, c.Stderr = strings.NewReader(input), &out, &why
	err := c.Run()
	ran := filerestore.Ran{Out: out.String(), Err: why.String()}
	if ended := (*exec.ExitError)(nil); errors.As(err, &ended) {
		ran.Code, err = ended.ExitCode(), nil
	}
	return ran, err
}

func (direct) Put(_ context.Context, file string, content []byte, mode uint32) error {
	return os.WriteFile(file, content, os.FileMode(mode))
}

// answering is a target that answers with its name and the headers it got.
func answering(t *testing.T, address, name string) *httptest.Server {
	t.Helper()
	l, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "%s %v", name, r.Header)
	}))
	s.Listener = l
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// behaves is what a machine does with files that are right and wrong, whether it is the
// stand-in of harness/lab or the real HAProxy. keeps lets HAProxy fail at a listener on the
// port 91 of the public address, or not any more.
func behaves(t *testing.T, b box, s setup, all []certificate, keeps func(bool)) {
	t.Helper()
	ctx := t.Context()
	build := func(s setup) (text, sum string) {
		t.Helper()
		text, sum, err := s.haproxy()
		if err != nil {
			t.Fatal(err)
		}
		return text, sum
	}
	text, sum := build(s)
	is := func(when, text, sum string) {
		t.Helper()
		got, err := b.look(ctx, s.Public)
		if err != nil || got.Runs != sum || got.File != sumOf(text) {
			t.Errorf("%s: %+v, %v", when, got, err)
		}
	}
	if err := b.apply(ctx, text, sum, all...); err != nil {
		t.Fatal(err)
	}
	is("a file", text, sum)
	if err := b.apply(ctx, text, sum); err != nil {
		t.Fatal(err)
	}
	is("the same file again", text, sum)
	if err := b.apply(ctx, text+"    nonsense\n", sum); !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "nonsense") {
		t.Errorf("nonsense: %v", err)
	}
	is("nonsense", text, sum)
	if err := b.apply(ctx, text, sum, certificate{all[0].Sum, []byte("something else")}); err == nil {
		t.Error("a certificate with other content is taken")
	}

	more := s
	last := tcpListener()
	last.ID, last.Port, last.Targets = "11111111-2222-3333-4444-555555555505", 91, nil
	more.Listeners = append(slices.Clone(s.Listeners), last)
	text2, sum2 := build(more)
	keeps(true)
	if err := b.apply(ctx, text2, sum2); !errors.Is(err, errKept) {
		t.Errorf("a file that HAProxy cannot do: %v", err)
	}
	is("a file that HAProxy cannot do", text, sum)
	keeps(false)
	if err := b.apply(ctx, text2, sum2); err != nil {
		t.Errorf("the same file later: %v", err)
	}
	is("the same file later", text2, sum2)

	if err := b.Put(ctx, secretFolder+"/"+sumOf("nobody needs it")+".pem", []byte("nobody needs it"), 0o600); err != nil {
		t.Fatal(err)
	}
	var sums []string
	want := map[string]bool{}
	for _, c := range all {
		sums = append(sums, c.Sum)
		want[c.Sum] = true
	}
	if err := b.tidy(ctx, sums...); err != nil {
		t.Fatal(err)
	}
	if got, err := b.look(ctx, s.Public); err != nil || !maps.Equal(got.Certificates, want) {
		t.Errorf("after tidying: %v, %v", got.Certificates, err)
	}

	for _, file := range []string{"one", "two", "two"} {
		if err := b.alive(ctx, file); err != nil {
			t.Errorf("%s for keepalived: %v", file, err)
		}
	}
	if err := b.alive(ctx, "nonsense"); !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "nonsense") {
		t.Errorf("nonsense for keepalived: %v", err)
	}
	if got, err := b.look(ctx, s.Public); err != nil || got.Alive != sumOf("two") || !got.AliveRuns {
		t.Errorf("keepalived: %+v, %v", got, err)
	}
	for _, step := range []struct {
		what string
		do   func(context.Context) error
		runs bool
	}{{"it gives the address away", b.rest, false}, {"and once more", b.rest, false}, {"it takes part again", b.rise, true}, {"and once more", b.rise, true}} {
		if err := step.do(ctx); err != nil {
			t.Errorf("%s: %v", step.what, err)
		}
		if got, err := b.look(ctx, s.Public); err != nil || got.AliveRuns != step.runs || got.Alive != sumOf("two") || got.Runs != sum2 {
			t.Errorf("%s: %+v, %v", step.what, got, err)
		}
	}
}

// The scripts do in a machine with the real HAProxy what they should.
func TestRealMachine(t *testing.T) {
	if !sandboxed(t) {
		return
	}
	ctx := t.Context()
	b := box{direct{}}
	fail := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	fail(b.prepare(ctx))
	fail(b.prepare(ctx))
	if about, err := os.Stat(secretFolder); err != nil || about.Mode().Perm() != 0o700 {
		t.Errorf("the folder for secrets: %v, %v", about, err)
	}
	if raw, _ := os.ReadFile("/proc/sys/net/ipv4/ip_nonlocal_bind"); string(raw) != "1\n" {
		t.Errorf("ip_nonlocal_bind is %q", raw)
	}
	cards, err := b.cards(ctx)
	if err != nil || cards["00:00:00:00:00:00"] != "lo" {
		t.Errorf("the cards: %v, %v", cards, err)
	}

	first := answering(t, "127.0.0.51:8080", "first")
	answering(t, "127.0.0.52:8080", "second")
	answering(t, "127.0.0.53:8080", "third")
	web := httpListener()
	web.Check.Every, web.Check.Fall, web.Check.Rise = 2, 1, 10
	web.Targets = []target{{ID: 1, Address: ip("127.0.0.51"), Port: 8080, Weight: 1}, {ID: 2, Address: ip("127.0.0.52"), Port: 8080, Weight: 1}}
	secure := httpsListener()
	secure.Targets = web.Targets[1:]
	few := tcpListener()
	few.ID, few.Port, few.ProxyProtocol, few.Sources, few.Method, few.Targets = two, 90, false, []netip.Prefix{net4("127.0.0.9/32")}, bySource, web.Targets[1:]
	redirect := httpListener()
	redirect.ID, redirect.Port, redirect.Redirect, redirect.Targets = "11111111-2222-3333-4444-555555555504", 8000, true, nil
	pems, sums := []certificate{}, map[string]string{}
	for _, id := range []string{one, two} {
		file := selfMade(t, id[len(id)-2:]+".example.test")
		sums[id] = sumOf(string(file))
		pems = append(pems, certificate{sums[id], file})
	}
	build := func(all ...listener) (string, string) {
		t.Helper()
		s := setup{Public: ip("127.0.0.20"), Network: net4("127.0.0.0/8"), Size: "small", Listeners: all, Certificates: sums}
		text, sum, err := s.haproxy()
		fail(err)
		return text, sum
	}
	from := func(source string) *http.Client {
		dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}, Timeout: 5 * time.Second}
		return &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, "127.0.0.20"+address[strings.LastIndex(address, ":"):])
			}, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	}
	get := func(source, url string, headers ...string) (string, *http.Response, error) {
		r, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		fail(err)
		for i := 0; i < len(headers); i += 2 {
			r.Header[headers[i]] = []string{headers[i+1]}
		}
		resp, err := from(source).Do(r)
		if err != nil {
			return "", nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return string(body), resp, err
	}
	look := func() sight {
		t.Helper()
		s, err := b.look(ctx, ip("127.0.0.20"))
		fail(err)
		return s
	}

	text, sum := build(web, secure, few, redirect)
	fail(b.apply(ctx, text, sum, pems...))
	if s := look(); s.Runs != sum || s.File != sumOf(text) || s.Alive != "" || s.AliveRuns || s.Holds || len(s.Certificates) != 2 || !s.Certificates[sums[one]] {
		t.Errorf("after the first file: %+v", s)
	}
	for i, want := range []string{"first ", "second "} {
		body, _, err := get("127.0.0.7", "http://www.example.test/", "X-Forwarded-For", "192.0.2.66", "X_Forwarded_For", "192.0.2.67", "Forwarded", "for=192.0.2.68", "X-Real-Ip", "192.0.2.69", "X-Forwarded-Proto", "https")
		if err != nil || !strings.HasPrefix(body, want) || !strings.Contains(body, "X-Forwarded-For:[127.0.0.7]") || !strings.Contains(body, "X-Forwarded-Proto:[http]") || strings.Contains(body, "192.0.2.") {
			t.Errorf("request %d: %s, %v", i, body, err)
		}
	}
	for name, want := range map[string]string{"01.example.test": "01.example.test", "02.example.test": "02.example.test", "other.example.test": "01.example.test"} {
		body, resp, err := get("127.0.0.7", "https://"+name+"/")
		if err != nil || !strings.Contains(body, "X-Forwarded-Proto:[https]") || resp.TLS.PeerCertificates[0].Subject.CommonName != want {
			t.Errorf("%s: %s, %v", name, body, err)
		}
	}
	if _, err := tls.Dial("tcp", "127.0.0.20:443", &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}); err == nil {
		t.Error("TLS 1.1 is taken")
	}
	if body, _, err := get("127.0.0.9", "http://x:90/"); err != nil || !strings.HasPrefix(body, "second ") {
		t.Errorf("who may come in: %s, %v", body, err)
	}
	if body, _, err := get("127.0.0.8", "http://x:90/"); err == nil {
		t.Errorf("who may not come in gets %s", body)
	}
	if _, resp, err := get("127.0.0.8", "http://www.example.test:8000/a?b=c"); err != nil || resp.StatusCode != 307 || resp.Header.Get("Location") != "https://www.example.test/a?b=c" {
		t.Errorf("to HTTPS: %v, %v", resp, err)
	}

	// A connection that is open goes on while a new file comes. What is known of the
	// targets stays, and one that got another address is asked there.
	open, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.9")}}).DialContext(ctx, "tcp", "127.0.0.20:90")
	fail(err)
	defer open.Close()
	first.Close()
	for end := time.Now().Add(20 * time.Second); look().Targets[web.ID][1].State != "down"; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the target that is off: %+v", look().Targets)
		}
	}
	if c := look().Targets[web.ID][1]; c.Why != "refuses the connection" {
		t.Errorf("the target that is off: %+v", c)
	}
	moved := web
	moved.Targets = []target{web.Targets[0], {ID: 2, Address: ip("127.0.0.53"), Port: 8080, Weight: 7}}
	text2, sum2 := build(secure, moved, few)
	fail(b.apply(ctx, text2, sum2))
	s := look()
	if s.Runs != sum2 || s.Targets[web.ID][1].State != "down" {
		t.Errorf("after the change: %+v", s)
	}
	for range 3 {
		if body, _, err := get("127.0.0.7", "http://www.example.test/"); err != nil || !strings.HasPrefix(body, "third ") {
			t.Errorf("after the change: %s, %v", body, err)
		}
	}
	_, _ = io.WriteString(open, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if raw, err := io.ReadAll(open); err != nil || !strings.Contains(string(raw), "second ") {
		t.Errorf("the open connection: %s, %v", raw, err)
	}

	var other *httptest.Server
	behaves(t, b, setup{Public: ip("127.0.0.20"), Network: net4("127.0.0.0/8"), Size: "small", Listeners: []listener{secure, moved, few}, Certificates: sums}, pems, func(on bool) {
		if on { // somebody else has the port
			other = answering(t, "127.0.0.20:91", "somebody else")
		} else {
			other.Close()
		}
	})
	if body, _, err := get("127.0.0.7", "http://www.example.test/"); err != nil || !strings.HasPrefix(body, "third ") {
		t.Errorf("after all changes: %s, %v", body, err)
	}
	if left, _ := filepath.Glob(secretFolder + "/*.c*"); len(left) != 0 {
		t.Errorf("%v is left", left)
	}
	fail(os.WriteFile(secretFolder+"/"+sums[one]+".pem", []byte("changed by hand"), 0o600))
	if s := look(); s.Certificates[sums[one]] {
		t.Error("a certificate that somebody changed looks right")
	}
	fail(os.WriteFile("/run/no-keepalived", nil, 0o600))
	if err := b.alive(ctx, "three"); !errors.Is(err, errKept) {
		t.Errorf("keepalived does not start: %v", err)
	}
	fail(b.rest(ctx))
	if err := b.rise(ctx); err == nil {
		t.Error("keepalived does not start, and the machine says that it does")
	}
	fail(exec.CommandContext(ctx, "ip", "addr", "add", "127.0.0.20/32", "dev", "lo").Run())
	if !look().Holds {
		t.Error("the machine has the address and does not say so")
	}
}

// A template reads every file, and then nobody can sign in to it.
func TestRealTemplate(t *testing.T) {
	if !sandboxed(t) {
		return
	}
	ctx := t.Context()
	b := box{direct{}}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		raw, err := os.ReadFile(name)
		if err != nil {
			return "gone"
		}
		return string(raw)
	}
	if ok, err := b.ready(ctx); ok || err != nil {
		t.Errorf("while the first start goes on: %v, %v", ok, err)
	}
	write("/run/cloud-init", "status: error\n")
	write("/run/missing", "socat\n")
	if ok, err := b.ready(ctx); ok || !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "missing: socat") {
		t.Errorf("without a package: %v, %v", ok, err)
	}
	write("/run/missing", "")
	if ok, err := b.ready(ctx); !ok || err != nil {
		t.Errorf("after the first start: %v, %v", ok, err)
	}
	if got, err := b.versions(ctx); err != nil || got["haproxy"] != "2.8.30" || got["system"] != "24.04" {
		t.Errorf("the versions: %v, %v", got, err)
	}
	if err := b.prepare(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := b.try(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if left, _ := filepath.Glob(secretFolder + "/*"); !slices.Equal(left, []string{secretFolder + "/state"}) {
		t.Errorf("%v is left", left)
	}
	write(secretFolder+"/try-a.cfg", "nonsense\n")
	if _, err := b.do(ctx, tryScript, time.Minute); !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "nonsense") {
		t.Errorf("a file that HAProxy does not know: %v", err)
	}

	for range 2 { // the answer of the first one may be lost
		if err := b.seal(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := read("/etc/shadow"); got != "root:!*:19000:0:99999:7:::\nhaproxy:!*:19000::::::\nubuntu:!*:19000:0:99999:7:::\n" {
		t.Errorf("the accounts:\n%s", got)
	}
	for _, name := range []string{"/root/.ssh/authorized_keys", "/home/ubuntu/.ssh/authorized_keys", "/etc/ssh/ssh_host_ed25519_key", "/etc/apt/apt.conf.d/90cloud-init-aptproxy", "/etc/netplan/50-cloud-init.yaml", "/var/lib/apt/lists/archive.ubuntu.com_InRelease"} {
		if got := read(name); got != "gone" {
			t.Errorf("%s is still there", name)
		}
	}
	if got := read("/run/cloud-init.log"); !strings.HasPrefix(got, "clean --logs --machine-id\n") || read("/etc/ssh/sshd_config") == "gone" {
		t.Errorf("cloud-init: %s", got)
	}
	log := strings.Split(read("/run/systemctl.log"), "\n")
	for _, want := range []string{"-q mask ssh.service", "-q mask ssh.socket", "-q mask apt-daily-upgrade.timer", "-q disable --now haproxy", "-q disable --now keepalived"} {
		if !slices.Contains(log, want) {
			t.Errorf("systemctl was not asked to %s", want)
		}
	}
}

// Two machines with the real keepalived agree on who has the public address. A machine
// alone has it too, although nobody answers at the address of its peer.
func TestRealPair(t *testing.T) {
	if !sandboxed(t) {
		return
	}
	must := func(command ...string) {
		t.Helper()
		if out, err := exec.CommandContext(t.Context(), command[0], command[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%q: %v %s", command, err, out)
		}
	}
	must("sh", "-c", `for b in priv pub; do ip link add $b type bridge && ip link set $b up || exit 1; done`)
	type machine struct {
		name    string
		place   place
		service *exec.Cmd
	}
	add := func(name, own, peer string) *machine {
		p := placeOf()
		p.Own, p.Peer = ip(own), ip(peer)
		text, err := p.keepalived()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("/run/"+name+".conf", []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		must("sh", "-c", `ip netns add $1 && ip link add i$1 type veth peer name ens18 netns $1 && ip link add o$1 type veth peer name ens19 netns $1 &&
			ip link set i$1 master priv up && ip link set o$1 master pub up &&
			ip netns exec $1 sh -c "ip link set ens18 up && ip link set ens19 up && ip addr add $2/24 dev ens18"`, "sh", name, own)
		return &machine{name: name, place: p}
	}
	start := func(m *machine) {
		t.Helper()
		log, err := os.Create("/run/" + m.name + ".log")
		if err != nil {
			t.Fatal(err)
		}
		defer log.Close()
		m.service = exec.Command("ip", "netns", "exec", m.name, "/usr/sbin/keepalived", "-n", "-l", "-f", "/run/"+m.name+".conf", "-p", "/run/"+m.name+".pid", "-r", "/run/"+m.name+".vrrp")
		m.service.Stdout, m.service.Stderr = log, log
		if err := m.service.Start(); err != nil {
			t.Fatal(err)
		}
	}
	holds := func(m *machine) bool {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "ip", "netns", "exec", m.name, "sh", "-c", `ip -4 -o addr show dev ens19; ip route`).CombinedOutput()
		if err != nil {
			t.Fatalf("%v %s", err, out)
		}
		address, way := strings.Contains(string(out), "203.0.113.20/24"), strings.Contains(string(out), "default via 203.0.113.1 dev ens19")
		return address && way
	}
	until := func(what string, m *machine, within time.Duration) {
		t.Helper()
		begin := time.Now()
		for !holds(m) {
			if time.Since(begin) > within {
				log, _ := os.ReadFile("/run/" + m.name + ".log")
				t.Fatalf("%s: %s does not have the address after %s\n%s", what, m.name, within, log)
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Logf("%s: %s", what, time.Since(begin).Round(10*time.Millisecond))
	}
	stays := func(what string, m, other *machine) {
		t.Helper()
		for range 25 {
			if !holds(m) || holds(other) {
				t.Fatalf("%s: %s should have the address, and only that one", what, m.name)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	// It counts as HAProxy by its name, for a keepalived that may ask for it.
	must("sh", "-c", "cp /bin/sleep /run/haproxy; /run/haproxy 300 >/dev/null 2>&1 &")

	a, b := add("a", "10.0.0.5", "10.0.0.6"), add("b", "10.0.0.6", "10.0.0.5")
	must("ip", "netns", "exec", "b", "ip", "addr", "flush", "dev", "ens18")
	start(a)
	until("alone", a, 15*time.Second)
	must("ip", "netns", "exec", "b", "ip", "addr", "add", "10.0.0.6/24", "dev", "ens18")
	start(b)
	stays("a second one comes", a, b)
	must("sh", "-c", "kill -9 $(cat /run/a.pid) $(cat /run/a.vrrp); rm -f /run/a.pid /run/a.vrrp; ip netns exec a ip addr flush dev ens19")
	_ = a.service.Wait()
	until("the machine died", b, 15*time.Second)
	start(a)
	stays("it is back", b, a)
	must("sh", "-c", "kill $(cat /run/b.pid)")
	until("a planned stop", a, 15*time.Second)
	_ = b.service.Wait()
	if holds(b) {
		t.Error("a machine whose keepalived stopped has the address")
	}
}
