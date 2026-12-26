package dnstest

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const schema = "/usr/share/pdns-backend-sqlite3/schema/schema.sqlite3.sql"

// RealServer is a PowerDNS server that runs for one test.
type RealServer struct {
	URL, Key string
	// DNS is where it answers questions, over TCP too.
	DNS netip.AddrPort

	t   *testing.T
	dir string
}

// Util runs pdnsutil, as somebody does who works on the server itself.
func (s RealServer) Util(args ...string) {
	s.t.Helper()
	if out, err := exec.CommandContext(s.t.Context(), "pdnsutil", append([]string{"--config-dir=" + s.dir}, args...)...).CombinedOutput(); err != nil {
		s.t.Fatalf("pdnsutil %q: %v %s", args, err, out)
	}
}

// Control speaks to the running server, as pdns_control does.
func (s RealServer) Control(args ...string) {
	s.t.Helper()
	if out, err := exec.CommandContext(s.t.Context(), "pdns_control", append([]string{"--config-dir=" + s.dir}, args...)...).CombinedOutput(); err != nil {
		s.t.Fatalf("pdns_control %q: %v %s", args, err, out)
	}
}

// Real starts pdns_server with an empty database in a file, and with more
// settings if there are any. It answers for zones that pdnsutil makes at once, and
// not only after some minutes. It skips the test when the program is not installed.
func Real(t *testing.T, more ...string) RealServer {
	t.Helper()
	server, err := exec.LookPath("pdns_server")
	if err != nil {
		t.Skip("pdns_server is not installed")
	}
	sqlite, err := exec.LookPath("sqlite3")
	if err != nil {
		t.Skip("sqlite3 is not installed")
	}
	tables, err := os.Open(schema)
	if err != nil {
		t.Skip("the backend of PowerDNS for SQLite is not installed")
	}
	defer tables.Close()
	dir := t.TempDir()
	database := filepath.Join(dir, "pdns.db")
	make := exec.CommandContext(t.Context(), sqlite, database)
	make.Stdin = tables
	if out, err := make.CombinedOutput(); err != nil {
		t.Fatalf("make the database: %v %s", err, out)
	}
	s := RealServer{Key: "pdns-secret", DNS: free(t), t: t, dir: dir}
	api := free(t)
	s.URL = "http://" + api.String()
	settings := fmt.Sprintf(`launch=gsqlite3
gsqlite3-database=%s
gsqlite3-dnssec=yes
api=yes
api-key=%s
webserver-address=%s
webserver-port=%d
webserver-allow-from=127.0.0.1
local-address=%s
local-port=%d
socket-dir=%s
disable-syslog=yes
security-poll-suffix=
zone-cache-refresh-interval=0
%s
`, database, s.Key, api.Addr(), api.Port(), s.DNS.Addr(), s.DNS.Port(), dir, strings.Join(more, "\n"))
	if err := os.WriteFile(filepath.Join(dir, "pdns.conf"), []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	run := exec.Command(server, "--config-dir="+dir, "--daemon=no", "--guardian=no")
	log, err := os.Create(filepath.Join(dir, "log"))
	if err != nil {
		t.Fatal(err)
	}
	run.Stdout, run.Stderr = log, log
	if err := run.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = run.Process.Kill()
		_ = run.Wait()
		_ = log.Close()
	})
	for until := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		c, err := net.Dial("tcp", api.String())
		if err == nil {
			_ = c.Close()
			return s
		}
		if time.Now().After(until) {
			said, _ := os.ReadFile(log.Name())
			t.Fatalf("pdns_server does not start: %s", said)
		}
	}
}

func free(t *testing.T) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return netip.MustParseAddrPort(l.Addr().String())
}
