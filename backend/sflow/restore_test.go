package sflow

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// stage is a node that answers commands over SSH.
type stage struct {
	port  int
	print string // of its key

	mu     sync.Mutex
	set    string // what it says about collectors
	setUp  string
	broken bool
	heard  []string
}

func newStage(t *testing.T) *stage {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	config.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s := &stage{port: l.Addr().(*net.TCPAddr).Port, print: ssh.FingerprintSHA256(signer.PublicKey())}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(conn, config)
		}
	}()
	return s
}

func (s *stage) serve(conn net.Conn, config *ssh.ServerConfig) {
	defer conn.Close()
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for c := range channels {
		channel, requests, err := c.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range requests {
				if r.Type != "exec" {
					_ = r.Reply(r.Type == "env", nil)
					continue
				}
				_ = r.Reply(true, nil)
				output, code := s.answer(string(r.Payload[4:]))
				_, _ = channel.Write([]byte(output))
				_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
				_ = channel.Close()
			}
		}()
	}
}

func (s *stage) answer(command string) (string, uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken {
		return "", 1
	}
	if strings.Contains(command, "create sflow") {
		s.heard = append(s.heard, command)
		return s.setUp, 0
	}
	return s.set, 0
}

func TestRestore(t *testing.T) {
	k := apitest.New(t)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	s := newStage(t)
	password, err := k.Keys.Encrypt("pw")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ id, tenant, ssh string }{{"c1", "default", password}, {"open", "default", ""}, {"other", "msp", password}} {
		if c.tenant != "default" {
			apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('msp', 'msp', 'M', 'msp', now(), now())`)
		}
		if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "apiTokenEnc", "sshEnabled", "sshPort", "sshPassEnc", "updatedAt") VALUES ($1, $2, $1, 'pve', 'https://127.0.0.1:1', 'x', true, $3, nullif($4, ''), now()) RETURNING id, tenant_id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c WHERE tenant_id = 'default'`, c.id, c.tenant, s.port, c.ssh); err != nil {
			t.Fatal(err)
		}
		if _, err := k.DB.Exec(t.Context(), `INSERT INTO "ManagedHost" (id, "connectionId", node, ip, enabled, "updatedAt") VALUES ($1 || '1', $1, 'n1', '127.0.0.1', true, now()), ($1 || '2', $1, 'n2', '127.0.0.1', false, now())`, c.id); err != nil {
			t.Fatal(err)
		}
	}
	run := func(set, setUp string, broken bool) string {
		t.Helper()
		s.mu.Lock()
		s.set, s.setUp, s.broken, s.heard = set, setUp, broken, nil
		s.mu.Unlock()
		checked, again, failed, err := restoreAll(t.Context(), k)
		if err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return fmt.Sprint(checked, again, failed, len(s.heard))
	}
	const fine = "SFLOW_OK:vmbr0\nSFLOW_ROUTE:127.0.0.1\n"
	if got := run("0", fine, false); got != "0 0 0 0" {
		t.Errorf("nobody asked for it: %s", got)
	}
	apitest.Exec(t, k, `INSERT INTO settings (key, tenant_id, value) VALUES ('sflow.desiredConfig', 'default', '{"collectorTarget": "10.0.0.9:6343", "samplingRate": 512, "pollingInterval": 30}')`)
	if got := run("0", fine, false); got != "0 0 0 0" {
		t.Errorf("a node nobody has confirmed: %s", got)
	}
	if ok, err := k.SSH.Keys.Confirm(t.Context(), fmt.Sprintf("127.0.0.1:%d", s.port), s.print, "root"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	for name, c := range map[string]struct {
		set, setUp string
		broken     bool
		want       string
	}{
		"it lost them":          {"0\n", fine, false, "1 1 0 1"},
		"it has them":           {"1\n", fine, false, "1 0 0 0"},
		"it does not answer":    {"", "", true, "0 0 0 0"},
		"it has no bridge":      {"0\n", "SFLOW_ROUTE:127.0.0.1\n", false, "1 0 0 1"},
		"a bridge refuses":      {"0\n", "SFLOW_FAILED:vmbr0\nSFLOW_ROUTE:127.0.0.1\n", false, "1 0 1 1"},
		"no way to the address": {"0\n", "SFLOW_OK:vmbr0\nSFLOW_UNRESOLVED\n", false, "1 0 1 1"},
	} {
		if got := run(c.set, c.setUp, c.broken); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	run("0", fine, false)
	if !slices.ContainsFunc(s.heard, func(line string) bool {
		return strings.Contains(line, "10.0.0.9:6343") && strings.Contains(line, "sampling=512 polling=30")
	}) {
		t.Errorf("the command: %q", s.heard)
	}
	// What is stored becomes part of a command.
	apitest.Exec(t, k, `UPDATE settings SET value = '{"collectorTarget": "x$(reboot)", "samplingRate": 512, "pollingInterval": 30}' WHERE key = 'sflow.desiredConfig'`)
	if got := run("0", fine, false); got != "0 0 0 0" {
		t.Errorf("an odd address: %s", got)
	}
}
