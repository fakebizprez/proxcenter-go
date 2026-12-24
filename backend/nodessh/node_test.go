package nodessh

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ssh"

	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// plain is a Secrets that seals nothing. "bad" cannot be opened.
type plain struct{}

func (plain) Decrypt(v string) (string, error) {
	if v == "bad" {
		return "", errors.New("cannot be opened")
	}
	return v, nil
}

func exec1(t *testing.T, db *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := db.Exec(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func addConnection(t *testing.T, db *pgxpool.Pool, id, base string) {
	t.Helper()
	exec1(t, db, `WITH c AS (INSERT INTO "Connection" (id, name, "baseUrl", "apiTokenEnc", "sshEnabled", "sshPassEnc", "updatedAt") VALUES ($1, $1, $2, '', true, 'pw', now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, id, base)
}

func addHost(t *testing.T, db *pgxpool.Pool, conn, node string, ip, address, port any) {
	t.Helper()
	exec1(t, db, `INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "sshAddress", "sshPort", "updatedAt") VALUES ($1, $2, $3, $4, $5, $6, now())`, conn+node, conn, node, ip, address, port)
}

func addLegacyTable(t *testing.T, db *pgxpool.Pool) {
	exec1(t, db, `CREATE TABLE ssh_known_hosts (host text PRIMARY KEY, key_type text NOT NULL, public_key text NOT NULL, pinned_at timestamptz NOT NULL DEFAULT now())`)
}

func addLegacy(t *testing.T, db *pgxpool.Pool, host string, key []byte) {
	exec1(t, db, `INSERT INTO ssh_known_hosts (host, key_type, public_key) VALUES ($1, $2, $3)`, host, keyType(key), base64.StdEncoding.EncodeToString(key))
}

func fakeKey(kind, rest string) []byte {
	return append([]byte{0, 0, 0, byte(len(kind))}, kind+rest...)
}

func verify(t *testing.T, h *HostKeys, host string, port int, key []byte) string {
	t.Helper()
	refused, err := h.Verify(t.Context(), host, port, key)
	if err != nil {
		t.Fatal(err)
	}
	if refused == nil {
		return "trusted"
	}
	return refused.State
}

func confirm(t *testing.T, h *HostKeys, endpoint string, key []byte, want bool) {
	t.Helper()
	got, err := h.Confirm(t.Context(), endpoint, fingerprint(key), "ops@example.com")
	if err != nil || got != want {
		t.Fatalf("confirm %s: %v %v", endpoint, got, err)
	}
}

func TestHostKeys(t *testing.T) {
	db := pgtest.New(t)
	h := &HostKeys{DB: db, Log: slog.New(slog.DiscardHandler)}
	ctx := t.Context()
	reset := func(t *testing.T) { exec1(t, db, `TRUNCATE ssh_host_keys`) }
	a, b := fakeKey("ssh-ed25519", "a"), fakeKey("ssh-ed25519", "b")
	ec := fakeKey("ecdsa-sha2-nistp256", "ec")

	t.Run("an unknown key waits for confirmation", func(t *testing.T) {
		reset(t)
		for range 2 {
			refused, err := h.Verify(ctx, " PVE1 ", 22, a)
			if err != nil {
				t.Fatal(err)
			}
			same(t, "refusal", refused, &Refusal{"pve1:22", "ssh-ed25519", fingerprint(a), "unconfirmed"})
		}
		confirm(t, h, "pve1:22", b, false)
		same(t, "still", verify(t, h, "pve1", 22, a), "unconfirmed")
		confirm(t, h, "pve1:22", a, true)
		same(t, "confirmed", verify(t, h, "pve1", 22, a), "trusted")
		same(t, "another port", verify(t, h, "pve1", 2222, a), "unconfirmed")
		same(t, "another type", verify(t, h, "pve1", 22, ec), "unconfirmed")
	})
	t.Run("a changed key is refused until confirmed", func(t *testing.T) {
		reset(t)
		verify(t, h, "pve1", 22, a)
		confirm(t, h, "pve1:22", a, true)
		same(t, "changed", verify(t, h, "pve1", 22, b), "mismatch")
		same(t, "old one", verify(t, h, "pve1", 22, a), "trusted")
		confirm(t, h, "pve1:22", b, true)
		same(t, "new one", verify(t, h, "pve1", 22, b), "trusted")
		same(t, "old one now", verify(t, h, "pve1", 22, a), "mismatch")
	})
	t.Run("the last use is written once an hour", func(t *testing.T) {
		reset(t)
		verify(t, h, "pve1", 22, a)
		confirm(t, h, "pve1:22", a, true)
		for age, fresh := range map[string]bool{"2 hours": true, "10 minutes": false} {
			exec1(t, db, `UPDATE ssh_host_keys SET last_used_at = (now() AT TIME ZONE 'UTC') - $1::text::interval`, age)
			verify(t, h, "pve1", 22, a)
			keys, err := h.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			same(t, age, time.Since(keys[0].LastUsedAt) < time.Minute, fresh)
		}
	})
	t.Run("a failed check never trusts", func(t *testing.T) {
		if refused, err := h.Verify(ctx, "  ", 22, a); err == nil || refused != nil {
			t.Error("an empty host was checked")
		}
		ended, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := h.Verify(ended, "pve1", 22, a); err == nil {
			t.Error("no error without a database")
		}
	})
	t.Run("no legacy table", func(t *testing.T) {
		reset(t)
		same(t, "algorithms", h.algorithms(ctx, "pve1", 22), defaultAlgorithms)
		verify(t, h, "pve1", 22, a)
		if n, err := h.Forget(ctx, "pve1"); err != nil || n != 1 {
			t.Errorf("forget: %d %v", n, err)
		}
	})

	addLegacyTable(t, db)
	t.Run("a legacy key is accepted and copied", func(t *testing.T) {
		reset(t)
		addLegacy(t, db, "pve2", ec)
		same(t, "algorithms", h.algorithms(ctx, "pve2", 22)[0], "ecdsa-sha2-nistp256")
		same(t, "other key", verify(t, h, "pve2", 2201, fakeKey("ecdsa-sha2-nistp256", "x")), "mismatch")
		same(t, "other type", verify(t, h, "pve2", 2201, a), "unconfirmed")
		same(t, "legacy", verify(t, h, "pve2", 2201, ec), "trusted")
		exec1(t, db, `TRUNCATE ssh_known_hosts`)
		same(t, "copied", verify(t, h, "pve2", 2201, ec), "trusted")
	})
	t.Run("a damaged legacy key is no key", func(t *testing.T) {
		exec1(t, db, `INSERT INTO ssh_known_hosts (host, key_type, public_key) VALUES ('bad', 'ssh-ed25519', '!!'), ('swapped', 'ssh-rsa', $1)`, base64.StdEncoding.EncodeToString(a))
		same(t, "bad", verify(t, h, "bad", 22, a), "unconfirmed")
		same(t, "swapped", verify(t, h, "swapped", 22, a), "unconfirmed")
		exec1(t, db, `TRUNCATE ssh_known_hosts`)
	})
	t.Run("algorithms", func(t *testing.T) {
		reset(t)
		for _, k := range [][]byte{fakeKey("ssh-rsa", "r"), fakeKey("ecdsa-sha2-nistp384", "e")} {
			verify(t, h, "pve1", 22, k)
			confirm(t, h, "pve1:22", k, true)
		}
		same(t, "order", h.algorithms(ctx, "pve1", 22), []string{"ecdsa-sha2-nistp384", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp521"})
	})
	t.Run("list and known hosts", func(t *testing.T) {
		reset(t)
		verify(t, h, "PVE1", 22, a)
		confirm(t, h, "pve1:22", a, true)
		verify(t, h, "pve1", 2222, a)
		confirm(t, h, "pve1:2222", a, true)
		verify(t, h, "pve3", 22, b)
		addLegacy(t, db, "pve1", ec)
		addLegacy(t, db, "pve9", ec)
		keys, err := h.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, k := range keys {
			got = append(got, k.Host+" "+k.Origin)
		}
		same(t, "list", got, []string{"pve1:22 confirmed", "pve1:2222 confirmed", "pve3:22 pending", "pve9 automatic"})
		same(t, "pending", []any{keys[2].Fingerprint == nil, *keys[2].PendingFingerprint}, []any{true, fingerprint(b)})
		same(t, "legacy", []any{*keys[3].Fingerprint, keys[3].Legacy}, []any{fingerprint(ec), true})

		known, err := h.Known(ctx, "PVE1", 2222)
		if err != nil {
			t.Fatal(err)
		}
		same(t, "known", known.Lines, []string{"[pve1]:2222 ssh-ed25519 " + base64.StdEncoding.EncodeToString(a)})
		if known, _ := h.Known(ctx, "pve3", 22); len(known.Lines) != 0 {
			t.Error("a pending key is known")
		}
		exec1(t, db, `TRUNCATE ssh_known_hosts`)
	})
	t.Run("forget", func(t *testing.T) {
		reset(t)
		for _, e := range []struct {
			host string
			port int
		}{{"pve1", 22}, {"pve1", 2222}, {"pve10", 22}, {"node_a", 22}, {"nodexa", 22}, {"fe80::1", 22}, {"fe80::1:5", 22}} {
			verify(t, h, e.host, e.port, a)
		}
		addLegacy(t, db, "pve1", a)
		for _, c := range []struct {
			host string
			want int64
		}{{"pve1:2222", 2}, {"PVE1", 1}, {"node_a", 1}, {"[fe80::1]:22", 1}, {"fe80::1", 0}, {"  ", 0}, {"%", 0}, {"pve10:99999999999999999999", 0}} {
			if n, err := h.Forget(ctx, c.host); err != nil || n != c.want {
				t.Errorf("forget %q: %d %v, want %d", c.host, n, err, c.want)
			}
		}
	})
	t.Run("scope", func(t *testing.T) {
		addConnection(t, db, "prod", "https://pve-prod.lab:8006")
		addHost(t, db, "prod", "pve1", "10.42.0.101", nil, nil)
		addHost(t, db, "prod", "pve2", "10.42.0.102", "PVE2-MGMT.lab", 2222)
		addConnection(t, db, "dr", "https://[fd00::111]:8006")
		addConnection(t, db, "msp", "https://msp.example:8006")
		addHost(t, db, "msp", "x", "192.0.2.10", "10.42.0.101", nil)
		s, err := h.Scope(ctx, []string{"msp", "dr"})
		if err != nil {
			t.Fatal(err)
		}
		for host, want := range map[string]bool{"msp.example": true, "192.0.2.10": true, "[FD00::111]": true, "10.42.0.101": false, "pve-prod.lab": false, "": false} {
			same(t, "scope "+host, s.Allows(host), want)
		}
		if s, _ := h.Scope(ctx, nil); s.Allows("msp.example") || (KeyScope{}).Allows("x") || !(KeyScope{All: true}).Allows("x") {
			t.Error("wrong scope")
		}
		owned, err := h.OwnedBy(ctx, "prod")
		if err != nil {
			t.Fatal(err)
		}
		same(t, "owned", owned, []string{"pve-prod.lab", "10.42.0.102", "pve2-mgmt.lab"})
	})
}

type networks map[string][]Interface

func (n networks) NodeNetworks(_ context.Context, _, node string) ([]Interface, error) {
	if n[node] == nil {
		return nil, errors.New("401")
	}
	return n[node], nil
}

func TestResolver(t *testing.T) {
	db := pgtest.New(t)
	public, private := "https://203.0.113.10:8006", "https://10.0.0.1:8006"
	addConnection(t, db, "one", public)
	exec1(t, db, `UPDATE "Connection" SET "sshPort" = 2022 WHERE id = 'one'`)
	addHost(t, db, "one", "pve1", nil, nil, nil)
	addConnection(t, db, "stored", public)
	addHost(t, db, "stored", "pve1", "10.0.0.5", nil, 2203)
	addConnection(t, db, "many", public)
	addHost(t, db, "many", "pve1", "10.0.0.5", nil, nil)
	addHost(t, db, "many", "pve2", "10.0.0.6", " 198.51.100.9 ", 2201)
	lan := networks{"pve1": {{Name: "vmbr0", Address: "10.0.0.5", Gateway: "10.0.0.1"}}, "pub": {{Name: "vmbr0", Address: "198.51.100.7"}}}
	dns := func(_ context.Context, name string) ([]string, error) {
		if name == "indns" {
			return []string{"10.0.0.42"}, nil
		}
		if _, err := NodeName(name); err != nil {
			t.Errorf("looked up %q", name)
		}
		return nil, errors.New("ENOTFOUND")
	}
	for _, c := range []struct {
		name string
		conn Connection
		node string
		want string // or the error
	}{
		{"set by the user", Connection{ID: "many", BaseURL: public}, "pve2", "198.51.100.9:2201 override"},
		{"stored, cluster", Connection{ID: "many", BaseURL: public}, "pve1", "10.0.0.5:22 proxmox"},
		{"stored, single node", Connection{ID: "stored", BaseURL: public}, "pve1", "203.0.113.10:2203 proxmox"},
		{"behind a proxy", Connection{ID: "stored", BaseURL: public, BehindProxy: true}, "pve1", "10.0.0.5:2203 proxmox"},
		{"interfaces, port of the connection", Connection{ID: "one", BaseURL: public}, "pve1", "203.0.113.10:2022 proxmox"},
		{"port given", Connection{ID: "one", BaseURL: private, SSHPort: 2222}, "pve1", "10.0.0.5:2222 proxmox"},
		{"no row, never replaced", Connection{ID: "none", BaseURL: public}, "pve1", "10.0.0.5:22 proxmox"},
		{"no id", Connection{BaseURL: public}, "pub", "198.51.100.7:22 proxmox"},
		{"DNS", Connection{BaseURL: public}, "indns", "10.0.0.42:22 proxmox"},
		{"connection address", Connection{BaseURL: "https://pve.example.com:8006"}, "gone", "pve.example.com:22 proxmox"},
		{"name", Connection{BaseURL: public, BehindProxy: true}, "gone", "gone:22 proxmox"},
		{"not a name", Connection{}, "evil$(id)", `Invalid node name: "evil$(id)"`},
	} {
		r := &Resolver{DB: db, Networks: lan, LookupIPv4: dns}
		got, err := r.Endpoint(t.Context(), c.conn, c.node)
		text := got.String() + " " + got.Source
		if err != nil {
			text = err.Error()
		}
		same(t, c.name, text, c.want)
	}

	exec1(t, db, `UPDATE "ManagedHost" SET "sshAddress" = '198.51.100.9', "sshPort" = 2201 WHERE node = 'pve2'`)
	addHost(t, db, "many", "nat1", nil, "203.0.113.5", 2301)
	addHost(t, db, "many", "nat2", nil, "203.0.113.5", 2302)
	for _, c := range []struct {
		target Target
		port   int
		want   int
	}{{Target{"h", 2201}, 22, 2201}, {Target{"198.51.100.9", 0}, 22, 2201}, {Target{"203.0.113.5", 0}, 2222, 2222}, {Target{"10.0.0.5", 0}, 2222, 2222}, {Target{"10.0.0.5", 0}, 0, 22}, {Target{"10.0.0.6", 0}, 2222, 2222}} {
		got, err := targetPort(t.Context(), db, "many", c.target, c.port)
		if err != nil || got != c.want {
			t.Errorf("port of %v: %d %v, want %d", c.target, got, err, c.want)
		}
	}
}

// node is an SSH server that answers each command with what run does.
type node struct {
	port     int
	key      ssh.PublicKey
	config   *ssh.ServerConfig
	mu       sync.Mutex
	commands []string
	silent   bool // leaves keepalive probes unanswered
	denyExec bool
}

type call struct {
	ssh.Channel
	command string
	conn    net.Conn
}

func (c call) exit(code uint32) {
	_, _ = c.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
}

func newNode(t *testing.T, client ssh.PublicKey, run func(call)) *node {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	n := &node{key: signer.PublicKey(), config: &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if client != nil && string(key.Marshal()) == string(client.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("unknown key")
		},
		KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := ask("", "", []string{"Password:"}, []bool{false})
			if err == nil && len(answers) == 1 && answers[0] == "pw" {
				return nil, nil
			}
			return nil, errors.New("wrong password")
		},
	}}
	n.config.AddHostKey(signer)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ssh.NewSignerFromKey(other)
	if err != nil {
		t.Fatal(err)
	}
	n.config.AddHostKey(second)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n.port = l.Addr().(*net.TCPAddr).Port
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = l.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { n.serve(conn, run) })
		}
	})
	return n
}

func (n *node) serve(conn net.Conn, run func(call)) {
	defer conn.Close()
	server, channels, requests, err := ssh.NewServerConn(conn, n.config)
	if err != nil {
		return
	}
	go func() {
		for r := range requests {
			if r.WantReply && !n.silent {
				_ = r.Reply(false, nil)
			}
		}
	}()
	for c := range channels {
		channel, requests, err := c.Accept()
		if err != nil {
			return
		}
		for r := range requests {
			var body struct{ Command string }
			if r.Type != "exec" || n.denyExec || ssh.Unmarshal(r.Payload, &body) != nil {
				_ = r.Reply(false, nil)
				continue
			}
			n.mu.Lock()
			n.commands = append(n.commands, body.Command)
			n.mu.Unlock()
			_ = r.Reply(true, nil)
			go ssh.DiscardRequests(requests)
			run(call{channel, body.Command, conn})
			_ = channel.Close()
			break
		}
	}
	_ = server.Wait()
}

func (n *node) last() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.commands) == 0 {
		return ""
	}
	return n.commands[len(n.commands)-1]
}

func newRunner(db *pgxpool.Pool) *Runner {
	return New(db, plain{}, nil, slog.New(slog.DiscardHandler))
}

func TestRun(t *testing.T) {
	db := pgtest.New(t)
	ctx := t.Context()
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	clientSigner, _ := ssh.NewSignerFromKey(private)
	clear, _ := ssh.MarshalPrivateKey(private, "")
	locked, err := ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte("phrase"))
	if err != nil {
		t.Fatal(err)
	}
	clearKey, lockedKey := string(pem.EncodeToMemory(clear)), string(pem.EncodeToMemory(locked))

	release := make(chan struct{})
	n := newNode(t, clientSigner.PublicKey(), func(c call) {
		switch line := strings.TrimPrefix(c.command, "sudo sh -c "); strings.Trim(line, "'") {
		case "fail":
			_, _ = c.Write([]byte(" partial \n"))
			c.exit(3)
		case "fail loud":
			_, _ = c.Stderr().Write([]byte("no space\n"))
			c.exit(1)
		case "warn":
			_, _ = c.Write([]byte("\ufeff done\u00a0\n"))
			_, _ = c.Stderr().Write([]byte("careful\n"))
			c.exit(0)
		case "cat":
			data := make([]byte, 100)
			k, _ := c.Read(data)
			_, _ = c.Write(data[:k])
			c.exit(0)
		case "killed":
			_, _ = c.Write([]byte("half"))
			_, _ = c.SendRequest("exit-signal", false, ssh.Marshal(struct {
				Signal     string
				Core       bool
				Text, Lang string
			}{"KILL", false, "", ""}))
		case "flood":
			_, _ = c.Write([]byte(strings.Repeat("a", 3<<20) + "end"))
			c.exit(0)
		case "drop":
			_ = c.conn.Close()
		case "hang":
			<-release
		case "progress":
			for range 6 {
				_, _ = c.Write([]byte("."))
				time.Sleep(50 * time.Millisecond)
			}
			c.exit(0)
		case "need root":
			_, _ = c.Stderr().Write([]byte("sudo: a password is required"))
			c.exit(1)
		default:
			_, _ = c.Write([]byte("pve1\n"))
			c.exit(0)
		}
	})
	t.Cleanup(func() { close(release) })
	r := newRunner(db)
	access := Access{Host: "127.0.0.1", Port: n.port, User: "root", Password: "pw"}
	run := func(t *testing.T, a Access, c Command) Result {
		t.Helper()
		got, err := r.RunAs(ctx, a, c)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	hostname := Command{Op: OpTest, Line: HostnameCommand}

	t.Run("an unknown host key is refused before signing in", func(t *testing.T) {
		got := run(t, access, hostname)
		want := &Refusal{access.endpoint(), "ssh-ed25519", fingerprint(n.key.Marshal()), "unconfirmed"}
		same(t, "result", got, Result{Error: want.Error(), HostKey: want})
		same(t, "commands", n.last(), "")
	})
	confirm(t, r.Keys, access.endpoint(), n.key.Marshal(), true)

	t.Run("results", func(t *testing.T) {
		for _, c := range []struct {
			line string
			want Result
		}{
			{"hostname", Result{Success: true, Output: "pve1"}},
			{"fail", Result{Output: "partial", Error: "Exit code 3"}},
			{"fail loud", Result{Error: "no space"}},
			{"warn", Result{Success: true, Output: "done", Error: "careful"}},
			{"killed", Result{Output: "half", Error: "Ended by signal KILL"}},
			{"drop", Result{Error: "Exit code undefined"}},
			{"cat", Result{Success: true, Output: "secret"}},
		} {
			same(t, c.line, run(t, access, Command{Op: OpMigrateCommon, Line: c.line, Stdin: "secret"}), c.want)
		}
	})
	t.Run("more output than fits", func(t *testing.T) {
		r.limit = 2 << 20
		defer func() { r.limit = maxOutput }()
		flood := Command{Op: OpMigrateCommon, Line: "flood"}
		same(t, "result", run(t, access, flood), Result{Error: "The command was stopped: it printed more than 2 MiB"})

		streamed := 0
		flood.OnData = func(chunk string) { streamed += len(chunk) }
		got := run(t, access, flood)
		same(t, "streamed", streamed, 3<<20+3)
		if !got.Success || !strings.HasSuffix(got.Output, "aend") || len(got.Output) > r.limit {
			t.Errorf("a streamed command: success %v, %d bytes, error %q", got.Success, len(got.Output), got.Error)
		}
	})
	t.Run("signing in", func(t *testing.T) {
		for _, c := range []struct{ name, key, phrase, password, want string }{
			{"key", clearKey, "", "", ""},
			{"key with an unneeded passphrase", clearKey, "phrase", "", ""},
			{"locked key", lockedKey, "phrase", "", ""},
			{"locked key without passphrase", lockedKey, "", "", "Cannot parse privateKey: Encrypted private OpenSSH key detected, but no passphrase given"},
			{"wrong passphrase", lockedKey, "x", "", "Cannot parse privateKey: OpenSSH key integrity check failed -- bad passphrase?"},
			{"not a key", "secret-text", "", "", "Cannot parse privateKey: Unsupported key format"},
			{"wrong password", "", "", "nope", "All configured authentication methods failed"},
			{"nothing", "", "", "", "All configured authentication methods failed"},
		} {
			got, err := r.RunAs(ctx, Access{Host: access.Host, Port: n.port, User: "root", Key: c.key, Passphrase: c.phrase, Password: c.password}, hostname)
			if err != nil {
				got.Error = err.Error()
			}
			same(t, c.name, got.Error, c.want)
		}
	})
	t.Run("limits", func(t *testing.T) {
		same(t, "timeout", run(t, access, Command{Op: OpMigrateCommon, Line: "hang", Timeout: 600 * time.Millisecond}).Error, "SSH connection timeout (1s)")
		same(t, "inactivity", run(t, access, Command{Op: OpMigrateCommon, Line: "hang", Inactivity: 300 * time.Millisecond}).Error, "SSH inactivity timeout (0s with no output)")
		same(t, "a very long limit", run(t, access, Command{Op: OpTest, Line: "hostname", Timeout: 1 << 62, Inactivity: 1 << 62}).Success, true)
		var chunks strings.Builder
		got := run(t, access, Command{Op: OpMigrateCommon, Line: "progress", Inactivity: 200 * time.Millisecond, OnData: func(s string) { chunks.WriteString(s) }})
		same(t, "progress", []string{got.Output, chunks.String(), got.Error}, []string{"......", "......", ""})
		ended, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		defer cancel()
		if _, err := r.RunAs(ended, access, Command{Op: OpMigrateCommon, Line: "hang"}); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a cancelled caller got %v", err)
		}
	})
	t.Run("a dead link", func(t *testing.T) {
		quiet := newNode(t, nil, func(call) { time.Sleep(time.Second) })
		quiet.silent = true
		a := access
		a.Port = quiet.port
		fast := newRunner(db)
		fast.keepalive = 20 * time.Millisecond
		_, _ = fast.RunAs(ctx, a, hostname)
		confirm(t, r.Keys, a.endpoint(), quiet.key.Marshal(), true)
		got, _ := fast.RunAs(ctx, a, hostname)
		same(t, "dead", got.Error, "Keepalive timeout")
		// A server that answers the probes keeps the session.
		got, _ = fast.RunAs(ctx, access, Command{Op: OpMigrateCommon, Line: "hang", Timeout: 400 * time.Millisecond})
		same(t, "alive", got.Error, "SSH connection timeout (0s)")
	})
	t.Run("a denied command does not reach the error", func(t *testing.T) {
		n.denyExec = true
		defer func() { n.denyExec = false }()
		same(t, "error", run(t, access, hostname).Error, "Unable to exec")
	})
	t.Run("a changed host key", func(t *testing.T) {
		exec1(t, db, `UPDATE ssh_host_keys SET key_data = $1 WHERE host = $2`, fakeKey("ssh-ed25519", "old"), access.endpoint())
		got := run(t, access, hostname)
		if got.Success || got.HostKey == nil || got.HostKey.State != "mismatch" || got.HostKey.KeyType != "ssh-ed25519" {
			t.Errorf("%+v", got)
		}
		confirm(t, r.Keys, access.endpoint(), n.key.Marshal(), true)
	})
	t.Run("connections that fail", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		mute := l.Addr().(*net.TCPAddr).Port
		r.ready = 200 * time.Millisecond
		same(t, "mute server", run(t, Access{Host: "127.0.0.1", Port: mute, User: "root"}, hostname).Error, "Timed out while waiting for handshake")
		r.ready = readyTimeout
		_ = l.Close()
		if got := run(t, Access{Host: "127.0.0.1", Port: mute, User: "root"}, hostname).Error; !strings.HasPrefix(got, "connect ECONNREFUSED 127.0.0.1:") {
			t.Error(got)
		}
		same(t, "no host", run(t, Access{User: "root"}, hostname).Error, hostDenied)
	})
	t.Run("sudo", func(t *testing.T) {
		user := access
		user.User, user.UseSudo = "proxcenter", true
		unlock, _ := UnlockCommand("qemu", "100")
		for _, c := range []struct {
			name    string
			access  Access
			command Command
			want    string
		}{
			{"exact, unmarked", user, Command{Op: OpToolCheck, Line: SSHFSCheckCommand}, "which sshfs"},
			{"exact, marked", user, Command{Op: OpUnlock, Line: unlock}, "sudo -n qm unlock 100"},
			{"root", access, Command{Op: OpUnlock, Line: unlock}, "qm unlock 100"},
			{"migration", user, Command{Op: OpMigrateCommon, Line: "echo 'a' && id"}, `sudo sh -c 'echo '\''a'\'' && id'`},
			{"migration, marked", user, Command{Op: OpMigrateCommon, Line: "echo a | " + AsRoot("tee /x")}, "echo a | sudo -n tee /x"},
			{"migration, as the account", user, Command{Op: OpMigrateCommon, Line: "id", AsAccount: true}, "id"},
			{"migration, as root", access, Command{Op: OpMigrateCommon, Line: "id"}, "id"},
		} {
			run(t, c.access, c.command)
			same(t, c.name, n.last(), c.want)
		}
		rootSetting := access
		rootSetting.UseSudo = true
		run(t, rootSetting, Command{Op: OpUnlock, Line: unlock})
		same(t, "root with the setting", n.last(), "qm unlock 100")
		for _, c := range load[vectors](t, "vectors.json").SudoRefusals {
			a := access
			if c.Wrapped {
				a = user
			}
			if c.Error == "sudo: a password is required" {
				same(t, "explained", run(t, a, Command{Op: OpMigrateCommon, Line: "need root"}).Error, c.Out)
			}
			same(t, c.Error, sudoRefused.MatchString(c.Error), c.Error != "sorry")
		}
	})
	t.Run("the catalog refuses", func(t *testing.T) {
		var rows []RefusedCommand
		strict := New(db, plain{}, func(_ context.Context, c RefusedCommand) error { rows = append(rows, c); return nil }, slog.New(slog.DiscardHandler))
		before := n.last()
		a := access
		a.Connection = "c1"
		for range 2 {
			for _, c := range []Command{{Line: "id"}, {Op: "nope", Line: "id"}, {Op: OpUnlock, Line: "qm unlock 100; reboot é😀"}, {Op: OpSensors, Line: "id", Stdin: "x", OnData: func(string) {}}} {
				got, err := strict.RunAs(ctx, a, c)
				if err != nil || got.Success || got.Code != RefusedCode {
					t.Errorf("%q: %+v %v", c.Line, got, err)
				}
				for _, want := range load[vectors](t, "vectors.json").Refusals {
					if want.Op == c.Op {
						same(t, "message", got.Error, want.Out.Error)
					}
				}
			}
		}
		same(t, "commands sent", n.last(), before)
		same(t, "audit", rows, []RefusedCommand{
			{"c1", "127.0.0.1", "", NoOperation, 2}, {"c1", "127.0.0.1", "nope", UnknownOperation, 2},
			{"c1", "127.0.0.1", OpUnlock, WrongShape, 25}, {"c1", "127.0.0.1", OpSensors, WrongShape, 2},
		})
	})
	t.Run("settings of a connection", func(t *testing.T) {
		addConnection(t, db, "c1", "https://127.0.0.1:8006")
		exec1(t, db, `UPDATE "Connection" SET "sshPort" = $1 WHERE id = 'c1'`, n.port)
		set := func(enabled bool, method, key, pass any) {
			exec1(t, db, `UPDATE "Connection" SET "sshEnabled" = $1, "sshAuthMethod" = $2, "sshKeyEnc" = $3, "sshPassEnc" = $4 WHERE id = 'c1'`, enabled, method, key, pass)
		}
		for _, c := range []struct {
			name              string
			enabled           bool
			method, key, pass any
			want              string
		}{
			{"password", true, "password", nil, "pw", ""},
			{"password by default", true, nil, nil, "pw", ""},
			{"key by default", true, nil, lockedKey, "phrase", ""},
			{"key, passphrase that cannot be opened", true, "key", clearKey, "bad", ""},
			{"key chosen but only a password", true, "key", nil, "pw", ""},
			{"password chosen but only a key", true, "password", clearKey, nil, ""},
			{"key that cannot be opened", true, "key", "bad", "pw", "Failed to decrypt SSH key"},
			{"password that cannot be opened", true, "password", nil, "bad", "Failed to decrypt SSH password"},
			{"off", false, "password", nil, "pw", "SSH not enabled for this connection"},
		} {
			set(c.enabled, c.method, c.key, c.pass)
			got, err := r.Run(ctx, "c1", Target{Host: "127.0.0.1"}, hostname)
			if err != nil {
				t.Fatal(err)
			}
			same(t, c.name, got.Error, c.want)
		}
		got, err := r.Run(ctx, "gone", Target{Host: "127.0.0.1"}, hostname)
		if err != nil || got.Error != "SSH not enabled for this connection" {
			t.Errorf("%+v %v", got, err)
		}

		set(true, "password", nil, "pw")
		c := Connection{ID: "c1", BaseURL: "https://127.0.0.1:8006"}
		here := Target{Host: "127.0.0.1", Port: n.port}
		for _, k := range []struct {
			node   string
			target Target
			status int
			want   string
		}{
			{"pve1", here, 0, ""},
			{"PVE1.example.com", here, 0, ""},
			{"pve2", Target{Host: "192.0.2.1"}, 0, ""}, // not the connection's address: no check
			{"pve2", here, 409, "Refusing the operation: the address resolved for node 'pve2' (" + here.String() + ") reports hostname 'pve1'. This does not look like that node. Set a per-node SSH address override to the correct host."},
			{"pve1", Target{Host: "127.0.0.1", Port: 1}, 502, "Could not reach node 'pve1' at 127.0.0.1:1 over SSH (connect ECONNREFUSED 127.0.0.1:1). That looks like a private address, not reachable from ProxCenter (e.g. the node is behind NAT). Set an SSH address override for this node to the address you reach it on."},
		} {
			err := r.VerifyTarget(ctx, c, k.node, k.target)
			var wrong *WrongTargetError
			if k.status == 0 {
				if err != nil {
					t.Errorf("%s: %v", k.node, err)
				}
			} else if !errors.As(err, &wrong) || wrong.Status != k.status || wrong.Message != k.want {
				t.Errorf("%s: %v", k.node, err)
			}
		}
	})
	t.Run("messages", func(t *testing.T) {
		for want, err := range map[string]error{
			"getaddrinfo ENOTFOUND x":                        &net.OpError{Op: "dial", Err: &net.DNSError{Name: "x", IsNotFound: true}},
			"getaddrinfo EAI_AGAIN x":                        &net.DNSError{Name: "x", IsTemporary: true},
			"Handshake failed: no matching host key format":  &ssh.AlgorithmNegotiationError{What: "host key"},
			"Handshake failed: no matching C->S cipher":      &ssh.AlgorithmNegotiationError{What: "client to server cipher"},
			"(SSH) Channel open failure: administratively x": &ssh.OpenChannelError{Message: "administratively x"},
		} {
			same(t, "message", message(err), want)
		}
	})
}

func (a Access) endpoint() string { return keyEndpoint(a.Host, a.Port) }
