// Package nodessh runs commands on Proxmox nodes over SSH. Ported from
// legacy/frontend/src/lib/ssh.
//
// Every command names an operation, and the catalog holds the exact commands
// that operation may send. A host key is accepted only once an operator has
// confirmed it.
//
// Intended differences from Node:
//
//   - There is no orchestrator to ask first: a command always goes over the
//     server's own connection.
//   - The license check is gone.
//   - A connection that ends during the handshake is reported at once. Node
//     waits for the timeout.
//   - A command that a signal ended has failed. Node counts it as a success,
//     so half a copy looks like a whole one.
//   - Output that nobody reads as it arrives may not grow past a limit. Node
//     keeps it all, so one node can use up the memory of the server.
package nodessh

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ssh"
)

const (
	defaultTimeout = 30 * time.Second
	maxTimeout     = math.MaxInt32 * time.Millisecond // the longest a Node timer waits
	readyTimeout   = 30 * time.Second
	// A copy can say nothing for hours. Probes keep a firewall from dropping
	// the session, and show a dead link after about a minute.
	keepaliveEvery = 15 * time.Second
	keepaliveMax   = 4
	recordEvery    = 10 * time.Minute
	maxOutput      = 64 << 20 // bytes, of both outputs together
)

// RefusedCode is the Code of a result when the catalog refused the command.
const RefusedCode = "SSH_COMMAND_REFUSED"

// Secrets opens the stored SSH credentials.
type Secrets interface {
	Decrypt(value string) (string, error)
}

// RefusedCommand is what the audit log may keep about a refused command. The
// command itself can hold a password, so only its length is given.
type RefusedCommand struct {
	Connection string // empty when not known
	Host       string
	Op         Op // empty when the command named none
	Reason     Reason
	Length     int
}

// Runner runs commands on nodes.
type Runner struct {
	Keys *HostKeys

	db        *pgxpool.Pool
	secrets   Secrets
	audit     func(context.Context, RefusedCommand) error
	log       *slog.Logger
	ready     time.Duration
	keepalive time.Duration
	limit     int // bytes of output kept

	mu       sync.Mutex
	recorded map[string]time.Time
}

// New returns a runner. audit writes the "ssh_command_refused" row, category
// security, for a command the catalog refused.
func New(db *pgxpool.Pool, secrets Secrets, audit func(context.Context, RefusedCommand) error, log *slog.Logger) *Runner {
	return &Runner{Keys: &HostKeys{DB: db, Log: log}, db: db, secrets: secrets, audit: audit, log: log,
		ready: readyTimeout, keepalive: keepaliveEvery, limit: maxOutput, recorded: map[string]time.Time{}}
}

// Command is one command to run.
type Command struct {
	Op   Op
	Line string
	// Timeout covers the connection and the command. Zero means 30 seconds.
	Timeout time.Duration
	// Inactivity stops a command that prints nothing for this long. Zero means
	// no such limit.
	Inactivity time.Duration
	// OnData gets the output as it arrives. It is never called after the
	// command has returned. Without it a command that prints more than 64 MiB
	// is stopped and fails. With it only the end of a longer output is in the
	// result.
	OnData func(chunk string)
	// AsAccount runs a migration command as the SSH account. Without it, or a
	// program marked with AsRoot, the whole script runs under "sudo sh -c".
	AsAccount bool
	// Stdin is sent to the command. A secret belongs here and never in Line,
	// which ends up in the process list and the sudo log.
	Stdin string
}

// Result is how a command ended. When it failed, Error says why and Output
// still holds what it printed, unless a limit stopped it.
type Result struct {
	Success bool
	Output  string
	Error   string // also the error output of a command that succeeded
	HostKey *Refusal
	Code    string
}

// Access is the opened SSH access to one node.
type Access struct {
	Connection string // for the audit log
	Host       string
	Port       int
	User       string
	Key        string
	Passphrase string
	Password   string
	UseSudo    bool
}

// Run runs a command on a node of a connection. The caller must have checked
// that the user may do this on this connection: the credentials are read
// whatever the tenant.
//
// An error means the command was not tried or ctx has ended. Anything else that
// goes wrong is in the result.
func (r *Runner) Run(ctx context.Context, connectionID string, t Target, c Command) (Result, error) {
	var (
		enabled                bool
		method, sealKey, sealP *string
		a                      = Access{Connection: connectionID, Host: t.Host}
	)
	err := r.db.QueryRow(ctx, `SELECT "sshEnabled", "sshPort", "sshUser", "sshAuthMethod", "sshKeyEnc", "sshPassEnc", "sshUseSudo"
		FROM "Connection" WHERE id = $1`, connectionID).Scan(&enabled, &a.Port, &a.User, &method, &sealKey, &sealP, &a.UseSudo)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !enabled) {
		return Result{Error: "SSH not enabled for this connection"}, nil
	}
	if err != nil {
		return Result{}, fmt.Errorf("read SSH settings: %w", err)
	}
	if a.Port, err = targetPort(ctx, r.db, connectionID, t, a.Port); err != nil {
		return Result{}, err
	}
	if a.User == "" {
		a.User = "root"
	}
	if problem := r.credentials(ctx, &a, deref(method), deref(sealKey), deref(sealP)); problem != "" {
		return Result{Error: problem}, nil
	}
	return r.RunAs(ctx, a, c)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// credentials opens what the connection holds. A passphrase or a fallback that
// cannot be opened is skipped, as in Node, and signing in then fails.
func (r *Runner) credentials(ctx context.Context, a *Access, method, key, pass string) (problem string) {
	open := func(what, sealed string) (string, bool) {
		if sealed == "" {
			return "", true
		}
		plain, err := r.secrets.Decrypt(sealed)
		if err != nil {
			r.log.WarnContext(ctx, "cannot open an SSH credential", "connection", a.Connection, "credential", what, "error", err)
		}
		return plain, err == nil
	}
	if method == "" {
		method = "password"
		if key != "" {
			method = "key"
		}
	}
	var ok bool
	switch {
	case method == "key" && key != "":
		if a.Key, ok = open("key", key); !ok {
			return "Failed to decrypt SSH key"
		}
		a.Passphrase, _ = open("passphrase", pass)
	case method == "password" && pass != "":
		if a.Password, ok = open("password", pass); !ok {
			return "Failed to decrypt SSH password"
		}
	default:
		a.Key, _ = open("key", key)
		plain, _ := open("password", pass)
		if a.Key != "" {
			a.Passphrase = plain
		} else {
			a.Password = plain
		}
	}
	return ""
}

// RunAs runs a command with access the caller already holds, such as settings
// that are being tested before they are saved.
func (r *Runner) RunAs(ctx context.Context, a Access, c Command) (Result, error) {
	useSudo := a.UseSudo && a.User != "root"
	_, exact := catalog()[c.Op]
	line, wrapped := resolveSudo(c.Line, useSudo), false
	if useSudo && !exact && !c.AsAccount && !strings.Contains(c.Line, sudoMark) {
		// One "sudo" before a script would cover only its first command.
		line, wrapped = "sudo sh -c "+Quote(c.Line), true
	}
	if reason := judge(c.Op, line); reason != "" {
		r.record(ctx, RefusedCommand{a.Connection, a.Host, c.Op, reason, len(utf16.Encode([]rune(c.Line)))})
		op := string(c.Op)
		if op == "" {
			op = "none"
		}
		return Result{Error: fmt.Sprintf("ProxCenter refused this SSH command (operation %s): %s.", op, reason), Code: RefusedCode}, nil
	}
	result, err := r.send(ctx, a, c, line)
	if wrapped && !result.Success && sudoRefused.MatchString(result.Error+"\n"+result.Output) {
		result.Error = "sudo refused the command: this operation runs a whole script as root and needs the migrations sudo profile (NOPASSWD: ALL), see Settings > SSH commands"
	}
	return result, err
}

var sudoRefused = regexp.MustCompile(`sudo: (a password is required|a terminal is required|sorry, user \S+ is not allowed)`)

// record logs a refused command, and audits it once in ten minutes for the
// same operation, reason and host, because a poll can repeat it.
func (r *Runner) record(ctx context.Context, c RefusedCommand) {
	r.log.WarnContext(ctx, "SSH command refused", "operation", c.Op, "host", c.Host, "reason", c.Reason.String())
	key, t := string(c.Op)+"|"+string(c.Reason)+"|"+c.Host, time.Now()
	r.mu.Lock()
	last, seen := r.recorded[key]
	if seen && t.Sub(last) < recordEvery {
		r.mu.Unlock()
		return
	}
	r.recorded[key] = t
	if len(r.recorded) > 1000 {
		clear(r.recorded)
	}
	r.mu.Unlock()
	if r.audit == nil {
		return
	}
	// The row is written even when the user has left.
	if err := r.audit(context.WithoutCancel(ctx), c); err != nil {
		r.log.ErrorContext(ctx, "cannot audit the SSH command refusal", "error", err)
	}
}

// failure is a message for the user that ends a command.
type failure string

func (f failure) Error() string { return string(f) }

func seconds(d time.Duration) int64 { return int64(math.Round(d.Seconds())) }

// send connects, runs the line and waits for it. Every limit works the same
// way: it cancels run with its message, which closes the connection.
func (r *Runner) send(ctx context.Context, a Access, c Command, line string) (Result, error) {
	auth, err := authMethods(a)
	if err != nil {
		return Result{}, err
	}
	if bareHost(a.Host) == "" {
		return Result{Error: hostDenied}, nil // Node would connect to itself, then refuse the key
	}

	run, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	limit := func(d time.Duration, message string) *time.Timer {
		return time.AfterFunc(d, func() { cancel(failure(message)) })
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	timeout = min(timeout, maxTimeout)
	defer limit(timeout, fmt.Sprintf("SSH connection timeout (%ds)", seconds(timeout))).Stop()
	out := &output{onData: c.OnData, active: func() {}, limit: r.limit, full: func() {
		cancel(failure(fmt.Sprintf("The command was stopped: it printed more than %d MiB", r.limit>>20)))
	}}
	if c.Inactivity > 0 {
		idle := limit(c.Inactivity, fmt.Sprintf("SSH inactivity timeout (%ds with no output)", seconds(c.Inactivity)))
		defer idle.Stop()
		out.active = func() { idle.Reset(c.Inactivity) }
	}

	// ended explains an error: by the limit that caused it, else by itself.
	ended := func(err error) (Result, error) {
		if ctx.Err() != nil {
			return Result{Output: trim(out.stdout.text())}, ctx.Err()
		}
		var f failure
		if errors.As(context.Cause(run), &f) {
			return Result{Error: string(f)}, nil
		}
		var refused *Refusal
		if errors.As(err, &refused) {
			return Result{Error: refused.Error(), HostKey: refused}, nil
		}
		return Result{Error: message(err)}, nil
	}

	client, err := r.connect(run, a, auth, timeout, limit)
	if err != nil {
		return ended(err)
	}
	defer client.Close()
	defer context.AfterFunc(run, func() { _ = client.Close() })()
	stop := r.keepAlive(client, out, cancel)
	defer stop()

	session, err := client.NewSession()
	if err != nil {
		return ended(err)
	}
	defer session.Close()
	session.Stdout, session.Stderr = &out.stdout, &out.stderr
	out.stdout.shared, out.stderr.shared = out, out
	stdin, err := session.StdinPipe()
	if err != nil {
		return ended(err)
	}
	if err := session.Start(line); err != nil {
		if run.Err() == nil {
			err = failure("Unable to exec") // the library's error holds the command
		}
		return ended(err)
	}
	go func() {
		_, _ = strings.NewReader(c.Stdin).WriteTo(stdin) // the command may end without reading it
		_ = stdin.Close()
	}()

	err = session.Wait()
	stdout, stderr := trim(out.stdout.text()), trim(out.stderr.text())
	var exit *ssh.ExitError
	switch {
	case err == nil:
		r.log.InfoContext(ctx, "SSH command ran", "host", a.Host, "operation", c.Op)
		return Result{Success: true, Output: stdout, Error: stderr}, nil
	case run.Err() != nil:
		return ended(err)
	}
	status := "undefined" // what Node says when the connection was lost
	if errors.As(err, &exit) {
		status = strconv.Itoa(exit.ExitStatus())
	}
	switch {
	case stderr != "":
	case exit != nil && exit.Signal() != "":
		stderr = "Ended by signal " + exit.Signal()
	default:
		stderr = "Exit code " + status
	}
	return Result{Output: stdout, Error: stderr}, nil
}

const (
	hostDenied = "Host denied (verification failed)"
	lostEarly  = "Connection lost before handshake"
)

// connect opens a connection and signs in.
func (r *Runner) connect(ctx context.Context, a Access, auth []ssh.AuthMethod, timeout time.Duration, limit func(time.Duration, string) *time.Timer) (*ssh.Client, error) {
	config := &ssh.ClientConfig{
		User:              a.User,
		Auth:              auth,
		HostKeyAlgorithms: r.Keys.algorithms(ctx, a.Host, a.Port),
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			refused, err := r.Keys.Verify(ctx, a.Host, a.Port, key.Marshal())
			if err != nil {
				r.log.ErrorContext(ctx, "SSH host key check failed", "host", a.Host, "error", err)
				return failure(hostDenied)
			}
			if refused != nil {
				r.log.WarnContext(ctx, "SSH host key refused", "endpoint", refused.Endpoint, "keyType", refused.KeyType, "fingerprint", refused.Fingerprint, "state", refused.State)
				return refused
			}
			return nil
		},
	}
	if r.ready < timeout { // otherwise the timeout of the command comes first
		defer limit(r.ready, "Timed out while waiting for handshake").Stop()
	}
	address := net.JoinHostPort(a.Host, strconv.Itoa(firstPort(a.Port)))
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	client, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return ssh.NewClient(client, channels, requests), nil
}

// authMethods lists the ways to sign in, in ssh2's order.
func authMethods(a Access) ([]ssh.AuthMethod, error) {
	var auth []ssh.AuthMethod
	if a.Password != "" {
		auth = append(auth, ssh.Password(a.Password))
	}
	if a.Key != "" {
		signer, err := parseKey(a.Key, a.Passphrase)
		if err != nil {
			return nil, fmt.Errorf("Cannot parse privateKey: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if a.Password != "" {
		// ESXi asks for the password this way.
		auth = append(auth, ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			if len(answers) > 0 {
				answers[0] = a.Password
			}
			return answers, nil
		}))
	}
	return auth, nil
}

// keepAlive probes the server until the returned function is called.
func (r *Runner) keepAlive(client *ssh.Client, out *output, cancel context.CancelCauseFunc) (stop func()) {
	done := make(chan struct{})
	go func() {
		tick := time.NewTicker(r.keepalive)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
			}
			if out.silent.Add(1) > keepaliveMax {
				cancel(failure("Keepalive timeout"))
				return
			}
			go func() {
				// Any answer will do, even a refusal.
				if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err == nil {
					out.silent.Store(0)
				}
			}()
		}
	}()
	return func() { close(done) }
}

// output collects what a command prints.
type output struct {
	mu             sync.Mutex // one chunk at a time reaches onData
	onData         func(string)
	active         func()
	silent         atomic.Int32 // probes without an answer
	limit          int
	full           func() // stops the command
	stdout, stderr stream
}

type stream struct {
	shared *output
	data   []byte
}

func (s *stream) Write(p []byte) (int, error) {
	o := s.shared
	o.mu.Lock()
	defer o.mu.Unlock()
	o.silent.Store(0)
	o.active()
	if o.onData == nil && len(o.stdout.data)+len(o.stderr.data)+len(p) > o.limit {
		o.full()
		return 0, errors.New("too much output")
	}
	s.data = append(s.data, p...)
	if o.onData != nil {
		// Half of the limit for each output, and cut in large steps.
		if keep := o.limit / 4; len(s.data) > 2*keep {
			s.data = append([]byte(nil), s.data[len(s.data)-keep:]...)
		}
		o.onData(strings.ToValidUTF8(string(p), "\uFFFD"))
	}
	return len(p), nil
}

func (s *stream) text() string { return strings.ToValidUTF8(string(s.data), "\uFFFD") }

var errnoNames = map[syscall.Errno]string{
	syscall.ECONNREFUSED: "ECONNREFUSED", syscall.ECONNRESET: "ECONNRESET", syscall.ETIMEDOUT: "ETIMEDOUT",
	syscall.EHOSTUNREACH: "EHOSTUNREACH", syscall.ENETUNREACH: "ENETUNREACH", syscall.EPIPE: "EPIPE",
	syscall.EHOSTDOWN: "EHOSTDOWN", syscall.EACCES: "EACCES", syscall.EADDRNOTAVAIL: "EADDRNOTAVAIL",
}

// message words a connection error as Node and ssh2 do. Messages about
// private addresses depend on these names, and users know them.
func message(err error) string {
	var (
		f           failure
		dns         *net.DNSError
		op          *net.OpError
		errno       syscall.Errno
		negotiation *ssh.AlgorithmNegotiationError
		channel     *ssh.OpenChannelError
	)
	switch {
	case errors.As(err, &f):
		return string(f)
	case errors.As(err, &dns):
		if dns.IsNotFound {
			return "getaddrinfo ENOTFOUND " + dns.Name
		}
		return "getaddrinfo EAI_AGAIN " + dns.Name
	case errors.As(err, &op) && errors.As(op.Err, &errno) && errnoNames[errno] != "":
		if tcp, ok := op.Addr.(*net.TCPAddr); ok && op.Op == "dial" {
			return fmt.Sprintf("connect %s %s:%d", errnoNames[errno], tcp.IP, tcp.Port)
		}
		return op.Op + " " + errnoNames[errno]
	case errors.As(err, &negotiation):
		what := strings.NewReplacer("client to server", "C->S", "server to client", "S->C").Replace(negotiation.What)
		switch what {
		case "key exchange":
			what = "key exchange algorithm"
		case "host key":
			what = "host key format"
		}
		return "Handshake failed: no matching " + what
	case errors.As(err, &channel):
		return "(SSH) Channel open failure: " + channel.Message
	case strings.Contains(err.Error(), "ssh: unable to authenticate"):
		return "All configured authentication methods failed"
	case strings.HasSuffix(err.Error(), "EOF"), strings.Contains(err.Error(), "ssh: overflow reading version string"):
		return lostEarly
	}
	return err.Error()
}

// trim removes what JavaScript's trim removes: Unicode white space and the
// byte order mark, but not U+0085.
func trim(s string) string {
	return strings.Trim(s, "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff")
}
