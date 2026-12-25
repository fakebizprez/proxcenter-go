package nodessh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// GuestAccess is how to sign in to a guest, as an operator typed it for one job.
type GuestAccess struct {
	Host, User                string
	Port                      int // 22 when 0
	Password, Key, Passphrase string
	// HostKey is the fingerprint of the key the operator confirmed. Without it,
	// any key is accepted, which is only for a test that shows it to them.
	HostKey string
}

// Guest is a connection to a guest, not to a node: there is no stored
// credential, and the commands are the fixed ones below.
type Guest struct {
	HostKey string // the fingerprint the guest showed

	client *ssh.Client
	stop   func()
}

// HostKeyMismatch starts the error for a guest with another key.
const HostKeyMismatch = "SSH host key does not match the fingerprint confirmed in the dialog"

// GuestKey reads the fingerprint of a guest's host key and signs in nowhere: the
// connection ends before anything about the user is sent.
func GuestKey(ctx context.Context, host string, port int, within time.Duration) (string, error) {
	seen, enough := "", errors.New("seen")
	run, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	address := net.JoinHostPort(host, strconv.Itoa(firstPort(port)))
	conn, err := new(net.Dialer).DialContext(run, "tcp", address)
	if err == nil {
		defer conn.Close()
		defer context.AfterFunc(run, func() { _ = conn.Close() })()
		_, _, _, err = ssh.NewClientConn(conn, address, &ssh.ClientConfig{User: "-", HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			seen = ssh.FingerprintSHA256(key)
			return enough
		}})
	}
	switch {
	case seen != "":
		return seen, nil
	case ctx.Err() != nil:
		return "", ctx.Err()
	case run.Err() != nil:
		err = failure("Timed out while waiting for handshake")
	}
	return "", fmt.Errorf("SSH connection failed: %s", message(err))
}

// DialGuest connects and signs in within a time. Its errors are worded for the
// user, and hold no credential.
func DialGuest(ctx context.Context, a GuestAccess, within time.Duration) (*Guest, error) {
	auth, err := authMethods(Access{Key: a.Key, Passphrase: a.Passphrase, Password: a.Password})
	if err != nil {
		return nil, fmt.Errorf("SSH connection failed: %w", err)
	}
	run, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer time.AfterFunc(within, func() { cancel(failure("Timed out while waiting for handshake")) }).Stop()

	g, mismatch := &Guest{}, ""
	config := &ssh.ClientConfig{User: a.User, Auth: auth, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		g.HostKey = ssh.FingerprintSHA256(key)
		if a.HostKey != "" && a.HostKey != g.HostKey {
			mismatch = fmt.Sprintf("%s (presented %s, expected %s)", HostKeyMismatch, g.HostKey, a.HostKey)
			return failure(mismatch)
		}
		return nil
	}}
	fail := func(err error) (*Guest, error) {
		var f failure
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case mismatch != "":
			return nil, failure(mismatch)
		case errors.As(context.Cause(run), &f):
			err = f
		}
		return nil, fmt.Errorf("SSH connection failed: %s", message(err))
	}
	address := net.JoinHostPort(a.Host, strconv.Itoa(firstPort(a.Port)))
	conn, err := new(net.Dialer).DialContext(run, "tcp", address)
	if err != nil {
		return fail(err)
	}
	unwatch := context.AfterFunc(run, func() { _ = conn.Close() })
	client, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		unwatch()
		_ = conn.Close()
		return fail(err)
	}
	if !unwatch() {
		_ = client.Close()
		return fail(context.Cause(run))
	}
	g.client = ssh.NewClient(client, channels, requests)
	g.stop = (&Runner{keepalive: keepaliveEvery}).keepAlive(g.client, &output{}, func(error) { _ = g.client.Close() })
	return g, nil
}

// Close ends the connection.
func (g *Guest) Close() {
	g.stop()
	_ = g.client.Close()
}

const mostGuestOutput = 64 << 10

// ask runs one of the fixed commands and returns what it printed.
func (g *Guest) ask(ctx context.Context, line string) (out string, ok bool, err error) {
	session, err := g.client.NewSession()
	if err != nil {
		return "", false, errors.New(message(err))
	}
	defer session.Close()
	defer context.AfterFunc(ctx, func() { _ = session.Close() })()
	var printed limited
	session.Stdout = &printed
	err = session.Run(line)
	var exit *ssh.ExitError
	var lost *ssh.ExitMissingError
	if ctx.Err() != nil {
		return "", false, ctx.Err()
	}
	if err != nil && !errors.As(err, &exit) && !errors.As(err, &lost) {
		return "", false, errors.New(message(err))
	}
	return trim(strings.ToValidUTF8(printed.String(), "\uFFFD")), err == nil, nil
}

// limited keeps the start of an output.
type limited struct{ bytes.Buffer }

func (l *limited) Write(p []byte) (int, error) {
	if room := mostGuestOutput - l.Len(); room > 0 {
		l.Buffer.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

var windowsName = regexp.MustCompile(`(?i)windows`)

// System says whether the guest is "linux", which is any POSIX system, or
// "windows", and how it names itself.
func (g *Guest) System(ctx context.Context) (system, label string, err error) {
	out, ok, err := g.ask(ctx, "uname -s")
	if err != nil {
		return "", "", err
	}
	if ok && out != "" {
		return "linux", out, nil
	}
	if out, _, err = g.ask(ctx, "cmd /c ver"); err != nil {
		return "", "", err
	}
	if windowsName.MatchString(out) {
		first, _, _ := strings.Cut(out, "\n")
		return "windows", trim(first), nil
	}
	return "", "", errors.New("Unsupported guest OS over SSH: neither a POSIX `uname` nor a Windows shell answered")
}

// Hostname returns the name of the guest, "" when it does not tell.
func (g *Guest) Hostname(ctx context.Context) string {
	out, _, _ := g.ask(ctx, "hostname")
	return out
}

// UserID returns the number of the user on a POSIX system.
func (g *Guest) UserID(ctx context.Context) (id uint32, known bool) {
	out, ok, err := g.ask(ctx, "id -u")
	n, bad := strconv.ParseUint(out, 10, 32)
	return uint32(n), ok && err == nil && bad == nil
}
