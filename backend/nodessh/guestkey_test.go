package nodessh

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The host key of a guest is shown before the guest learns a user or a password.
func TestGuestKey(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	var tried atomic.Int32
	no := errors.New("no")
	config := &ssh.ServerConfig{
		NoClientAuth:         true,
		NoClientAuthCallback: func(ssh.ConnMetadata) (*ssh.Permissions, error) { tried.Add(1); return nil, no },
		PasswordCallback:     func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { tried.Add(1); return nil, no },
	}
	config.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ended := make(chan struct{}, 2)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_, _, _, _ = ssh.NewServerConn(conn, config)
			_ = conn.Close()
			ended <- struct{}{}
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	got, err := GuestKey(t.Context(), "127.0.0.1", port, 10*time.Second)
	if want := ssh.FingerprintSHA256(signer.PublicKey()); err != nil || got != want {
		t.Errorf("the key is %q, not %q, %v", got, want, err)
	}
	<-ended
	if tried.Load() != 0 {
		t.Error("it tried to sign in")
	}
	if _, err := DialGuest(t.Context(), GuestAccess{Host: "127.0.0.1", Port: port, User: "root", Password: "x"}, 10*time.Second); err == nil || tried.Load() == 0 {
		t.Errorf("the stand-in counts nothing: %v", err)
	}

	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	if _, err := GuestKey(t.Context(), "127.0.0.1", silent.Addr().(*net.TCPAddr).Port, 100*time.Millisecond); err == nil || !strings.Contains(err.Error(), "Timed out") {
		t.Errorf("a silent host: %v", err)
	}
}
