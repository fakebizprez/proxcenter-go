package harness

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"net"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// SSHPassword is the password the stand-in SSH server accepts for root.
const SSHPassword = "harness-ssh-password"

// SSH stands in for the SSH server of a node. It runs nothing: it logs each
// command and gives the answer set for it, or an empty success.
type SSH struct {
	Port    int
	HostKey ssh.PublicKey

	mu       sync.Mutex
	answers  map[string]string
	commands []string
}

func newSSH(t testing.TB) *SSH {
	t.Helper()
	seed := sha256.Sum256([]byte("harness host key"))
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if c.User() == "root" && string(password) == SSHPassword {
			return nil, nil
		}
		return nil, errors.New("wrong user or password")
	}}
	config.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s := &SSH{Port: l.Addr().(*net.TCPAddr).Port, HostKey: signer.PublicKey(), answers: map[string]string{}}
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

// Answer sets the output of a command.
func (s *SSH) Answer(command, output string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answers[command] = output
}

func (s *SSH) serve(conn net.Conn, config *ssh.ServerConfig) {
	defer conn.Close()
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for c := range channels {
		if c.ChannelType() != "session" {
			_ = c.Reject(ssh.UnknownChannelType, "sessions only")
			continue
		}
		channel, requests, err := c.Accept()
		if err != nil {
			return
		}
		go func() {
			defer channel.Close()
			for r := range requests {
				var exec struct{ Command string }
				if r.Type != "exec" || ssh.Unmarshal(r.Payload, &exec) != nil {
					_ = r.Reply(false, nil)
					continue
				}
				_ = r.Reply(true, nil)
				s.mu.Lock()
				s.commands = append(s.commands, exec.Command)
				output := s.answers[exec.Command]
				s.mu.Unlock()
				_, _ = channel.Write([]byte(output))
				_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
				return
			}
		}()
	}
}

func (s *SSH) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	commands := s.commands
	s.commands = nil
	return commands
}
