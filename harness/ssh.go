package harness

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"regexp"
	"slices"
	"sync"
	"testing"
	"unicode/utf8"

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
	reply    func(command string) SSHReply
	commands []string
	anyOrder bool
	together *regexp.Regexp
	decodes  bool
}

// NewSSH starts a stand-in for tests outside the harness.
func NewSSH(t testing.TB) *SSH { return newSSH(t) }

// Commands returns the commands since the last time.
func (s *SSH) Commands() []string { return s.take() }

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

// SSHReply is how a command ends. With ReadsInput its input goes into the log,
// after the command.
type SSHReply struct {
	Output, Error string
	Code          uint32
	ReadsInput    bool
}

// ReplyWith sets who answers the commands that have no answer of their own.
func (s *SSH) ReplyWith(reply func(command string) SSHReply) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reply = reply
}

// AnyOrder sorts the commands of each step, for a route that sends several at
// the same time.
func (s *SSH) AnyOrder() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.anyOrder = true
}

// Together sorts neighboring commands that match, for a route that sends those at
// the same time and keeps the order of the rest.
func (s *SSH) Together(match *regexp.Regexp) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.together = match
}

// Decodes shows the text that a command brings in base64, so that it is compared
// as text and the values in it are masked.
func (s *SSH) Decodes() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.decodes = true
}

var inBase64 = regexp.MustCompile(`([A-Za-z0-9+/]{16,}={0,2})('(?:\\'')? *\| *base64 -d)`)

func decoded(command string) string {
	return inBase64.ReplaceAllStringFunc(command, func(found string) string {
		m := inBase64.FindStringSubmatch(found)
		text, err := base64.StdEncoding.DecodeString(m[1])
		if err != nil || !utf8.Valid(text) {
			return found
		}
		return string(text) + m[2]
	})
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
				at := len(s.commands)
				s.commands = append(s.commands, exec.Command)
				output, known := s.answers[exec.Command]
				reply := s.reply
				s.mu.Unlock()
				answer := SSHReply{Output: output}
				if !known && reply != nil {
					answer = reply(exec.Command)
				}
				if answer.ReadsInput {
					input, _ := io.ReadAll(channel)
					s.mu.Lock()
					if at < len(s.commands) {
						s.commands[at] += "\n<<\n" + string(input)
					}
					s.mu.Unlock()
				}
				_, _ = channel.Write([]byte(answer.Output))
				_, _ = channel.Stderr().Write([]byte(answer.Error))
				_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{answer.Code}))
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
	for i := range commands {
		if s.decodes {
			commands[i] = decoded(commands[i])
		}
	}
	if s.anyOrder {
		slices.Sort(commands)
	}
	for from := 0; s.together != nil && from < len(commands); {
		to := from
		for to < len(commands) && s.together.MatchString(commands[to]) {
			to++
		}
		slices.Sort(commands[from:to])
		from = to + 1
	}
	return commands
}
