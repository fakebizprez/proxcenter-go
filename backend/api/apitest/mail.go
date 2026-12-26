package apitest

import (
	"bufio"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
)

// MailServer takes letters on a port of this machine. Each comes with the commands before
// it. It has no mailbox for the refused addresses, and leaves those commands out.
func MailServer(t *testing.T, refused ...string) (<-chan string, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	out := make(chan string, 10)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r, all, inside := bufio.NewReader(conn), strings.Builder{}, false
				say := func(s string) { _, _ = io.WriteString(conn, s+"\r\n") }
				say("220 test")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if !inside && slices.ContainsFunc(refused, func(to string) bool { return strings.HasPrefix(line, "RCPT TO:<"+to+">") }) {
						say("550 no such mailbox")
						continue
					}
					all.WriteString(line)
					switch word := strings.ToUpper(strings.TrimSpace(line)); {
					case inside:
						if word == "." {
							inside = false
							out <- all.String()
							say("250 ok")
						}
					case strings.HasPrefix(word, "EHLO"):
						say("250-test\r\n250 AUTH PLAIN")
					case strings.HasPrefix(word, "AUTH"):
						say("235 ok")
					case word == "DATA":
						inside = true
						say("354 go")
					case word == "QUIT":
						say("221 bye")
						return
					default:
						say("250 ok")
					}
				}
			}()
		}
	}()
	return out, l.Addr().(*net.TCPAddr).Port
}
