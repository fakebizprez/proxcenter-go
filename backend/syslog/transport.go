package syslog

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	maxQueue    = 1000 // lines kept while a destination cannot take them
	maxDatagram = 8192
	dialTimeout = 10 * time.Second
	testTimeout = 5 * time.Second
)

// The time between attempts to connect. Tests make it shorter.
var firstRetry, lastRetry = time.Second, 30 * time.Second

// counters say how a destination is doing. For UDP, sent only means that the
// line left this machine.
type counters struct {
	Connected bool      `json:"connected"`
	Sent      int       `json:"sent"`
	Dropped   int       `json:"dropped"`
	Failed    int       `json:"failed"`
	LastSent  *web.Time `json:"lastSentAt"`
	LastError *string   `json:"lastError"`
	LastFail  *web.Time `json:"lastErrorAt"`
}

// sender delivers lines to one destination from its own goroutine.
type sender struct {
	to     destination
	cancel context.CancelFunc
	wake   chan struct{}

	mu    sync.Mutex
	count counters
	queue []string
}

func newSender(ctx context.Context, to destination) *sender {
	ctx, cancel := context.WithCancel(ctx)
	s := &sender{to: to, cancel: cancel, wake: make(chan struct{}, 1)}
	go s.run(ctx)
	return s
}

// send queues a line and never waits. A full queue loses its oldest line.
func (s *sender) send(line string) {
	s.mu.Lock()
	s.queue = append(s.queue, line)
	if len(s.queue) > maxQueue {
		s.queue = s.queue[1:]
		s.count.Dropped++
	}
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *sender) next() (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) == 0 {
		return "", false
	}
	line := s.queue[0]
	s.queue = s.queue[1:]
	return line, true
}

func (s *sender) waiting() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queue) > 0
}

func (s *sender) status() counters {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

func (s *sender) connected(yes bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.count.Connected = yes
}

func (s *sender) record(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := &web.Time{Time: time.Now()}
	if err == nil {
		s.count.Sent++
		s.count.LastSent = now
		return
	}
	text := err.Error()
	s.count.Failed++
	s.count.LastError, s.count.LastFail = &text, now
}

// run delivers until ctx ends. It connects only when there is something to
// send, and waits longer after every failure.
func (s *sender) run(ctx context.Context) {
	var conn io.WriteCloser
	var gone <-chan struct{} // closed when the other side ends the connection
	unwatch := func() bool { return true }
	drop := func() {
		if conn != nil {
			unwatch()
			_ = conn.Close()
		}
		conn, gone = nil, nil
		s.connected(false)
	}
	defer drop()
	retry := firstRetry
	for {
		if !s.waiting() {
			select {
			case <-ctx.Done():
				return
			case <-gone:
				drop()
			case <-s.wake:
			}
			continue
		}
		select {
		case <-gone:
			drop()
		default:
		}
		if conn == nil {
			var err error
			if conn, gone, err = dial(ctx, s.to); err != nil {
				if ctx.Err() != nil {
					return
				}
				s.record(err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(retry):
				}
				retry = min(2*retry, lastRetry)
				continue
			}
			// A collector that takes nothing more must not hold up the end.
			open := conn
			unwatch = context.AfterFunc(ctx, func() { _ = open.Close() })
			retry = firstRetry
			s.connected(true)
		}
		line, ok := s.next()
		if !ok {
			continue
		}
		_, err := conn.Write(frame(s.to, line))
		if ctx.Err() != nil {
			return
		}
		s.record(err)
		if err != nil && s.to.Transport != "udp" {
			drop()
		}
	}
}

// frame ends a line in the way the destination expects.
func frame(d destination, line string) []byte {
	switch {
	case d.Transport == "udp":
		return []byte(line[:min(len(line), maxDatagram)])
	case d.Framing == "octet-counting":
		return []byte(strconv.Itoa(len(line)) + " " + line)
	}
	return []byte(line + "\n")
}

// datagrams sends each write as one packet. Its socket is not tied to the
// destination, so that a report of a closed port does not fail the next line.
type datagrams struct {
	*net.UDPConn
	network, to string
}

func (d datagrams) Write(b []byte) (int, error) {
	to, err := net.ResolveUDPAddr(d.network, d.to)
	if err != nil {
		return 0, err
	}
	return d.WriteToUDP(b, to)
}

// dial opens a connection. gone is closed once the other side ends it.
func dial(ctx context.Context, d destination) (conn io.WriteCloser, gone <-chan struct{}, err error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	to := net.JoinHostPort(d.Host, strconv.Itoa(d.Port))
	var stream net.Conn
	switch d.Transport {
	case "udp":
		network := "udp4"
		if ip := net.ParseIP(d.Host); ip != nil && ip.To4() == nil {
			network = "udp6"
		}
		socket, err := net.ListenUDP(network, nil)
		if err != nil {
			return nil, nil, err
		}
		return datagrams{socket, network, to}, nil, nil
	case "tls":
		config := &tls.Config{ServerName: d.TLS.ServerName, InsecureSkipVerify: !d.TLS.Verify} // an admin can turn the check off
		if config.ServerName == "" {
			config.ServerName = d.Host
		}
		if d.TLS.CA != "" {
			config.RootCAs = x509.NewCertPool()
			if !config.RootCAs.AppendCertsFromPEM([]byte(d.TLS.CA)) {
				return nil, nil, errors.New("the CA certificate cannot be read")
			}
		}
		stream, err = (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", to)
	default:
		stream, err = (&net.Dialer{}).DialContext(ctx, "tcp", to)
	}
	if err != nil {
		return nil, nil, err
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_, _ = io.Copy(io.Discard, stream) // a collector says nothing, so this ends with the connection
	}()
	return stream, ended, nil
}

// sendOnce delivers one line on a connection of its own.
func sendOnce(ctx context.Context, d destination, line string) error {
	ctx, cancel := context.WithTimeout(ctx, testTimeout)
	defer cancel()
	conn, _, err := dial(ctx, d)
	if err == nil {
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		_, err = conn.Write(frame(d, line))
		stop()
		err = errors.Join(err, conn.Close())
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("timed out after %d ms", testTimeout.Milliseconds())
	}
	return err
}
