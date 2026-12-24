package edge

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// The load balancer starts each connection with a header of the PROXY protocol,
// version 2, that names the client. The ports and the answer to its health
// check are fixed in its configuration, which the orchestrator writes.

const checkAnswer = "proxcenter-relay\n"

var signature = []byte("\r\n\r\n\x00\r\nQUIT\n")

const (
	headerTime = 5 * time.Second
	maxHeader  = 2048
)

// relayListener gives out connections whose header was read.
type relayListener struct {
	net.Listener
	ready chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func listenRelay(address string) (net.Listener, error) {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	r := &relayListener{Listener: l, ready: make(chan net.Conn), done: make(chan struct{})}
	go r.run()
	return r, nil
}

func (l *relayListener) run() {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			select {
			case <-l.done:
				return
			case <-time.After(50 * time.Millisecond): // out of files, for one
				continue
			}
		}
		go func() {
			peer, check, ok := readHeader(c)
			if check {
				_, _ = io.WriteString(c, checkAnswer)
			}
			if !ok || check {
				_ = c.Close()
				return
			}
			select {
			case l.ready <- &relayed{c, peer}:
			case <-l.done:
				_ = c.Close()
			}
		}()
	}
}

func (l *relayListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *relayListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

// relayed is a connection of the client the load balancer named.
type relayed struct {
	net.Conn
	peer net.Addr
}

func (c *relayed) RemoteAddr() net.Addr { return c.peer }

// readHeader reads who the client is. check is the load balancer's own test of
// this server.
func readHeader(c net.Conn) (peer net.Addr, check, ok bool) {
	_ = c.SetReadDeadline(time.Now().Add(headerTime))
	fixed := make([]byte, 16)
	if _, err := io.ReadFull(c, fixed); err != nil || !bytes.Equal(fixed[:12], signature) || fixed[12]>>4 != 2 {
		return nil, false, false
	}
	size := int(binary.BigEndian.Uint16(fixed[14:]))
	if size > maxHeader {
		return nil, false, false
	}
	rest := make([]byte, size)
	if _, err := io.ReadFull(c, rest); err != nil {
		return nil, false, false
	}
	_ = c.SetReadDeadline(time.Time{})
	var ip netip.Addr
	var port []byte
	switch {
	case fixed[12]&0xf == 0:
		return nil, true, true
	case fixed[12]&0xf != 1:
		return nil, false, false
	case fixed[13] == 0x11 && size >= 12:
		ip, port = netip.AddrFrom4([4]byte(rest[:4])), rest[8:]
	case fixed[13] == 0x21 && size >= 36:
		ip, port = netip.AddrFrom16([16]byte(rest[:16])).Unmap(), rest[32:]
	default:
		return nil, false, false
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, binary.BigEndian.Uint16(port))), false, true
}
